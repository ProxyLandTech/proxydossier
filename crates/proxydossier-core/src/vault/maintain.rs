//! Vault upkeep: status, integrity check, passphrase change, backup.
//!
//! Everything returned here is counts and facts, never record values.

use std::fs;
use std::path::{Path, PathBuf};

use rusqlite::Connection;
use secrecy::{ExposeSecret, SecretString};

use super::kdf::KdfParams;
use super::keyfile::Keyfile;
use super::{
    Vault, VaultInfo, VaultPaths, meta_get, open_keyed, passphrase, recovery, write_keyfile_atomic,
    write_new_file,
};
use crate::db::fsguard;
use crate::error::{CoreError, Result};

/// Row counts. Soft-deleted rows are counted apart from live ones.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Counts {
    pub people: u64,
    pub other_entities: u64,
    pub deleted_entities: u64,
    pub aliases: u64,
    pub fields: u64,
    pub notes: u64,
    pub sources: u64,
    pub change_sets: u64,
}

#[derive(Debug, Clone)]
pub struct VaultStatus {
    pub info: VaultInfo,
    pub counts: Counts,
    pub db_bytes: u64,
    pub has_recovery_slot: bool,
    pub kdf: KdfParams,
}

/// Result of `pd vault check`. Counts only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckReport {
    /// Pages whose authentication tag does not verify (tampering or disk damage).
    pub cipher_bad_pages: u64,
    pub integrity_problems: u64,
    pub foreign_key_violations: u64,
    pub search_index_ok: bool,
    pub attachment_problems: u64,
}

impl CheckReport {
    pub fn is_ok(&self) -> bool {
        self.cipher_bad_pages == 0
            && self.integrity_problems == 0
            && self.foreign_key_violations == 0
            && self.search_index_ok
            && self.attachment_problems == 0
    }
}

#[derive(Debug, Clone)]
pub struct BackupOutcome {
    pub database: PathBuf,
    pub keyfile: PathBuf,
    /// The destination looks cloud-synced: warn (not an error).
    pub synced_folder_warning: bool,
}

fn count(conn: &Connection, sql: &str) -> Result<u64> {
    let n: i64 = conn.query_row(sql, [], |r| r.get(0))?;
    Ok(u64::try_from(n).unwrap_or(0))
}

impl Vault {
    pub fn status(&self) -> Result<VaultStatus> {
        let c = &self.conn;
        let counts = Counts {
            people: count(
                c,
                "SELECT COUNT(*) FROM entities WHERE kind='person' AND deleted_at IS NULL",
            )?,
            other_entities: count(
                c,
                "SELECT COUNT(*) FROM entities WHERE kind<>'person' AND deleted_at IS NULL",
            )?,
            deleted_entities: count(
                c,
                "SELECT COUNT(*) FROM entities WHERE deleted_at IS NOT NULL",
            )?,
            aliases: count(c, "SELECT COUNT(*) FROM aliases")?,
            fields: count(c, "SELECT COUNT(*) FROM custom_fields")?,
            notes: count(c, "SELECT COUNT(*) FROM notes WHERE deleted_at IS NULL")?,
            sources: count(c, "SELECT COUNT(*) FROM sources")?,
            change_sets: count(c, "SELECT COUNT(*) FROM change_sets")?,
        };
        let kf = Keyfile::from_bytes(&fs::read(self.paths.keyfile())?)?;
        Ok(VaultStatus {
            info: self.info()?,
            counts,
            db_bytes: fs::metadata(self.paths.db())?.len(),
            has_recovery_slot: kf.has_recovery_slot(),
            kdf: kf.kdf_params(),
        })
    }

    /// Read-only health check: page authentication, SQLite structure, foreign keys, search index.
    pub fn check(&self) -> Result<CheckReport> {
        // A damaged page can make SQLite fail the check itself: that is a finding, not an error.
        let rows = |sql: &str, ok_marker: Option<&str>| -> Result<u64> {
            let run = || -> rusqlite::Result<u64> {
                let mut stmt = self.conn.prepare(sql)?;
                let mut n = 0u64;
                let mut q = stmt.query([])?;
                while let Some(row) = q.next()? {
                    let first: Option<String> = row.get(0).ok();
                    // integrity_check answers a single row "ok" when healthy
                    if ok_marker.is_some() && first.as_deref() == ok_marker {
                        continue;
                    }
                    n += 1;
                }
                Ok(n)
            };
            match run() {
                Ok(n) => Ok(n),
                Err(rusqlite::Error::SqliteFailure(f, _))
                    if matches!(
                        f.code,
                        rusqlite::ErrorCode::DatabaseCorrupt | rusqlite::ErrorCode::NotADatabase
                    ) =>
                {
                    Ok(1)
                }
                Err(e) => Err(e.into()),
            }
        };
        let cipher_bad_pages = rows("PRAGMA cipher_integrity_check", None)?;
        let integrity_problems = rows("PRAGMA integrity_check", Some("ok"))?;
        let foreign_key_violations = rows("PRAGMA foreign_key_check", None)?;
        // FTS5 consistency command: fails with an error when the index is damaged.
        let search_index_ok = ["search_fts", "search_trgm"].iter().all(|t| {
            self.conn
                .execute(
                    &format!("INSERT INTO {t}({t}) VALUES('integrity-check')"),
                    [],
                )
                .is_ok()
        });
        Ok(CheckReport {
            cipher_bad_pages,
            integrity_problems,
            foreign_key_violations,
            search_index_ok,
            attachment_problems: if cipher_bad_pages == 0 && integrity_problems == 0 {
                super::attachments::check_files(&self.conn, &self.paths)?
            } else {
                0
            },
        })
    }

    /// Change the passphrase. The vault key does not change (so nothing is re-encrypted) and the
    /// recovery key keeps working. The old passphrase stops working immediately.
    ///
    /// Not a method: it needs only the files, and must work on a vault nobody has open.
    pub fn change_passphrase(
        paths: &VaultPaths,
        current: &SecretString,
        new: &SecretString,
    ) -> Result<()> {
        fsguard::check_vault_location(paths.db())?;
        if !paths.exists() {
            return Err(CoreError::VaultMissing);
        }
        let old_bytes = fs::read(paths.keyfile())?;
        let old = Keyfile::from_bytes(&old_bytes)?;
        let dek = old.open_with_passphrase(current)?;
        passphrase::check_vault_passphrase(new)?;
        if current.expose_secret() == new.expose_secret() {
            return Err(CoreError::PassphraseUnchanged);
        }
        // The keyfile must belong to this database: never rewrite a keyfile we cannot prove.
        {
            let conn = open_keyed(paths.db(), &dek, false)?;
            let stored = meta_get(&conn, "vault_uuid")?
                .and_then(|s| uuid::Uuid::parse_str(&s).ok())
                .ok_or(CoreError::NotAVault)?;
            if stored != old.vault_uuid() {
                return Err(CoreError::NotAVault);
            }
        }
        let new_kf = old.rewrap_passphrase(&dek, new)?;
        let new_bytes = new_kf.to_bytes();
        // Prove the new file unlocks before it replaces the old one.
        if *Keyfile::from_bytes(&new_bytes)?.open_with_passphrase(new)? != *dek {
            return Err(CoreError::Crypto);
        }
        write_keyfile_atomic(paths.keyfile(), &new_bytes)?;
        // ...and prove what landed on disk is what we meant to write.
        if fs::read(paths.keyfile())? != new_bytes {
            // restore the old keyfile so the vault is never left unopenable
            let _ = write_keyfile_atomic(paths.keyfile(), &old_bytes);
            return Err(CoreError::Crypto);
        }
        tracing::info!(vault = %old.vault_uuid(), "passphrase changed");
        Ok(())
    }

    /// Write an encrypted snapshot (database + keyfile) into `dest_dir`.
    ///
    /// The snapshot is a consistent point-in-time copy even while another process writes. It is
    /// encrypted with the same vault key, so the same passphrase or recovery key opens it.
    /// Never overwrites. The folder may not be inside the vault's folder or a git repository.
    pub fn backup(&self, dest_dir: &Path) -> Result<BackupOutcome> {
        let dir =
            recovery::check_recovery_dir(dest_dir, self.paths.dir()).map_err(|e| match e {
                CoreError::RecoveryFileRefused(why) => CoreError::BackupRefused(why),
                other => other,
            })?;
        let stem = self
            .paths
            .db()
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("vault");
        let stamp = utc_stamp();
        let base = format!("{stem}-backup-{stamp}");
        let db_dest = dir.join(format!("{base}.pdv"));
        let key_dest = dir.join(format!("{base}.pdk"));
        let backup_paths = VaultPaths::from_db_path(&db_dest);
        if db_dest.exists() || key_dest.exists() || backup_paths.attachments().exists() {
            return Err(CoreError::BackupRefused(
                "a backup with that name already exists",
            ));
        }

        // Stage under a temp name so a half-written backup never looks finished.
        let db_tmp = dir.join(format!("{base}.pdv.part"));
        let _ = fs::remove_file(&db_tmp);
        let mut sidecars = Vec::new();
        let result = (|| -> Result<()> {
            let db_text = db_tmp.to_str().ok_or(CoreError::BackupRefused(
                "the folder name is not valid text",
            ))?;
            // VACUUM INTO runs in one read transaction (consistent snapshot) and keeps the key.
            self.conn.execute("VACUUM INTO ?1", [db_text])?;
            let header = read_prefix(&db_tmp)?;
            if header.len() < 16 || header.starts_with(b"SQLite format 3") {
                return Err(CoreError::Crypto); // never ship a plaintext copy
            }
            // SQLCipher inherits the main database key when KEY is omitted. Read the
            // attachment registry of the snapshot, not the possibly newer live database.
            self.conn.execute("ATTACH DATABASE ?1 AS snap", [db_text])?;
            let copied = super::attachments::backup_files(&self.conn, &self.paths, &backup_paths);
            let detached = self.conn.execute_batch("DETACH DATABASE snap");
            sidecars = copied?;
            detached?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&db_tmp, fs::Permissions::from_mode(0o600))?;
            }
            fs::rename(&db_tmp, &db_dest)?;
            write_new_file(&key_dest, &fs::read(self.paths.keyfile())?)?;
            Ok(())
        })();
        if let Err(e) = result {
            super::attachments::cleanup_paths(&sidecars);
            let _ = fs::remove_dir(backup_paths.attachments());
            let _ = fs::remove_file(&db_tmp);
            let _ = fs::remove_file(&db_dest);
            let _ = fs::remove_file(&key_dest);
            return Err(e);
        }
        tracing::info!(vault = %self.uuid, "backup written");
        Ok(BackupOutcome {
            database: db_dest,
            keyfile: key_dest,
            synced_folder_warning: fsguard::is_cloud_synced(&dir),
        })
    }
}

fn read_prefix(path: &Path) -> Result<Vec<u8>> {
    use std::io::Read as _;
    let mut buf = vec![0u8; 16];
    let n = fs::File::open(path)?.read(&mut buf)?;
    buf.truncate(n);
    Ok(buf)
}

/// `YYYYMMDD-HHMMSS` in UTC.
fn utc_stamp() -> String {
    let t = time::OffsetDateTime::now_utc();
    format!(
        "{:04}{:02}{:02}-{:02}{:02}{:02}",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::recovery::RecoveryKey;
    use crate::vault::{InitOptions, UnlockSecret, VaultName};

    const PASS: &str = "Vq7!mR2#xLp9$wTz-ocean-lantern";
    const PASS2: &str = "kD4&nB8^yHs3!qUe-river-marble";

    fn pw(s: &str) -> SecretString {
        SecretString::from(s.to_string())
    }

    fn make(with_recovery: bool) -> (tempfile::TempDir, Vault, Option<RecoveryKey>) {
        let tmp = tempfile::tempdir().unwrap();
        let opts = InitOptions {
            with_recovery,
            kdf: Some(KdfParams::FLOOR),
            ..InitOptions::new(VaultName::new("M").unwrap())
        };
        let out = Vault::init(
            VaultPaths::in_dir(tmp.path().join("vault")),
            &pw(PASS),
            opts,
        )
        .unwrap();
        (tmp, out.vault, out.recovery_key)
    }

    fn add_person(v: &Vault, name: &str) {
        v.conn
            .execute(
                "INSERT INTO entities(uuid,kind,display_name,sort_key,created_at,updated_at) \
                 VALUES (?1,'person',?2,lower(?2),1,1)",
                rusqlite::params![uuid::Uuid::now_v7().to_string(), name],
            )
            .unwrap();
    }

    fn dest(tmp: &tempfile::TempDir) -> PathBuf {
        let d = tmp.path().join("backups");
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn status_reports_counts_and_keyfile_facts() {
        let (_t, v, _) = make(true);
        add_person(&v, "Jane Example");
        add_person(&v, "John Sample");
        v.conn
            .execute(
                "UPDATE entities SET deleted_at=9 WHERE display_name='John Sample'",
                [],
            )
            .unwrap();
        let s = v.status().unwrap();
        assert_eq!(s.counts.people, 1);
        assert_eq!(s.counts.deleted_entities, 1);
        assert_eq!(s.counts.other_entities, 0);
        assert_eq!(s.counts.notes, 0);
        assert!(s.has_recovery_slot);
        assert_eq!(s.kdf, KdfParams::FLOOR);
        assert!(s.db_bytes > 0);
        assert_eq!(s.info.name, "M");
        let (_t2, v2, _) = make(false);
        assert!(!v2.status().unwrap().has_recovery_slot);
    }

    #[test]
    fn check_passes_on_a_healthy_vault() {
        let (_t, v, _) = make(true);
        add_person(&v, "Jane Example");
        let r = v.check().unwrap();
        assert!(r.is_ok(), "{r:?}");
    }

    #[test]
    fn damage_to_any_page_is_never_silent() {
        let (t, v, _) = make(true);
        for i in 0..40 {
            add_person(&v, &format!("Person Number {i}"));
        }
        let paths = v.paths().clone();
        v.conn
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
            .unwrap();
        drop(v);
        let original = fs::read(paths.db()).unwrap();
        let pages = original.len() / 4096;
        assert!(pages >= 6, "{pages} pages");
        let (mut refused_at_unlock, mut caught_by_check) = (0, 0);
        for page in 1..pages.min(9) {
            let mut bytes = original.clone();
            bytes[page * 4096 + 100] ^= 0xFF;
            fs::write(paths.db(), &bytes).unwrap();
            match Vault::unlock(paths.clone(), UnlockSecret::Passphrase(&pw(PASS))) {
                Err(_) => refused_at_unlock += 1,
                Ok(v) => {
                    let r = v.check().unwrap();
                    assert!(!r.is_ok(), "page {page} damaged but check passed: {r:?}");
                    assert!(r.cipher_bad_pages >= 1, "{r:?}");
                    caught_by_check += 1;
                }
            }
        }
        assert!(refused_at_unlock + caught_by_check >= 6);
        assert!(
            caught_by_check >= 1,
            "no damaged page was reachable by check()"
        );
        drop(t);
    }

    #[test]
    fn passphrase_change_swaps_the_passphrase_and_keeps_the_recovery_key() {
        let (_t, v, rk) = make(true);
        add_person(&v, "Jane Example");
        let paths = v.paths().clone();
        drop(v);
        Vault::change_passphrase(&paths, &pw(PASS), &pw(PASS2)).unwrap();

        assert!(matches!(
            Vault::unlock(paths.clone(), UnlockSecret::Passphrase(&pw(PASS))),
            Err(CoreError::Unlock)
        ));
        let v = Vault::unlock(paths.clone(), UnlockSecret::Passphrase(&pw(PASS2))).unwrap();
        assert_eq!(v.status().unwrap().counts.people, 1, "data untouched");
        drop(v);
        let rk = rk.unwrap();
        assert!(Vault::unlock(paths, UnlockSecret::Recovery(&rk)).is_ok());
    }

    #[test]
    fn passphrase_change_refusals_leave_the_keyfile_untouched() {
        let (_t, v, _) = make(true);
        let paths = v.paths().clone();
        drop(v);
        let before = fs::read(paths.keyfile()).unwrap();
        assert!(matches!(
            Vault::change_passphrase(&paths, &pw("not the passphrase"), &pw(PASS2)),
            Err(CoreError::Unlock)
        ));
        assert!(matches!(
            Vault::change_passphrase(&paths, &pw(PASS), &pw("abc")),
            Err(CoreError::PassphraseTooShort { .. })
        ));
        assert!(matches!(
            Vault::change_passphrase(&paths, &pw(PASS), &pw(PASS)),
            Err(CoreError::PassphraseUnchanged)
        ));
        assert_eq!(fs::read(paths.keyfile()).unwrap(), before);
        assert!(
            !paths
                .sidecars()
                .iter()
                .any(|p| p.to_string_lossy().ends_with(".pdk.tmp") && p.exists())
        );
    }

    #[test]
    fn passphrase_change_on_a_missing_vault_is_an_error() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = VaultPaths::in_dir(tmp.path().join("nothing"));
        assert!(matches!(
            Vault::change_passphrase(&paths, &pw(PASS), &pw(PASS2)),
            Err(CoreError::VaultMissing)
        ));
    }

    #[test]
    fn backup_is_an_encrypted_copy_that_opens_like_the_original() {
        let (t, v, rk) = make(true);
        add_person(&v, "Jane Example");
        add_person(&v, "John Sample");
        let out = v.backup(&dest(&t)).unwrap();
        assert!(out.database.is_file() && out.keyfile.is_file());
        assert_eq!(
            fs::read(&out.keyfile).unwrap(),
            fs::read(v.paths().keyfile()).unwrap()
        );
        // not plaintext, and no marker string from the data in the file
        let raw = fs::read(&out.database).unwrap();
        assert!(!raw.starts_with(b"SQLite format 3"));
        assert!(!raw.windows(12).any(|w| w == b"Jane Example"));
        // opens with the passphrase and with the recovery key, same contents
        let copy = Vault::unlock(
            VaultPaths::from_db_path(out.database.clone()),
            UnlockSecret::Passphrase(&pw(PASS)),
        )
        .unwrap();
        assert_eq!(copy.status().unwrap().counts.people, 2);
        assert!(copy.check().unwrap().is_ok());
        assert_eq!(copy.uuid(), v.uuid());
        drop(copy);
        assert!(
            Vault::unlock(
                VaultPaths::from_db_path(out.database),
                UnlockSecret::Recovery(&rk.unwrap())
            )
            .is_ok()
        );
        // no temp file left behind
        let leftovers = fs::read_dir(dest(&t))
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".part"))
            .count();
        assert_eq!(leftovers, 0);
    }

    #[test]
    fn backup_does_not_touch_the_original() {
        let (t, v, _) = make(true);
        add_person(&v, "Jane Example");
        let key_before = fs::read(v.paths().keyfile()).unwrap();
        v.backup(&dest(&t)).unwrap();
        assert_eq!(fs::read(v.paths().keyfile()).unwrap(), key_before);
        assert_eq!(v.status().unwrap().counts.people, 1);
    }

    #[test]
    fn backup_refuses_bad_destinations_and_leaves_nothing() {
        let (t, v, _) = make(true);
        // inside the vault's own folder
        assert!(matches!(
            v.backup(v.paths().dir()),
            Err(CoreError::BackupRefused(_))
        ));
        // inside a git repository
        let repo = t.path().join("repo");
        fs::create_dir_all(repo.join(".git")).unwrap();
        assert!(matches!(v.backup(&repo), Err(CoreError::BackupRefused(_))));
        assert_eq!(fs::read_dir(&repo).unwrap().count(), 1, "only .git");
        // not a folder / missing
        let file = t.path().join("a-file");
        fs::write(&file, b"x").unwrap();
        assert!(v.backup(&file).is_err());
        assert!(v.backup(&t.path().join("missing")).is_err());
    }

    #[test]
    fn two_backups_in_one_second_do_not_overwrite_each_other() {
        let (t, v, _) = make(true);
        let d = dest(&t);
        let a = v.backup(&d);
        let b = v.backup(&d);
        // same-second collisions are refused, never overwritten; different seconds both succeed
        match (a, b) {
            (Ok(a), Ok(b)) => assert_ne!(a.database, b.database),
            (Ok(_), Err(CoreError::BackupRefused(_))) => {}
            other => panic!("unexpected: {other:?}"),
        }
    }
}

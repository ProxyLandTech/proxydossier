//! Key rotation (`pd vault rotate-key`): a brand-new data key for the whole vault.
//!
//! Two steps, so a person can save the new recovery key before anything is replaced:
//!
//! 1. [`Vault::prepare_key_rotation`] unlocks the vault with the passphrase, locks it against
//!    every other program, writes a re-encrypted COPY beside it, and checks that copy in depth.
//!    The real vault is not touched.
//! 2. [`KeyRotation::commit`] swaps the copy in (undoing everything if any step fails), proves
//!    the result unlocks, and erases the old files, which are still readable with the old key.
//!
//! Dropping a [`KeyRotation`] without committing removes the copy and changes nothing.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use rusqlite::Connection;
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

use super::keyfile::{DEK_LEN, Keyfile};
use super::recovery::RecoveryKey;
use super::{UnlockSecret, Vault, VaultPaths, meta_get, open_keyed, write_new_file};
use crate::db::fsguard;
use crate::error::{CoreError, Result};

const NEW_DB: &str = ".rotate-new";
const OLD: &str = ".rotate-old";

fn with_suffix(p: &Path, suffix: &str) -> PathBuf {
    let mut s = p.to_path_buf().into_os_string();
    s.push(suffix);
    PathBuf::from(s)
}

/// A rotation that has been prepared and checked but not yet applied.
pub struct KeyRotation {
    /// The old database, held with an exclusive lock until the swap.
    conn: Option<Connection>,
    paths: VaultPaths,
    passphrase: SecretString,
    db_new: PathBuf,
    kf_new: PathBuf,
    recovery: Option<RecoveryKey>,
    name: String,
    uuid: uuid::Uuid,
    done: bool,
    attachment_new: Vec<PathBuf>,
    attachment_old: Vec<String>,
}

#[derive(Debug)]
pub struct RotationOutcome {
    /// The new recovery key (present iff the vault has a recovery slot), handed back so the
    /// caller can write the recovery file after the swap.
    pub recovery_key: Option<RecoveryKey>,
    /// The old database and key file were overwritten with zeros before being deleted. Best
    /// effort: SSDs and backups can keep older copies.
    pub old_files_erased: bool,
}

impl KeyRotation {
    /// The NEW recovery key, present iff the vault has a recovery slot. Show it once; the old
    /// one stops working when the rotation is committed.
    pub fn recovery_key(&self) -> Option<&RecoveryKey> {
        self.recovery.as_ref()
    }

    pub fn vault_name(&self) -> &str {
        &self.name
    }

    pub fn vault_uuid(&self) -> uuid::Uuid {
        self.uuid
    }

    /// Replace the vault's files with the re-encrypted ones.
    pub fn commit(mut self) -> Result<RotationOutcome> {
        // Close the old database first: no other program may hold it.
        drop(self.conn.take());
        let db = self.paths.db().to_path_buf();
        let kf = self.paths.keyfile().to_path_buf();
        let wal = with_suffix(&db, "-wal");
        if fs::metadata(&wal).map(|m| m.len() > 0).unwrap_or(false) {
            return Err(CoreError::RotationRefused(
                "another program changed the vault while the key was being replaced; nothing was changed",
            ));
        }
        let (db_old, kf_old) = (with_suffix(&db, OLD), with_suffix(&kf, OLD));

        // Each step has an undo, run in reverse if a later step fails.
        let steps: [(&Path, &Path); 4] = [
            (&db, &db_old),
            (&self.db_new, &db),
            (&kf, &kf_old),
            (&self.kf_new, &kf),
        ];
        let undo = |upto: usize| {
            for (from, to) in steps[..upto].iter().rev() {
                let _ = fs::rename(to, from);
            }
        };
        for (i, (from, to)) in steps.iter().enumerate() {
            if let Err(e) = fs::rename(from, to) {
                undo(i);
                tracing::warn!(kind = ?e.kind(), "key rotation could not swap files; undone");
                return Err(CoreError::RotationRefused(
                    "the files could not be replaced (is the vault open in another program?); nothing was changed",
                ));
            }
        }

        // Prove the real files, as they now are, open with what the person will use.
        let proven = (|| -> Result<()> {
            let v = Vault::unlock(
                self.paths.clone(),
                UnlockSecret::Passphrase(&self.passphrase),
            )?;
            drop(v);
            if let Some(r) = &self.recovery {
                drop(Vault::unlock(
                    self.paths.clone(),
                    UnlockSecret::Recovery(r),
                )?);
            }
            Ok(())
        })();
        if proven.is_err() {
            undo(4);
            return Err(CoreError::RotationRefused(
                "the replaced vault did not open as expected; the old files were put back",
            ));
        }

        self.done = true;
        let mut erased = erase_file(&db_old) & erase_file(&kf_old);
        for name in &self.attachment_old {
            erased &= super::attachments::remove_file(&self.paths.attachments(), name);
        }
        tracing::info!("vault key rotated");
        Ok(RotationOutcome {
            recovery_key: self.recovery.take(),
            old_files_erased: erased,
        })
    }
}

impl Drop for KeyRotation {
    fn drop(&mut self) {
        if !self.done {
            drop(self.conn.take());
            super::attachments::cleanup_paths(&self.attachment_new);
            let _ = fs::remove_file(&self.db_new);
            let _ = fs::remove_file(&self.kf_new);
            let _ = fs::remove_file(with_suffix(&self.db_new, "-wal"));
            let _ = fs::remove_file(with_suffix(&self.db_new, "-shm"));
        }
    }
}

/// Overwrite with zeros, then delete. Returns whether both worked.
fn erase_file(path: &Path) -> bool {
    let zeroed = (|| -> std::io::Result<()> {
        let len = fs::metadata(path)?.len();
        let mut f = fs::OpenOptions::new().write(true).open(path)?;
        let chunk = vec![0u8; 64 * 1024];
        let mut left = len;
        while left > 0 {
            let n = usize::try_from(left.min(chunk.len() as u64)).unwrap_or(chunk.len());
            f.write_all(&chunk[..n])?;
            left -= n as u64;
        }
        f.sync_all()
    })()
    .is_ok();
    fs::remove_file(path).is_ok() && zeroed
}

fn quote(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// Row counts of every table, plus the header facts that must survive a re-encryption.
fn fingerprint(conn: &Connection) -> Result<BTreeMap<String, i64>> {
    let mut out = BTreeMap::new();
    let names: Vec<String> = {
        let mut st = conn.prepare(
            "SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%' \
             ORDER BY name",
        )?;
        st.query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?
    };
    for n in names {
        let c: i64 = conn.query_row(&format!("SELECT count(*) FROM {}", quote(&n)), [], |r| {
            r.get(0)
        })?;
        out.insert(format!("table:{n}"), c);
    }
    for p in ["user_version", "application_id", "auto_vacuum"] {
        let v: i64 = conn.query_row(&format!("PRAGMA {p}"), [], |r| r.get(0))?;
        out.insert(format!("pragma:{p}"), v);
    }
    Ok(out)
}

impl Vault {
    /// Step 1 of a key rotation. See the module comment.
    pub fn prepare_key_rotation(
        paths: &VaultPaths,
        passphrase: &SecretString,
    ) -> Result<KeyRotation> {
        fsguard::check_vault_location(paths.db())?;
        if !paths.exists() {
            return Err(CoreError::VaultMissing);
        }
        let db = paths.db().to_path_buf();
        let kf = paths.keyfile().to_path_buf();
        let (db_new, kf_new) = (with_suffix(&db, NEW_DB), with_suffix(&kf, NEW_DB));
        for p in [
            &db_new,
            &kf_new,
            &with_suffix(&db, OLD),
            &with_suffix(&kf, OLD),
        ] {
            if p.exists() {
                return Err(CoreError::RotationRefused(
                    "files from an earlier key change are still here (names ending .rotate-new or .rotate-old); see the project notes before going on",
                ));
            }
        }

        let old_kf = Keyfile::from_bytes(&fs::read(&kf)?)?;
        let old_dek = old_kf.open_with_passphrase(passphrase)?;
        let conn = open_keyed(&db, &old_dek, false)?;
        let stored = meta_get(&conn, "vault_uuid")?
            .and_then(|s| uuid::Uuid::parse_str(&s).ok())
            .ok_or(CoreError::NotAVault)?;
        if stored != old_kf.vault_uuid() {
            return Err(CoreError::NotAVault);
        }
        // Lock everyone else out until the swap or the abort.
        conn.execute_batch("PRAGMA locking_mode = EXCLUSIVE; BEGIN IMMEDIATE; COMMIT;")?;
        let before = fingerprint(&conn)?;

        let mut new_dek = Zeroizing::new([0u8; DEK_LEN]);
        getrandom::fill(&mut new_dek[..]).map_err(|_| CoreError::Crypto)?;
        let mut salt = [0u8; 16];
        getrandom::fill(&mut salt).map_err(|_| CoreError::Crypto)?;
        let recovery = if old_kf.has_recovery_slot() {
            Some(RecoveryKey::generate()?)
        } else {
            None
        };

        let name = meta_get(&conn, "vault_name")?.unwrap_or_default();

        // From here, anything left behind on failure is removed by `rotation`'s Drop.
        let attachment_old = super::attachments::disk_names(&conn, None)?;
        let mut rotation = KeyRotation {
            conn: Some(conn),
            paths: paths.clone(),
            passphrase: SecretString::from(passphrase.expose_secret().to_owned()),
            db_new: db_new.clone(),
            kf_new: kf_new.clone(),
            recovery,
            name,
            uuid: stored,
            done: false,
            attachment_new: Vec::new(),
            attachment_old,
        };
        let Some(conn) = rotation.conn.as_ref() else {
            return Err(CoreError::Crypto);
        };

        // A consistent copy, same key; then change the key on the copy only.
        let db_new_text = db_new.to_str().ok_or(CoreError::RotationRefused(
            "the vault folder name is not valid text",
        ))?;
        conn.execute("VACUUM INTO ?1", [db_new_text])?;
        {
            let copy = open_keyed(&db_new, &old_dek, false)?;
            let mut sql = Zeroizing::new(String::from("PRAGMA rekey = \"x'"));
            sql.push_str(&hex::encode(&new_dek[..]));
            sql.push_str(&hex::encode(salt));
            sql.push_str("'\";");
            copy.execute_batch(&sql)?;
            drop(copy);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&db_new, fs::Permissions::from_mode(0o600))?;
        }

        // Check the copy in depth: opens with the new key only, same contents, healthy.
        let bad = |why| CoreError::RotationRefused(why);
        if open_keyed(&db_new, &old_dek, false).is_ok() {
            return Err(bad(
                "the old key still opens the new copy; nothing was changed",
            ));
        }
        let new_conn = open_keyed(&db_new, &new_dek, false)
            .map_err(|_| bad("the re-encrypted copy does not open; nothing was changed"))?;
        if fingerprint(&new_conn)? != before {
            return Err(bad(
                "the re-encrypted copy differs from the vault; nothing was changed",
            ));
        }
        rotation.attachment_new =
            super::attachments::reencrypt_files(&new_conn, Some(paths), paths)?;
        let healthy = |sql: &str, ok: Option<&str>| -> Result<bool> {
            let mut st = new_conn.prepare(sql)?;
            let mut q = st.query([])?;
            while let Some(row) = q.next()? {
                let first: Option<String> = row.get(0).ok();
                if ok.is_some() && first.as_deref() == ok {
                    continue;
                }
                return Ok(false);
            }
            Ok(true)
        };
        let fts_ok = ["search_fts", "search_trgm"].iter().all(|t| {
            new_conn
                .execute(
                    &format!("INSERT INTO {t}({t}) VALUES('integrity-check')"),
                    [],
                )
                .is_ok()
        });
        if !(healthy("PRAGMA cipher_integrity_check", None)?
            && healthy("PRAGMA integrity_check", Some("ok"))?
            && healthy("PRAGMA foreign_key_check", None)?
            && fts_ok)
        {
            return Err(bad(
                "the re-encrypted copy failed its health check; nothing was changed",
            ));
        }
        // The copy must keep write-ahead mode (it is stored in the file).
        let mode: String = new_conn.query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))?;
        if !mode.eq_ignore_ascii_case("wal") {
            return Err(bad(
                "the copy could not keep write-ahead mode; nothing was changed",
            ));
        }
        drop(new_conn);
        for sc in ["-wal", "-shm"] {
            let _ = fs::remove_file(with_suffix(&db_new, sc));
        }

        // The new key file, proven to open the new key with both secrets.
        let kf_made = Keyfile::create(
            &new_dek,
            old_kf.vault_uuid(),
            passphrase,
            old_kf.kdf_params(),
            rotation.recovery.as_ref(),
        )?;
        let bytes = kf_made.to_bytes();
        let reread = Keyfile::from_bytes(&bytes)?;
        if *reread.open_with_passphrase(passphrase)? != *new_dek {
            return Err(CoreError::Crypto);
        }
        if let Some(r) = &rotation.recovery
            && *reread.open_with_recovery(r)? != *new_dek
        {
            return Err(CoreError::Crypto);
        }
        write_new_file(&kf_new, &bytes)?;
        Ok(rotation)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use crate::plan::{BuildOptions, ConfirmToken};
    use crate::vault::kdf::KdfParams;
    use crate::vault::{InitOptions, VaultName};

    const PASS: &str = "Vq7!mR2#xLp9$wTz-ocean-lantern";

    fn pw(s: &str) -> SecretString {
        SecretString::from(s.to_string())
    }

    fn make(with_recovery: bool) -> (tempfile::TempDir, VaultPaths, Option<RecoveryKey>) {
        let tmp = tempfile::tempdir().unwrap();
        let paths = VaultPaths::in_dir(tmp.path().join("vault"));
        let opts = InitOptions {
            with_recovery,
            kdf: Some(KdfParams::FLOOR),
            ..InitOptions::new(VaultName::new("R").unwrap())
        };
        let out = Vault::init(paths.clone(), &pw(PASS), opts).unwrap();
        let rk = out.recovery_key;
        let v = out.vault;
        for (name, extra) in [("Jane Example", "city = \"Springfield\""), ("John Roe", "")] {
            let text = format!(
                "schema = \"proxydossier.person/1\"\n[person]\ndisplay_name = \"{name}\"\nsummary = \"about {name}\"\n"
            ) + &if extra.is_empty() {
                String::new()
            } else {
                "[[fields]]\nkey = \"city\"\nvalue = \"Springfield\"\n".to_string()
            };
            let p = v
                .plan_person_import(&text, &BuildOptions::default())
                .unwrap();
            let t = ConfirmToken::from_human_confirmation(p.sha256());
            v.apply(p.confirm(t).unwrap()).unwrap();
        }
        drop(v);
        (tmp, paths, rk)
    }

    fn leftovers(paths: &VaultPaths) -> Vec<String> {
        fs::read_dir(paths.dir())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains(".rotate-"))
            .collect()
    }

    fn open_pass(paths: &VaultPaths) -> Vault {
        Vault::unlock(paths.clone(), UnlockSecret::Passphrase(&pw(PASS))).unwrap()
    }

    #[test]
    fn rotate_unmigrated_v3_vault() {
        let (_t, paths, _) = make(false);
        {
            let v = open_pass(&paths);
            v.conn()
                .execute_batch("DROP TABLE attachments; PRAGMA user_version=3;")
                .unwrap();
        }
        let rotation = Vault::prepare_key_rotation(&paths, &pw(PASS)).unwrap();
        assert!(rotation.commit().unwrap().old_files_erased);
        let v = open_pass(&paths);
        assert_eq!(crate::db::migrate::user_version(v.conn()).unwrap(), 4);
        assert!(v.check().unwrap().is_ok());
    }

    #[test]
    fn rotation_replaces_every_key_and_keeps_everything_else() {
        let (_t, paths, old_rk) = make(true);
        let old_rk = old_rk.unwrap();
        let old_kf_bytes = fs::read(paths.keyfile()).unwrap();
        let old_db_bytes = fs::read(paths.db()).unwrap();
        let old_dek = Keyfile::from_bytes(&old_kf_bytes)
            .unwrap()
            .open_with_passphrase(&pw(PASS))
            .unwrap();
        let before = {
            let v = open_pass(&paths);
            fingerprint(v.conn()).unwrap()
        };

        let rot = Vault::prepare_key_rotation(&paths, &pw(PASS)).unwrap();
        let new_rk_text = rot
            .recovery_key()
            .unwrap()
            .to_display()
            .unwrap()
            .to_string();
        assert_ne!(new_rk_text, old_rk.to_display().unwrap().to_string());
        // preparing changes nothing in the real files
        assert_eq!(fs::read(paths.db()).unwrap(), old_db_bytes);
        assert_eq!(fs::read(paths.keyfile()).unwrap(), old_kf_bytes);
        let out = rot.commit().unwrap();
        assert!(out.old_files_erased);
        assert!(leftovers(&paths).is_empty(), "{:?}", leftovers(&paths));

        // the passphrase still works; the NEW recovery key works; the OLD one does not
        let v = open_pass(&paths);
        assert_eq!(fingerprint(v.conn()).unwrap(), before);
        assert!(v.check().unwrap().is_ok());
        let wal: String = v
            .conn()
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .unwrap();
        assert_eq!(wal.to_lowercase(), "wal");
        drop(v);
        let new_rk = RecoveryKey::parse(&new_rk_text).unwrap();
        assert!(Vault::unlock(paths.clone(), UnlockSecret::Recovery(&new_rk)).is_ok());
        assert!(matches!(
            Vault::unlock(paths.clone(), UnlockSecret::Recovery(&old_rk)),
            Err(CoreError::Unlock)
        ));

        // the old data key no longer opens the database, and the file is still encrypted
        assert!(open_keyed(paths.db(), &old_dek, false).is_err());
        let head = fs::read(paths.db()).unwrap();
        assert!(!head.starts_with(b"SQLite format 3"));
        assert_ne!(
            fs::read(paths.keyfile()).unwrap(),
            old_kf_bytes,
            "a new key file"
        );
        // and the plaintext of the old file is nowhere in the new one
        assert!(!head.windows(12).any(|w| w == b"Jane Example"));
    }

    #[test]
    fn a_vault_without_a_recovery_key_stays_that_way() {
        let (_t, paths, _) = make(false);
        let rot = Vault::prepare_key_rotation(&paths, &pw(PASS)).unwrap();
        assert!(rot.recovery_key().is_none());
        rot.commit().unwrap();
        let kf = Keyfile::from_bytes(&fs::read(paths.keyfile()).unwrap()).unwrap();
        assert!(!kf.has_recovery_slot());
        assert!(open_pass(&paths).check().unwrap().is_ok());
    }

    #[test]
    fn a_wrong_passphrase_is_refused_and_nothing_is_created() {
        let (_t, paths, _) = make(true);
        let r = Vault::prepare_key_rotation(&paths, &pw("not-the-passphrase-12345"));
        assert!(matches!(r, Err(CoreError::Unlock)));
        assert!(leftovers(&paths).is_empty());
    }

    #[test]
    fn giving_up_leaves_the_vault_byte_for_byte_as_it_was() {
        let (_t, paths, _) = make(true);
        let (db, kf) = (
            fs::read(paths.db()).unwrap(),
            fs::read(paths.keyfile()).unwrap(),
        );
        let rot = Vault::prepare_key_rotation(&paths, &pw(PASS)).unwrap();
        assert!(!leftovers(&paths).is_empty(), "the prepared copy exists");
        drop(rot);
        assert!(leftovers(&paths).is_empty());
        assert_eq!(fs::read(paths.db()).unwrap(), db);
        assert_eq!(fs::read(paths.keyfile()).unwrap(), kf);
        assert!(open_pass(&paths).check().unwrap().is_ok());
    }

    #[test]
    fn nobody_else_can_open_the_vault_while_a_rotation_is_prepared() {
        let (_t, paths, _) = make(true);
        let rot = Vault::prepare_key_rotation(&paths, &pw(PASS)).unwrap();
        let other = Vault::unlock(paths.clone(), UnlockSecret::Passphrase(&pw(PASS)));
        assert!(other.is_err(), "a second program must be locked out");
        drop(rot);
        assert!(Vault::unlock(paths.clone(), UnlockSecret::Passphrase(&pw(PASS))).is_ok());
    }

    #[test]
    fn leftover_files_from_an_earlier_attempt_stop_a_new_one() {
        let (_t, paths, _) = make(true);
        fs::write(with_suffix(paths.db(), OLD), b"x").unwrap();
        let r = Vault::prepare_key_rotation(&paths, &pw(PASS));
        assert!(matches!(r, Err(CoreError::RotationRefused(_))));
        // the leftover is not deleted by the refusal
        assert!(with_suffix(paths.db(), OLD).exists());
    }

    #[test]
    fn a_failed_swap_puts_the_old_vault_back() {
        let (_t, paths, _) = make(true);
        let (db, kf) = (
            fs::read(paths.db()).unwrap(),
            fs::read(paths.keyfile()).unwrap(),
        );
        let rot = Vault::prepare_key_rotation(&paths, &pw(PASS)).unwrap();
        // make the 3rd step (key file -> .rotate-old) impossible: a folder is in the way
        fs::create_dir(with_suffix(paths.keyfile(), OLD)).unwrap();
        fs::write(with_suffix(paths.keyfile(), OLD).join("x"), b"x").unwrap();
        assert!(matches!(rot.commit(), Err(CoreError::RotationRefused(_))));
        fs::remove_dir_all(with_suffix(paths.keyfile(), OLD)).unwrap();
        assert_eq!(fs::read(paths.db()).unwrap(), db);
        assert_eq!(fs::read(paths.keyfile()).unwrap(), kf);
        assert!(open_pass(&paths).check().unwrap().is_ok());
    }
}

//! Vault init and unlock.
//!
//! `Vault::init` creates `<name>.pdv` (SQLCipher) and `<name>.pdk` (keyfile). `Vault::unlock`
//! opens an existing vault from the passphrase **or** the recovery key.
//!
//! Core never prompts: the caller (CLI TTY prompt, GUI dialog) supplies the secrets as
//! [`SecretString`] / [`RecoveryKey`]. The DEK, the KEK and the hex key text are wiped as soon as
//! SQLCipher has been keyed; after that the DEK lives only inside SQLCipher
//! (`cipher_memory_security = ON`).

pub mod attachments;
pub mod bundle_import;
pub mod editsheet;
pub mod export;
pub mod graph;
pub mod handoff;
pub mod kdf;
pub mod keyfile;
pub mod maintain;
pub mod merge;
pub mod passphrase;
pub mod people;
mod photo_metadata;
pub mod recovery;
pub mod rotate;
pub mod search;
pub mod vault_list;

use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use rusqlite::{Connection, MAIN_DB, OpenFlags};
use secrecy::SecretString;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::db::{fsguard, migrate, pragmas};
use crate::error::{CoreError, Result};
use keyfile::{DEK_LEN, Keyfile};
use recovery::RecoveryKey;

const DB_EXT: &str = "pdv";
const KEY_EXT: &str = "pdk";
/// Keyfiles are 122 or 194 bytes; anything larger is not one.
const KEYFILE_MAX_BYTES: u64 = 4096;

/// A vault's display name (also used in the recovery file name): 1–64 characters of letters,
/// digits, space, `.`, `_`, `-`, not starting with a dot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultName(String);

impl VaultName {
    pub fn new(raw: &str) -> Result<Self> {
        let s = raw.trim();
        let ok = !s.is_empty()
            && s.chars().count() <= 64
            && !s.starts_with('.')
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '.' | '_' | '-'));
        if ok {
            Ok(Self(s.to_string()))
        } else {
            Err(CoreError::InvalidName)
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Safe as a file-name component.
    pub fn file_component(&self) -> String {
        self.0.replace(' ', "-")
    }
}

/// Where a vault's two files live: `<stem>.pdv` and `<stem>.pdk` side by side.
#[derive(Debug, Clone)]
pub struct VaultPaths {
    db: PathBuf,
    keyfile: PathBuf,
}

impl VaultPaths {
    /// From the database path (extension is forced to `.pdv`; the keyfile is `.pdk`).
    pub fn from_db_path(path: impl AsRef<Path>) -> Self {
        let db = path.as_ref().with_extension(DB_EXT);
        let keyfile = db.with_extension(KEY_EXT);
        Self { db, keyfile }
    }

    /// `main.pdv` / `main.pdk` inside `dir`.
    pub fn in_dir(dir: impl AsRef<Path>) -> Self {
        Self::from_db_path(dir.as_ref().join("main"))
    }

    /// Per-OS default vault folder: `%LOCALAPPDATA%\ProxyDossier`,
    /// `~/.local/share/proxydossier`, `~/Library/Application Support/ProxyDossier`.
    pub fn default_dir() -> Option<PathBuf> {
        let base = directories::BaseDirs::new()?;
        let leaf = if cfg!(target_os = "linux") {
            "proxydossier"
        } else {
            "ProxyDossier"
        };
        Some(base.data_local_dir().join(leaf))
    }

    pub fn db(&self) -> &Path {
        &self.db
    }

    /// Both the database and the key file are present.
    pub fn exists(&self) -> bool {
        self.db.is_file() && self.keyfile.is_file()
    }

    pub fn keyfile(&self) -> &Path {
        &self.keyfile
    }

    pub fn attachments(&self) -> PathBuf {
        self.db.with_extension("files")
    }

    pub fn dir(&self) -> &Path {
        self.db.parent().unwrap_or(Path::new("."))
    }

    fn sidecars(&self) -> [PathBuf; 4] {
        let mut wal = self.db.clone().into_os_string();
        wal.push("-wal");
        let mut shm = self.db.clone().into_os_string();
        shm.push("-shm");
        let mut tmp = self.keyfile.clone().into_os_string();
        tmp.push(".tmp");
        [
            self.db.clone(),
            PathBuf::from(wal),
            PathBuf::from(shm),
            PathBuf::from(tmp),
        ]
    }
}

#[derive(Debug, Clone)]
pub struct InitOptions {
    pub name: VaultName,
    /// Create a recovery-key slot (default on; `--no-recovery` turns it off).
    pub with_recovery: bool,
    /// `None` → tune to about 0.75 s on this machine. `Some` must meet the floor.
    pub kdf: Option<kdf::KdfParams>,
}

impl InitOptions {
    pub fn new(name: VaultName) -> Self {
        Self {
            name,
            with_recovery: true,
            kdf: None,
        }
    }
}

#[derive(Debug)]
pub struct InitOutcome {
    pub vault: Vault,
    /// Present iff a recovery slot was created. Shown to the user once; the caller must not log it.
    pub recovery_key: Option<RecoveryKey>,
}

/// The secret a caller unlocks with.
pub enum UnlockSecret<'a> {
    Passphrase(&'a SecretString),
    Recovery(&'a RecoveryKey),
}

/// Non-secret facts about an open vault (`pd vault status`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultInfo {
    pub uuid: Uuid,
    pub name: String,
    pub schema_version: u32,
    pub created_at_ms: i64,
    pub pd_version: String,
}

/// An unlocked vault: a keyed, migrated SQLCipher connection.
pub struct Vault {
    conn: Connection,
    paths: VaultPaths,
    uuid: Uuid,
}

impl std::fmt::Debug for Vault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Vault")
            .field("uuid", &self.uuid)
            .finish_non_exhaustive()
    }
}

/// `x'<64 hex>'` as raw bytes — SQLCipher's raw-key syntax, so its internal PBKDF2 is skipped.
fn raw_key_text(dek: &[u8; DEK_LEN]) -> Result<Zeroizing<[u8; 2 + 2 * DEK_LEN + 1]>> {
    let mut buf = Zeroizing::new([0u8; 2 + 2 * DEK_LEN + 1]);
    buf[0] = b'x';
    buf[1] = b'\'';
    hex::encode_to_slice(dek, &mut buf[2..2 + 2 * DEK_LEN]).map_err(|_| CoreError::Crypto)?;
    buf[2 + 2 * DEK_LEN] = b'\'';
    Ok(buf)
}

/// Open + key + verify + runtime PRAGMAs, in the required order.
fn open_keyed(db: &Path, dek: &[u8; DEK_LEN], create: bool) -> Result<Connection> {
    let mut flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    if create {
        flags |= OpenFlags::SQLITE_OPEN_CREATE;
    }
    let conn = Connection::open_with_flags(db, flags)?;
    pragmas::apply_pre_key(&conn)?;
    {
        let key = raw_key_text(dek)?;
        conn.key(Some(MAIN_DB), &key[..], false)?;
    } // hex key text wiped here
    pragmas::apply_cipher(&conn)?;
    pragmas::apply_runtime(&conn)?;
    Ok(conn)
}

pub(crate) fn now_ms() -> i64 {
    i64::try_from(time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000)
        .unwrap_or(i64::MAX)
}

fn write_new_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

/// Write via a temp name and rename, so a crash never leaves a half-written keyfile.
fn write_keyfile_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut tmp = path.to_path_buf().into_os_string();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    write_new_file(&tmp, bytes)?;
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

fn cleanup_failed_init(paths: &VaultPaths) {
    for p in paths.sidecars() {
        let _ = fs::remove_file(p);
    }
}

fn meta_get(conn: &Connection, key: &str) -> Result<Option<String>> {
    match conn.query_row("SELECT value FROM vault_meta WHERE key = ?1", [key], |r| {
        r.get(0)
    }) {
        Ok(v) => Ok(Some(v)),
        Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

impl Vault {
    /// Create a new vault. Refuses forbidden locations and any existing vault file. On failure
    /// nothing is left behind.
    pub fn init(
        paths: VaultPaths,
        passphrase: &SecretString,
        opts: InitOptions,
    ) -> Result<InitOutcome> {
        fsguard::check_vault_location(paths.db())?;
        if paths.db().exists() || paths.keyfile().exists() || paths.attachments().exists() {
            return Err(CoreError::VaultExists);
        }
        passphrase::check_vault_passphrase(passphrase)?;
        let kdf_params = match opts.kdf {
            Some(p) if p.meets_floor() => p,
            Some(_) => return Err(CoreError::WeakKdfParams),
            None => kdf::tune(kdf::TARGET)?,
        };
        fs::create_dir_all(paths.dir())?;

        let mut dek = Zeroizing::new([0u8; DEK_LEN]);
        getrandom::fill(&mut dek[..]).map_err(|_| CoreError::Crypto)?;
        let uuid = Uuid::now_v7();
        let recovery_key = if opts.with_recovery {
            Some(RecoveryKey::generate()?)
        } else {
            None
        };
        let keyfile = Keyfile::create(&dek, uuid, passphrase, kdf_params, recovery_key.as_ref())?;

        let conn = match Self::create_db(&paths, &dek, uuid, &opts.name) {
            Ok(c) => c,
            Err(e) => {
                cleanup_failed_init(&paths);
                return Err(e);
            }
        };
        if let Err(e) = write_keyfile_atomic(paths.keyfile(), &keyfile.to_bytes()) {
            drop(conn);
            cleanup_failed_init(&paths);
            return Err(e);
        }
        tracing::info!(vault = %uuid, recovery = recovery_key.is_some(), "vault initialized");
        Ok(InitOutcome {
            vault: Vault { conn, paths, uuid },
            recovery_key,
        })
    }

    fn create_db(
        paths: &VaultPaths,
        dek: &[u8; DEK_LEN],
        uuid: Uuid,
        name: &VaultName,
    ) -> Result<Connection> {
        let mut conn = open_keyed(paths.db(), dek, true)?;
        pragmas::apply_init(&conn)?;
        migrate::migrate(&mut conn)?;
        let tx = conn.transaction()?;
        for (k, v) in [
            ("vault_uuid", uuid.hyphenated().to_string()),
            ("vault_name", name.as_str().to_string()),
            ("created_at", now_ms().to_string()),
            ("pd_version", env!("CARGO_PKG_VERSION").to_string()),
        ] {
            tx.execute(
                "INSERT INTO vault_meta(key, value) VALUES (?1, ?2)",
                [k, v.as_str()],
            )?;
        }
        tx.commit()?;
        Ok(conn)
    }

    /// Open an existing vault. Wrong passphrase, wrong recovery key and a damaged or tampered
    /// keyfile all return the same generic [`CoreError::Unlock`].
    pub fn unlock(paths: VaultPaths, secret: UnlockSecret<'_>) -> Result<Vault> {
        fsguard::check_vault_location(paths.db())?;
        if !paths.db().is_file() || !paths.keyfile().is_file() {
            return Err(CoreError::VaultMissing);
        }
        if fs::metadata(paths.keyfile())?.len() > KEYFILE_MAX_BYTES {
            return Err(CoreError::Unlock);
        }
        let keyfile = Keyfile::from_bytes(&fs::read(paths.keyfile())?)?;
        let dek = match secret {
            UnlockSecret::Passphrase(p) => keyfile.open_with_passphrase(p)?,
            UnlockSecret::Recovery(r) => keyfile.open_with_recovery(r)?,
        };
        let mut conn = open_keyed(paths.db(), &dek, false)?;
        drop(dek); // DEK now lives only inside SQLCipher
        migrate::migrate(&mut conn)?;

        // The keyfile and the database must belong together.
        let stored = meta_get(&conn, "vault_uuid")?
            .and_then(|s| Uuid::parse_str(&s).ok())
            .ok_or(CoreError::NotAVault)?;
        if stored != keyfile.vault_uuid() {
            return Err(CoreError::NotAVault);
        }
        tracing::info!(vault = %stored, "vault unlocked");
        Ok(Vault {
            conn,
            paths,
            uuid: stored,
        })
    }

    /// The connection, for core modules (plan building, search). Never exposed outside core.
    pub(crate) fn conn(&self) -> &Connection {
        &self.conn
    }

    pub fn uuid(&self) -> Uuid {
        self.uuid
    }

    pub fn paths(&self) -> &VaultPaths {
        &self.paths
    }

    /// Non-secret metadata (no entity data).
    pub fn info(&self) -> Result<VaultInfo> {
        let get =
            |k: &str| -> Result<String> { meta_get(&self.conn, k)?.ok_or(CoreError::NotAVault) };
        Ok(VaultInfo {
            uuid: self.uuid,
            name: get("vault_name")?,
            schema_version: migrate::user_version(&self.conn)?,
            created_at_ms: get("created_at")?
                .parse()
                .map_err(|_| CoreError::NotAVault)?,
            pd_version: get("pd_version")?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_name_rules() {
        assert_eq!(
            VaultName::new("  Case Files 2026 ").unwrap().as_str(),
            "Case Files 2026"
        );
        assert_eq!(
            VaultName::new("a_b-c.d").unwrap().file_component(),
            "a_b-c.d"
        );
        assert_eq!(
            VaultName::new("Case Files").unwrap().file_component(),
            "Case-Files"
        );
        for bad in [
            "",
            "   ",
            ".hidden",
            "a/b",
            "a\\b",
            "x:y",
            "tab\there",
            &"x".repeat(65),
        ] {
            assert!(
                matches!(VaultName::new(bad), Err(CoreError::InvalidName)),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn paths_pair_up() {
        let p = VaultPaths::from_db_path("/data/vaults/main.sqlite");
        assert_eq!(p.db(), Path::new("/data/vaults/main.pdv"));
        assert_eq!(p.keyfile(), Path::new("/data/vaults/main.pdk"));
        let q = VaultPaths::in_dir("/data/v");
        assert_eq!(q.db(), Path::new("/data/v/main.pdv"));
        assert_eq!(q.dir(), Path::new("/data/v"));
    }

    #[test]
    fn init_applies_the_spec_pragmas_and_seeds_metadata() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = VaultPaths::in_dir(tmp.path());
        let pass = SecretString::from("Vq7!mR2#xLp9$wTz-ocean-lantern".to_string());
        let opts = InitOptions {
            kdf: Some(kdf::KdfParams::FLOOR),
            ..InitOptions::new(VaultName::new("Pragmas").unwrap())
        };
        let v = Vault::init(paths, &pass, opts).unwrap().vault;
        let one = |sql: &str| -> String {
            v.conn
                .query_row(sql, [], |r| r.get::<_, rusqlite::types::Value>(0))
                .map(|x| match x {
                    rusqlite::types::Value::Integer(i) => i.to_string(),
                    rusqlite::types::Value::Text(t) => t,
                    other => format!("{other:?}"),
                })
                .unwrap()
        };
        assert_eq!(one("PRAGMA journal_mode"), "wal");
        assert_eq!(one("PRAGMA foreign_keys"), "1");
        assert_eq!(one("PRAGMA secure_delete"), "1");
        assert_eq!(one("PRAGMA trusted_schema"), "0");
        assert_eq!(one("PRAGMA temp_store"), "2"); // MEMORY
        assert_eq!(one("PRAGMA auto_vacuum"), "2"); // INCREMENTAL
        assert_eq!(
            one("PRAGMA application_id"),
            pragmas::APPLICATION_ID.to_string()
        );
        assert_eq!(
            one("PRAGMA user_version"),
            migrate::SCHEMA_VERSION.to_string()
        );
        assert!(!one("PRAGMA cipher_version").is_empty());
        assert_eq!(one("SELECT count(*) FROM vault_meta"), "4");
        assert_eq!(one("PRAGMA integrity_check"), "ok");
    }

    #[test]
    fn newer_schema_is_refused_on_unlock() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = VaultPaths::in_dir(tmp.path());
        let pass = SecretString::from("Vq7!mR2#xLp9$wTz-ocean-lantern".to_string());
        let opts = InitOptions {
            kdf: Some(kdf::KdfParams::FLOOR),
            ..InitOptions::new(VaultName::new("Future").unwrap())
        };
        let v = Vault::init(paths.clone(), &pass, opts).unwrap().vault;
        v.conn
            .pragma_update(None, "user_version", migrate::SCHEMA_VERSION + 1)
            .unwrap();
        drop(v);
        assert!(matches!(
            Vault::unlock(paths, UnlockSecret::Passphrase(&pass)),
            Err(CoreError::SchemaTooNew { .. })
        ));
    }

    #[test]
    fn raw_key_text_shape() {
        let k = raw_key_text(&[0xAB; DEK_LEN]).unwrap();
        assert_eq!(&k[..2], b"x'");
        assert_eq!(k[k.len() - 1], b'\'');
        assert_eq!(&k[2..6], b"abab");
        assert_eq!(k.len(), 67);
    }
}

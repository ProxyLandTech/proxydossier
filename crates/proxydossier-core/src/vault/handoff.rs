//! Vault hand-off (`pd vault export` / `pd vault import`): give someone a copy of a vault as one
//! encrypted `.pdvault` file.
//!
//! Two steps on each side, so a person can see what is happening before anything is written for
//! good, and the desktop app can call the same code:
//!
//! 1. [`Vault::prepare_handoff_export`] checks the destination and builds a CLEAN copy of the
//!    vault in a private temporary file next to it, then returns a [`HandoffExport`] that holds
//!    counts only. [`HandoffExport::seal`] locks it under a one-time transfer passphrase and
//!    writes the `.pdvault` file. Dropping a [`HandoffExport`] removes the temporary file.
//! 2. [`open_handoff`] checks a `.pdvault` file with the transfer passphrase and returns a
//!    [`HandoffImport`] (counts only). [`HandoffImport::commit`] turns it into a brand-new,
//!    independent vault under the new owner's own passphrase.
//!
//! Least trust: the clean copy holds only what the sender's vault shows as live right now,
//! and nothing about how it got that way. Hidden people, soft-deleted notes, unused sources and
//! tags and the whole change history (purge tombstones included) are left out; every revision
//! counter is reset to 1; every time is reset to the export moment; ids are renumbered densely;
//! the vault id, the key and the key file are all new. The sender's vault id is recorded nowhere.
//!
//! File format, version 1 (all integers little-endian):
//!
//! ```text
//! magic        8  "PDVAULT1"
//! version      1  1
//! flags        1  0
//! kdf          12 Argon2id m_kib u32, t u32, p u32   (the sender vault's own tuned cost)
//! salt         16
//! nonce        24
//! sealed_key   48 XChaCha20-Poly1305(KEK, export key 32 bytes) + tag 16
//! db_len       8  u64
//! db_sha256    32 SHA-256 of the database bytes that follow
//! db           db_len bytes: a SQLCipher database keyed with the export key
//! ```
//!
//! The associated data of the seal is every header byte before `sealed_key` plus `db_len` and
//! `db_sha256`, so the key-derivation cost, the length and the hash are all authenticated by the
//! transfer passphrase. Nothing in the header names the vault or the sender.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, Key, KeyInit, Payload},
};
use rusqlite::{Connection, OptionalExtension, params};
use secrecy::{ExposeSecret, SecretString};
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::kdf::{self, KEK_LEN, KdfParams, SALT_LEN};
use super::keyfile::{DEK_LEN, Keyfile};
use super::recovery::{RecoveryKey, check_recovery_dir};
use super::{
    InitOutcome, UnlockSecret, Vault, VaultName, VaultPaths, meta_get, now_ms, open_keyed,
    passphrase, raw_key_text, write_keyfile_atomic,
};
use crate::db::{fsguard, migrate, pragmas};
use crate::error::{CoreError, Result};

/// File extension of a hand-off file.
pub const FILE_EXT: &str = ".pdvault";

const MAGIC: &[u8; 8] = b"PDVAULT1";
const FORMAT_VERSION: u8 = 1;
const NONCE_LEN: usize = 24;
const SEALED_LEN: usize = DEK_LEN + 16;

const OFF_VERSION: usize = 8;
const OFF_FLAGS: usize = 9;
const OFF_KDF: usize = 10;
const OFF_SALT: usize = 22;
const OFF_NONCE: usize = 38;
const OFF_SEALED: usize = 62;
const OFF_DB_LEN: usize = 110;
const OFF_DB_SHA: usize = 118;
const HEADER_LEN: usize = 150;
const AAD_LEN: usize = OFF_SEALED + (HEADER_LEN - OFF_DB_LEN);

const CHUNK: usize = 64 * 1024;

// ---------------------------------------------------------------------------------- tables
//
// Every table in the schema is either copied by the clean-copy step, rebuilt from the copied
// rows, written fresh, or deliberately left out. A new migration that adds a table fails the
// table-list guard (a unit test, and a runtime check before an export) until it is listed here.

const COPIED_TABLES: &[&str] = &[
    "entities",
    "person_details",
    "aliases",
    "field_sections",
    "field_defs",
    "custom_fields",
    "tags",
    "entity_tags",
    "notes",
    "edge_types",
    "edges",
    "sources",
    "citations",
];
// These rows require authenticated decryption and fresh per-file encryption during copying,
// so they are handled by attachments::export_files instead of a SQL-only INSERT SELECT.
const RESEALED_TABLES: &[&str] = &["attachments"];
const REBUILT_TABLES: &[&str] = &["search_fts", "search_trgm"];
const FRESH_TABLES: &[&str] = &["vault_meta"];
const LEFT_OUT_TABLES: &[&str] = &["change_sets", "change_log"];

/// Temporary id-mapping tables used while copying (in memory only, dropped afterwards).
const TEMP_TABLES: &[&str] = &[
    "m_entity",
    "m_alias",
    "m_field",
    "m_section",
    "m_tag",
    "m_note",
    "m_edge",
    "m_citation",
    "m_source",
    "keep_field",
    "keep_edge",
];

fn known_tables() -> BTreeSet<&'static str> {
    COPIED_TABLES
        .iter()
        .chain(RESEALED_TABLES)
        .chain(REBUILT_TABLES)
        .chain(FRESH_TABLES)
        .chain(LEFT_OUT_TABLES)
        .copied()
        .collect()
}

/// Tables of the open vault, without SQLite's own and the search indexes' shadow tables.
fn schema_tables(conn: &Connection) -> Result<BTreeSet<String>> {
    let mut st = conn.prepare(
        "SELECT name FROM main.sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
    )?;
    let names = st
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(names
        .into_iter()
        .filter(|n| !n.starts_with("search_fts_") && !n.starts_with("search_trgm_"))
        .collect())
}

fn ensure_known_tables(conn: &Connection) -> Result<()> {
    let known = known_tables();
    let found = schema_tables(conn)?;
    if found.iter().all(|t| known.contains(t.as_str())) && known.len() == found.len() {
        Ok(())
    } else {
        Err(CoreError::HandoffRefused(
            "this vault has a table this version of pd does not know how to hand off",
        ))
    }
}

// ---------------------------------------------------------------------------------- summary

/// What a hand-off holds. Counts only, plus the vault's display name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HandoffSummary {
    pub vault_name: String,
    pub people: u64,
    pub other_entities: u64,
    pub aliases: u64,
    pub fields: u64,
    pub notes: u64,
    pub relationships: u64,
    pub sources: u64,
    pub citations: u64,
    pub tags: u64,
    pub attachments: u64,
}

/// What the sender's vault holds that the file leaves out (counts, shown to the sender only).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HandoffLeftOut {
    pub hidden_entities: u64,
    pub deleted_notes: u64,
    pub person_fields: u64,
    pub reset_scopes: u64,
    pub unselected_entities: u64,
}

/// Explicit encrypted export selection. All retains the existing whole-vault handoff behavior.
#[derive(Debug, Clone)]
pub enum HandoffSelection {
    All,
    Entities(Vec<Uuid>),
    Tag(String),
}

fn select_entities(conn: &Connection, selection: &HandoffSelection) -> Result<()> {
    conn.execute_batch(
        "CREATE TEMP TABLE m_entity(old INTEGER PRIMARY KEY,new INTEGER NOT NULL UNIQUE)",
    )?;
    match selection {
        HandoffSelection::All => {
            conn.execute_batch("INSERT INTO temp.m_entity SELECT id,row_number() OVER (ORDER BY id) FROM main.entities WHERE deleted_at IS NULL")?;
        }
        HandoffSelection::Tag(tag) => {
            conn.execute("INSERT INTO temp.m_entity SELECT e.id,row_number() OVER (ORDER BY e.id) FROM main.entities e WHERE e.deleted_at IS NULL AND EXISTS (SELECT 1 FROM main.entity_tags et JOIN main.tags t ON t.id=et.tag_id WHERE et.entity_id=e.id AND t.name=?1)",[tag])?;
        }
        HandoffSelection::Entities(entities) => {
            let mut ids = BTreeSet::new();
            for uuid in entities {
                let id: i64 = conn
                    .query_row(
                        "SELECT id FROM main.entities WHERE uuid=?1 AND deleted_at IS NULL",
                        [uuid.to_string()],
                        |r| r.get(0),
                    )
                    .optional()?
                    .ok_or(CoreError::InvalidQuery("a selected entity is unavailable"))?;
                ids.insert(id);
            }
            for (n, id) in ids.into_iter().enumerate() {
                conn.execute(
                    "INSERT INTO temp.m_entity VALUES (?1,?2)",
                    params![id, n as i64 + 1],
                )?;
            }
        }
    }
    if !matches!(selection, HandoffSelection::All)
        && scalar(conn, "SELECT count(*) FROM temp.m_entity")? == 0
    {
        return Err(CoreError::InvalidQuery(
            "no live entities match the selection",
        ));
    }
    Ok(())
}

fn scalar(conn: &Connection, sql: &str) -> Result<u64> {
    let n: i64 = conn.query_row(sql, [], |r| r.get(0))?;
    Ok(u64::try_from(n).unwrap_or(0))
}

/// Counts of the live contents of `schema` (`main` or `exp`; fixed names only).
fn summary_of(conn: &Connection, schema: &str, vault_name: &str) -> Result<HandoffSummary> {
    let c = |sql: String| scalar(conn, &sql);
    Ok(HandoffSummary {
        vault_name: vault_name.to_string(),
        people: c(format!(
            "SELECT count(*) FROM {schema}.entities WHERE kind = 'person'"
        ))?,
        other_entities: c(format!(
            "SELECT count(*) FROM {schema}.entities WHERE kind <> 'person'"
        ))?,
        aliases: c(format!("SELECT count(*) FROM {schema}.aliases"))?,
        fields: c(format!("SELECT count(*) FROM {schema}.custom_fields"))?,
        notes: c(format!("SELECT count(*) FROM {schema}.notes"))?,
        relationships: c(format!("SELECT count(*) FROM {schema}.edges"))?,
        sources: c(format!("SELECT count(*) FROM {schema}.sources"))?,
        citations: c(format!("SELECT count(*) FROM {schema}.citations"))?,
        tags: c(format!("SELECT count(*) FROM {schema}.tags"))?,
        attachments: c(format!("SELECT count(*) FROM {schema}.attachments"))?,
    })
}

// ---------------------------------------------------------------------------------- helpers

fn with_suffix(p: &Path, suffix: &str) -> PathBuf {
    let mut s = p.to_path_buf().into_os_string();
    s.push(suffix);
    PathBuf::from(s)
}

/// A new, empty, owner-only file. Never opens an existing one.
fn create_private(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

fn remove_db_files(db: &Path) {
    for p in [
        db.to_path_buf(),
        with_suffix(db, "-wal"),
        with_suffix(db, "-shm"),
    ] {
        let _ = fs::remove_file(p);
    }
}

/// SHA-256 of `len` bytes read from `r`; errors if `r` ends early.
fn sha256_of(r: &mut impl Read, len: u64) -> std::io::Result<[u8; 32]> {
    let mut h = Sha256::new();
    let mut buf = vec![0u8; CHUNK];
    let mut left = len;
    while left > 0 {
        let want = usize::try_from(left.min(CHUNK as u64)).unwrap_or(CHUNK);
        let got = r.read(&mut buf[..want])?;
        if got == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        h.update(&buf[..got]);
        left -= got as u64;
    }
    Ok(h.finalize().into())
}

/// Copy exactly `len` bytes from `r` to `w`, returning the SHA-256 of what was copied.
fn copy_hashed(r: &mut impl Read, w: &mut impl Write, len: u64) -> std::io::Result<[u8; 32]> {
    let mut h = Sha256::new();
    let mut buf = vec![0u8; CHUNK];
    let mut left = len;
    while left > 0 {
        let want = usize::try_from(left.min(CHUNK as u64)).unwrap_or(CHUNK);
        let got = r.read(&mut buf[..want])?;
        if got == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        h.update(&buf[..got]);
        w.write_all(&buf[..got])?;
        left -= got as u64;
    }
    Ok(h.finalize().into())
}

fn cipher(kek: &[u8; KEK_LEN]) -> Result<XChaCha20Poly1305> {
    let key = Key::<XChaCha20Poly1305>::try_from(&kek[..]).map_err(|_| CoreError::Crypto)?;
    Ok(XChaCha20Poly1305::new(&key))
}

fn seal_key(
    kek: &[u8; KEK_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    dek: &[u8; DEK_LEN],
) -> Result<[u8; SEALED_LEN]> {
    let n = XNonce::try_from(&nonce[..]).map_err(|_| CoreError::Crypto)?;
    let ct = cipher(kek)?
        .encrypt(&n, Payload { msg: dek, aad })
        .map_err(|_| CoreError::Crypto)?;
    ct.try_into().map_err(|_| CoreError::Crypto)
}

fn open_key(
    kek: &[u8; KEK_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    sealed: &[u8; SEALED_LEN],
) -> Result<Zeroizing<[u8; DEK_LEN]>> {
    let n = XNonce::try_from(&nonce[..]).map_err(|_| CoreError::HandoffOpen)?;
    let pt = Zeroizing::new(
        cipher(kek)?
            .decrypt(
                &n,
                Payload {
                    msg: &sealed[..],
                    aad,
                },
            )
            .map_err(|_| CoreError::HandoffOpen)?,
    );
    if pt.len() != DEK_LEN {
        return Err(CoreError::HandoffOpen);
    }
    let mut dek = Zeroizing::new([0u8; DEK_LEN]);
    dek.copy_from_slice(&pt);
    Ok(dek)
}

fn arr<const N: usize>(b: &[u8], at: usize) -> Result<[u8; N]> {
    b.get(at..at + N)
        .and_then(|s| s.try_into().ok())
        .ok_or(CoreError::HandoffOpen)
}

/// The fixed-size front of a hand-off file.
struct Header {
    raw: [u8; HEADER_LEN],
}

impl Header {
    /// Everything but the sealed key, which is added once the associated data is known.
    fn new(
        kdf: KdfParams,
        salt: &[u8; SALT_LEN],
        nonce: &[u8; NONCE_LEN],
        db_len: u64,
        db_sha: &[u8; 32],
    ) -> Self {
        let mut raw = [0u8; HEADER_LEN];
        raw[..8].copy_from_slice(MAGIC);
        raw[OFF_VERSION] = FORMAT_VERSION;
        raw[OFF_FLAGS] = 0;
        raw[OFF_KDF..OFF_KDF + 4].copy_from_slice(&kdf.m_kib.to_le_bytes());
        raw[OFF_KDF + 4..OFF_KDF + 8].copy_from_slice(&kdf.t.to_le_bytes());
        raw[OFF_KDF + 8..OFF_KDF + 12].copy_from_slice(&kdf.p.to_le_bytes());
        raw[OFF_SALT..OFF_SALT + SALT_LEN].copy_from_slice(salt);
        raw[OFF_NONCE..OFF_NONCE + NONCE_LEN].copy_from_slice(nonce);
        raw[OFF_DB_LEN..OFF_DB_LEN + 8].copy_from_slice(&db_len.to_le_bytes());
        raw[OFF_DB_SHA..OFF_DB_SHA + 32].copy_from_slice(db_sha);
        Self { raw }
    }

    fn aad(&self) -> [u8; AAD_LEN] {
        let mut a = [0u8; AAD_LEN];
        a[..OFF_SEALED].copy_from_slice(&self.raw[..OFF_SEALED]);
        a[OFF_SEALED..].copy_from_slice(&self.raw[OFF_DB_LEN..]);
        a
    }

    fn set_sealed(&mut self, sealed: &[u8; SEALED_LEN]) {
        self.raw[OFF_SEALED..OFF_SEALED + SEALED_LEN].copy_from_slice(sealed);
    }

    /// Strict parse. Every problem is the same generic [`CoreError::HandoffOpen`]; the key
    /// derivation cost is checked here, before any heavy work.
    fn parse(raw: [u8; HEADER_LEN]) -> Result<ParsedHeader> {
        if &raw[..8] != MAGIC
            || !matches!(
                (raw[OFF_VERSION], raw[OFF_FLAGS]),
                (FORMAT_VERSION, 0) | (2, 1)
            )
        {
            return Err(CoreError::HandoffOpen);
        }
        let u32_at = |i: usize| -> Result<u32> { Ok(u32::from_le_bytes(arr::<4>(&raw, i)?)) };
        let kdf = KdfParams {
            m_kib: u32_at(OFF_KDF)?,
            t: u32_at(OFF_KDF + 4)?,
            p: u32_at(OFF_KDF + 8)?,
        };
        if !kdf.is_sane() {
            return Err(CoreError::HandoffOpen);
        }
        Ok(ParsedHeader {
            kdf,
            salt: arr(&raw, OFF_SALT)?,
            nonce: arr(&raw, OFF_NONCE)?,
            sealed: arr(&raw, OFF_SEALED)?,
            db_len: u64::from_le_bytes(arr(&raw, OFF_DB_LEN)?),
            db_sha: arr(&raw, OFF_DB_SHA)?,
            header: Header { raw },
        })
    }
}

struct ParsedHeader {
    kdf: KdfParams,
    salt: [u8; SALT_LEN],
    nonce: [u8; NONCE_LEN],
    sealed: [u8; SEALED_LEN],
    db_len: u64,
    db_sha: [u8; 32],
    header: Header,
}

/// Problems reported by one of SQLite's own check commands. A damaged page can make the check
/// itself fail: that is a finding, not an error.
fn problems(conn: &Connection, sql: &str, ok_marker: Option<&str>) -> Result<u64> {
    let run = || -> rusqlite::Result<u64> {
        let mut stmt = conn.prepare(sql)?;
        let mut n = 0u64;
        let mut q = stmt.query([])?;
        while let Some(row) = q.next()? {
            let first: Option<String> = row.get(0).ok();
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
}

/// Page authentication, SQLite structure, foreign keys and both search indexes.
fn database_is_healthy(conn: &Connection) -> Result<bool> {
    let fts_ok = ["search_fts", "search_trgm"].iter().all(|t| {
        conn.execute(
            &format!("INSERT INTO {t}({t}) VALUES('integrity-check')"),
            [],
        )
        .is_ok()
    });
    Ok(problems(conn, "PRAGMA cipher_integrity_check", None)? == 0
        && problems(conn, "PRAGMA integrity_check", Some("ok"))? == 0
        && problems(conn, "PRAGMA foreign_key_check", None)? == 0
        && fts_ok)
}

// ---------------------------------------------------------------------------------- export

/// Where a hand-off file would go, checked without writing anything.
#[derive(Debug, Clone)]
pub struct HandoffDestination {
    /// The full path the file would get.
    pub path: PathBuf,
    /// The folder looks cloud-synced: warn (not an error; the file is encrypted).
    pub synced_folder_warning: bool,
}

/// Check where a hand-off file would go. Refuses: a name that does not end in `.pdvault`, a
/// missing folder, the vault's own folder, a git repository, and an existing file.
pub fn check_handoff_destination(path: &Path, vault_dir: &Path) -> Result<HandoffDestination> {
    let bad_name = CoreError::HandoffRefused("the file name is not usable");
    let name = path.file_name().and_then(|n| n.to_str()).ok_or(bad_name)?;
    if name.len() <= FILE_EXT.len() || !name.to_ascii_lowercase().ends_with(FILE_EXT) {
        return Err(CoreError::HandoffRefused(
            "the file name must end in .pdvault",
        ));
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let dir = check_recovery_dir(parent, vault_dir).map_err(|e| match e {
        CoreError::RecoveryFileRefused(why) => CoreError::HandoffRefused(why),
        CoreError::Io(std::io::ErrorKind::NotFound) => {
            CoreError::HandoffRefused("the folder does not exist")
        }
        other => other,
    })?;
    let target = dir.join(name);
    if target.exists() {
        return Err(CoreError::HandoffRefused(
            "that file already exists; choose a new name",
        ));
    }
    Ok(HandoffDestination {
        synced_folder_warning: fsguard::is_cloud_synced(&dir),
        path: target,
    })
}

/// A hand-off that has been prepared (the clean copy exists) but not yet sealed.
pub struct HandoffExport {
    keyfile: PathBuf,
    dest: PathBuf,
    synced: bool,
    kdf: KdfParams,
    dek: Zeroizing<[u8; DEK_LEN]>,
    db_tmp: PathBuf,
    part: PathBuf,
    part_created: bool,
    summary: HandoffSummary,
    left_out: HandoffLeftOut,
    done: bool,
}

impl std::fmt::Debug for HandoffExport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HandoffExport")
            .field("summary", &self.summary)
            .finish_non_exhaustive()
    }
}

/// A finished hand-off file.
#[derive(Debug, Clone)]
pub struct HandoffWritten {
    pub path: PathBuf,
    pub bytes: u64,
    pub summary: HandoffSummary,
    pub synced_folder_warning: bool,
}

impl Drop for HandoffExport {
    fn drop(&mut self) {
        remove_db_files(&self.db_tmp);
        if !self.done && self.part_created {
            let _ = fs::remove_file(&self.part);
        }
    }
}

/// The clean-copy SQL, in the order that satisfies the foreign keys. `now` is the export moment.
fn copy_statements(now: i64, whole: bool) -> Vec<String> {
    let mut s: Vec<String> = Vec::new();
    let mut add = |sql: &str| s.push(sql.replace("{now}", &now.to_string()));

    // ---- which rows are copied, and their dense new ids (relative order is kept)
    add("CREATE TEMP TABLE m_alias(old INTEGER PRIMARY KEY, new INTEGER NOT NULL UNIQUE)");
    add(
        "INSERT INTO temp.m_alias SELECT a.id, row_number() OVER (ORDER BY a.id) \
         FROM main.aliases a JOIN temp.m_entity e ON e.old = a.entity_id",
    );
    add("CREATE TEMP TABLE m_field(old INTEGER PRIMARY KEY, new INTEGER NOT NULL UNIQUE)");
    add(
        "INSERT INTO temp.m_field SELECT f.id, row_number() OVER (ORDER BY f.id) \
         FROM main.custom_fields f JOIN temp.m_entity e ON e.old = f.entity_id
         JOIN main.field_defs d ON d.key = f.field_key
         WHERE d.value_type <> 'person' OR f.ref_entity_id IN (SELECT old FROM temp.m_entity)",
    );
    add("CREATE TEMP TABLE m_tag(old INTEGER PRIMARY KEY, new INTEGER NOT NULL UNIQUE)");
    add(
        "INSERT INTO temp.m_tag SELECT t.id, row_number() OVER (ORDER BY t.id) \
         FROM main.tags t WHERE t.id IN (SELECT et.tag_id FROM main.entity_tags et \
         JOIN temp.m_entity e ON e.old = et.entity_id)",
    );
    add("CREATE TEMP TABLE m_note(old INTEGER PRIMARY KEY, new INTEGER NOT NULL UNIQUE)");
    add(
        "INSERT INTO temp.m_note SELECT n.id, row_number() OVER (ORDER BY n.id) \
         FROM main.notes n JOIN temp.m_entity e ON e.old = n.entity_id WHERE n.deleted_at IS NULL",
    );
    add("CREATE TEMP TABLE m_edge(old INTEGER PRIMARY KEY, new INTEGER NOT NULL UNIQUE)");
    add(
        "INSERT INTO temp.m_edge SELECT g.id, row_number() OVER (ORDER BY g.id) \
         FROM main.edges g JOIN temp.m_entity a ON a.old = g.from_entity_id \
         JOIN temp.m_entity b ON b.old = g.to_entity_id",
    );
    // a citation goes along only if the fact it points at goes along
    add(
        "CREATE TEMP TABLE m_citation(old INTEGER PRIMARY KEY, new INTEGER NOT NULL UNIQUE, \
         source_old INTEGER NOT NULL)",
    );
    add(
        "INSERT INTO temp.m_citation SELECT c.id, row_number() OVER (ORDER BY c.id), c.source_id \
         FROM main.citations c WHERE \
           (c.entity_id IS NOT NULL AND c.entity_id IN (SELECT old FROM temp.m_entity)) \
        OR (c.alias_id IS NOT NULL AND c.alias_id IN (SELECT old FROM temp.m_alias)) \
        OR (c.custom_field_id IS NOT NULL AND c.custom_field_id IN (SELECT old FROM temp.m_field)) \
        OR (c.note_id IS NOT NULL AND c.note_id IN (SELECT old FROM temp.m_note)) \
        OR (c.edge_id IS NOT NULL AND c.edge_id IN (SELECT old FROM temp.m_edge))",
    );
    add("CREATE TEMP TABLE m_source(old INTEGER PRIMARY KEY, new INTEGER NOT NULL UNIQUE)");
    add(
        "INSERT INTO temp.m_source SELECT s.id, row_number() OVER (ORDER BY s.id) \
         FROM main.sources s WHERE s.id IN (SELECT source_old FROM temp.m_citation)
         OR s.id IN (SELECT a.source_id FROM main.attachments a JOIN temp.m_entity e ON e.old=a.entity_id)",
    );

    // ---- field definitions and relationship types: the built-in ones (already in the new
    //      database from the migrations) plus any the copied rows use; values from the sender
    add("CREATE TEMP TABLE keep_field(key TEXT PRIMARY KEY)");
    add("INSERT INTO temp.keep_field SELECT key FROM exp.field_defs");
    if whole {
        add(
            "INSERT OR IGNORE INTO temp.keep_field SELECT key FROM main.field_defs WHERE scope = 'all'",
        );
    }
    add(
        "INSERT OR IGNORE INTO temp.keep_field SELECT key FROM main.field_defs WHERE scope_entity_id IN (SELECT old FROM temp.m_entity) OR scope_tag_id IN (SELECT old FROM temp.m_tag)",
    );
    add(
        "INSERT OR IGNORE INTO temp.keep_field SELECT DISTINCT f.field_key \
         FROM main.custom_fields f JOIN temp.m_field m ON m.old = f.id",
    );
    add("CREATE TEMP TABLE m_section(old INTEGER PRIMARY KEY, new INTEGER NOT NULL UNIQUE)");
    if whole {
        add(
            "INSERT INTO temp.m_section SELECT id, row_number() OVER (ORDER BY id) FROM main.field_sections",
        );
    } else {
        add(
            "INSERT INTO temp.m_section SELECT id, row_number() OVER (ORDER BY id) FROM main.field_sections WHERE id IN (SELECT section_id FROM main.field_defs WHERE key IN (SELECT key FROM temp.keep_field))",
        );
    }
    add("CREATE TEMP TABLE keep_edge(key TEXT PRIMARY KEY)");
    add("INSERT INTO temp.keep_edge SELECT key FROM exp.edge_types");
    add(
        "INSERT OR IGNORE INTO temp.keep_edge SELECT DISTINCT g.edge_type \
         FROM main.edges g JOIN temp.m_edge m ON m.old = g.id",
    );
    add(
        "INSERT OR IGNORE INTO temp.keep_edge SELECT t.inverse_key FROM main.edge_types t \
         WHERE t.key IN (SELECT key FROM temp.keep_edge) AND t.inverse_key IS NOT NULL",
    );
    add("DELETE FROM exp.edge_types");
    add(
        "INSERT INTO exp.edge_types(key, label, inverse_key, symmetric) \
         SELECT key, label, inverse_key, symmetric FROM main.edge_types \
         WHERE key IN (SELECT key FROM temp.keep_edge)",
    );

    // ---- the copy itself: rev = 1, every time = the export moment
    add(
        "INSERT INTO exp.entities(id, uuid, kind, display_name, sort_key, summary, status, rev, \
         created_at, updated_at, deleted_at) \
         SELECT m.new, e.uuid, e.kind, e.display_name, e.sort_key, e.summary, e.status, 1, \
                {now}, {now}, NULL \
         FROM main.entities e JOIN temp.m_entity m ON m.old = e.id ORDER BY m.new",
    );
    add(
        "INSERT INTO exp.person_details(entity_id, given_name, middle_name, family_name, \
         name_suffix, birth_date, death_date) \
         SELECT m.new, d.given_name, d.middle_name, d.family_name, d.name_suffix, d.birth_date, \
                d.death_date \
         FROM main.person_details d JOIN temp.m_entity m ON m.old = d.entity_id ORDER BY m.new",
    );
    add(
        "INSERT INTO exp.aliases(id, entity_id, kind, value, norm_value, platform, valid_from, \
         valid_to, created_at) \
         SELECT ma.new, me.new, a.kind, a.value, a.norm_value, a.platform, a.valid_from, \
                a.valid_to, {now} \
         FROM main.aliases a JOIN temp.m_alias ma ON ma.old = a.id \
         JOIN temp.m_entity me ON me.old = a.entity_id ORDER BY ma.new",
    );
    add("INSERT INTO exp.tags(id, name, color, created_at) \
         SELECT mt.new, t.name, t.color, {now} \
         FROM main.tags t JOIN temp.m_tag mt ON mt.old = t.id ORDER BY mt.new");
    add("INSERT INTO exp.field_sections(id, name, sort_order, created_at)
         SELECT m.new, s.name, s.sort_order, {now} FROM main.field_sections s JOIN temp.m_section m ON m.old = s.id");
    add("DELETE FROM exp.field_defs");
    add("INSERT INTO exp.field_defs(key, label, value_type, multi, searchable, section_id, options_json, scope, scope_tag_id, scope_entity_id, created_at)
         SELECT d.key, d.label, d.value_type, d.multi, d.searchable, s.new, d.options_json,
                CASE WHEN d.scope = 'tag' AND t.new IS NULL OR d.scope = 'person' AND e.new IS NULL THEN 'all' ELSE d.scope END,
                t.new, e.new, CASE WHEN d.created_at IS NULL THEN NULL ELSE {now} END
         FROM main.field_defs d LEFT JOIN temp.m_section s ON s.old = d.section_id
         LEFT JOIN temp.m_tag t ON t.old = d.scope_tag_id LEFT JOIN temp.m_entity e ON e.old = d.scope_entity_id
         WHERE d.key IN (SELECT key FROM temp.keep_field)");
    add(
        "INSERT INTO exp.custom_fields(id, entity_id, field_key, value, norm_value, label, \
         valid_from, valid_to, sort_order, created_at, updated_at, ref_entity_id) \
         SELECT mf.new, me.new, f.field_key, f.value, f.norm_value, f.label, f.valid_from, \
                f.valid_to, f.sort_order, {now}, {now}, ref.new \
         FROM main.custom_fields f JOIN temp.m_field mf ON mf.old = f.id \
         JOIN temp.m_entity me ON me.old = f.entity_id LEFT JOIN temp.m_entity ref ON ref.old = f.ref_entity_id ORDER BY mf.new",
    );
    add(
        "INSERT INTO exp.entity_tags(entity_id, tag_id, created_at) \
         SELECT me.new, mt.new, {now} FROM main.entity_tags et \
         JOIN temp.m_entity me ON me.old = et.entity_id JOIN temp.m_tag mt ON mt.old = et.tag_id",
    );
    add(
        "INSERT INTO exp.notes(id, uuid, entity_id, title, body_md, pinned, rev, created_at, \
         updated_at, deleted_at) \
         SELECT mn.new, n.uuid, me.new, n.title, n.body_md, n.pinned, 1, {now}, {now}, NULL \
         FROM main.notes n JOIN temp.m_note mn ON mn.old = n.id \
         JOIN temp.m_entity me ON me.old = n.entity_id ORDER BY mn.new",
    );
    add(
        "INSERT INTO exp.edges(id, uuid, from_entity_id, to_entity_id, edge_type, valid_from, \
         valid_to, weight, description, created_at, updated_at) \
         SELECT mg.new, g.uuid, fa.new, tb.new, g.edge_type, g.valid_from, g.valid_to, g.weight, \
                g.description, {now}, {now} \
         FROM main.edges g JOIN temp.m_edge mg ON mg.old = g.id \
         JOIN temp.m_entity fa ON fa.old = g.from_entity_id \
         JOIN temp.m_entity tb ON tb.old = g.to_entity_id ORDER BY mg.new",
    );
    // sources keep their own data (retrieved_at is user data, not history)
    add(
        "INSERT INTO exp.sources(id, uuid, kind, title, uri, content_sha256, author, \
         published_on, retrieved_at, reliability, notes, created_at) \
         SELECT ms.new, s.uuid, s.kind, s.title, s.uri, s.content_sha256, s.author, \
                s.published_on, s.retrieved_at, s.reliability, s.notes, {now} \
         FROM main.sources s JOIN temp.m_source ms ON ms.old = s.id ORDER BY ms.new",
    );
    add(
        "INSERT INTO exp.citations(id, source_id, entity_id, entity_field, alias_id, \
         custom_field_id, note_id, edge_id, credibility, locator, excerpt, created_at) \
         SELECT mc.new, ms.new, me.new, c.entity_field, ma.new, mf.new, mn.new, mg.new, \
                c.credibility, c.locator, c.excerpt, {now} \
         FROM main.citations c JOIN temp.m_citation mc ON mc.old = c.id \
         JOIN temp.m_source ms ON ms.old = c.source_id \
         LEFT JOIN temp.m_entity me ON me.old = c.entity_id \
         LEFT JOIN temp.m_alias ma ON ma.old = c.alias_id \
         LEFT JOIN temp.m_field mf ON mf.old = c.custom_field_id \
         LEFT JOIN temp.m_note mn ON mn.old = c.note_id \
         LEFT JOIN temp.m_edge mg ON mg.old = c.edge_id ORDER BY mc.new",
    );
    s
}

/// Detaches the new database and drops the in-memory id maps, however the copy ended.
struct CopyCleanup<'a> {
    conn: &'a Connection,
}

impl Drop for CopyCleanup<'_> {
    fn drop(&mut self) {
        for t in TEMP_TABLES {
            let _ = self
                .conn
                .execute_batch(&format!("DROP TABLE IF EXISTS temp.{t}"));
        }
        let _ = self.conn.execute_batch("DETACH DATABASE exp");
    }
}

impl Vault {
    /// Step 1 of a hand-off export. See the module comment.
    ///
    /// Builds the clean copy in a private temporary file beside `dest`. The vault itself is only
    /// read. Nothing is written to `dest` until [`HandoffExport::seal`].
    pub fn prepare_handoff_export(&self, dest: &Path) -> Result<HandoffExport> {
        self.prepare_handoff_selection(dest, &HandoffSelection::All)
    }

    pub fn prepare_handoff_selection(
        &self,
        dest: &Path,
        selection: &HandoffSelection,
    ) -> Result<HandoffExport> {
        let target = check_handoff_destination(dest, self.paths.dir())?;
        ensure_known_tables(&self.conn)?;

        // The sender vault's own tuned cost, never below the floor for new work.
        let sender_kf = Keyfile::from_bytes(&fs::read(self.paths.keyfile())?)?;
        let kdf = if sender_kf.kdf_params().meets_floor() {
            sender_kf.kdf_params()
        } else {
            KdfParams::FLOOR
        };

        let mut dek = Zeroizing::new([0u8; DEK_LEN]);
        getrandom::fill(&mut dek[..]).map_err(|_| CoreError::Crypto)?;

        let db_tmp = with_suffix(&target.path, ".db.part");
        let part = with_suffix(&target.path, ".part");
        for p in [&db_tmp, &part] {
            if p.exists() {
                return Err(CoreError::HandoffRefused(
                    "a leftover file from an earlier export is in the way (names ending .part)",
                ));
            }
        }
        create_private(&db_tmp).map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                CoreError::HandoffRefused("a leftover file from an earlier export is in the way")
            } else {
                CoreError::from(e)
            }
        })?;
        // From here on, dropping `export` removes the temporary files.
        let mut export = HandoffExport {
            keyfile: self.paths.keyfile().to_path_buf(),
            dest: target.path,
            synced: target.synced_folder_warning,
            kdf,
            dek,
            db_tmp,
            part,
            part_created: false,
            summary: HandoffSummary::default(),
            left_out: HandoffLeftOut::default(),
            done: false,
        };

        {
            let mut conn = open_keyed(&export.db_tmp, &export.dek, false)?;
            pragmas::apply_init(&conn)?;
            migrate::migrate(&mut conn)?;
        }

        let whole = matches!(selection, HandoffSelection::All);
        let name = if whole {
            meta_get(&self.conn, "vault_name")?.ok_or(CoreError::NotAVault)?
        } else {
            "Shared selection".to_string()
        };
        export.left_out = HandoffLeftOut {
            hidden_entities: scalar(
                &self.conn,
                "SELECT count(*) FROM main.entities WHERE deleted_at IS NOT NULL",
            )?,
            deleted_notes: scalar(
                &self.conn,
                "SELECT count(*) FROM main.notes n JOIN main.entities e ON e.id = n.entity_id \
                 WHERE n.deleted_at IS NOT NULL AND e.deleted_at IS NULL",
            )?,
            person_fields: scalar(
                &self.conn,
                "SELECT count(*) FROM custom_fields f JOIN field_defs d ON d.key = f.field_key JOIN entities e ON e.id = f.entity_id LEFT JOIN entities ref ON ref.id = f.ref_entity_id WHERE e.deleted_at IS NULL AND d.value_type = 'person' AND (ref.id IS NULL OR ref.deleted_at IS NOT NULL)",
            )?,
            reset_scopes: 0,
            unselected_entities: 0,
        };
        let now = now_ms();
        let db_text = export
            .db_tmp
            .to_str()
            .ok_or(CoreError::HandoffRefused(
                "the folder name is not valid text",
            ))?
            .to_string();
        {
            let key = raw_key_text(&export.dek)?;
            let key_text = std::str::from_utf8(&key[..]).map_err(|_| CoreError::Crypto)?;
            self.conn.execute(
                "ATTACH DATABASE ?1 AS exp KEY ?2",
                params![db_text, key_text],
            )?;
        }
        let cleanup = CopyCleanup { conn: &self.conn };
        {
            let tx = self.conn.unchecked_transaction()?;
            select_entities(&tx, selection)?;
            export.left_out.unselected_entities = scalar(
                &tx,
                "SELECT count(*) FROM main.entities WHERE deleted_at IS NULL AND id NOT IN (SELECT old FROM temp.m_entity)",
            )?;
            export.left_out.person_fields = scalar(
                &tx,
                "SELECT count(*) FROM main.custom_fields f JOIN main.field_defs d ON d.key=f.field_key WHERE f.entity_id IN (SELECT old FROM temp.m_entity) AND d.value_type='person' AND (f.ref_entity_id IS NULL OR f.ref_entity_id NOT IN (SELECT old FROM temp.m_entity))",
            )?;
            for sql in copy_statements(now, whole) {
                tx.execute_batch(&sql)?;
            }
            super::attachments::export_files(&tx, &self.paths, now)?;
            export.left_out.reset_scopes = scalar(
                &tx,
                "SELECT count(*) FROM main.field_defs d JOIN exp.field_defs c ON c.key = d.key WHERE c.scope <> d.scope",
            )?;
            // Written fresh: a new id for this hand-off (never the sender's vault id).
            tx.execute(
                "INSERT INTO exp.vault_meta(key, value) VALUES \
                 ('vault_uuid', ?1), ('vault_name', ?2), ('created_at', ?3), ('pd_version', ?4)",
                params![
                    Uuid::now_v7().hyphenated().to_string(),
                    name,
                    now.to_string(),
                    env!("CARGO_PKG_VERSION"),
                ],
            )?;
            export.summary = summary_of(&tx, "exp", &name)?;
            tx.commit()?;
        }
        self.conn
            .query_row("PRAGMA exp.wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?;
        drop(cleanup);

        // Check the copy from the outside, as the receiver will see it.
        {
            let conn = open_keyed(&export.db_tmp, &export.dek, false)?;
            let healthy = database_is_healthy(&conn)?;
            let empty = scalar(
                &conn,
                "SELECT (SELECT count(*) FROM change_sets) \
                                       + (SELECT count(*) FROM change_log)",
            )? == 0;
            let same = summary_of(&conn, "main", &name)? == export.summary;
            super::attachments::verify_transport(&conn)?;
            conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?;
            if !(healthy && empty && same) {
                return Err(CoreError::HandoffRefused(
                    "the clean copy failed its own check; nothing was written",
                ));
            }
        }
        for sc in ["-wal", "-shm"] {
            let _ = fs::remove_file(with_suffix(&export.db_tmp, sc));
        }
        tracing::info!(vault = %self.uuid, "hand-off export prepared");
        Ok(export)
    }
}

impl HandoffExport {
    /// What the file will hold (counts only).
    pub fn summary(&self) -> &HandoffSummary {
        &self.summary
    }

    /// What the vault holds that the file leaves out (counts only).
    pub fn left_out(&self) -> &HandoffLeftOut {
        &self.left_out
    }

    /// The file this export will create.
    pub fn destination(&self) -> &Path {
        &self.dest
    }

    /// The folder looks cloud-synced: warn the person (the file is encrypted).
    pub fn synced_folder_warning(&self) -> bool {
        self.synced
    }

    /// The transfer passphrase rules: strong enough, and not this vault's own passphrase.
    /// [`seal`](Self::seal) checks the same, so a caller can ask first and let the person retry.
    pub fn check_transfer_passphrase(&self, transfer: &SecretString) -> Result<()> {
        passphrase::check_strength(transfer)?;
        let own = Keyfile::from_bytes(&fs::read(&self.keyfile)?)?;
        if own.open_with_passphrase(transfer).is_ok() {
            return Err(CoreError::HandoffPassphrase(
                "the transfer passphrase must not be this vault's own passphrase",
            ));
        }
        Ok(())
    }

    /// Step 2: lock the clean copy under `transfer` and write the `.pdvault` file.
    ///
    /// The transfer passphrase must reach the strength rule and must not open the sender's own
    /// vault. The file is written under a temporary name, renamed, then read back and checked.
    pub fn seal(mut self, transfer: &SecretString) -> Result<HandoffWritten> {
        self.check_transfer_passphrase(transfer)?;

        let mut salt = [0u8; SALT_LEN];
        getrandom::fill(&mut salt).map_err(|_| CoreError::Crypto)?;
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce).map_err(|_| CoreError::Crypto)?;
        let kek = kdf::derive_kek(transfer, &salt, self.kdf)?;

        let db_len = fs::metadata(&self.db_tmp)?.len();
        let db_sha = sha256_of(&mut File::open(&self.db_tmp)?, db_len)?;
        let mut header = Header::new(self.kdf, &salt, &nonce, db_len, &db_sha);
        if self.summary.attachments > 0 {
            header.raw[OFF_VERSION] = 2;
            header.raw[OFF_FLAGS] = 1;
        }
        let sealed = seal_key(&kek, &nonce, &header.aad(), &self.dek)?;
        header.set_sealed(&sealed);

        {
            let mut out = create_private(&self.part).map_err(|e| {
                if e.kind() == std::io::ErrorKind::AlreadyExists {
                    CoreError::HandoffRefused(
                        "a leftover file from an earlier export is in the way",
                    )
                } else {
                    CoreError::from(e)
                }
            })?;
            self.part_created = true;
            out.write_all(&header.raw)?;
            let copied = copy_hashed(&mut File::open(&self.db_tmp)?, &mut out, db_len)?;
            if copied != db_sha {
                return Err(CoreError::Crypto);
            }
            out.sync_all()?;
        }
        if self.dest.exists() {
            return Err(CoreError::HandoffRefused(
                "that file already exists; choose a new name",
            ));
        }
        fs::rename(&self.part, &self.dest)?;

        // Read it back as the receiver will: header, seal, length, hash.
        let verified = (|| -> Result<u64> {
            let mut f = File::open(&self.dest)?;
            let total = f.metadata()?.len();
            let mut raw = [0u8; HEADER_LEN];
            f.read_exact(&mut raw)?;
            if raw != header.raw {
                return Err(CoreError::Crypto);
            }
            let parsed = Header::parse(raw)?;
            let dek = open_key(&kek, &parsed.nonce, &parsed.header.aad(), &parsed.sealed)?;
            if *dek != *self.dek
                || parsed.db_len != db_len
                || total != HEADER_LEN as u64 + db_len
                || sha256_of(&mut f, db_len)? != db_sha
            {
                return Err(CoreError::Crypto);
            }
            Ok(total)
        })();
        let bytes = match verified {
            Ok(b) => b,
            Err(e) => {
                let _ = fs::remove_file(&self.dest);
                return Err(e);
            }
        };
        self.done = true;
        remove_db_files(&self.db_tmp);
        tracing::info!("hand-off file written");
        Ok(HandoffWritten {
            path: self.dest.clone(),
            bytes,
            summary: self.summary.clone(),
            synced_folder_warning: self.synced,
        })
    }
}

// ---------------------------------------------------------------------------------- import

/// A hand-off file that has been opened and checked but not yet turned into a vault.
pub struct HandoffImport {
    db_tmp: PathBuf,
    dek: Zeroizing<[u8; DEK_LEN]>,
    transfer: SecretString,
    file_sha: [u8; 32],
    summary: HandoffSummary,
}

impl std::fmt::Debug for HandoffImport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HandoffImport")
            .field("summary", &self.summary)
            .finish_non_exhaustive()
    }
}

impl Drop for HandoffImport {
    fn drop(&mut self) {
        remove_db_files(&self.db_tmp);
    }
}

/// Open and check a `.pdvault` file with its transfer passphrase.
///
/// A wrong passphrase, a damaged file and a tampered file all return the same generic
/// [`CoreError::HandoffOpen`]. The key-derivation cost in the header is checked before any heavy
/// work, and the database is streamed to a private temporary file, never held in memory.
pub fn open_handoff(file: &Path, transfer: &SecretString) -> Result<HandoffImport> {
    open_handoff_in(file, transfer, &std::env::temp_dir())
}

pub(crate) fn open_handoff_in(
    file: &Path,
    transfer: &SecretString,
    temp_dir: &Path,
) -> Result<HandoffImport> {
    let mut f = File::open(file)?;
    let total = f.metadata()?.len();
    if total < HEADER_LEN as u64 {
        return Err(CoreError::HandoffOpen);
    }
    let mut raw = [0u8; HEADER_LEN];
    f.read_exact(&mut raw)?;
    let h = Header::parse(raw)?;
    if h.db_len != total - HEADER_LEN as u64 {
        return Err(CoreError::HandoffOpen);
    }

    // Heavy step, only for a file whose header is sane. Unsealing also authenticates the header.
    let kek = kdf::derive_kek(transfer, &h.salt, h.kdf).map_err(|_| CoreError::HandoffOpen)?;
    let dek = open_key(&kek, &h.nonce, &h.header.aad(), &h.sealed)?;
    drop(kek);

    let db_tmp = temp_dir.join(format!("pdvault-import-{}.tmp", Uuid::now_v7().simple()));
    let mut out = create_private(&db_tmp)?;
    // From here on, dropping `import` removes the temporary files.
    let mut import = HandoffImport {
        db_tmp,
        dek,
        transfer: SecretString::from(transfer.expose_secret().to_owned()),
        file_sha: h.db_sha,
        summary: HandoffSummary::default(),
    };
    let copied = copy_hashed(&mut f, &mut out, h.db_len)?;
    out.sync_all()?;
    drop(out);
    if copied != h.db_sha {
        return Err(CoreError::HandoffOpen);
    }

    let bad = |_: CoreError| CoreError::HandoffOpen;
    let mut conn = open_keyed(&import.db_tmp, &import.dek, false).map_err(bad)?;
    match migrate::migrate(&mut conn) {
        Ok(_) => {}
        Err(e @ CoreError::SchemaTooNew { .. }) => return Err(e),
        Err(_) => return Err(CoreError::HandoffOpen),
    }
    import.summary = check_received(&conn)?;
    if (h.header.raw[OFF_VERSION] == 2) != (import.summary.attachments > 0) {
        return Err(CoreError::HandoffOpen);
    }
    super::attachments::verify_transport(&conn).map_err(bad)?;
    drop(conn);
    for sc in ["-wal", "-shm"] {
        let _ = fs::remove_file(with_suffix(&import.db_tmp, sc));
    }
    Ok(import)
}

/// What a received database must look like. Anything else is treated as damaged.
fn check_received(conn: &Connection) -> Result<HandoffSummary> {
    let bad = |_: CoreError| CoreError::HandoffOpen;
    let app_id: i64 = conn.query_row("PRAGMA application_id", [], |r| r.get(0))?;
    if app_id != pragmas::APPLICATION_ID || !database_is_healthy(conn).map_err(bad)? {
        return Err(CoreError::HandoffOpen);
    }
    // The schema must be exactly this build's: no extra table, trigger or view.
    let signature = |c: &Connection| -> rusqlite::Result<Vec<(String, String, String, String)>> {
        let mut st = c.prepare(
            "SELECT type, name, tbl_name, coalesce(sql, '') FROM sqlite_schema \
             WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name",
        )?;
        st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
            .collect()
    };
    let mut reference = Connection::open_in_memory()?;
    migrate::migrate(&mut reference)?;
    if signature(conn)? != signature(&reference)? {
        return Err(CoreError::HandoffOpen);
    }
    // No history and nothing hidden: a hand-off file never carries either.
    let carries_history = scalar(
        conn,
        "SELECT (SELECT count(*) FROM change_sets) + (SELECT count(*) FROM change_log) \
         + (SELECT count(*) FROM entities WHERE deleted_at IS NOT NULL) \
         + (SELECT count(*) FROM notes WHERE deleted_at IS NOT NULL)",
    )? != 0;
    if carries_history {
        return Err(CoreError::HandoffOpen);
    }
    // vault_meta: exactly the four fresh keys, with a usable name.
    let keys: BTreeSet<String> = {
        let mut st = conn.prepare("SELECT key FROM vault_meta")?;
        st.query_map([], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<_>>()?
    };
    let expected: BTreeSet<String> = ["vault_uuid", "vault_name", "created_at", "pd_version"]
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    if keys != expected {
        return Err(CoreError::HandoffOpen);
    }
    let name = meta_get(conn, "vault_name")?
        .and_then(|n| VaultName::new(&n).ok())
        .ok_or(CoreError::HandoffOpen)?;
    summary_of(conn, "main", name.as_str()).map_err(bad)
}

impl HandoffImport {
    /// A connection to the received database, for reading by the merge. The file lives in a
    /// private temporary file that is removed when this value is dropped.
    pub(crate) fn open_received(&self) -> Result<Connection> {
        open_keyed(&self.db_tmp, &self.dek, false)
    }

    /// SHA-256 of the received database, lowercase hex (identifies the file; not a secret).
    pub(crate) fn file_sha256_hex(&self) -> String {
        hex::encode(self.file_sha)
    }

    /// What the file holds (counts only).
    pub fn summary(&self) -> &HandoffSummary {
        &self.summary
    }

    /// The default place for the new vault: `<per-user vault folder>/<vault name>/main.pdv`.
    pub fn default_paths(&self) -> Option<VaultPaths> {
        let name = VaultName::new(&self.summary.vault_name).ok()?;
        Some(VaultPaths::in_dir(
            VaultPaths::default_dir()?.join(name.file_component()),
        ))
    }

    /// The new owner's passphrase: a vault passphrase, and not the transfer passphrase.
    pub fn check_new_passphrase(&self, new_pass: &SecretString) -> Result<()> {
        passphrase::check_vault_passphrase(new_pass)?;
        let a: String = new_pass.expose_secret().nfkc().collect();
        let b: String = self.transfer.expose_secret().nfkc().collect();
        if a == b {
            return Err(CoreError::HandoffPassphrase(
                "the new passphrase must differ from the transfer passphrase",
            ));
        }
        Ok(())
    }

    /// Refuses a forbidden location and any existing vault file or key file at `dest`.
    pub fn check_destination(&self, dest: &VaultPaths) -> Result<()> {
        fsguard::check_vault_location(dest.db())?;
        let mut tmp = dest.keyfile().to_path_buf().into_os_string();
        tmp.push(".tmp");
        for p in [
            dest.db().to_path_buf(),
            dest.keyfile().to_path_buf(),
            with_suffix(dest.db(), "-wal"),
            with_suffix(dest.db(), "-shm"),
            PathBuf::from(tmp),
            dest.attachments(),
        ] {
            if p.exists() {
                return Err(CoreError::VaultExists);
            }
        }
        Ok(())
    }

    /// Turn the hand-off into a new, independent vault at `dest`, under `new_pass`.
    ///
    /// The database is re-encrypted with a brand-new key, the vault id is new, one change set
    /// (origin `vault_import`, counts only) is recorded, a key file is made (with a recovery slot
    /// if asked) and the result is proven to unlock. On any failure nothing is left at `dest`.
    pub fn commit(
        self,
        dest: VaultPaths,
        new_pass: &SecretString,
        with_recovery: bool,
    ) -> Result<InitOutcome> {
        self.check_new_passphrase(new_pass)?;
        self.check_destination(&dest)?;
        let kdf_params = kdf::tune(kdf::TARGET)?;
        fs::create_dir_all(dest.dir())?;

        let mut new_dek = Zeroizing::new([0u8; DEK_LEN]);
        getrandom::fill(&mut new_dek[..]).map_err(|_| CoreError::Crypto)?;
        let new_uuid = Uuid::now_v7();
        let recovery_key = if with_recovery {
            Some(RecoveryKey::generate()?)
        } else {
            None
        };
        let keyfile = Keyfile::create(
            &new_dek,
            new_uuid,
            new_pass,
            kdf_params,
            recovery_key.as_ref(),
        )?;

        let mut touched = false;
        let mut sidecars = Vec::new();
        let built = self.build_vault(
            &dest,
            &new_dek,
            new_uuid,
            &keyfile,
            &mut touched,
            &mut sidecars,
        );
        if let Err(e) = built {
            if touched {
                super::attachments::cleanup_paths(&sidecars);
                let _ = fs::remove_dir(dest.attachments());
                remove_db_files(dest.db());
                let _ = fs::remove_file(dest.keyfile());
                let mut tmp = dest.keyfile().to_path_buf().into_os_string();
                tmp.push(".tmp");
                let _ = fs::remove_file(PathBuf::from(tmp));
            }
            return Err(e);
        }
        // Prove what is on disk opens with what the person will use.
        let proven = (|| -> Result<Vault> {
            let v = Vault::unlock(dest.clone(), UnlockSecret::Passphrase(new_pass))?;
            if let Some(r) = &recovery_key {
                drop(Vault::unlock(dest.clone(), UnlockSecret::Recovery(r))?);
            }
            Ok(v)
        })();
        match proven {
            Ok(vault) => {
                tracing::info!(vault = %new_uuid, "vault created from a hand-off");
                Ok(InitOutcome {
                    vault,
                    recovery_key,
                })
            }
            Err(e) => {
                super::attachments::cleanup_paths(&sidecars);
                let _ = fs::remove_dir(dest.attachments());
                remove_db_files(dest.db());
                let _ = fs::remove_file(dest.keyfile());
                Err(e)
            }
        }
    }

    fn build_vault(
        &self,
        dest: &VaultPaths,
        new_dek: &[u8; DEK_LEN],
        new_uuid: Uuid,
        keyfile: &Keyfile,
        touched: &mut bool,
        sidecars: &mut Vec<PathBuf>,
    ) -> Result<()> {
        let dest_text = dest
            .db()
            .to_str()
            .ok_or(CoreError::HandoffRefused(
                "the folder name is not valid text",
            ))?
            .to_string();
        // 1. a consistent copy at the destination, still under the export key
        *touched = true;
        {
            let src = open_keyed(&self.db_tmp, &self.dek, false)?;
            src.execute("VACUUM INTO ?1", [dest_text.as_str()])?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dest.db(), fs::Permissions::from_mode(0o600))?;
        }
        // 2. a brand-new key (and file salt), as in a key rotation
        {
            let mut salt = [0u8; 16];
            getrandom::fill(&mut salt).map_err(|_| CoreError::Crypto)?;
            let copy = open_keyed(dest.db(), &self.dek, false)?;
            let mut sql = Zeroizing::new(String::with_capacity(32 + 2 * DEK_LEN + 32));
            sql.push_str("PRAGMA rekey = \"x'");
            sql.push_str(&hex::encode(&new_dek[..]));
            sql.push_str(&hex::encode(salt));
            sql.push_str("'\";");
            copy.execute_batch(&sql)?;
        }
        if open_keyed(dest.db(), &self.dek, false).is_ok() {
            return Err(CoreError::Crypto);
        }
        // 3. fresh identity and the one change set
        {
            let conn = open_keyed(dest.db(), new_dek, false)?;
            *sidecars = super::attachments::reencrypt_files(&conn, None, dest)?;
            let mode: String = conn.query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))?;
            if !mode.eq_ignore_ascii_case("wal") {
                return Err(CoreError::Crypto);
            }
            let now = now_ms();
            let s = &self.summary;
            let text = format!(
                "vault hand-off received: {} people, {} other, {} aliases, {} fields, {} notes, \
                 {} relationships, {} sources, {} citations, {} tags, {} attachments",
                s.people,
                s.other_entities,
                s.aliases,
                s.fields,
                s.notes,
                s.relationships,
                s.sources,
                s.citations,
                s.tags,
                s.attachments
            );
            let plan_sha = hex::encode(Sha256::digest(text.as_bytes()));
            let tx = conn.unchecked_transaction()?;
            for (k, v) in [
                ("vault_uuid", new_uuid.hyphenated().to_string()),
                ("created_at", now.to_string()),
                ("pd_version", env!("CARGO_PKG_VERSION").to_string()),
            ] {
                let n = tx.execute(
                    "UPDATE vault_meta SET value = ?2 WHERE key = ?1",
                    params![k, v],
                )?;
                if n != 1 {
                    return Err(CoreError::NotAVault);
                }
            }
            tx.execute(
                "INSERT INTO change_sets(uuid, origin, action, plan_sha256, input_sha256, \
                 summary, confirmed_at) VALUES (?1, 'vault_import', 'apply', ?2, ?3, ?4, ?5)",
                params![
                    Uuid::now_v7().hyphenated().to_string(),
                    plan_sha,
                    hex::encode(self.file_sha),
                    text,
                    now
                ],
            )?;
            tx.commit()?;
            if !database_is_healthy(&conn)? {
                return Err(CoreError::Crypto);
            }
            conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?;
        }
        for sc in ["-wal", "-shm"] {
            let _ = fs::remove_file(with_suffix(dest.db(), sc));
        }
        // 4. the key file, written last so a half-made vault never looks finished
        write_keyfile_atomic(dest.keyfile(), &keyfile.to_bytes())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use crate::plan::{BuildOptions, ConfirmToken};
    use crate::vault::InitOptions;

    const PASS: &str = "Vq7!mR2#xLp9$wTz-ocean-lantern";
    const TRANSFER: &str = "kD4&nB8^yHs3!qUe-river-marble";
    const NEW_PASS: &str = "rT9#bV3$mQw7-copper-heron";

    fn pw(s: &str) -> SecretString {
        SecretString::from(s.to_string())
    }

    const JANE: &str = r#"
schema = "proxydossier.person/1"
[person]
display_name = "Jane Q. Example"
given_name = "Jane"
family_name = "Example"
birth_date = "1984-06"
summary = "Vendor contact."
tags = ["vendor", "case-1"]
cite = [{ field = "birth_date", source = "s1", credibility = "probable" }]
[[aliases]]
kind = "handle"
platform = "github"
value = "jqexample"
cite = [{ source = "s2", credibility = "confirmed" }]
[[fields]]
key = "email"
label = "work"
value = "jane@example.org"
cite = [{ source = "s1", credibility = "possible", locator = "p.2" }]
[[notes]]
title = "Intake"
body = "Prefers email."
[sources.s1]
kind = "document"
title = "Intake form"
reliability = "B"
[sources.s2]
kind = "url"
title = "Team page"
uri = "https://example.org/about"
retrieved_at = 2026-12-10T15:04:00Z
reliability = "C"
"#;

    const JOHN: &str = r#"
schema = "proxydossier.person/1"
[person]
display_name = "John Roe"
summary = "Colleague."
tags = ["vendor"]
[[relationships]]
type = "colleague"
to = { name = "Jane Q. Example" }
description = "Same team"
"#;

    const HANK: &str = r#"
schema = "proxydossier.person/1"
[person]
display_name = "Hank Hidden"
summary = "Will be hidden."
tags = ["secret-tag"]
cite = [{ field = "summary", source = "sx", credibility = "doubtful" }]
[[notes]]
title = "Private"
body = "Only about Hank."
[[relationships]]
type = "friend"
to = { name = "Jane Q. Example" }
[sources.sx]
kind = "other"
title = "Only Hank's source"
reliability = "E"
"#;

    struct Sender {
        _tmp: tempfile::TempDir,
        dir: PathBuf,
        paths: VaultPaths,
        vault: Vault,
        recovery: RecoveryKey,
        jane: Uuid,
    }

    fn import(v: &Vault, text: &str) -> Uuid {
        let p = v
            .plan_person_import(text, &BuildOptions::default())
            .unwrap();
        let t = ConfirmToken::from_human_confirmation(p.sha256());
        v.apply(p.confirm(t).unwrap()).unwrap().person
    }

    fn sender() -> Sender {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let paths = VaultPaths::in_dir(dir.join("sender"));
        let opts = InitOptions {
            kdf: Some(KdfParams::FLOOR),
            ..InitOptions::new(VaultName::new("Case Files").unwrap())
        };
        let out = Vault::init(paths.clone(), &pw(PASS), opts).unwrap();
        let v = out.vault;
        let jane = import(&v, JANE);
        let _john = import(&v, JOHN);
        let hank = import(&v, HANK);
        let p = v.plan_person_delete(hank).unwrap();
        let t = ConfirmToken::from_human_confirmation(p.sha256());
        v.apply(p.confirm(t).unwrap()).unwrap();

        // things the importer cannot make: a soft-deleted note, an unused source and tag, old
        // times and a high revision counter
        let sql = |q: &str| v.conn.execute_batch(q).unwrap();
        sql(&format!(
            "INSERT INTO notes(uuid, entity_id, title, body_md, deleted_at, created_at, updated_at) \
             SELECT '{}', id, 'Gone', 'deleted note text', 5, 1, 1 FROM entities \
             WHERE display_name = 'Jane Q. Example'",
            Uuid::now_v7().hyphenated()
        ));
        sql(&format!(
            "INSERT INTO sources(uuid, kind, title, reliability, created_at) \
             VALUES ('{}', 'other', 'Unused source', 'F', 1)",
            Uuid::now_v7().hyphenated()
        ));
        sql("INSERT INTO tags(name, created_at) VALUES ('unused-tag', 1)");
        sql("UPDATE entities SET rev = 7, created_at = 1000, updated_at = 2000");
        sql("UPDATE notes SET rev = 4, created_at = 1000, updated_at = 2000");
        Sender {
            _tmp: tmp,
            dir,
            paths,
            vault: v,
            recovery: out.recovery_key.unwrap(),
            jane,
        }
    }

    fn export_file(s: &Sender, name: &str) -> PathBuf {
        let out = s.dir.join("out");
        fs::create_dir_all(&out).unwrap();
        let ex = s.vault.prepare_handoff_export(&out.join(name)).unwrap();
        ex.seal(&pw(TRANSFER)).unwrap().path
    }

    fn receive(s: &Sender, file: &Path, to: &str) -> (VaultPaths, Vault, RecoveryKey) {
        let imp = open_handoff_in(file, &pw(TRANSFER), &s.dir).unwrap();
        let dest = VaultPaths::in_dir(s.dir.join(to));
        let out = imp.commit(dest.clone(), &pw(NEW_PASS), true).unwrap();
        (dest, out.vault, out.recovery_key.unwrap())
    }

    fn texts(conn: &Connection, sql: &str) -> Vec<String> {
        let mut st = conn.prepare(sql).unwrap();
        st.query_map([], |r| r.get::<_, String>(0))
            .unwrap()
            .map(|x| x.unwrap())
            .collect()
    }

    fn n(conn: &Connection, sql: &str) -> i64 {
        conn.query_row(sql, [], |r| r.get(0)).unwrap()
    }

    /// Does any text or blob in any table contain `needle`?
    fn db_contains(conn: &Connection, needle: &str) -> bool {
        let tables = texts(
            conn,
            "SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
        );
        for t in tables {
            let mut st = conn.prepare(&format!("SELECT * FROM \"{t}\"")).unwrap();
            let cols = st.column_count();
            let mut rows = st.query([]).unwrap();
            while let Some(row) = rows.next().unwrap() {
                for i in 0..cols {
                    match row.get_ref(i).unwrap() {
                        rusqlite::types::ValueRef::Text(b) | rusqlite::types::ValueRef::Blob(b)
                            if String::from_utf8_lossy(b).contains(needle) =>
                        {
                            return true;
                        }
                        _ => {}
                    }
                }
            }
        }
        false
    }

    fn files_in(dir: &Path) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }

    // -------------------------------------------------------------------- the clean copy

    #[test]
    fn the_received_vault_has_the_live_data_and_nothing_hidden() {
        let s = sender();
        let file = export_file(&s, "case.pdvault");
        let (_p, v, _rk) = receive(&s, &file, "receiver");
        let c = v.conn();

        assert_eq!(
            texts(c, "SELECT display_name FROM entities ORDER BY id"),
            ["Jane Q. Example", "John Roe"]
        );
        assert_eq!(n(c, "SELECT count(*) FROM person_details"), 2);
        assert_eq!(n(c, "SELECT count(*) FROM aliases"), 1);
        assert_eq!(n(c, "SELECT count(*) FROM custom_fields"), 1);
        // Jane's live note stays; the soft-deleted one and Hank's note are gone
        assert_eq!(texts(c, "SELECT title FROM notes"), ["Intake"]);
        assert!(!db_contains(c, "deleted note text"));
        assert!(!db_contains(c, "Only about Hank"));
        assert!(!db_contains(c, "Hank"));
        // Jane-John stays; Jane-Hank is gone
        assert_eq!(n(c, "SELECT count(*) FROM edges"), 1);
        assert_eq!(
            texts(c, "SELECT edge_type FROM edges"),
            ["colleague"],
            "the relationship to the hidden person is not copied"
        );
        // tags used by copied people stay; unused and hidden-only tags do not
        assert_eq!(
            texts(c, "SELECT name FROM tags ORDER BY name"),
            ["case-1", "vendor"]
        );
        // sources: the two cited by Jane's live facts only
        assert_eq!(
            texts(c, "SELECT title FROM sources ORDER BY title"),
            ["Intake form", "Team page"]
        );
        assert_eq!(n(c, "SELECT count(*) FROM citations"), 3);
        // a source's retrieved_at is user data and is kept
        assert_eq!(
            n(
                c,
                "SELECT retrieved_at FROM sources WHERE title = 'Team page'"
            ),
            n(
                &s.vault.conn,
                "SELECT retrieved_at FROM sources WHERE title = 'Team page'"
            )
        );
        // the person fields and the search index work
        assert_eq!(
            texts(
                c,
                "SELECT birth_date FROM person_details d JOIN entities e ON e.id = d.entity_id \
                      WHERE e.display_name = 'Jane Q. Example'"
            ),
            ["1984-06"]
        );
        assert_eq!(
            n(
                c,
                "SELECT count(*) FROM search_fts WHERE search_fts MATCH '\"jqexample\"'"
            ),
            1
        );
        assert_eq!(
            n(
                c,
                "SELECT count(*) FROM search_trgm WHERE search_trgm MATCH '\"jane@exa\"'"
            ),
            1
        );
        assert!(v.check().unwrap().is_ok());
    }

    #[test]
    fn scoped_fields_are_remapped_and_hidden_person_links_are_omitted() {
        let s = sender();
        s.vault.conn().execute_batch("INSERT INTO field_sections(id, name, created_at) VALUES (100, 'Follow-up', 1);
            INSERT INTO field_defs(key,label,value_type,section_id,scope,scope_tag_id) SELECT 'follow_up','Follow-up','text',100,'tag',id FROM tags WHERE name = 'secret-tag';
            INSERT INTO field_defs(key,label,value_type,section_id) VALUES ('reference','Reference','person',100);
            INSERT INTO custom_fields(entity_id,field_key,value,norm_value,created_at,updated_at) SELECT id,'follow_up','Call','call',1,1 FROM entities WHERE display_name = 'Jane Q. Example';
            INSERT INTO custom_fields(entity_id,field_key,value,norm_value,created_at,updated_at,ref_entity_id) SELECT e.id,'reference',h.display_name,h.uuid,1,1,h.id FROM entities e, entities h WHERE e.display_name = 'Jane Q. Example' AND h.display_name = 'Hank Hidden';").unwrap();
        let out = s.dir.join("out");
        fs::create_dir_all(&out).unwrap();
        let ex = s
            .vault
            .prepare_handoff_export(&out.join("scoped.pdvault"))
            .unwrap();
        assert_eq!(ex.left_out().person_fields, 1);
        assert_eq!(ex.left_out().reset_scopes, 1);
        let conn = open_keyed(&ex.db_tmp, &ex.dek, false).unwrap();
        assert_eq!(
            texts(&conn, "SELECT scope FROM field_defs WHERE key='follow_up'"),
            ["all"]
        );
        assert_eq!(
            n(
                &conn,
                "SELECT section_id FROM field_defs WHERE key='follow_up'"
            ),
            1
        );
        assert_eq!(
            n(
                &conn,
                "SELECT count(*) FROM custom_fields WHERE field_key='reference'"
            ),
            0
        );
        assert!(!db_contains(&conn, "Hank Hidden"));
    }

    #[test]
    fn the_received_vault_has_no_history_and_reset_counters() {
        let s = sender();
        let before = now_ms();
        let file = export_file(&s, "case.pdvault");
        let (_p, v, _rk) = receive(&s, &file, "receiver");
        let c = v.conn();

        assert_eq!(n(c, "SELECT count(*) FROM change_sets"), 1);
        assert_eq!(n(c, "SELECT count(*) FROM change_log"), 0);
        assert_eq!(
            texts(c, "SELECT origin || ':' || action FROM change_sets"),
            ["vault_import:apply"]
        );
        let summary = texts(c, "SELECT summary FROM change_sets").remove(0);
        assert!(
            summary.starts_with("vault hand-off received: 2 people"),
            "{summary}"
        );
        assert!(!summary.contains("Jane"), "counts only");

        assert_eq!(n(c, "SELECT count(*) FROM entities WHERE rev <> 1"), 0);
        assert_eq!(n(c, "SELECT count(*) FROM notes WHERE rev <> 1"), 0);
        // every time is the one export moment, after the test began and before the import ended
        for t in [
            "entities",
            "aliases",
            "custom_fields",
            "notes",
            "edges",
            "sources",
            "tags",
            "citations",
        ] {
            let distinct = n(c, &format!("SELECT count(DISTINCT created_at) FROM {t}"));
            assert_eq!(distinct, 1, "{t} created_at");
            assert!(
                n(c, &format!("SELECT min(created_at) FROM {t}")) >= before,
                "{t}"
            );
        }
        assert_eq!(
            n(
                c,
                "SELECT count(*) FROM entities WHERE updated_at <> created_at"
            ),
            0
        );
        assert_eq!(
            n(
                c,
                "SELECT count(*) FROM custom_fields WHERE updated_at <> created_at"
            ),
            0
        );
        assert_eq!(
            n(
                c,
                "SELECT count(*) FROM entities WHERE deleted_at IS NOT NULL"
            ),
            0
        );
        // the first change set time is the import, not the export
        assert!(
            n(c, "SELECT confirmed_at FROM change_sets")
                >= n(c, "SELECT min(created_at) FROM entities")
        );
    }

    #[test]
    fn ids_are_dense_and_uuids_are_kept() {
        let s = sender();
        let file = export_file(&s, "case.pdvault");
        let (_p, v, _rk) = receive(&s, &file, "receiver");
        let c = v.conn();
        for t in [
            "entities",
            "aliases",
            "custom_fields",
            "notes",
            "edges",
            "sources",
            "tags",
            "citations",
        ] {
            assert_eq!(
                n(c, &format!("SELECT max(id) - count(*) FROM {t}")),
                0,
                "{t} ids are 1..n"
            );
            assert_eq!(n(c, &format!("SELECT min(id) FROM {t}")), 1, "{t}");
        }
        // the sender hid a person with id 3, so John (sender id 2) and Jane (1) keep their order
        assert_eq!(
            texts(c, "SELECT uuid FROM entities ORDER BY id")[0],
            s.jane.hyphenated().to_string()
        );
        for t in ["entities", "notes", "edges", "sources"] {
            let mut theirs = texts(c, &format!("SELECT uuid FROM {t}"));
            let mut ours = texts(
                &s.vault.conn,
                &format!(
                    "SELECT uuid FROM {t} WHERE {}",
                    match t {
                        "entities" => "deleted_at IS NULL",
                        "notes" =>
                            "deleted_at IS NULL AND entity_id IN (SELECT id FROM entities WHERE deleted_at IS NULL)",
                        "edges" =>
                            "from_entity_id IN (SELECT id FROM entities WHERE deleted_at IS NULL) \
                                    AND to_entity_id IN (SELECT id FROM entities WHERE deleted_at IS NULL)",
                        _ =>
                            "id IN (SELECT source_id FROM citations WHERE entity_id IN (SELECT id FROM entities WHERE deleted_at IS NULL) \
                              OR alias_id IS NOT NULL OR custom_field_id IS NOT NULL)",
                    }
                ),
            );
            theirs.sort();
            ours.sort();
            assert_eq!(theirs, ours, "{t} uuids");
        }
    }

    #[test]
    fn the_sender_vault_id_is_nowhere_and_the_new_vault_has_its_own() {
        let s = sender();
        let sender_uuid = s.vault.uuid().hyphenated().to_string();
        let file = export_file(&s, "case.pdvault");

        // the file never names the sender in the clear
        let bytes = fs::read(&file).unwrap();
        assert!(
            !bytes
                .windows(sender_uuid.len())
                .any(|w| w == sender_uuid.as_bytes())
        );
        assert!(!bytes.windows(8).any(|w| w == b"SQLite f"));
        assert!(!bytes.windows(4).any(|w| w == b"Jane"));
        assert!(!bytes.windows(10).any(|w| w == b"Case Files"));

        // and the database inside never holds it either
        let imp = open_handoff_in(&file, &pw(TRANSFER), &s.dir).unwrap();
        {
            let c = open_keyed(&imp.db_tmp, &imp.dek, false).unwrap();
            assert!(!db_contains(&c, &sender_uuid));
            assert!(!db_contains(&c, &sender_uuid.replace('-', "")));
        }
        let dest = VaultPaths::in_dir(s.dir.join("receiver"));
        let out = imp.commit(dest.clone(), &pw(NEW_PASS), true).unwrap();
        let v = out.vault;
        assert_ne!(v.uuid(), s.vault.uuid());
        assert!(!db_contains(v.conn(), &sender_uuid));
        let kf = fs::read(dest.keyfile()).unwrap();
        assert!(!kf.windows(16).any(|w| w == s.vault.uuid().as_bytes()));
        // a second import of the same file is a different vault again
        let (_p2, v2, _) = receive(&s, &file, "receiver2");
        assert_ne!(v2.uuid(), v.uuid());
        assert_eq!(v.info().unwrap().name, "Case Files");
    }

    #[test]
    fn the_sender_vault_is_not_changed_by_an_export() {
        let s = sender();
        let before = fs::read(s.paths.keyfile()).unwrap();
        let counts = (
            n(&s.vault.conn, "SELECT count(*) FROM entities"),
            n(&s.vault.conn, "SELECT count(*) FROM change_sets"),
            n(&s.vault.conn, "SELECT count(*) FROM notes"),
        );
        let _file = export_file(&s, "case.pdvault");
        assert_eq!(fs::read(s.paths.keyfile()).unwrap(), before);
        assert_eq!(
            counts,
            (
                n(&s.vault.conn, "SELECT count(*) FROM entities"),
                n(&s.vault.conn, "SELECT count(*) FROM change_sets"),
                n(&s.vault.conn, "SELECT count(*) FROM notes"),
            )
        );
        assert!(s.vault.check().unwrap().is_ok());
        // the open vault still works as a vault: nothing is left attached or in memory tables
        assert_eq!(
            n(
                &s.vault.conn,
                "SELECT count(*) FROM pragma_database_list WHERE name = 'exp'"
            ),
            0
        );
        for t in TEMP_TABLES {
            assert_eq!(
                n(
                    &s.vault.conn,
                    &format!("SELECT count(*) FROM temp.sqlite_schema WHERE name = '{t}'")
                ),
                0,
                "{t}"
            );
        }
        // a second export from the same open vault works
        let _again = export_file(&s, "again.pdvault");
    }

    #[test]
    fn the_counts_say_what_is_in_and_what_is_left_out() {
        let s = sender();
        let out = s.dir.join("out");
        fs::create_dir_all(&out).unwrap();
        let ex = s
            .vault
            .prepare_handoff_export(&out.join("c.pdvault"))
            .unwrap();
        let sm = ex.summary();
        assert_eq!(sm.vault_name, "Case Files");
        assert_eq!((sm.people, sm.other_entities), (2, 0));
        assert_eq!(
            (
                sm.aliases,
                sm.fields,
                sm.notes,
                sm.relationships,
                sm.sources,
                sm.citations,
                sm.tags
            ),
            (1, 1, 1, 1, 2, 3, 2)
        );
        assert_eq!(
            ex.left_out(),
            &HandoffLeftOut {
                hidden_entities: 1,
                deleted_notes: 1,
                ..HandoffLeftOut::default()
            }
        );
    }

    #[test]
    fn encrypted_selection_omits_other_entities_relationships_and_vault_name() {
        let s = sender();
        let out = s.dir.join("selection-out");
        fs::create_dir(&out).unwrap();
        let path = out.join("selection.pdvault");
        let export = s
            .vault
            .prepare_handoff_selection(&path, &HandoffSelection::Entities(vec![s.jane]))
            .unwrap();
        assert_eq!(export.summary().people, 1);
        assert_eq!(export.summary().relationships, 0);
        assert_eq!(export.summary().vault_name, "Shared selection");
        assert_eq!(export.left_out().unselected_entities, 1);
        export.seal(&pw(TRANSFER)).unwrap();
        let received = open_handoff_in(&path, &pw(TRANSFER), &s.dir).unwrap();
        let conn = received.open_received().unwrap();
        let names: Vec<String> = {
            let mut st = conn.prepare("SELECT uuid FROM entities").unwrap();
            st.query_map([], |r| r.get(0))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap()
        };
        assert_eq!(names, vec![s.jane.to_string()]);
        assert!(
            s.vault
                .prepare_handoff_selection(
                    &out.join("missing.pdvault"),
                    &HandoffSelection::Entities(vec![Uuid::now_v7()])
                )
                .is_err()
        );
        assert!(
            s.vault
                .prepare_handoff_selection(
                    &out.join("tag.pdvault"),
                    &HandoffSelection::Tag("not-a-real-tag".into())
                )
                .is_err()
        );
    }

    // -------------------------------------------------------------------- passphrases

    #[test]
    fn the_received_vault_opens_only_with_its_own_secrets() {
        let s = sender();
        let file = export_file(&s, "case.pdvault");
        let (dest, v, new_rk) = receive(&s, &file, "receiver");
        drop(v);
        let open = |secret: UnlockSecret<'_>| Vault::unlock(dest.clone(), secret);
        assert!(open(UnlockSecret::Passphrase(&pw(NEW_PASS))).is_ok());
        assert!(open(UnlockSecret::Recovery(&new_rk)).is_ok());
        // nothing from the sender, and not the transfer passphrase
        assert!(matches!(
            open(UnlockSecret::Passphrase(&pw(PASS))),
            Err(CoreError::Unlock)
        ));
        assert!(matches!(
            open(UnlockSecret::Passphrase(&pw(TRANSFER))),
            Err(CoreError::Unlock)
        ));
        assert!(matches!(
            open(UnlockSecret::Recovery(&s.recovery)),
            Err(CoreError::Unlock)
        ));
        // and the sender's vault does not open with the transfer or the new passphrase
        for p in [TRANSFER, NEW_PASS] {
            assert!(matches!(
                Vault::unlock(s.paths.clone(), UnlockSecret::Passphrase(&pw(p))),
                Err(CoreError::Unlock)
            ));
        }
        assert!(Vault::unlock(s.paths.clone(), UnlockSecret::Passphrase(&pw(PASS))).is_ok());
    }

    #[test]
    fn a_vault_without_a_recovery_slot_can_be_made() {
        let s = sender();
        let file = export_file(&s, "case.pdvault");
        let imp = open_handoff_in(&file, &pw(TRANSFER), &s.dir).unwrap();
        let dest = VaultPaths::in_dir(s.dir.join("plain"));
        let out = imp.commit(dest.clone(), &pw(NEW_PASS), false).unwrap();
        assert!(out.recovery_key.is_none());
        let kf = Keyfile::from_bytes(&fs::read(dest.keyfile()).unwrap()).unwrap();
        assert!(!kf.has_recovery_slot());
    }

    #[test]
    fn transfer_passphrase_rules() {
        let s = sender();
        let out = s.dir.join("out");
        fs::create_dir_all(&out).unwrap();
        let dest = out.join("c.pdvault");
        // too weak
        let ex = s.vault.prepare_handoff_export(&dest).unwrap();
        assert!(matches!(
            ex.seal(&pw("password1")),
            Err(CoreError::WeakPassphrase { .. })
        ));
        assert!(files_in(&out).is_empty(), "{:?}", files_in(&out));
        // the vault's own passphrase is strong enough but refused
        let ex = s.vault.prepare_handoff_export(&dest).unwrap();
        assert!(matches!(
            ex.seal(&pw(PASS)),
            Err(CoreError::HandoffPassphrase(_))
        ));
        assert!(files_in(&out).is_empty(), "{:?}", files_in(&out));
        // a generated phrase is accepted
        let ex = s.vault.prepare_handoff_export(&dest).unwrap();
        let phrase = passphrase::generate_transfer_phrase().unwrap();
        let written = ex.seal(&phrase).unwrap();
        assert!(open_handoff_in(&written.path, &phrase, &s.dir).is_ok());
    }

    #[test]
    fn new_owner_passphrase_rules() {
        let s = sender();
        let file = export_file(&s, "case.pdvault");
        let imp = open_handoff_in(&file, &pw(TRANSFER), &s.dir).unwrap();
        assert!(matches!(
            imp.check_new_passphrase(&pw(TRANSFER)),
            Err(CoreError::HandoffPassphrase(_))
        ));
        assert!(matches!(
            imp.check_new_passphrase(&pw("abc")),
            Err(CoreError::PassphraseTooShort { .. })
        ));
        assert!(
            imp.check_new_passphrase(&pw("abcd")).is_ok(),
            "4 characters is enough"
        );
        // commit enforces both too, and leaves nothing behind
        let dest = VaultPaths::in_dir(s.dir.join("r"));
        assert!(matches!(
            imp.commit(dest.clone(), &pw(TRANSFER), true),
            Err(CoreError::HandoffPassphrase(_))
        ));
        assert!(!dest.dir().exists());
    }

    // -------------------------------------------------------------------- hostile or damaged files

    #[test]
    fn a_wrong_transfer_passphrase_is_the_generic_error() {
        let s = sender();
        let file = export_file(&s, "case.pdvault");
        for wrong in [PASS, "totally-different-passphrase-9", ""] {
            assert!(
                matches!(
                    open_handoff_in(&file, &pw(wrong), &s.dir),
                    Err(CoreError::HandoffOpen)
                ),
                "{wrong:?}"
            );
        }
        assert!(
            files_in(&s.dir)
                .iter()
                .all(|f| !f.starts_with("pdvault-import-"))
        );
    }

    #[test]
    fn one_changed_byte_anywhere_is_refused_and_leaves_nothing() {
        let s = sender();
        let file = export_file(&s, "case.pdvault");
        let good = fs::read(&file).unwrap();
        let db_len = good.len() - HEADER_LEN;
        // one byte in each header field, and three in the database part
        let at = [
            0, // magic
            OFF_VERSION,
            OFF_FLAGS,
            OFF_KDF,     // m_kib
            OFF_KDF + 4, // t
            OFF_KDF + 8, // p
            OFF_SALT,
            OFF_NONCE,
            OFF_SEALED,
            OFF_DB_LEN,
            OFF_DB_SHA,
            HEADER_LEN,              // first database byte
            HEADER_LEN + db_len / 2, // middle
            good.len() - 1,          // last
        ];
        for pos in at {
            let mut bad = good.clone();
            bad[pos] ^= 0x01;
            let f = s.dir.join(format!("flip-{pos}.pdvault"));
            fs::write(&f, &bad).unwrap();
            assert!(
                matches!(
                    open_handoff_in(&f, &pw(TRANSFER), &s.dir),
                    Err(CoreError::HandoffOpen)
                ),
                "byte {pos}"
            );
            fs::remove_file(&f).unwrap();
        }
        assert!(
            files_in(&s.dir)
                .iter()
                .all(|f| !f.starts_with("pdvault-import-")),
            "{:?}",
            files_in(&s.dir)
        );
    }

    #[test]
    fn a_short_or_long_file_is_refused() {
        let s = sender();
        let file = export_file(&s, "case.pdvault");
        let good = fs::read(&file).unwrap();
        let mut cases: Vec<Vec<u8>> = vec![
            vec![],
            good[..10].to_vec(),
            good[..HEADER_LEN - 1].to_vec(),
            good[..HEADER_LEN].to_vec(),
            good[..good.len() - 1].to_vec(),
        ];
        let mut longer = good.clone();
        longer.push(0);
        cases.push(longer);
        for (i, bytes) in cases.iter().enumerate() {
            let f = s.dir.join(format!("short-{i}.pdvault"));
            fs::write(&f, bytes).unwrap();
            assert!(
                matches!(
                    open_handoff_in(&f, &pw(TRANSFER), &s.dir),
                    Err(CoreError::HandoffOpen)
                ),
                "case {i}"
            );
        }
        assert!(
            files_in(&s.dir)
                .iter()
                .all(|f| !f.starts_with("pdvault-import-"))
        );
    }

    #[test]
    fn insane_key_derivation_cost_is_refused_before_any_heavy_work() {
        let s = sender();
        let file = export_file(&s, "case.pdvault");
        let good = fs::read(&file).unwrap();
        let cost = |m: u32, t: u32, p: u32| {
            let mut b = good.clone();
            b[OFF_KDF..OFF_KDF + 4].copy_from_slice(&m.to_le_bytes());
            b[OFF_KDF + 4..OFF_KDF + 8].copy_from_slice(&t.to_le_bytes());
            b[OFF_KDF + 8..OFF_KDF + 12].copy_from_slice(&p.to_le_bytes());
            b
        };
        for (i, bytes) in [
            cost(u32::MAX, 3, 1),
            cost(4 * 1024 * 1024, 3, 1),
            cost(65_536, 1000, 1),
            cost(65_536, 3, 0),
            cost(65_536, 3, 10_000),
            cost(65_536, 0, 1),
            cost(8, 3, 4), // memory below 8 KiB per lane
        ]
        .iter()
        .enumerate()
        {
            let f = s.dir.join(format!("cost-{i}.pdvault"));
            fs::write(&f, bytes).unwrap();
            let started = std::time::Instant::now();
            assert!(
                matches!(
                    open_handoff_in(&f, &pw(TRANSFER), &s.dir),
                    Err(CoreError::HandoffOpen)
                ),
                "case {i}"
            );
            assert!(
                started.elapsed() < std::time::Duration::from_millis(150),
                "case {i} took {:?}: the key derivation must not have run",
                started.elapsed()
            );
        }
    }

    #[test]
    fn a_file_that_is_not_a_handoff_is_refused() {
        let s = sender();
        for (i, bytes) in [
            vec![0u8; 4096],
            fs::read(s.paths.keyfile()).unwrap(),
            fs::read(s.paths.db()).unwrap(),
        ]
        .iter()
        .enumerate()
        {
            let f = s.dir.join(format!("other-{i}.pdvault"));
            fs::write(&f, bytes).unwrap();
            assert!(matches!(
                open_handoff_in(&f, &pw(TRANSFER), &s.dir),
                Err(CoreError::HandoffOpen)
            ));
        }
        // a missing file is an ordinary i/o error, not the generic one
        assert!(matches!(
            open_handoff_in(&s.dir.join("nope.pdvault"), &pw(TRANSFER), &s.dir),
            Err(CoreError::Io(std::io::ErrorKind::NotFound))
        ));
    }

    /// Seal a database of our own making, as a hostile sender could, and try to receive it.
    fn forged(s: &Sender, name: &str, tamper: impl FnOnce(&Connection)) -> PathBuf {
        let tmp_db = s.dir.join(format!("{name}.forge"));
        create_private(&tmp_db).unwrap();
        let mut dek = Zeroizing::new([0u8; DEK_LEN]);
        getrandom::fill(&mut dek[..]).unwrap();
        {
            let mut c = open_keyed(&tmp_db, &dek, false).unwrap();
            pragmas::apply_init(&c).unwrap();
            migrate::migrate(&mut c).unwrap();
            for (k, v) in [
                ("vault_uuid", Uuid::now_v7().to_string()),
                ("vault_name", "Forged".to_string()),
                ("created_at", "1".to_string()),
                ("pd_version", "0".to_string()),
            ] {
                c.execute(
                    "INSERT INTO vault_meta(key, value) VALUES (?1, ?2)",
                    [k, &v],
                )
                .unwrap();
            }
            tamper(&c);
            c.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
                .unwrap();
        }
        remove_db_files_but(&tmp_db);
        let kdf = KdfParams::FLOOR;
        let mut salt = [0u8; SALT_LEN];
        getrandom::fill(&mut salt).unwrap();
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce).unwrap();
        let kek = kdf::derive_kek(&pw(TRANSFER), &salt, kdf).unwrap();
        let len = fs::metadata(&tmp_db).unwrap().len();
        let sha = sha256_of(&mut File::open(&tmp_db).unwrap(), len).unwrap();
        let mut h = Header::new(kdf, &salt, &nonce, len, &sha);
        let sealed = seal_key(&kek, &nonce, &h.aad(), &dek).unwrap();
        h.set_sealed(&sealed);
        let out = s.dir.join(format!("{name}.pdvault"));
        let mut f = File::create(&out).unwrap();
        f.write_all(&h.raw).unwrap();
        f.write_all(&fs::read(&tmp_db).unwrap()).unwrap();
        fs::remove_file(&tmp_db).unwrap();
        out
    }

    fn remove_db_files_but(db: &Path) {
        for sc in ["-wal", "-shm"] {
            let _ = fs::remove_file(with_suffix(db, sc));
        }
    }

    type Tamper = Box<dyn FnOnce(&Connection)>;

    #[test]
    fn a_correctly_sealed_file_that_is_not_a_clean_copy_is_refused() {
        let s = sender();
        // control: a forged file with nothing wrong opens, so the cases below fail for their reason
        let ok = forged(&s, "ok", |_| {});
        assert!(open_handoff_in(&ok, &pw(TRANSFER), &s.dir).is_ok());

        let cases: Vec<(&str, Tamper)> = vec![
            (
                "history",
                Box::new(|c| {
                    c.execute(
                    "INSERT INTO change_sets(uuid, origin, action, plan_sha256, summary, confirmed_at) \
                     VALUES (?1, 'cli', 'apply', ?2, 'x', 1)",
                    params![Uuid::now_v7().to_string(), "0".repeat(64)],
                )
                .unwrap();
                }),
            ),
            (
                "hidden",
                Box::new(|c| {
                    c.execute(
                    "INSERT INTO entities(uuid, kind, display_name, sort_key, created_at, updated_at, deleted_at) \
                     VALUES (?1, 'person', 'H', 'h', 1, 1, 5)",
                    [Uuid::now_v7().to_string()],
                )
                .unwrap();
                }),
            ),
            (
                "extra table",
                Box::new(|c| {
                    c.execute_batch("CREATE TABLE smuggled(x TEXT)").unwrap();
                }),
            ),
            (
                "extra trigger",
                Box::new(|c| {
                    c.execute_batch(
                        "CREATE TRIGGER sneaky AFTER INSERT ON tags BEGIN SELECT 1; END;",
                    )
                    .unwrap();
                }),
            ),
            (
                "extra view",
                Box::new(|c| {
                    c.execute_batch("CREATE VIEW v AS SELECT 1 AS one").unwrap();
                }),
            ),
            (
                "extra meta key",
                Box::new(|c| {
                    c.execute(
                        "INSERT INTO vault_meta(key, value) VALUES ('more', 'x')",
                        [],
                    )
                    .unwrap();
                }),
            ),
            (
                "bad name",
                Box::new(|c| {
                    c.execute(
                        "UPDATE vault_meta SET value = '../evil' WHERE key = 'vault_name'",
                        [],
                    )
                    .unwrap();
                }),
            ),
            (
                "wrong application id",
                Box::new(|c| {
                    c.pragma_update(None, "application_id", 1).unwrap();
                }),
            ),
        ];
        for (name, tamper) in cases {
            let f = forged(&s, &name.replace(' ', "-"), tamper);
            assert!(
                matches!(
                    open_handoff_in(&f, &pw(TRANSFER), &s.dir),
                    Err(CoreError::HandoffOpen)
                ),
                "{name}"
            );
        }
        assert!(
            files_in(&s.dir)
                .iter()
                .all(|f| !f.starts_with("pdvault-import-"))
        );
    }

    #[test]
    fn a_newer_schema_says_so() {
        let s = sender();
        let f = forged(&s, "future", |c| {
            c.pragma_update(None, "user_version", migrate::SCHEMA_VERSION + 1)
                .unwrap();
        });
        assert!(matches!(
            open_handoff_in(&f, &pw(TRANSFER), &s.dir),
            Err(CoreError::SchemaTooNew { .. })
        ));
        assert!(
            files_in(&s.dir)
                .iter()
                .all(|f| !f.starts_with("pdvault-import-"))
        );
    }

    // -------------------------------------------------------------------- the files and places

    #[test]
    fn the_file_is_encrypted_and_has_the_documented_layout() {
        let s = sender();
        let file = export_file(&s, "case.pdvault");
        let bytes = fs::read(&file).unwrap();
        assert_eq!(&bytes[..8], b"PDVAULT1");
        assert_eq!(bytes[OFF_VERSION], 1);
        assert_eq!(bytes[OFF_FLAGS], 0);
        let db_len = u64::from_le_bytes(bytes[OFF_DB_LEN..OFF_DB_LEN + 8].try_into().unwrap());
        assert_eq!(bytes.len() as u64, HEADER_LEN as u64 + db_len);
        assert_eq!(
            &bytes[OFF_DB_SHA..OFF_DB_SHA + 32],
            &Sha256::digest(&bytes[HEADER_LEN..])[..]
        );
        // the sender's tuned cost is in the header
        let m = u32::from_le_bytes(bytes[OFF_KDF..OFF_KDF + 4].try_into().unwrap());
        assert_eq!(m, KdfParams::FLOOR.m_kib);
        // a different export of the same vault differs everywhere that matters
        let other = export_file(&s, "case2.pdvault");
        let b2 = fs::read(&other).unwrap();
        assert_ne!(bytes[OFF_SALT..OFF_SEALED], b2[OFF_SALT..OFF_SEALED]);
        assert_ne!(bytes[HEADER_LEN..], b2[HEADER_LEN..]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&file).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn export_destination_rules() {
        let s = sender();
        let ok = s.dir.join("fine");
        fs::create_dir_all(&ok).unwrap();
        let try_dest = |p: &Path| s.vault.prepare_handoff_export(p).map(|_| ());

        // wrong or missing suffix
        for name in ["a.txt", "a.pdv", "a", ".pdvault", "a.pdvault.zip"] {
            assert!(
                matches!(try_dest(&ok.join(name)), Err(CoreError::HandoffRefused(_))),
                "{name}"
            );
        }
        // the suffix is not case sensitive
        assert!(try_dest(&ok.join("A.PDVAULT")).is_ok());
        // missing folder
        assert!(matches!(
            try_dest(&s.dir.join("nope").join("a.pdvault")),
            Err(CoreError::HandoffRefused(_))
        ));
        // the vault's own folder
        assert!(matches!(
            try_dest(&s.paths.dir().join("a.pdvault")),
            Err(CoreError::HandoffRefused(_))
        ));
        // a git repository
        let repo = s.dir.join("repo");
        fs::create_dir_all(repo.join(".git")).unwrap();
        assert!(matches!(
            try_dest(&repo.join("a.pdvault")),
            Err(CoreError::HandoffRefused(_))
        ));
        // an existing file is never replaced
        let taken = ok.join("taken.pdvault");
        fs::write(&taken, b"keep me").unwrap();
        assert!(matches!(
            try_dest(&taken),
            Err(CoreError::HandoffRefused(_))
        ));
        assert_eq!(fs::read(&taken).unwrap(), b"keep me");
        // a leftover temporary file is not deleted either
        let leftover = ok.join("b.pdvault.db.part");
        fs::write(&leftover, b"keep me too").unwrap();
        assert!(matches!(
            try_dest(&ok.join("b.pdvault")),
            Err(CoreError::HandoffRefused(_))
        ));
        assert_eq!(fs::read(&leftover).unwrap(), b"keep me too");
    }

    #[test]
    fn a_cloud_synced_folder_is_allowed_with_a_warning() {
        let s = sender();
        let synced = s.dir.join("OneDrive").join("Docs");
        fs::create_dir_all(&synced).unwrap();
        let ex = s
            .vault
            .prepare_handoff_export(&synced.join("a.pdvault"))
            .unwrap();
        assert!(ex.synced_folder_warning());
        let w = ex.seal(&pw(TRANSFER)).unwrap();
        assert!(w.synced_folder_warning && w.path.exists());
        let plain = s.dir.join("plain");
        fs::create_dir_all(&plain).unwrap();
        let ex = s
            .vault
            .prepare_handoff_export(&plain.join("a.pdvault"))
            .unwrap();
        assert!(!ex.synced_folder_warning());
    }

    #[test]
    fn giving_up_before_sealing_leaves_nothing_behind() {
        let s = sender();
        let out = s.dir.join("out");
        fs::create_dir_all(&out).unwrap();
        let ex = s
            .vault
            .prepare_handoff_export(&out.join("a.pdvault"))
            .unwrap();
        assert!(
            !files_in(&out).is_empty(),
            "the clean copy exists while prepared"
        );
        drop(ex);
        assert!(files_in(&out).is_empty(), "{:?}", files_in(&out));
        // and the same after a sealed export: only the one file
        let ex = s
            .vault
            .prepare_handoff_export(&out.join("a.pdvault"))
            .unwrap();
        ex.seal(&pw(TRANSFER)).unwrap();
        assert_eq!(files_in(&out), ["a.pdvault"]);
    }

    #[test]
    fn import_destination_rules() {
        let s = sender();
        let file = export_file(&s, "case.pdvault");
        let imp = open_handoff_in(&file, &pw(TRANSFER), &s.dir).unwrap();
        // the sender's own vault is in the way
        assert!(matches!(
            imp.check_destination(&s.paths),
            Err(CoreError::VaultExists)
        ));
        // a lone key file is in the way too
        let other = VaultPaths::in_dir(s.dir.join("lonely"));
        fs::create_dir_all(other.dir()).unwrap();
        fs::write(other.keyfile(), b"x").unwrap();
        assert!(matches!(
            imp.check_destination(&other),
            Err(CoreError::VaultExists)
        ));
        // a cloud-synced folder is refused for a live vault
        let synced = VaultPaths::in_dir(s.dir.join("OneDrive").join("v"));
        assert!(matches!(
            imp.check_destination(&synced),
            Err(CoreError::PathRefused(_))
        ));
        // commit refuses without touching what is there
        let before = fs::read(s.paths.keyfile()).unwrap();
        assert!(matches!(
            imp.commit(s.paths.clone(), &pw(NEW_PASS), true),
            Err(CoreError::VaultExists)
        ));
        assert_eq!(fs::read(s.paths.keyfile()).unwrap(), before);
        assert!(Vault::unlock(s.paths.clone(), UnlockSecret::Passphrase(&pw(PASS))).is_ok());
    }

    #[test]
    fn the_default_place_is_named_after_the_vault() {
        let s = sender();
        let file = export_file(&s, "case.pdvault");
        let imp = open_handoff_in(&file, &pw(TRANSFER), &s.dir).unwrap();
        if let Some(p) = imp.default_paths() {
            assert!(p.dir().ends_with("Case-Files"), "{:?}", p.dir());
            assert!(p.db().ends_with("main.pdv"));
        }
    }

    #[test]
    fn the_import_temporary_file_is_private_and_removed() {
        let s = sender();
        let file = export_file(&s, "case.pdvault");
        let tmp = s.dir.join("scratch");
        fs::create_dir_all(&tmp).unwrap();
        let imp = open_handoff_in(&file, &pw(TRANSFER), &tmp).unwrap();
        assert_eq!(files_in(&tmp).len(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&imp.db_tmp).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        // the temporary file is a SQLCipher file, not plaintext
        assert!(
            !fs::read(&imp.db_tmp)
                .unwrap()
                .starts_with(b"SQLite format 3")
        );
        drop(imp);
        assert!(files_in(&tmp).is_empty(), "{:?}", files_in(&tmp));
        // committing removes it too
        let imp = open_handoff_in(&file, &pw(TRANSFER), &tmp).unwrap();
        imp.commit(VaultPaths::in_dir(s.dir.join("r")), &pw(NEW_PASS), false)
            .unwrap();
        assert!(files_in(&tmp).is_empty(), "{:?}", files_in(&tmp));
        // and the destination holds only the vault and its key file
        assert_eq!(files_in(&s.dir.join("r")), ["main.pdk", "main.pdv"]);
    }

    // -------------------------------------------------------------------- the table guard

    /// A new migration that adds a table must be listed in `COPIED_TABLES` (with a copy
    /// statement), `REBUILT_TABLES`, `FRESH_TABLES` or `LEFT_OUT_TABLES` before hand-off works.
    #[test]
    fn every_table_in_the_schema_is_known_to_the_copier() {
        let s = sender();
        let found = schema_tables(&s.vault.conn).unwrap();
        let known: BTreeSet<String> = known_tables().into_iter().map(str::to_string).collect();
        assert_eq!(found, known);
        assert!(ensure_known_tables(&s.vault.conn).is_ok());
        // every copied table is actually written by the copy statements
        let sql = copy_statements(1, true).join("\n");
        for t in COPIED_TABLES {
            assert!(
                sql.contains(&format!("INSERT INTO exp.{t}(")),
                "{t} is never copied"
            );
        }
        // File payloads must be individually authenticated and resealed. The lifecycle test
        // exercises this reader/copy/import path with a real throwaway attachment.
        for t in RESEALED_TABLES {
            assert!(
                super::super::attachments::COPY_ATTACHMENT_SQL
                    .contains(&format!("INSERT INTO exp.{t}("))
            );
        }
        // and left-out tables are never read
        for t in LEFT_OUT_TABLES {
            assert!(!sql.contains(&format!("main.{t}")), "{t} must not be read");
        }
        // an unknown table stops an export before anything is written
        s.vault
            .conn
            .execute_batch("CREATE TABLE future_table(x TEXT)")
            .unwrap();
        assert!(ensure_known_tables(&s.vault.conn).is_err());
        let out = s.dir.join("out");
        fs::create_dir_all(&out).unwrap();
        assert!(matches!(
            s.vault.prepare_handoff_export(&out.join("a.pdvault")),
            Err(CoreError::HandoffRefused(_))
        ));
        assert!(files_in(&out).is_empty());
    }

    #[test]
    fn clipboard_code_is_not_in_core() {
        let manifest = include_str!("../../Cargo.toml");
        assert!(
            !manifest.contains("arboard"),
            "clipboard code lives in the CLI only"
        );
    }
}

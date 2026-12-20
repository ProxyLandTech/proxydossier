//! Per-connection PRAGMAs. Every one of these runs AFTER `Connection::key()`.
//! Order matters: cipher settings → key check → everything else.

use rusqlite::Connection;

use crate::error::{CoreError, Result};

/// `application_id` written at init: ASCII "PDOS".
pub const APPLICATION_ID: i64 = 0x5044_4F53;

/// Run BEFORE `key()`: silence SQLCipher's own stderr logging (it reports page numbers on a
/// failed key check; pd reports a generic error instead and never prints internals).
pub fn apply_pre_key(conn: &Connection) -> Result<()> {
    conn.execute_batch("PRAGMA cipher_log_level = NONE;")?;
    Ok(())
}

/// Apply SQLCipher settings and verify the key. Call immediately after `key()`.
pub fn apply_cipher(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "PRAGMA cipher_compatibility   = 4;
         PRAGMA cipher_memory_security = ON;",
    )?;
    // Key check: on a wrong key / non-vault file SQLCipher reports SQLITE_NOTADB here.
    conn.query_row("SELECT count(*) FROM sqlite_schema", [], |r| {
        r.get::<_, i64>(0)
    })
    .map_err(|e| match e.sqlite_error_code() {
        Some(rusqlite::ErrorCode::NotADatabase) => CoreError::NotAVault,
        _ => CoreError::Db(e),
    })?;
    Ok(())
}

/// Runtime PRAGMAs for every connection (after `apply_cipher`).
pub fn apply_runtime(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "PRAGMA foreign_keys   = ON;
         PRAGMA busy_timeout   = 5000;
         PRAGMA temp_store     = MEMORY;
         PRAGMA synchronous    = FULL;
         PRAGMA trusted_schema = OFF;
         PRAGMA secure_delete  = ON;",
    )?;
    Ok(())
}

/// Init-only PRAGMAs, persistent in the file. Must run before the first CREATE TABLE.
pub fn apply_init(conn: &Connection) -> Result<()> {
    conn.execute_batch("PRAGMA auto_vacuum = INCREMENTAL;")?;
    let mode: String = conn.query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))?;
    if !mode.eq_ignore_ascii_case("wal") {
        tracing::warn!(journal_mode = %mode, "WAL not enabled");
    }
    conn.pragma_update(None, "application_id", APPLICATION_ID)?;
    Ok(())
}

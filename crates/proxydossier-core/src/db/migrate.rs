//! Hand-rolled migrations: `include_str!` SQL + `PRAGMA user_version`.
//!
//! A vault created by a newer pd is refused (never downgraded); an older vault is migrated
//! forward, each step in its own transaction.

use rusqlite::Connection;

use crate::error::{CoreError, Result};

/// Minimum SQLite version (concat_ws in the FTS triggers).
pub const MIN_SQLITE: (u32, u32) = (3, 44);

const MIGRATIONS: &[(u32, &str)] = &[
    (1, include_str!("../../migrations/0001_init.sql")),
    (2, include_str!("../../migrations/0002_search.sql")),
    (3, include_str!("../../migrations/0003_custom_fields.sql")),
    (4, include_str!("../../migrations/0004_attachments.sql")),
];

/// Schema version this build of pd writes and understands.
pub const SCHEMA_VERSION: u32 = 4;

pub fn user_version(conn: &Connection) -> Result<u32> {
    Ok(conn.query_row("PRAGMA user_version", [], |r| r.get(0))?)
}

/// Bring the schema to `SCHEMA_VERSION`. Returns the version found before migrating.
pub fn migrate(conn: &mut Connection) -> Result<u32> {
    check_sqlite_version(conn)?;
    let found = user_version(conn)?;
    if found > SCHEMA_VERSION {
        return Err(CoreError::SchemaTooNew {
            found,
            supported: SCHEMA_VERSION,
        });
    }
    for (version, sql) in MIGRATIONS.iter().filter(|(v, _)| *v > found) {
        if *version == 3 {
            // Rebuilding a referenced table requires disabling FK actions outside the
            // transaction. Restore both connection settings even when migration fails.
            conn.execute_batch("PRAGMA foreign_keys = OFF; PRAGMA legacy_alter_table = ON;")?;
            let result = (|| -> Result<()> {
                let tx = conn.transaction()?;
                tx.execute_batch(sql)?;
                if tx
                    .prepare("PRAGMA foreign_key_check")?
                    .query([])?
                    .next()?
                    .is_some()
                {
                    return Err(CoreError::InvalidQuery(
                        "migration left invalid foreign keys",
                    ));
                }
                tx.pragma_update(None, "user_version", version)?;
                tx.commit()?;
                Ok(())
            })();
            conn.execute_batch("PRAGMA legacy_alter_table = OFF; PRAGMA foreign_keys = ON;")?;
            result?;
            tracing::info!(version, "migration applied");
            continue;
        }
        let tx = conn.transaction()?;
        tx.execute_batch(sql)?;
        tx.pragma_update(None, "user_version", version)?;
        tx.commit()?;
        tracing::info!(version, "migration applied");
    }
    Ok(found)
}

fn check_sqlite_version(conn: &Connection) -> Result<()> {
    let v: String = conn.query_row("SELECT sqlite_version()", [], |r| r.get(0))?;
    let mut parts = v.split('.').map(|p| p.parse::<u32>().unwrap_or(0));
    let (maj, min) = (parts.next().unwrap_or(0), parts.next().unwrap_or(0));
    if (maj, min) < MIN_SQLITE {
        return Err(CoreError::SqliteTooOld {
            found: v,
            required: "3.44",
        });
    }
    Ok(())
}

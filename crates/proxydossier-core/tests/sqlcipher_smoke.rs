#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test-only helpers
//! Smoke test against the real bundled SQLCipher.
//! Throwaway random key + tempdir vault only.

use proxydossier_core::db::{migrate, pragmas};
use rusqlite::{Connection, MAIN_DB};

fn raw_key() -> String {
    let mut k = [0u8; 32];
    getrandom::fill(&mut k).unwrap();
    format!("x'{}'", hex::encode(k))
}

fn open(path: &std::path::Path, key: &str) -> Connection {
    let conn = Connection::open(path).unwrap();
    pragmas::apply_pre_key(&conn).unwrap();
    conn.key(Some(MAIN_DB), key, false).unwrap();
    pragmas::apply_cipher(&conn).unwrap();
    pragmas::apply_runtime(&conn).unwrap();
    conn
}

#[test]
fn encrypted_vault_migrates_and_searches() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("main.pdv");
    let key = raw_key();

    {
        let mut conn = open(&path, &key);
        let cipher: String = conn
            .query_row("PRAGMA cipher_version", [], |r| r.get(0))
            .unwrap();
        assert!(!cipher.is_empty(), "SQLCipher not active");
        let opts: Vec<String> = conn
            .prepare("PRAGMA compile_options")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert!(opts.iter().any(|o| o == "ENABLE_FTS5"), "FTS5 missing");

        pragmas::apply_init(&conn).unwrap();
        assert_eq!(migrate::migrate(&mut conn).unwrap(), 0);
        assert_eq!(
            migrate::user_version(&conn).unwrap(),
            migrate::SCHEMA_VERSION
        );

        let t = 1_765_700_000_000_i64;
        conn.execute(
            "INSERT INTO entities(uuid,kind,display_name,sort_key,summary,created_at,updated_at)
             VALUES ('01930000-0000-7000-8000-000000000001','person','Zyxwv Marker','zyxwv marker',
                     'PLAINTEXT-CANARY-7731',?1,?1)",
            [t],
        )
        .unwrap();
        let hits: i64 = conn
            .query_row(
                "SELECT count(*) FROM search_fts WHERE search_fts MATCH '\"zyxwv\"'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(hits, 1);
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
    }

    // No plaintext reaches disk (db + wal).
    for f in ["main.pdv", "main.pdv-wal"] {
        if let Ok(bytes) = std::fs::read(dir.path().join(f)) {
            assert!(
                !bytes.windows(21).any(|w| w == b"PLAINTEXT-CANARY-7731"),
                "{f} leaks plaintext"
            );
            assert!(!bytes.starts_with(b"SQLite format 3"), "{f} is unencrypted");
        }
    }

    // Re-open: already migrated; wrong key is rejected as NotAVault.
    {
        let mut conn = open(&path, &key);
        assert_eq!(
            migrate::migrate(&mut conn).unwrap(),
            migrate::SCHEMA_VERSION
        );
        let ok: String = conn
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .unwrap();
        assert_eq!(ok, "ok");
    }
    {
        let conn = Connection::open(&path).unwrap();
        pragmas::apply_pre_key(&conn).unwrap();
        conn.key(Some(MAIN_DB), raw_key(), false).unwrap();
        assert!(matches!(
            pragmas::apply_cipher(&conn),
            Err(proxydossier_core::CoreError::NotAVault)
        ));
    }
}

#[test]
fn newer_schema_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("future.pdv");
    let key = raw_key();
    let mut conn = open(&path, &key);
    conn.pragma_update(None, "user_version", migrate::SCHEMA_VERSION + 1)
        .unwrap();
    assert!(matches!(
        migrate::migrate(&mut conn),
        Err(proxydossier_core::CoreError::SchemaTooNew { .. })
    ));
}

#[test]
fn migration_three_preserves_fields_and_search() {
    let dir = tempfile::tempdir().unwrap();
    let mut conn = open(&dir.path().join("migration.pdv"), &raw_key());
    conn.execute_batch(include_str!("../migrations/0001_init.sql"))
        .unwrap();
    conn.execute_batch(include_str!("../migrations/0002_search.sql"))
        .unwrap();
    conn.pragma_update(None, "user_version", 2).unwrap();
    conn.execute_batch("INSERT INTO entities(id, uuid, kind, display_name, sort_key, created_at, updated_at) VALUES (1, '01930000-0000-7000-8000-000000000001', 'person', 'Example', 'example', 1, 1);
        INSERT INTO custom_fields(entity_id, field_key, value, norm_value, created_at, updated_at) VALUES (1, 'city', 'Springfield', 'springfield', 1, 1);").unwrap();
    assert_eq!(migrate::migrate(&mut conn).unwrap(), 2);
    assert_eq!(
        migrate::user_version(&conn).unwrap(),
        migrate::SCHEMA_VERSION
    );
    let value: String = conn
        .query_row(
            "SELECT value FROM custom_fields WHERE field_key = 'city'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(value, "Springfield");
    let hits: i64 = conn
        .query_row(
            "SELECT count(*) FROM search_fts WHERE search_fts MATCH 'Springfield'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(hits, 1);
    conn.execute("UPDATE custom_fields SET value = 'Riverside'", [])
        .unwrap();
    let hits: i64 = conn
        .query_row(
            "SELECT count(*) FROM search_fts WHERE search_fts MATCH 'Riverside'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(hits, 1);
    assert!(
        conn.execute(
            "INSERT INTO field_defs(key,label,value_type) VALUES ('bad','Bad','choice')",
            []
        )
        .is_err()
    );
    assert!(conn.execute("INSERT INTO field_defs(key,label,value_type,scope) VALUES ('bad','Bad','text','person')", []).is_err());
    assert!(conn.execute("INSERT INTO field_defs(key,label,value_type,options_json) VALUES ('bad','Bad','choice','{}')", []).is_err());
}

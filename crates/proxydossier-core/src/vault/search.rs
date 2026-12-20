//! Search over entities, aliases, custom fields and notes.
//!
//! Two FTS5 indexes: `search_fts` (words, prefix on the last word, bm25) and `search_trgm`
//! (substring, for handles, emails and phone fragments). User text is never concatenated into
//! SQL, and by default never reaches FTS5 as syntax: every word is double-quoted first.

use rusqlite::types::Value;
use rusqlite::{ErrorCode, params_from_iter};
use uuid::Uuid;

use super::Vault;
use crate::error::{CoreError, Result};

pub const DEFAULT_LIMIT: u32 = 20;
pub const MAX_LIMIT: u32 = 200;
/// The trigram tokenizer cannot match fewer than three characters.
pub const MIN_SUBSTRING_CHARS: usize = 3;

/// What kind of record matched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HitKind {
    /// The person (name parts or summary).
    Person,
    Alias,
    Field,
    Note,
}

impl HitKind {
    fn column_value(self) -> &'static str {
        match self {
            HitKind::Person => "entity",
            HitKind::Alias => "alias",
            HitKind::Field => "field",
            HitKind::Note => "note",
        }
    }

    fn from_column(s: &str) -> Option<Self> {
        match s {
            "entity" => Some(HitKind::Person),
            "alias" => Some(HitKind::Alias),
            "field" => Some(HitKind::Field),
            "note" => Some(HitKind::Note),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            HitKind::Person => "person",
            HitKind::Alias => "alias",
            HitKind::Field => "field",
            HitKind::Note => "note",
        }
    }
}

#[derive(Debug, Clone)]
pub struct SearchOptions {
    /// Only these kinds of match (empty = all).
    pub kinds: Vec<HitKind>,
    /// Only people carrying this tag (case-insensitive).
    pub tag: Option<String>,
    /// Substring search (handles, emails, phone fragments) instead of word search.
    pub substring: bool,
    /// Pass the query to FTS5 as-is (power use; syntax errors become `InvalidQuery`).
    pub raw: bool,
    pub limit: u32,
}

impl Default for SearchOptions {
    fn default() -> Self {
        Self {
            kinds: Vec::new(),
            tag: None,
            substring: false,
            raw: false,
            limit: DEFAULT_LIMIT,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SearchHit {
    pub entity_uuid: Uuid,
    pub entity_kind: String,
    pub display_name: String,
    pub hit_kind: HitKind,
    /// The matching text with `[` `]` around the match. Untrusted: strip control characters
    /// before printing to a terminal.
    pub snippet: String,
    /// bm25 rank: lower is a better match.
    pub score: f64,
}

/// Double-quote each word so FTS5 treats it as text; the last word also matches as a prefix.
/// Words with no letters or digits cannot match anything and are dropped.
fn sanitize_words(query: &str) -> Option<String> {
    let words: Vec<String> = query
        .split_whitespace()
        .filter(|w| w.chars().any(char::is_alphanumeric))
        .map(|w| format!("\"{}\"", w.replace('"', "\"\"")))
        .collect();
    let last = words.len().checked_sub(1)?;
    Some(
        words
            .iter()
            .enumerate()
            .map(|(i, w)| {
                if i == last {
                    format!("{w}*")
                } else {
                    w.clone()
                }
            })
            .collect::<Vec<_>>()
            .join(" "),
    )
}

fn sanitize_substring(query: &str) -> Result<String> {
    let q = query.trim();
    if q.chars().count() < MIN_SUBSTRING_CHARS {
        return Err(CoreError::InvalidQuery(
            "substring search needs at least 3 characters",
        ));
    }
    Ok(format!("\"{}\"", q.replace('"', "\"\"")))
}

fn map_query_error(e: rusqlite::Error) -> CoreError {
    // FTS5 reports bad syntax as a generic SQLITE_ERROR whose text quotes the query; never
    // pass that text on.
    match e {
        rusqlite::Error::SqliteFailure(f, _) if f.code == ErrorCode::Unknown => {
            CoreError::InvalidQuery("search syntax error")
        }
        other => CoreError::Db(other),
    }
}

impl Vault {
    pub fn search(&self, query: &str, opts: &SearchOptions) -> Result<Vec<SearchHit>> {
        if query.trim().is_empty() {
            return Err(CoreError::InvalidQuery("the query is empty"));
        }
        let match_expr = if opts.substring {
            sanitize_substring(query)?
        } else if opts.raw {
            query.to_string()
        } else {
            match sanitize_words(query) {
                Some(m) => m,
                None => return Ok(Vec::new()),
            }
        };

        let (table, snippet_col) = if opts.substring {
            ("search_trgm", "0")
        } else {
            ("search_fts", "-1")
        };
        let rank = if opts.substring {
            "bm25(search_trgm)"
        } else {
            "bm25(search_fts, 10.0, 1.0)"
        };

        let mut sql = format!(
            "SELECT e.uuid, e.kind, e.display_name, {table}.kind, \
                    snippet({table}, {snippet_col}, '[', ']', '…', 12), {rank} \
             FROM {table} JOIN entities e ON e.id = {table}.entity_id AND e.deleted_at IS NULL \
             WHERE {table} MATCH ?1"
        );
        let mut params: Vec<Value> = vec![Value::Text(match_expr)];

        if !opts.kinds.is_empty() {
            let marks = (0..opts.kinds.len())
                .map(|i| format!("?{}", params.len() + 1 + i))
                .collect::<Vec<_>>()
                .join(",");
            sql.push_str(&format!(" AND {table}.kind IN ({marks})"));
            params.extend(
                opts.kinds
                    .iter()
                    .map(|k| Value::Text(k.column_value().to_string())),
            );
        }
        if let Some(tag) = &opts.tag {
            sql.push_str(&format!(
                " AND EXISTS (SELECT 1 FROM entity_tags et JOIN tags t ON t.id = et.tag_id \
                   WHERE et.entity_id = e.id AND t.name = ?{})",
                params.len() + 1
            ));
            params.push(Value::Text(tag.clone()));
        }
        let limit = opts.limit.clamp(1, MAX_LIMIT);
        sql.push_str(&format!(
            " ORDER BY {rank}, e.display_name LIMIT ?{}",
            params.len() + 1
        ));
        params.push(Value::Integer(i64::from(limit)));

        let mut stmt = self.conn.prepare(&sql).map_err(map_query_error)?;
        let rows = stmt
            .query_map(params_from_iter(params.iter()), |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, f64>(5)?,
                ))
            })
            .map_err(map_query_error)?;

        let mut hits = Vec::new();
        for row in rows {
            let (uuid, entity_kind, display_name, kind, snippet, score) =
                row.map_err(map_query_error)?;
            let (Ok(entity_uuid), Some(hit_kind)) =
                (Uuid::parse_str(&uuid), HitKind::from_column(&kind))
            else {
                return Err(CoreError::NotAVault);
            };
            hits.push(SearchHit {
                entity_uuid,
                entity_kind,
                display_name,
                hit_kind,
                snippet,
                score,
            });
        }
        Ok(hits)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::kdf::KdfParams;
    use crate::vault::{InitOptions, VaultName, VaultPaths};
    use secrecy::SecretString;

    fn vault() -> (tempfile::TempDir, Vault) {
        let tmp = tempfile::tempdir().unwrap();
        let pass = SecretString::from("Vq7!mR2#xLp9$wTz-ocean-lantern".to_string());
        let opts = InitOptions {
            kdf: Some(KdfParams::FLOOR),
            ..InitOptions::new(VaultName::new("S").unwrap())
        };
        let v = Vault::init(VaultPaths::in_dir(tmp.path()), &pass, opts)
            .unwrap()
            .vault;
        (tmp, v)
    }

    fn person(v: &Vault, name: &str, summary: Option<&str>) -> i64 {
        v.conn
            .execute(
                "INSERT INTO entities(uuid,kind,display_name,sort_key,summary,created_at,updated_at) \
                 VALUES (?1,'person',?2,lower(?2),?3,1,1)",
                rusqlite::params![Uuid::now_v7().to_string(), name, summary],
            )
            .unwrap();
        v.conn.last_insert_rowid()
    }

    fn alias(v: &Vault, id: i64, kind: &str, value: &str) {
        v.conn
            .execute(
                "INSERT INTO aliases(entity_id,kind,value,norm_value,created_at) VALUES (?1,?2,?3,lower(?3),1)",
                rusqlite::params![id, kind, value],
            )
            .unwrap();
    }

    fn names(h: &[SearchHit]) -> Vec<&str> {
        h.iter().map(|x| x.display_name.as_str()).collect()
    }

    #[test]
    fn finds_by_name_with_a_highlighted_snippet() {
        let (_t, v) = vault();
        person(&v, "Jane Example", Some("Vendor onboarding contact"));
        person(&v, "John Sample", None);
        let h = v.search("jane", &SearchOptions::default()).unwrap();
        assert_eq!(names(&h), ["Jane Example"]);
        assert_eq!(h[0].hit_kind, HitKind::Person);
        assert!(h[0].snippet.contains('['), "{}", h[0].snippet);
        let h = v.search("onboarding", &SearchOptions::default()).unwrap();
        assert_eq!(names(&h), ["Jane Example"]);
    }

    #[test]
    fn last_word_is_a_prefix_and_diacritics_fold() {
        let (_t, v) = vault();
        person(&v, "José Springfield", None);
        let o = SearchOptions::default();
        assert_eq!(
            names(&v.search("spring", &o).unwrap()),
            ["José Springfield"]
        );
        assert_eq!(
            names(&v.search("jose sprin", &o).unwrap()),
            ["José Springfield"]
        );
        assert!(v.search("springfields", &o).unwrap().is_empty());
        // only the LAST word is a prefix
        assert!(v.search("jos springfield", &o).unwrap().is_empty());
    }

    #[test]
    fn aliases_and_substring_search() {
        let (_t, v) = vault();
        let id = person(&v, "Jane Example", None);
        alias(&v, id, "handle", "jq_example_99");
        let word = v
            .search("jq_example_99", &SearchOptions::default())
            .unwrap();
        assert_eq!(word.len(), 1);
        assert_eq!(word[0].hit_kind, HitKind::Alias);
        let sub = SearchOptions {
            substring: true,
            ..Default::default()
        };
        let h = v.search("ample_9", &sub).unwrap();
        assert_eq!(names(&h), ["Jane Example"]);
        assert!(v.search("zzz", &sub).unwrap().is_empty());
        assert!(matches!(
            v.search("ab", &sub),
            Err(CoreError::InvalidQuery(_))
        ));
    }

    #[test]
    fn fields_respect_the_searchable_flag() {
        let (_t, v) = vault();
        let id = person(&v, "Jane Example", None);
        for (key, label, searchable) in [("test_open", "Open", 1), ("test_hidden", "Hidden", 0)] {
            v.conn
                .execute(
                    "INSERT INTO field_defs(key,label,value_type,multi,searchable) VALUES (?1,?2,'text',1,?3)",
                    rusqlite::params![key, label, searchable],
                )
                .unwrap();
            v.conn
                .execute(
                    "INSERT INTO custom_fields(entity_id,field_key,value,norm_value,created_at,updated_at) \
                     VALUES (?1,?2,?3,?3,1,1)",
                    rusqlite::params![id, key, format!("{key}-jane@example.test")],
                )
                .unwrap();
        }
        let sub = SearchOptions {
            substring: true,
            ..Default::default()
        };
        assert_eq!(v.search("test_open-jane@", &sub).unwrap().len(), 1);
        assert!(v.search("test_hidden-jane", &sub).unwrap().is_empty());
    }

    #[test]
    fn soft_deleted_people_disappear_and_return() {
        let (_t, v) = vault();
        let id = person(&v, "Jane Example", None);
        let o = SearchOptions::default();
        assert_eq!(v.search("jane", &o).unwrap().len(), 1);
        v.conn
            .execute("UPDATE entities SET deleted_at = 5 WHERE id = ?1", [id])
            .unwrap();
        assert!(v.search("jane", &o).unwrap().is_empty());
        v.conn
            .execute("UPDATE entities SET deleted_at = NULL WHERE id = ?1", [id])
            .unwrap();
        assert_eq!(v.search("jane", &o).unwrap().len(), 1);
    }

    #[test]
    fn kind_and_tag_filters() {
        let (_t, v) = vault();
        let a = person(&v, "Jane Example", None);
        let b = person(&v, "Jane Other", None);
        alias(&v, a, "nickname", "Janey");
        v.conn
            .execute("INSERT INTO tags(name,created_at) VALUES ('Vendor',1)", [])
            .unwrap();
        let tag = v.conn.last_insert_rowid();
        v.conn
            .execute(
                "INSERT INTO entity_tags(entity_id,tag_id,created_at) VALUES (?1,?2,1)",
                [a, tag],
            )
            .unwrap();
        let _ = b;
        let all = v.search("jane", &SearchOptions::default()).unwrap();
        assert_eq!(all.len(), 3, "two people + one alias hit");
        let only_alias = SearchOptions {
            kinds: vec![HitKind::Alias],
            ..Default::default()
        };
        let h = v.search("jane", &only_alias).unwrap();
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].hit_kind, HitKind::Alias);
        let tagged = SearchOptions {
            tag: Some("vendor".into()),
            ..Default::default()
        };
        let h = v.search("jane", &tagged).unwrap();
        assert!(h.iter().all(|x| x.display_name == "Jane Example"));
        assert_eq!(h.len(), 2);
    }

    #[test]
    fn user_text_is_never_fts_syntax() {
        let (_t, v) = vault();
        person(&v, "Jane Example", None);
        person(&v, "John Example", None);
        let o = SearchOptions::default();
        // operators, quotes, parentheses and column filters are plain words
        for q in [
            "jane OR john",
            "jane AND",
            "\"jane",
            "jane)",
            "title:jane",
            "NEAR(jane john)",
            "jane*",
            "-jane",
            "^jane",
        ] {
            let r = v.search(q, &o);
            assert!(r.is_ok(), "{q:?} -> {r:?}");
        }
        assert!(
            v.search("jane OR john", &o).unwrap().is_empty(),
            "OR is a word, not an operator"
        );
        assert!(v.search("title:jane", &o).unwrap().len() <= 1);
        // nothing searchable in the query
        assert!(v.search("\"\" -- ()", &o).unwrap().is_empty());
        assert!(matches!(
            v.search("   ", &o),
            Err(CoreError::InvalidQuery(_))
        ));
    }

    #[test]
    fn raw_mode_passes_syntax_through_and_hides_errors() {
        let (_t, v) = vault();
        person(&v, "Jane Example", None);
        person(&v, "John Example", None);
        let raw = SearchOptions {
            raw: true,
            ..Default::default()
        };
        assert_eq!(v.search("jane OR john", &raw).unwrap().len(), 2);
        let e = v.search("jane AND (", &raw).unwrap_err();
        assert!(matches!(e, CoreError::InvalidQuery(_)), "{e:?}");
        assert!(
            !e.to_string().contains("jane"),
            "error text must not echo the query"
        );
    }

    #[test]
    fn limit_is_clamped() {
        let (_t, v) = vault();
        for i in 0..5 {
            person(&v, &format!("Jane Number{i}"), None);
        }
        let l = |n| SearchOptions {
            limit: n,
            ..Default::default()
        };
        assert_eq!(v.search("jane", &l(2)).unwrap().len(), 2);
        assert_eq!(
            v.search("jane", &l(0)).unwrap().len(),
            1,
            "0 is raised to 1"
        );
        assert_eq!(v.search("jane", &l(1_000_000)).unwrap().len(), 5);
    }
}

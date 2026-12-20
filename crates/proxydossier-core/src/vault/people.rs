//! Reading people back out (`pd person list`, `pd person show`). Read-only: nothing here writes.

use rusqlite::{OptionalExtension, params};
use serde::Serialize;
use uuid::Uuid;

use super::Vault;
use crate::error::{CoreError, Result};
use crate::plan::PersonStatus;

/// The short id shown next to a name: the last 8 hex characters of the UUID. (Ids are UUIDv7: the
/// start is the creation time, so rows made within about a minute share their first 8 characters.
/// The end is random, so it tells rows apart.) Accepted anywhere an id is asked for.
pub fn short_id(uuid: &Uuid) -> String {
    let s = uuid.simple().to_string();
    s[s.len().saturating_sub(8)..].to_string()
}

/// What a person typed as an id: a full or partial UUID from the start, or 8 or more hex
/// characters from the end. Returns the SQL patterns `(from the start, from the end)`.
pub(crate) fn id_patterns(text: &str) -> Option<(String, Option<String>)> {
    let t = text.trim().to_ascii_lowercase();
    if t.len() < 8 || t.len() > 36 || !t.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
        return None;
    }
    // Hyphens only appear in a prefix of the printed UUID; hyphen-free text may be either end.
    let suffix = (!t.contains('-')).then(|| format!("%{t}"));
    Some((format!("{t}%"), suffix))
}

/// SQL test for a UUID column against [`id_patterns`] (`?1` start pattern, `?2` end pattern or NULL).
pub(crate) const ID_MATCH: &str =
    "(uuid LIKE ?1 OR (?2 IS NOT NULL AND replace(uuid, '-', '') LIKE ?2))";

pub const LIST_DEFAULT_LIMIT: u32 = 50;
pub const LIST_MAX_LIMIT: u32 = 500;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListSort {
    Name,
    Updated,
}

#[derive(Debug, Clone)]
pub struct ListOptions {
    /// Only people carrying this tag (case-insensitive).
    pub tag: Option<String>,
    pub sort: ListSort,
    /// List the soft-deleted people instead of the live ones.
    pub deleted: bool,
    /// Only people with this status (default: both).
    pub status: Option<PersonStatus>,
    /// Only people changed at or after this time (Unix ms).
    pub updated_since: Option<i64>,
    pub limit: u32,
}

impl Default for ListOptions {
    fn default() -> Self {
        Self {
            tag: None,
            sort: ListSort::Name,
            deleted: false,
            status: None,
            updated_since: None,
            limit: LIST_DEFAULT_LIMIT,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct PersonSummary {
    pub uuid: Uuid,
    pub display_name: String,
    pub birth_date: Option<String>,
    pub status: String,
    pub tags: Vec<String>,
    pub updated_at_ms: i64,
    /// One line under the name in a list: the first employer, else the first job title, else the
    /// summary. `None` when the person has none of these.
    pub subtitle: Option<String>,
}

/// One citation with the source name and location.
#[derive(Debug, Clone, Serialize)]
pub struct CiteView {
    /// The source's stable id, so citations of the same source can be grouped.
    pub source_uuid: Uuid,
    pub source_title: String,
    pub source_kind: String,
    /// Source reliability, A–F.
    pub reliability: String,
    pub credibility: String,
    pub locator: Option<String>,
    /// The source's own note ("Phone number printed on the card").
    pub source_notes: Option<String>,
    /// When the source was added to this vault (Unix ms).
    pub source_added_ms: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AliasView {
    pub kind: String,
    pub value: String,
    pub platform: Option<String>,
    pub valid_from: Option<String>,
    pub valid_to: Option<String>,
    pub cites: Vec<CiteView>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FieldView {
    pub key: String,
    /// The registry's name for the field ("Email").
    pub field_label: String,
    /// The value's own label ("work").
    pub label: Option<String>,
    /// The registry's value type: text, date, number, bool, url, email, phone or json.
    pub value_type: String,
    pub value: String,
    pub section: Option<String>,
    pub options: Vec<String>,
    pub ref_person: Option<(Uuid, String)>,
    /// Stable value used to remove a row, including a person UUID.
    pub input_value: String,
    pub valid_from: Option<String>,
    pub valid_to: Option<String>,
    pub cites: Vec<CiteView>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NoteView {
    pub uuid: Uuid,
    pub title: Option<String>,
    pub body: String,
    pub pinned: bool,
    pub updated_at_ms: i64,
    pub cites: Vec<CiteView>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RelationshipView {
    /// Read from this person's side, e.g. "Parent of".
    pub label: String,
    pub edge_type: String,
    pub other_uuid: Uuid,
    pub other_name: String,
    pub other_kind: String,
    pub description: Option<String>,
    pub cites: Vec<CiteView>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PersonCiteView {
    pub field: String,
    pub cite: CiteView,
}

#[derive(Debug, Clone, Serialize)]
pub struct PersonDetail {
    pub uuid: Uuid,
    pub display_name: String,
    pub given_name: Option<String>,
    pub middle_name: Option<String>,
    pub family_name: Option<String>,
    pub name_suffix: Option<String>,
    pub birth_date: Option<String>,
    pub death_date: Option<String>,
    pub summary: Option<String>,
    pub deleted: bool,
    pub status: String,
    pub rev: i64,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
    pub tags: Vec<String>,
    pub aliases: Vec<AliasView>,
    pub fields: Vec<FieldView>,
    pub notes: Vec<NoteView>,
    pub relationships: Vec<RelationshipView>,
    pub person_cites: Vec<PersonCiteView>,
}

/// The citation and source columns [`cite_row`] reads, in order. `c` is `citations`, `s` is `sources`.
const CITE_COLUMNS: &str =
    "s.uuid, s.title, s.kind, s.reliability, c.credibility, c.locator, s.notes, s.created_at";

/// Read a [`CiteView`] from [`CITE_COLUMNS`] starting at column `at`.
fn cite_row(r: &rusqlite::Row<'_>, at: usize) -> rusqlite::Result<CiteView> {
    let uuid: String = r.get(at)?;
    let source_uuid = Uuid::parse_str(&uuid).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(at, rusqlite::types::Type::Text, Box::new(e))
    })?;
    Ok(CiteView {
        source_uuid,
        source_title: r.get(at + 1)?,
        source_kind: r.get(at + 2)?,
        reliability: r.get(at + 3)?,
        credibility: r.get(at + 4)?,
        locator: r.get(at + 5)?,
        source_notes: r.get(at + 6)?,
        source_added_ms: r.get(at + 7)?,
    })
}

/// How many people are in each list, for the sidebar. Read-only; counts only, never names.
#[derive(Debug, Clone, Default, Serialize)]
pub struct PeopleCounts {
    pub active: u32,
    pub archived: u32,
    pub deleted: u32,
    /// Live people (active or archived) changed in the last [`RECENT_DAYS`] days.
    pub recent: u32,
    /// Every tag that at least one live person carries, by name, with how many carry it.
    pub tags: Vec<TagCount>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TagCount {
    pub name: String,
    pub people: u32,
}

/// What "recently edited" means in lists.
pub const RECENT_DAYS: i64 = 14;

/// One confirmed change that touched a person, from the audit trail. The summary holds counts
/// only (it never held values), so it is safe to show.
#[derive(Debug, Clone, Serialize)]
pub struct HistoryEntry {
    pub change_set: Uuid,
    /// Where the change came from: `cli`, `gui`, `import`, `vault_import` or `migration`.
    pub origin: String,
    /// `apply` or `purge`.
    pub action: String,
    pub summary: String,
    pub confirmed_at_ms: i64,
}

/// Most history entries returned for one person.
pub const HISTORY_LIMIT: u32 = 200;

/// One field this vault knows ("Email", type `email`). Values can be added only for these keys.
#[derive(Debug, Clone, Serialize)]
pub struct FieldDefView {
    pub key: String,
    pub label: String,
    pub value_type: String,
    /// May a person hold several values of this field?
    pub multi: bool,
    pub searchable: bool,
    pub section: Option<String>,
    pub options: Vec<String>,
    pub scope: String,
    pub scope_tag: Option<String>,
    pub scope_person: Option<String>,
}

pub(crate) fn options_from_row(
    row: &rusqlite::Row<'_>,
    index: usize,
) -> rusqlite::Result<Vec<String>> {
    let Some(text) = row.get::<_, Option<String>>(index)? else {
        return Ok(Vec::new());
    };
    serde_json::from_str(&text).map_err(|_| rusqlite::Error::InvalidQuery)
}

impl Vault {
    pub fn relationship_types(&self) -> Result<Vec<(String, String)>> {
        let mut stmt = self
            .conn()
            .prepare("SELECT key, label FROM edge_types ORDER BY label COLLATE NOCASE")?;
        Ok(stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?)
    }
    /// The fields this vault knows, by label. Read-only.
    pub fn field_defs(&self) -> Result<Vec<FieldDefView>> {
        let mut stmt = self.conn().prepare(
            "SELECT f.key, f.label, f.value_type, f.multi, s.name, f.options_json, f.scope, t.name, e.uuid, f.searchable
             FROM field_defs f LEFT JOIN field_sections s ON s.id = f.section_id
             LEFT JOIN tags t ON t.id = f.scope_tag_id LEFT JOIN entities e ON e.id = f.scope_entity_id
             ORDER BY f.label COLLATE NOCASE, f.key",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(FieldDefView {
                key: r.get(0)?,
                label: r.get(1)?,
                value_type: r.get(2)?,
                multi: r.get::<_, i64>(3)? != 0,
                section: r.get(4)?,
                options: options_from_row(r, 5)?,
                scope: r.get(6)?,
                scope_tag: r.get(7)?,
                scope_person: r.get(8)?,
                searchable: r.get::<_, i64>(9)? != 0,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn field_sections(&self) -> Result<Vec<String>> {
        let mut stmt = self
            .conn()
            .prepare("SELECT name FROM field_sections ORDER BY sort_order, name COLLATE NOCASE")?;
        Ok(stmt
            .query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?)
    }

    /// Definitions in scope, including ones without a value yet.
    pub fn fields_for(&self, who: Uuid) -> Result<Vec<FieldDefView>> {
        let conn = self.conn();
        let id = who.to_string();
        let entity_id: i64 = conn
            .query_row(
                "SELECT id FROM entities WHERE uuid = ?1 AND kind = 'person'",
                [&id],
                |r| r.get(0),
            )
            .optional()?
            .ok_or(CoreError::InvalidQuery("no person has that id"))?;
        let mut stmt = conn.prepare("SELECT t.name FROM tags t JOIN entity_tags et ON et.tag_id = t.id WHERE et.entity_id = ?1")?;
        let tags: Vec<String> = stmt
            .query_map([entity_id], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(self
            .field_defs()?
            .into_iter()
            .filter(|d| {
                d.scope == "all"
                    || d.scope_person.as_deref() == Some(id.as_str())
                    || d.scope_tag
                        .as_ref()
                        .is_some_and(|t| tags.iter().any(|p| p.eq_ignore_ascii_case(t)))
            })
            .collect())
    }

    /// Sidebar counts: people per list and per tag. `now_ms` decides what counts as recent.
    pub fn people_counts(&self, now_ms: i64) -> Result<PeopleCounts> {
        let conn = self.conn();
        let since = now_ms.saturating_sub(RECENT_DAYS * 24 * 60 * 60 * 1000);
        let (active, archived, deleted, recent): (i64, i64, i64, i64) = conn.query_row(
            "SELECT \
               COALESCE(SUM(deleted_at IS NULL AND status = 'active'), 0), \
               COALESCE(SUM(deleted_at IS NULL AND status = 'archived'), 0), \
               COALESCE(SUM(deleted_at IS NOT NULL), 0), \
               COALESCE(SUM(deleted_at IS NULL AND updated_at >= ?1), 0) \
             FROM entities WHERE kind = 'person'",
            [since],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?;
        let mut stmt = conn.prepare(
            "SELECT t.name, COUNT(*) FROM tags t \
             JOIN entity_tags et ON et.tag_id = t.id \
             JOIN entities e ON e.id = et.entity_id \
             WHERE e.kind = 'person' AND e.deleted_at IS NULL \
             GROUP BY t.id ORDER BY t.name COLLATE NOCASE LIMIT 500",
        )?;
        let tags = stmt
            .query_map([], |r| {
                Ok(TagCount {
                    name: r.get(0)?,
                    people: u32::try_from(r.get::<_, i64>(1)?).unwrap_or(u32::MAX),
                })
            })?
            .collect::<rusqlite::Result<_>>()?;
        let n = |v: i64| u32::try_from(v).unwrap_or(u32::MAX);
        Ok(PeopleCounts {
            active: n(active),
            archived: n(archived),
            deleted: n(deleted),
            recent: n(recent),
            tags,
        })
    }

    /// The confirmed changes that touched one person, newest first. A change counts when it wrote
    /// the person's own row or any row tagged with the person's id (aliases, fields, notes, tags,
    /// relationships and their citations are tagged when written).
    pub fn person_history(&self, who: Uuid) -> Result<Vec<HistoryEntry>> {
        let id = who.hyphenated().to_string();
        let mut stmt = self.conn().prepare(
            "SELECT cs.uuid, cs.origin, cs.action, cs.summary, cs.confirmed_at FROM change_sets cs \
             WHERE cs.id IN ( \
               SELECT change_set_id FROM change_log \
               WHERE (entity = 'entities' AND entity_ref = ?1) \
                  OR json_extract(before_json, '$.person') = ?1 \
                  OR json_extract(after_json, '$.person') = ?1) \
             ORDER BY cs.confirmed_at DESC, cs.id DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![id, HISTORY_LIMIT], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, i64>(4)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (cs, origin, action, summary, at) = row?;
            out.push(HistoryEntry {
                change_set: Uuid::parse_str(&cs).map_err(|_| CoreError::NotAVault)?,
                origin,
                action,
                summary,
                confirmed_at_ms: at,
            });
        }
        Ok(out)
    }

    /// People, newest-first or by name. Read-only.
    pub fn list_people(&self, opts: &ListOptions) -> Result<Vec<PersonSummary>> {
        let limit = opts.limit.clamp(1, LIST_MAX_LIMIT);
        let order = match opts.sort {
            ListSort::Name => "e.sort_key, e.id",
            ListSort::Updated => "e.updated_at DESC, e.id",
        };
        // Only fixed fragments are spliced in; the tag and the limit are bound.
        let sql = format!(
            "SELECT e.uuid, e.display_name, d.birth_date, e.updated_at, e.status, \
                    (SELECT group_concat(name, char(31)) FROM \
                       (SELECT t.name AS name FROM entity_tags et JOIN tags t ON t.id = et.tag_id \
                        WHERE et.entity_id = e.id ORDER BY t.name)), \
                    COALESCE( \
                      (SELECT cf.value FROM custom_fields cf WHERE cf.entity_id = e.id AND cf.field_key = 'employer' \
                       ORDER BY cf.sort_order, cf.id LIMIT 1), \
                      (SELECT cf.value FROM custom_fields cf WHERE cf.entity_id = e.id AND cf.field_key = 'job_title' \
                       ORDER BY cf.sort_order, cf.id LIMIT 1), \
                      e.summary) \
             FROM entities e LEFT JOIN person_details d ON d.entity_id = e.id \
             WHERE e.kind = 'person' AND (e.deleted_at IS NOT NULL) = ?1 \
               AND (?2 IS NULL OR EXISTS (SELECT 1 FROM entity_tags et2 JOIN tags t2 ON t2.id = et2.tag_id \
                                          WHERE et2.entity_id = e.id AND t2.name = ?2)) \
               AND (?4 IS NULL OR e.status = ?4) \
               AND (?5 IS NULL OR e.updated_at >= ?5) \
             ORDER BY {order} LIMIT ?3"
        );
        let mut stmt = self.conn().prepare(&sql)?;
        let rows = stmt.query_map(
            params![
                opts.deleted,
                opts.tag,
                limit,
                opts.status.map(PersonStatus::as_str),
                opts.updated_since
            ],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, Option<String>>(6)?,
                ))
            },
        )?;
        let mut out = Vec::new();
        for row in rows {
            let (uuid, display_name, birth_date, updated_at_ms, status, tags, subtitle) = row?;
            out.push(PersonSummary {
                uuid: Uuid::parse_str(&uuid).map_err(|_| CoreError::NotAVault)?,
                display_name,
                birth_date,
                status,
                tags: tags
                    .map(|t| t.split('\u{1f}').map(str::to_string).collect())
                    .unwrap_or_default(),
                updated_at_ms,
                subtitle: subtitle.filter(|s| !s.trim().is_empty()),
            });
        }
        Ok(out)
    }

    fn cites_for(&self, col: &str, id: i64) -> Result<Vec<CiteView>> {
        // `col` is one of a fixed set chosen by this module, never user text.
        let mut stmt = self.conn().prepare(&format!(
            "SELECT {CITE_COLUMNS} \
             FROM citations c JOIN sources s ON s.id = c.source_id WHERE c.{col} = ?1 ORDER BY c.id"
        ))?;
        let rows = stmt.query_map([id], |r| cite_row(r, 0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Everything stored about one person. `include_deleted` lets a soft-deleted person be shown.
    pub fn person_detail(&self, who: Uuid, include_deleted: bool) -> Result<PersonDetail> {
        let conn = self.conn();
        #[allow(clippy::type_complexity)]
        let head: Option<(i64, PersonDetail)> = conn
            .query_row(
                "SELECT e.id, e.display_name, e.summary, e.rev, e.created_at, e.updated_at, e.deleted_at, e.status, \
                        d.given_name, d.middle_name, d.family_name, d.name_suffix, d.birth_date, d.death_date \
                 FROM entities e LEFT JOIN person_details d ON d.entity_id = e.id \
                 WHERE e.uuid = ?1 AND e.kind = 'person' AND (?2 OR e.deleted_at IS NULL)",
                params![who.hyphenated().to_string(), include_deleted],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        PersonDetail {
                            uuid: who,
                            display_name: r.get(1)?,
                            summary: r.get(2)?,
                            rev: r.get(3)?,
                            created_at_ms: r.get(4)?,
                            updated_at_ms: r.get(5)?,
                            deleted: r.get::<_, Option<i64>>(6)?.is_some(),
                            status: r.get(7)?,
                            given_name: r.get(8)?,
                            middle_name: r.get(9)?,
                            family_name: r.get(10)?,
                            name_suffix: r.get(11)?,
                            birth_date: r.get(12)?,
                            death_date: r.get(13)?,
                            tags: Vec::new(),
                            aliases: Vec::new(),
                            fields: Vec::new(),
                            notes: Vec::new(),
                            relationships: Vec::new(),
                            person_cites: Vec::new(),
                        },
                    ))
                },
            )
            .optional()?;
        let Some((id, mut d)) = head else {
            return Err(CoreError::InvalidQuery("no person has that id"));
        };

        {
            let mut stmt = conn.prepare(
                "SELECT t.name FROM entity_tags et JOIN tags t ON t.id = et.tag_id \
                 WHERE et.entity_id = ?1 ORDER BY t.name",
            )?;
            d.tags = stmt
                .query_map([id], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?;
        }

        let alias_rows: Vec<(i64, AliasView)> = {
            let mut stmt = conn.prepare(
                "SELECT id, kind, value, platform, valid_from, valid_to FROM aliases \
                 WHERE entity_id = ?1 ORDER BY id",
            )?;
            stmt.query_map([id], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    AliasView {
                        kind: r.get(1)?,
                        value: r.get(2)?,
                        platform: r.get(3)?,
                        valid_from: r.get(4)?,
                        valid_to: r.get(5)?,
                        cites: Vec::new(),
                    },
                ))
            })?
            .collect::<rusqlite::Result<_>>()?
        };
        for (aid, mut a) in alias_rows {
            a.cites = self.cites_for("alias_id", aid)?;
            d.aliases.push(a);
        }

        let field_rows: Vec<(i64, FieldView)> = {
            let mut stmt = conn.prepare(
                "SELECT cf.id, cf.field_key, fd.label, cf.label, cf.value, cf.valid_from, cf.valid_to, fd.value_type,
                 s.name, fd.options_json, e.uuid, e.display_name, cf.norm_value
                 FROM custom_fields cf JOIN field_defs fd ON fd.key = cf.field_key
                 LEFT JOIN field_sections s ON s.id = fd.section_id
                 LEFT JOIN entities e ON e.id = cf.ref_entity_id AND e.deleted_at IS NULL \
                 WHERE cf.entity_id = ?1 ORDER BY cf.field_key, cf.sort_order, cf.id",
            )?;
            stmt.query_map([id], |r| {
                let value_type: String = r.get(7)?;
                let value: String = r.get(4)?;
                let ref_person = match r.get::<_, Option<String>>(10)? {
                    Some(uuid) => Some((
                        Uuid::parse_str(&uuid).map_err(|_| rusqlite::Error::InvalidQuery)?,
                        r.get(11)?,
                    )),
                    None => None,
                };
                Ok((
                    r.get::<_, i64>(0)?,
                    FieldView {
                        key: r.get(1)?,
                        field_label: r.get(2)?,
                        label: r.get(3)?,
                        input_value: if value_type == "person" {
                            r.get(12)?
                        } else {
                            value.clone()
                        },
                        value,
                        valid_from: r.get(5)?,
                        valid_to: r.get(6)?,
                        value_type,
                        section: r.get(8)?,
                        options: options_from_row(r, 9)?,
                        ref_person,
                        cites: Vec::new(),
                    },
                ))
            })?
            .collect::<rusqlite::Result<_>>()?
        };
        for (fid, mut f) in field_rows {
            f.cites = self.cites_for("custom_field_id", fid)?;
            d.fields.push(f);
        }

        let note_rows: Vec<(i64, NoteView)> = {
            let mut stmt = conn.prepare(
                "SELECT id, uuid, title, body_md, pinned, updated_at FROM notes \
                 WHERE entity_id = ?1 AND deleted_at IS NULL ORDER BY pinned DESC, updated_at DESC, id",
            )?;
            let rows = stmt.query_map([id], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)? != 0,
                    r.get::<_, i64>(5)?,
                ))
            })?;
            let mut v = Vec::new();
            for row in rows {
                let (nid, uuid, title, body, pinned, updated) = row?;
                v.push((
                    nid,
                    NoteView {
                        uuid: Uuid::parse_str(&uuid).map_err(|_| CoreError::NotAVault)?,
                        title,
                        body,
                        pinned,
                        updated_at_ms: updated,
                        cites: Vec::new(),
                    },
                ));
            }
            v
        };
        for (nid, mut n) in note_rows {
            n.cites = self.cites_for("note_id", nid)?;
            d.notes.push(n);
        }

        // Relationships read from this person's side: the stored label when this person is the
        // "from" end, the inverse label when it is the "to" end (the same label if symmetric).
        let edge_rows: Vec<(i64, RelationshipView)> = {
            let mut stmt = conn.prepare(
                "SELECT ed.id, \
                        CASE WHEN ed.from_entity_id = ?1 THEN et.label \
                             ELSE COALESCE(inv.label, et.label) END, \
                        o.uuid, o.display_name, ed.description,
                        CASE WHEN ed.from_entity_id = ?1 THEN et.key ELSE COALESCE(inv.key, et.key) END, o.kind \
                 FROM edges ed \
                 JOIN edge_types et ON et.key = ed.edge_type \
                 LEFT JOIN edge_types inv ON inv.key = et.inverse_key \
                 JOIN entities o ON o.id = CASE WHEN ed.from_entity_id = ?1 THEN ed.to_entity_id ELSE ed.from_entity_id END \
                 WHERE (ed.from_entity_id = ?1 OR ed.to_entity_id = ?1) AND o.deleted_at IS NULL \
                 ORDER BY ed.id",
            )?;
            let rows = stmt.query_map([id], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                ))
            })?;
            let mut v = Vec::new();
            for row in rows {
                let (eid, label, uuid, name, description, edge_type, other_kind) = row?;
                v.push((
                    eid,
                    RelationshipView {
                        label,
                        edge_type,
                        other_uuid: Uuid::parse_str(&uuid).map_err(|_| CoreError::NotAVault)?,
                        other_name: name,
                        other_kind,
                        description,
                        cites: Vec::new(),
                    },
                ));
            }
            v
        };
        for (eid, mut e) in edge_rows {
            e.cites = self.cites_for("edge_id", eid)?;
            d.relationships.push(e);
        }

        {
            let mut stmt = conn.prepare(&format!(
                "SELECT c.entity_field, {CITE_COLUMNS} \
                 FROM citations c JOIN sources s ON s.id = c.source_id \
                 WHERE c.entity_id = ?1 ORDER BY c.entity_field, c.id"
            ))?;
            d.person_cites = stmt
                .query_map([id], |r| {
                    Ok(PersonCiteView {
                        field: r.get(0)?,
                        cite: cite_row(r, 1)?,
                    })
                })?
                .collect::<rusqlite::Result<_>>()?;
        }
        Ok(d)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::{CiteInput, ConfirmToken, NewField, PersonEdit, PersonField};
    use crate::vault::kdf::KdfParams;
    use crate::vault::{InitOptions, VaultName, VaultPaths};
    use secrecy::SecretString;

    fn vault() -> (tempfile::TempDir, Vault) {
        let tmp = tempfile::tempdir().unwrap();
        let pass = SecretString::from("Vq7!mR2#xLp9$wTz-ocean-lantern".to_string());
        let opts = InitOptions {
            kdf: Some(KdfParams::FLOOR),
            ..InitOptions::new(VaultName::new("P").unwrap())
        };
        let v = Vault::init(VaultPaths::in_dir(tmp.path()), &pass, opts)
            .unwrap()
            .vault;
        (tmp, v)
    }

    fn add(v: &Vault, edit: &PersonEdit) -> Uuid {
        let plan = v.plan_person_add(edit).unwrap();
        let token = ConfirmToken::from_human_confirmation(plan.sha256());
        v.apply(plan.confirm(token).unwrap()).unwrap().person
    }

    fn named(name: &str) -> PersonEdit {
        PersonEdit {
            set: vec![(PersonField::DisplayName, name.into())],
            ..Default::default()
        }
    }

    fn field(key: &str, value: &str) -> NewField {
        NewField {
            key: key.into(),
            value: value.into(),
            label: None,
            valid_from: None,
            valid_to: None,
        }
    }

    #[test]
    fn list_subtitle_prefers_employer_then_job_title_then_summary() {
        let (_t, v) = vault();
        let mut a = named("Avery Placeholder");
        a.add_fields = vec![field("job_title", "Buyer"), field("employer", "Example Co")];
        add(&v, &a);
        let mut b = named("Blake Sample");
        b.add_fields = vec![field("job_title", "Landlord")];
        add(&v, &b);
        let mut c = named("Casey Demo");
        c.set.push((PersonField::Summary, "Family".into()));
        add(&v, &c);
        add(&v, &named("Dana Nobody"));
        let rows = v.list_people(&ListOptions::default()).unwrap();
        let subs: Vec<Option<&str>> = rows.iter().map(|r| r.subtitle.as_deref()).collect();
        assert_eq!(
            subs,
            [Some("Example Co"), Some("Landlord"), Some("Family"), None]
        );
    }

    #[test]
    fn counts_split_lists_and_tags_and_skip_deleted_people() {
        let (_t, v) = vault();
        let mut a = named("A One");
        a.add_tags = vec!["work".into(), "clients".into()];
        add(&v, &a);
        let mut b = named("B Two");
        b.add_tags = vec!["work".into()];
        let b = add(&v, &b);
        let c = add(&v, &named("C Three"));
        let archive = PersonEdit {
            status: Some(PersonStatus::Archived),
            ..Default::default()
        };
        let plan = v.plan_person_edit(c, &archive).unwrap();
        let t = ConfirmToken::from_human_confirmation(plan.sha256());
        v.apply(plan.confirm(t).unwrap()).unwrap();
        let plan = v.plan_person_delete(b).unwrap();
        let t = ConfirmToken::from_human_confirmation(plan.sha256());
        v.apply(plan.confirm(t).unwrap()).unwrap();

        let now = chrono_now_ms();
        let counts = v.people_counts(now).unwrap();
        assert_eq!(
            (
                counts.active,
                counts.archived,
                counts.deleted,
                counts.recent
            ),
            (1, 1, 1, 2)
        );
        let tags: Vec<(&str, u32)> = counts
            .tags
            .iter()
            .map(|t| (t.name.as_str(), t.people))
            .collect();
        assert_eq!(tags, [("clients", 1), ("work", 1)]);
        // Nothing counts as recent from far in the future.
        let later = now + 365 * 24 * 60 * 60 * 1000;
        assert_eq!(v.people_counts(later).unwrap().recent, 0);
        let opts = ListOptions {
            updated_since: Some(later),
            ..Default::default()
        };
        assert!(v.list_people(&opts).unwrap().is_empty());
    }

    #[test]
    fn history_lists_each_confirmed_change_newest_first_and_cites_carry_their_source() {
        let (_t, v) = vault();
        let mut a = named("Jordan Sample");
        a.add_fields = vec![field("phone", "(503) 555-0142")];
        a.cite = Some(CiteInput {
            kind: "document".into(),
            title: "Business card".into(),
            uri: None,
            reliability: Some("B".into()),
            credibility: Some("confirmed".into()),
            locator: None,
        });
        let who = add(&v, &a);
        add(&v, &named("Somebody Else"));
        let mut e = PersonEdit {
            add_fields: vec![field("employer", "Example Logistics")],
            ..Default::default()
        };
        e.add_tags = vec!["work".into()];
        let plan = v.plan_person_edit(who, &e).unwrap();
        let t = ConfirmToken::from_human_confirmation(plan.sha256());
        v.apply(plan.confirm(t).unwrap()).unwrap();

        let h = v.person_history(who).unwrap();
        assert_eq!(h.len(), 2, "{h:?}");
        assert!(
            h[0].summary.starts_with("updated 1 person"),
            "{}",
            h[0].summary
        );
        assert!(
            h[1].summary.starts_with("created 1 person"),
            "{}",
            h[1].summary
        );
        assert!(h.iter().all(|x| x.origin == "cli" && x.action == "apply"));

        let d = v.person_detail(who, false).unwrap();
        let phone = d.fields.iter().find(|f| f.key == "phone").unwrap();
        assert_eq!(phone.value_type, "phone");
        assert_eq!(phone.cites.len(), 1);
        assert_eq!(phone.cites[0].reliability, "B");
        assert_eq!(phone.cites[0].credibility, "confirmed");
        assert_eq!(phone.cites[0].source_title, "Business card");
        assert!(phone.cites[0].source_added_ms > 0);
        assert_ne!(phone.cites[0].source_uuid, Uuid::nil());
    }

    #[test]
    fn a_plan_made_in_the_app_is_recorded_as_gui_and_rehashed() {
        let (_t, v) = vault();
        let plan = v.plan_person_add(&named("App Person")).unwrap();
        let before = plan.sha256().to_string();
        let plan = plan.from_gui().unwrap();
        assert_ne!(plan.sha256(), before);
        // A confirmation for the old hash no longer fits.
        let stale = ConfirmToken::from_human_confirmation(&before);
        assert!(plan.clone().confirm(stale).is_err());
        let t = ConfirmToken::from_human_confirmation(plan.sha256());
        let who = v.apply(plan.confirm(t).unwrap()).unwrap().person;
        let h = v.person_history(who).unwrap();
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].origin, "gui");
        let defs = v.field_defs().unwrap();
        assert!(
            defs.iter()
                .any(|d| d.key == "email" && d.value_type == "email")
        );
    }

    fn chrono_now_ms() -> i64 {
        i64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis(),
        )
        .unwrap()
    }
}

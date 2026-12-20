//! Apply a [`ConfirmedPlan`] in ONE `BEGIN IMMEDIATE` transaction and write the audit trail.

use std::collections::BTreeMap;

use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};
use serde_json::{Value, json};
use uuid::Uuid;

use super::model::{CiteSpec, ConfirmedPlan, Op, PersonField, Target};
use super::norm::norm_text;
use crate::error::{CoreError, Result};
use crate::vault::{Vault, now_ms};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApplyCounts {
    pub people_created: u32,
    pub people_updated: u32,
    pub aliases: u32,
    pub fields: u32,
    pub field_definitions: u32,
    pub sections: u32,
    pub tags: u32,
    pub notes: u32,
    pub relationships: u32,
    pub sources: u32,
    pub citations: u32,
    pub aliases_removed: u32,
    pub fields_removed: u32,
    pub tags_removed: u32,
    pub notes_removed: u32,
    pub citations_removed: u32,
    pub fields_cleared: u32,
    pub people_deleted: u32,
    pub people_restored: u32,
    pub links_removed: u32,
    pub status_changes: u32,
    pub people_purged: u32,
    pub sources_erased: u32,
    pub tags_erased: u32,
    pub history_redacted: u32,
    pub attachments_removed: u32,
    pub attachments: u32,
}

#[derive(Debug, Clone)]
pub struct ApplyOutcome {
    /// `None` when the plan had nothing to write (no audit row is made for a no-op).
    pub change_set: Option<Uuid>,
    pub person: Uuid,
    pub counts: ApplyCounts,
    /// After a purge: did the file scrub (vacuum + write-ahead-log truncate) finish? A `false`
    /// usually means another window still has the vault open. `None` for every other change.
    pub scrubbed: Option<bool>,
}

pub(crate) struct LogRow {
    pub(crate) op: &'static str,
    pub(crate) table: &'static str,
    pub(crate) reference: String,
    pub(crate) before: Option<Value>,
    pub(crate) after: Option<Value>,
}

pub(crate) enum CiteTarget {
    Entity(i64, PersonField),
    Alias(i64),
    Field(i64),
    Note(i64),
    Edge(i64),
}

/// The JSON stored in the audit log for one row. Rows about a person's aliases, fields, notes,
/// relationships and citations carry that person's id, so a later purge can find every row that
/// belongs to them. (The person's own rows are found by their reference; sources are shared.)
pub(crate) fn tagged(table: &str, v: &Option<Value>, person: Uuid) -> Option<String> {
    let v = v.as_ref()?;
    if table == "entities" || table == "sources" {
        return Some(v.to_string());
    }
    match v {
        Value::Object(m) => {
            let mut m = m.clone();
            m.insert("person".into(), json!(person.hyphenated().to_string()));
            Some(Value::Object(m).to_string())
        }
        other => Some(other.to_string()),
    }
}

/// Unique-constraint failures mean "someone else got there first"; anything else is a real error.
pub(crate) fn guard<T>(r: rusqlite::Result<T>) -> Result<T> {
    match r {
        Err(rusqlite::Error::SqliteFailure(f, _))
            if matches!(f.extended_code.get(), 2067 | 1555) =>
        {
            Err(CoreError::Conflict(
                "a row this plan would add already exists",
            ))
        }
        other => Ok(other?),
    }
}

pub(crate) fn exists(tx: &Transaction<'_>, sql: &str, p: impl rusqlite::Params) -> Result<bool> {
    Ok(tx.query_row(sql, p, |_| Ok(())).optional()?.is_some())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn add_citation(
    tx: &Transaction<'_>,
    source_id: i64,
    target: &CiteTarget,
    c: &CiteSpec,
    now: i64,
    logs: &mut Vec<LogRow>,
    counts: &mut ApplyCounts,
) -> Result<()> {
    let (col, id, field): (&str, i64, Option<&str>) = match target {
        CiteTarget::Entity(id, f) => ("entity_id", *id, Some(f.as_str())),
        CiteTarget::Alias(id) => ("alias_id", *id, None),
        CiteTarget::Field(id) => ("custom_field_id", *id, None),
        CiteTarget::Note(id) => ("note_id", *id, None),
        CiteTarget::Edge(id) => ("edge_id", *id, None),
    };
    // Same source, same fact, same grading: nothing to add.
    let dup = exists(
        tx,
        &format!(
            "SELECT 1 FROM citations WHERE source_id = ?1 AND {col} = ?2 AND COALESCE(entity_field,'') = COALESCE(?3,'') \
             AND credibility = ?4 AND COALESCE(locator,'') = COALESCE(?5,'') AND COALESCE(excerpt,'') = COALESCE(?6,'')"
        ),
        params![source_id, id, field, c.credibility, c.locator, c.excerpt],
    )?;
    if dup {
        return Ok(());
    }
    tx.execute(
        &format!(
            "INSERT INTO citations(source_id, {col}, entity_field, credibility, locator, excerpt, created_at) \
             VALUES (?1,?2,?3,?4,?5,?6,?7)"
        ),
        params![source_id, id, field, c.credibility, c.locator, c.excerpt, now],
    )?;
    let cid = tx.last_insert_rowid();
    counts.citations += 1;
    logs.push(LogRow {
        op: "insert",
        table: "citations",
        reference: format!("citations:{cid}"),
        before: None,
        after: Some(json!({"source_id": source_id, col: id, "entity_field": field, "credibility": c.credibility, "locator": c.locator, "excerpt": c.excerpt})),
    });
    Ok(())
}

/// Delete the citations of one alias or custom field (the foreign key would cascade anyway),
/// writing a log row for each so the audit trail shows what went. Returns how many.
pub(crate) fn remove_citations(
    tx: &Transaction<'_>,
    col: &str,
    id: i64,
    logs: &mut Vec<LogRow>,
) -> Result<u32> {
    let rows = {
        let mut stmt = tx.prepare(&format!(
            "SELECT id, source_id, credibility, locator, excerpt FROM citations WHERE {col} = ?1"
        ))?;
        let mapped = stmt.query_map([id], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, Option<String>>(4)?,
            ))
        })?;
        mapped.collect::<rusqlite::Result<Vec<_>>>()?
    };
    let mut n = 0u32;
    for (cid, sid, cred, loc, exc) in rows {
        tx.execute("DELETE FROM citations WHERE id = ?1", [cid])?;
        n += 1;
        logs.push(LogRow {
            op: "delete",
            table: "citations",
            reference: format!("citations:{cid}"),
            before: Some(
                json!({"source_id": sid, "credibility": cred, "locator": loc, "excerpt": exc}),
            ),
            after: None,
        });
    }
    Ok(n)
}

/// Same, for the citations about one named person field.
pub(crate) fn remove_person_citations(
    tx: &Transaction<'_>,
    entity_id: i64,
    field: PersonField,
    logs: &mut Vec<LogRow>,
) -> Result<u32> {
    let rows = {
        let mut stmt = tx.prepare(
            "SELECT id, source_id, credibility, locator, excerpt FROM citations WHERE entity_id = ?1 AND entity_field = ?2",
        )?;
        let mapped = stmt.query_map(params![entity_id, field.as_str()], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, Option<String>>(4)?,
            ))
        })?;
        mapped.collect::<rusqlite::Result<Vec<_>>>()?
    };
    let mut n = 0u32;
    for (cid, sid, cred, loc, exc) in rows {
        tx.execute("DELETE FROM citations WHERE id = ?1", [cid])?;
        n += 1;
        logs.push(LogRow {
            op: "delete",
            table: "citations",
            reference: format!("citations:{cid}"),
            before: Some(json!({"source_id": sid, "entity_field": field.as_str(), "credibility": cred, "locator": loc, "excerpt": exc})),
            after: None,
        });
    }
    Ok(n)
}

impl Vault {
    /// Write a confirmed plan. All or nothing.
    pub fn apply(&self, confirmed: ConfirmedPlan) -> Result<ApplyOutcome> {
        let plan = confirmed.plan;
        let plan_sha = plan.sha256.clone();
        let body = plan.body;
        let now = now_ms();
        if body.ops.iter().any(|o| matches!(o, Op::PersonPurge { .. })) {
            return self.apply_purge(&plan_sha, body, now);
        }
        let mut counts = ApplyCounts::default();
        let mut logs: Vec<LogRow> = Vec::new();

        let has_writes = body.ops.iter().any(Op::writes);
        let tx = Transaction::new_unchecked(self.conn(), TransactionBehavior::Immediate)?;

        // ---- the person
        let (person_uuid, mut entity_id): (Uuid, Option<i64>) = match &body.target {
            Target::Create { uuid } => {
                if exists(
                    &tx,
                    "SELECT 1 FROM entities WHERE uuid = ?1",
                    [uuid.hyphenated().to_string()],
                )? {
                    return Err(CoreError::Conflict("the new person's id is already in use"));
                }
                (*uuid, None)
            }
            Target::Merge {
                uuid,
                entity_id,
                expected_rev,
                deleted,
                ..
            } => {
                let row: Option<(i64, Option<i64>)> = tx
                    .query_row(
                        "SELECT rev, deleted_at FROM entities WHERE id = ?1",
                        [entity_id],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()?;
                match row {
                    Some((rev, gone)) if rev == *expected_rev && gone.is_some() == *deleted => {}
                    _ => {
                        return Err(CoreError::Conflict(
                            "the person was changed or removed after the plan was made",
                        ));
                    }
                }
                if !has_writes {
                    return Ok(ApplyOutcome {
                        change_set: None,
                        person: *uuid,
                        counts,
                        scrubbed: None,
                    });
                }
                let n = tx.execute(
                    "UPDATE entities SET rev = rev + 1, updated_at = ?1 WHERE id = ?2 AND rev = ?3",
                    params![now, entity_id, expected_rev],
                )?;
                if n != 1 {
                    return Err(CoreError::Conflict(
                        "the person was changed after the plan was made",
                    ));
                }
                counts.people_updated += 1;
                logs.push(LogRow {
                    op: "update",
                    table: "entities",
                    reference: uuid.hyphenated().to_string(),
                    before: Some(json!({"rev": expected_rev})),
                    after: Some(json!({"rev": expected_rev + 1})),
                });
                (*uuid, Some(*entity_id))
            }
        };

        let mut source_ids: BTreeMap<String, i64> = BTreeMap::new();
        let need_entity = || CoreError::Conflict("the plan is malformed");

        for op in &body.ops {
            match op {
                Op::Source {
                    key,
                    existing,
                    kind,
                    title,
                    uri,
                    content_sha256,
                    author,
                    published_on,
                    retrieved_at_ms,
                    reliability,
                    notes,
                } => {
                    let id = match existing {
                        Some(u) => tx
                            .query_row(
                                "SELECT id FROM sources WHERE uuid = ?1",
                                [u.hyphenated().to_string()],
                                |r| r.get(0),
                            )
                            .optional()?
                            .ok_or(CoreError::Conflict(
                                "a source this plan reuses no longer exists",
                            ))?,
                        None => {
                            let u = Uuid::now_v7();
                            guard(tx.execute(
                                "INSERT INTO sources(uuid, kind, title, uri, content_sha256, author, published_on, retrieved_at, reliability, notes, created_at) \
                                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
                                params![u.hyphenated().to_string(), kind, title, uri, content_sha256, author, published_on, retrieved_at_ms, reliability, notes, now],
                            ))?;
                            counts.sources += 1;
                            logs.push(LogRow {
                                op: "insert",
                                table: "sources",
                                reference: u.hyphenated().to_string(),
                                before: None,
                                after: Some(json!({"kind": kind, "title": title, "uri": uri, "content_sha256": content_sha256, "author": author, "published_on": published_on, "retrieved_at": retrieved_at_ms, "reliability": reliability, "notes": notes})),
                            });
                            tx.last_insert_rowid()
                        }
                    };
                    source_ids.insert(key.clone(), id);
                }
                Op::PersonCreate {
                    display_name,
                    given_name,
                    middle_name,
                    family_name,
                    name_suffix,
                    birth_date,
                    death_date,
                    summary,
                } => {
                    guard(tx.execute(
                        "INSERT INTO entities(uuid, kind, display_name, sort_key, summary, created_at, updated_at) VALUES (?1,'person',?2,?3,?4,?5,?5)",
                        params![person_uuid.hyphenated().to_string(), display_name, norm_text(display_name), summary, now],
                    ))?;
                    let id = tx.last_insert_rowid();
                    guard(tx.execute(
                        "INSERT INTO person_details(entity_id, given_name, middle_name, family_name, name_suffix, birth_date, death_date) VALUES (?1,?2,?3,?4,?5,?6,?7)",
                        params![id, given_name, middle_name, family_name, name_suffix, birth_date, death_date],
                    ))?;
                    entity_id = Some(id);
                    counts.people_created += 1;
                    logs.push(LogRow {
                        op: "insert",
                        table: "entities",
                        reference: person_uuid.hyphenated().to_string(),
                        before: None,
                        after: Some(json!({"kind": "person", "display_name": display_name, "summary": summary, "given_name": given_name, "middle_name": middle_name, "family_name": family_name, "name_suffix": name_suffix, "birth_date": birth_date, "death_date": death_date})),
                    });
                }
                Op::PersonSet { field, old, new } => {
                    let id = entity_id.ok_or_else(need_entity)?;
                    match field {
                        PersonField::DisplayName => {
                            tx.execute("UPDATE entities SET display_name = ?1, sort_key = ?2 WHERE id = ?3", params![new, norm_text(new), id])?;
                        }
                        PersonField::Summary => {
                            tx.execute(
                                "UPDATE entities SET summary = ?1 WHERE id = ?2",
                                params![new, id],
                            )?;
                        }
                        other => {
                            let col = match other {
                                PersonField::GivenName => "given_name",
                                PersonField::MiddleName => "middle_name",
                                PersonField::FamilyName => "family_name",
                                PersonField::NameSuffix => "name_suffix",
                                PersonField::BirthDate => "birth_date",
                                _ => "death_date",
                            };
                            tx.execute(
                                "INSERT OR IGNORE INTO person_details(entity_id) VALUES (?1)",
                                [id],
                            )?;
                            tx.execute(
                                &format!(
                                    "UPDATE person_details SET {col} = ?1 WHERE entity_id = ?2"
                                ),
                                params![new, id],
                            )?;
                        }
                    }
                    logs.push(LogRow {
                        op: "update",
                        table: "entities",
                        reference: person_uuid.hyphenated().to_string(),
                        before: Some(json!({ field.as_str(): old })),
                        after: Some(json!({ field.as_str(): new })),
                    });
                }
                Op::Alias {
                    kind,
                    value,
                    norm,
                    platform,
                    valid_from,
                    valid_to,
                    existing,
                    cites,
                } => {
                    let eid = entity_id.ok_or_else(need_entity)?;
                    let id = match existing {
                        Some(id) => {
                            if !exists(
                                &tx,
                                "SELECT 1 FROM aliases WHERE id = ?1 AND entity_id = ?2",
                                params![id, eid],
                            )? {
                                return Err(CoreError::Conflict(
                                    "an alias this plan relies on was removed",
                                ));
                            }
                            *id
                        }
                        None => {
                            guard(tx.execute(
                                "INSERT INTO aliases(entity_id, kind, value, norm_value, platform, valid_from, valid_to, created_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
                                params![eid, kind, value, norm, platform, valid_from, valid_to, now],
                            ))?;
                            let id = tx.last_insert_rowid();
                            counts.aliases += 1;
                            logs.push(LogRow { op: "insert", table: "aliases", reference: format!("aliases:{id}"), before: None, after: Some(json!({"kind": kind, "value": value, "platform": platform, "valid_from": valid_from, "valid_to": valid_to})) });
                            id
                        }
                    };
                    for c in cites {
                        let sid = *source_ids.get(&c.source).ok_or_else(need_entity)?;
                        add_citation(
                            &tx,
                            sid,
                            &CiteTarget::Alias(id),
                            c,
                            now,
                            &mut logs,
                            &mut counts,
                        )?;
                    }
                }
                Op::Field {
                    key,
                    label,
                    value,
                    norm,
                    ref_person,
                    valid_from,
                    valid_to,
                    existing,
                    cites,
                } => {
                    let eid = entity_id.ok_or_else(need_entity)?;
                    let ref_id = if let Some(uuid) = ref_person {
                        let current: Option<(i64, String)> = tx.query_row("SELECT id, display_name FROM entities WHERE uuid = ?1 AND kind = 'person' AND deleted_at IS NULL", [uuid.to_string()], |r| Ok((r.get(0)?, r.get(1)?))).optional()?;
                        match current {
                            Some((id, name)) if id != eid && name == *value => Some(id),
                            _ => {
                                return Err(CoreError::Conflict(
                                    "the referenced person was changed or removed",
                                ));
                            }
                        }
                    } else {
                        None
                    };
                    let id = match existing {
                        Some(id) => {
                            if !exists(
                                &tx,
                                "SELECT 1 FROM custom_fields WHERE id = ?1 AND entity_id = ?2",
                                params![id, eid],
                            )? {
                                return Err(CoreError::Conflict(
                                    "a field this plan relies on was removed",
                                ));
                            }
                            *id
                        }
                        None => {
                            guard(tx.execute(
                                "INSERT INTO custom_fields(entity_id, field_key, value, norm_value, label, valid_from, valid_to, created_at, updated_at, ref_entity_id) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?8,?9)",
                                params![eid, key, value, norm, label, valid_from, valid_to, now, ref_id],
                            ))?;
                            let id = tx.last_insert_rowid();
                            counts.fields += 1;
                            logs.push(LogRow { op: "insert", table: "custom_fields", reference: format!("custom_fields:{id}"), before: None, after: Some(json!({"field_key": key, "value": value, "label": label, "valid_from": valid_from, "valid_to": valid_to, "ref_person": ref_person})) });
                            id
                        }
                    };
                    for c in cites {
                        let sid = *source_ids.get(&c.source).ok_or_else(need_entity)?;
                        add_citation(
                            &tx,
                            sid,
                            &CiteTarget::Field(id),
                            c,
                            now,
                            &mut logs,
                            &mut counts,
                        )?;
                    }
                }
                Op::SectionCreate { name } => {
                    guard(tx.execute("INSERT INTO field_sections(name, sort_order, created_at) VALUES (?1, COALESCE((SELECT MAX(sort_order) + 1 FROM field_sections), 0), ?2)", params![name, now]))?;
                    logs.push(LogRow {
                        op: "insert",
                        table: "field_sections",
                        reference: format!("field_sections:{}", tx.last_insert_rowid()),
                        before: None,
                        after: Some(json!({"name": name})),
                    });
                    counts.sections += 1;
                }
                Op::FieldDefine {
                    key,
                    label,
                    value_type,
                    section,
                    options,
                    scope,
                    scope_tag,
                    scope_person,
                } => {
                    let section_id = section
                        .as_ref()
                        .map(|name| {
                            tx.query_row(
                                "SELECT id FROM field_sections WHERE name = ?1",
                                [name],
                                |r| r.get::<_, i64>(0),
                            )
                        })
                        .transpose()?;
                    let tag_id = scope_tag
                        .as_ref()
                        .map(|tag| {
                            tx.query_row("SELECT id FROM tags WHERE name = ?1", [tag], |r| {
                                r.get::<_, i64>(0)
                            })
                        })
                        .transpose()?;
                    let scope_id = scope_person
                        .map(|u| {
                            tx.query_row(
                                "SELECT id FROM entities WHERE uuid = ?1 AND deleted_at IS NULL",
                                [u.to_string()],
                                |r| r.get::<_, i64>(0),
                            )
                        })
                        .transpose()?;
                    let options_json = if value_type == "choice" {
                        Some(serde_json::to_string(options).map_err(|_| CoreError::Crypto)?)
                    } else {
                        None
                    };
                    guard(tx.execute("INSERT INTO field_defs(key, label, value_type, section_id, options_json, scope, scope_tag_id, scope_entity_id, created_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)", params![key, label, value_type, section_id, options_json, scope, tag_id, scope_id, now]))?;
                    logs.push(LogRow { op: "insert", table: "field_defs", reference: key.clone(), before: None, after: Some(json!({"label": label, "type": value_type, "section": section, "options": options, "scope": scope, "scope_tag": scope_tag, "scope_person": scope_person})) });
                    counts.field_definitions += 1;
                }
                Op::Tag { name, linked, .. } => {
                    let eid = entity_id.ok_or_else(need_entity)?;
                    if *linked {
                        continue;
                    }
                    tx.execute(
                        "INSERT OR IGNORE INTO tags(name, created_at) VALUES (?1, ?2)",
                        params![name, now],
                    )?;
                    let tag_id: i64 =
                        tx.query_row("SELECT id FROM tags WHERE name = ?1", [name], |r| r.get(0))?;
                    let n = tx.execute("INSERT OR IGNORE INTO entity_tags(entity_id, tag_id, created_at) VALUES (?1,?2,?3)", params![eid, tag_id, now])?;
                    if n == 1 {
                        counts.tags += 1;
                        logs.push(LogRow {
                            op: "insert",
                            table: "entity_tags",
                            reference: format!("entity_tags:{eid}:{tag_id}"),
                            before: None,
                            after: Some(json!({"tag": name})),
                        });
                    }
                }
                Op::Note {
                    title,
                    body: text,
                    pinned,
                    existing,
                    cites,
                } => {
                    let eid = entity_id.ok_or_else(need_entity)?;
                    let id = match existing {
                        Some(id) => {
                            if !exists(
                                &tx,
                                "SELECT 1 FROM notes WHERE id = ?1 AND entity_id = ?2 AND deleted_at IS NULL",
                                params![id, eid],
                            )? {
                                return Err(CoreError::Conflict(
                                    "a note this plan relies on was removed",
                                ));
                            }
                            *id
                        }
                        None => {
                            let u = Uuid::now_v7();
                            guard(tx.execute(
                                "INSERT INTO notes(uuid, entity_id, title, body_md, pinned, created_at, updated_at) VALUES (?1,?2,?3,?4,?5,?6,?6)",
                                params![u.hyphenated().to_string(), eid, title, text, i64::from(*pinned), now],
                            ))?;
                            counts.notes += 1;
                            logs.push(LogRow {
                                op: "insert",
                                table: "notes",
                                reference: u.hyphenated().to_string(),
                                before: None,
                                after: Some(
                                    json!({"title": title, "body_md": text, "pinned": pinned}),
                                ),
                            });
                            tx.last_insert_rowid()
                        }
                    };
                    for c in cites {
                        let sid = *source_ids.get(&c.source).ok_or_else(need_entity)?;
                        add_citation(
                            &tx,
                            sid,
                            &CiteTarget::Note(id),
                            c,
                            now,
                            &mut logs,
                            &mut counts,
                        )?;
                    }
                }
                Op::Edge {
                    edge_type,
                    other_id,
                    description,
                    valid_from,
                    valid_to,
                    weight,
                    existing,
                    cites,
                    other_uuid,
                    ..
                } => {
                    let eid = entity_id.ok_or_else(need_entity)?;
                    if !exists(
                        &tx,
                        "SELECT 1 FROM entities WHERE id = ?1 AND kind = 'person' AND deleted_at IS NULL",
                        [other_id],
                    )? {
                        return Err(CoreError::Conflict(
                            "a related person was removed after the plan was made",
                        ));
                    }
                    let id = match existing {
                        Some(id) => {
                            if !exists(&tx, "SELECT 1 FROM edges WHERE id = ?1", [id])? {
                                return Err(CoreError::Conflict(
                                    "a relationship this plan relies on was removed",
                                ));
                            }
                            *id
                        }
                        None => {
                            let symmetric: bool = tx.query_row(
                                "SELECT symmetric FROM edge_types WHERE key = ?1",
                                [edge_type],
                                |r| Ok(r.get::<_, i64>(0)? != 0),
                            )?;
                            let (from, to) = if symmetric && eid > *other_id {
                                (*other_id, eid)
                            } else {
                                (eid, *other_id)
                            };
                            let u = Uuid::now_v7();
                            guard(tx.execute(
                                "INSERT INTO edges(uuid, from_entity_id, to_entity_id, edge_type, valid_from, valid_to, weight, description, created_at, updated_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?9)",
                                params![u.hyphenated().to_string(), from, to, edge_type, valid_from, valid_to, weight, description, now],
                            ))?;
                            counts.relationships += 1;
                            logs.push(LogRow { op: "insert", table: "edges", reference: u.hyphenated().to_string(), before: None, after: Some(json!({"edge_type": edge_type, "other": other_uuid.hyphenated().to_string(), "description": description, "valid_from": valid_from, "valid_to": valid_to, "weight": weight})) });
                            tx.last_insert_rowid()
                        }
                    };
                    for c in cites {
                        let sid = *source_ids.get(&c.source).ok_or_else(need_entity)?;
                        add_citation(
                            &tx,
                            sid,
                            &CiteTarget::Edge(id),
                            c,
                            now,
                            &mut logs,
                            &mut counts,
                        )?;
                    }
                }
                Op::PersonCite { field, cite } => {
                    let eid = entity_id.ok_or_else(need_entity)?;
                    let sid = *source_ids.get(&cite.source).ok_or_else(need_entity)?;
                    add_citation(
                        &tx,
                        sid,
                        &CiteTarget::Entity(eid, *field),
                        cite,
                        now,
                        &mut logs,
                        &mut counts,
                    )?;
                }
                Op::PersonClear { field, old, .. } => {
                    let id = entity_id.ok_or_else(need_entity)?;
                    let removed = remove_person_citations(&tx, id, *field, &mut logs)?;
                    counts.citations_removed += removed;
                    match field {
                        PersonField::DisplayName => {
                            return Err(CoreError::Conflict("the display name cannot be cleared"));
                        }
                        PersonField::Summary => {
                            tx.execute("UPDATE entities SET summary = NULL WHERE id = ?1", [id])?;
                        }
                        other => {
                            let col = match other {
                                PersonField::GivenName => "given_name",
                                PersonField::MiddleName => "middle_name",
                                PersonField::FamilyName => "family_name",
                                PersonField::NameSuffix => "name_suffix",
                                PersonField::BirthDate => "birth_date",
                                _ => "death_date",
                            };
                            tx.execute(
                                &format!(
                                    "UPDATE person_details SET {col} = NULL WHERE entity_id = ?1"
                                ),
                                [id],
                            )?;
                        }
                    }
                    counts.fields_cleared += 1;
                    logs.push(LogRow {
                        op: "update",
                        table: "entities",
                        reference: person_uuid.hyphenated().to_string(),
                        before: Some(json!({ field.as_str(): old })),
                        after: Some(json!({ field.as_str(): Value::Null })),
                    });
                }
                Op::AliasRemove {
                    id,
                    kind,
                    value,
                    platform,
                    ..
                } => {
                    let eid = entity_id.ok_or_else(need_entity)?;
                    if !exists(
                        &tx,
                        "SELECT 1 FROM aliases WHERE id = ?1 AND entity_id = ?2",
                        params![id, eid],
                    )? {
                        return Err(CoreError::Conflict(
                            "an alias this plan removes is already gone",
                        ));
                    }
                    counts.citations_removed += remove_citations(&tx, "alias_id", *id, &mut logs)?;
                    tx.execute("DELETE FROM aliases WHERE id = ?1", [id])?;
                    counts.aliases_removed += 1;
                    logs.push(LogRow {
                        op: "delete",
                        table: "aliases",
                        reference: format!("aliases:{id}"),
                        before: Some(json!({"kind": kind, "value": value, "platform": platform})),
                        after: None,
                    });
                }
                Op::FieldRemove {
                    id,
                    key,
                    label,
                    value,
                    ref_person,
                    ..
                } => {
                    let eid = entity_id.ok_or_else(need_entity)?;
                    if !exists(
                        &tx,
                        "SELECT 1 FROM custom_fields WHERE id = ?1 AND entity_id = ?2",
                        params![id, eid],
                    )? {
                        return Err(CoreError::Conflict(
                            "a field this plan removes is already gone",
                        ));
                    }
                    counts.citations_removed +=
                        remove_citations(&tx, "custom_field_id", *id, &mut logs)?;
                    tx.execute("DELETE FROM custom_fields WHERE id = ?1", [id])?;
                    counts.fields_removed += 1;
                    logs.push(LogRow {
                        op: "delete",
                        table: "custom_fields",
                        reference: format!("custom_fields:{id}"),
                        before: Some(json!({"field_key": key, "value": value, "label": label, "ref_person": ref_person})),
                        after: None,
                    });
                }
                Op::TagUnlink { tag_id, name } => {
                    let eid = entity_id.ok_or_else(need_entity)?;
                    let n = tx.execute(
                        "DELETE FROM entity_tags WHERE entity_id = ?1 AND tag_id = ?2",
                        params![eid, tag_id],
                    )?;
                    if n != 1 {
                        return Err(CoreError::Conflict(
                            "a tag this plan removes is already gone",
                        ));
                    }
                    counts.tags_removed += 1;
                    logs.push(LogRow {
                        op: "delete",
                        table: "entity_tags",
                        reference: format!("entity_tags:{eid}:{tag_id}"),
                        before: Some(json!({"tag": name})),
                        after: None,
                    });
                }
                Op::NoteRemove {
                    id, uuid, title, ..
                } => {
                    let eid = entity_id.ok_or_else(need_entity)?;
                    let n = tx.execute(
                        "UPDATE notes SET deleted_at = ?1, updated_at = ?1, rev = rev + 1 \
                         WHERE id = ?2 AND entity_id = ?3 AND deleted_at IS NULL",
                        params![now, id, eid],
                    )?;
                    if n != 1 {
                        return Err(CoreError::Conflict(
                            "a note this plan removes is already gone",
                        ));
                    }
                    counts.notes_removed += 1;
                    logs.push(LogRow {
                        op: "update",
                        table: "notes",
                        reference: uuid.hyphenated().to_string(),
                        before: Some(json!({"title": title, "deleted": false})),
                        after: Some(json!({"deleted": true})),
                    });
                }
                Op::PersonDelete { .. } => {
                    let id = entity_id.ok_or_else(need_entity)?;
                    tx.execute(
                        "UPDATE entities SET deleted_at = ?1 WHERE id = ?2 AND deleted_at IS NULL",
                        params![now, id],
                    )?;
                    counts.people_deleted += 1;
                    logs.push(LogRow {
                        op: "update",
                        table: "entities",
                        reference: person_uuid.hyphenated().to_string(),
                        before: Some(json!({"deleted": false})),
                        after: Some(json!({"deleted": true})),
                    });
                }
                Op::StatusSet { old, new } => {
                    let id = entity_id.ok_or_else(need_entity)?;
                    let n = tx.execute(
                        "UPDATE entities SET status = ?1 WHERE id = ?2 AND status = ?3",
                        params![new, id, old],
                    )?;
                    if n != 1 {
                        return Err(CoreError::Conflict(
                            "the person's status changed after the plan was made",
                        ));
                    }
                    counts.status_changes += 1;
                    logs.push(LogRow {
                        op: "update",
                        table: "entities",
                        reference: person_uuid.hyphenated().to_string(),
                        before: Some(json!({"status": old})),
                        after: Some(json!({"status": new})),
                    });
                }
                Op::LinkRemove {
                    id,
                    edge_type,
                    other_uuid,
                    ..
                } => {
                    let eid = entity_id.ok_or_else(need_entity)?;
                    let uuid: Option<String> = tx
                        .query_row(
                            "SELECT uuid FROM edges WHERE id = ?1 AND (from_entity_id = ?2 OR to_entity_id = ?2)",
                            params![id, eid],
                            |r| r.get(0),
                        )
                        .optional()?;
                    let Some(uuid) = uuid else {
                        return Err(CoreError::Conflict(
                            "a relationship this plan removes is already gone",
                        ));
                    };
                    counts.citations_removed += remove_citations(&tx, "edge_id", *id, &mut logs)?;
                    tx.execute("DELETE FROM edges WHERE id = ?1", [id])?;
                    counts.links_removed += 1;
                    logs.push(LogRow {
                        op: "delete",
                        table: "edges",
                        reference: uuid,
                        before: Some(json!({"edge_type": edge_type, "other": other_uuid.hyphenated().to_string()})),
                        after: None,
                    });
                }
                Op::PersonPurge { .. } => {
                    return Err(CoreError::Conflict("the plan is malformed"));
                }
                Op::PersonRestore => {
                    let id = entity_id.ok_or_else(need_entity)?;
                    tx.execute(
                        "UPDATE entities SET deleted_at = NULL WHERE id = ?1 AND deleted_at IS NOT NULL",
                        [id],
                    )?;
                    counts.people_restored += 1;
                    logs.push(LogRow {
                        op: "update",
                        table: "entities",
                        reference: person_uuid.hyphenated().to_string(),
                        before: Some(json!({"deleted": true})),
                        after: Some(json!({"deleted": false})),
                    });
                }
            }
        }

        // ---- audit trail (counts only in the summary)
        let cs_uuid = Uuid::now_v7();
        let c = &counts;
        let verb = if c.people_created > 0 {
            "created 1 person"
        } else if c.people_deleted > 0 {
            "deleted 1 person"
        } else if c.people_restored > 0 {
            "restored 1 person"
        } else {
            "updated 1 person"
        };
        let mut summary = format!(
            "{verb}; {} aliases, {} fields, {} tags, {} notes, {} relationships, {} sources, {} citations",
            c.aliases, c.fields, c.tags, c.notes, c.relationships, c.sources, c.citations
        );
        for (n, label) in [
            (c.field_definitions, "field definitions"),
            (c.sections, "sections"),
            (c.aliases_removed, "aliases removed"),
            (c.fields_removed, "fields removed"),
            (c.tags_removed, "tags removed"),
            (c.notes_removed, "notes removed"),
            (c.citations_removed, "citations removed"),
            (c.fields_cleared, "person fields cleared"),
            (c.links_removed, "relationships removed"),
            (c.status_changes, "status changes"),
        ] {
            if n > 0 {
                summary.push_str(&format!(", {n} {label}"));
            }
        }
        tx.execute(
            "INSERT INTO change_sets(uuid, origin, action, plan_sha256, input_sha256, summary, confirmed_at) VALUES (?1,?2,'apply',?3,?4,?5,?6)",
            params![cs_uuid.hyphenated().to_string(), body.origin, plan_sha, body.input_sha256, summary, now],
        )?;
        let cs_id = tx.last_insert_rowid();
        for l in &logs {
            tx.execute(
                "INSERT INTO change_log(change_set_id, op, entity, entity_ref, before_json, after_json) VALUES (?1,?2,?3,?4,?5,?6)",
                params![cs_id, l.op, l.table, l.reference, tagged(l.table, &l.before, person_uuid), tagged(l.table, &l.after, person_uuid)],
            )?;
        }
        tx.commit()?;
        tracing::info!(change_set = %cs_uuid, people = counts.people_created + counts.people_updated, "plan applied");
        Ok(ApplyOutcome {
            change_set: Some(cs_uuid),
            person: person_uuid,
            counts,
            scrubbed: None,
        })
    }
}

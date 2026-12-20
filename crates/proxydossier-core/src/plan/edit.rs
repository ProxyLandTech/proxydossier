//! Editing a person that is already in the vault (`pd person edit | alias | field | tag | note |
//! rm | restore`). Same rule as an import: these functions only *build* a [`Plan`]; nothing is
//! written until a human confirms it.
//!
//! Additions and changed values reuse the import machinery (one set of validation and normal
//! forms). Removals, clears, delete and restore are resolved here, against the stored rows.
//! Every problem is reported by place and fixed message, never by value.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{Connection, OptionalExtension, params};
use uuid::Uuid;

use super::build::BuildOptions;
use super::model::{Op, PersonField, PersonStatus, Plan, PlanBody, Target};
use super::norm::{check_value, norm_text, norm_value};
use super::template::{
    AliasSection, CiteSection, FieldSection, Issue, NoteSection, PersonSection, PersonTemplate,
    RelationshipSection, SCHEMA, Severity, SourceSection, TargetSection,
};
use crate::error::{CoreError, Result};
use crate::vault::Vault;

#[derive(Debug, Clone)]
pub struct NewAlias {
    pub kind: String,
    pub value: String,
    pub platform: Option<String>,
    pub valid_from: Option<String>,
    pub valid_to: Option<String>,
}

#[derive(Debug, Clone)]
pub struct NewField {
    pub key: String,
    pub value: String,
    pub label: Option<String>,
    pub valid_from: Option<String>,
    pub valid_to: Option<String>,
}

#[derive(Debug, Clone)]
pub struct NewNote {
    pub title: Option<String>,
    pub body: String,
    pub pinned: bool,
}

/// A relationship to add. `to` is the other person (already resolved by the caller).
#[derive(Debug, Clone)]
pub struct NewLink {
    pub edge_type: String,
    pub to: Uuid,
    pub description: Option<String>,
    pub valid_from: Option<String>,
    pub valid_to: Option<String>,
}

/// Which relationship to remove: the type as read from this person's side, and the other person.
#[derive(Debug, Clone)]
pub struct LinkRef {
    pub edge_type: String,
    pub other: Uuid,
}

/// Where the facts in one edit came from. Every fact the edit adds or sets cites this source.
#[derive(Debug, Clone)]
pub struct CiteInput {
    /// `url`, `document`, `record`, ... (see `SOURCE_KINDS`).
    pub kind: String,
    pub title: String,
    pub uri: Option<String>,
    /// Source reliability A-F (default F: cannot be judged).
    pub reliability: Option<String>,
    /// `confirmed`, `probable`, `possible`, `doubtful`, `improbable` or `unknown`.
    pub credibility: Option<String>,
    /// Page, timestamp or selector inside the source.
    pub locator: Option<String>,
}

/// Which alias to remove: its value, plus the kind and platform when the value alone is ambiguous.
#[derive(Debug, Clone)]
pub struct AliasRef {
    pub value: String,
    pub kind: Option<String>,
    pub platform: Option<String>,
}

#[derive(Debug, Clone)]
pub struct FieldRef {
    pub key: String,
    pub value: String,
}

/// Everything one edit may do to one person. Any mix is allowed; all of it is one plan.
#[derive(Debug, Clone, Default)]
pub struct PersonEdit {
    /// New values for name parts, dates and summary.
    pub set: Vec<(PersonField, String)>,
    /// Optional person fields to empty (never the display name).
    pub clear: Vec<PersonField>,
    pub add_tags: Vec<String>,
    pub add_aliases: Vec<NewAlias>,
    pub add_fields: Vec<NewField>,
    pub define_fields: Vec<super::NewFieldDef>,
    pub create_sections: Vec<String>,
    pub add_notes: Vec<NewNote>,
    pub remove_tags: Vec<String>,
    pub remove_aliases: Vec<AliasRef>,
    pub remove_fields: Vec<FieldRef>,
    /// Note ids: a full UUID or the first 8 or more characters, as `pd person show` prints them.
    pub remove_notes: Vec<String>,
    pub add_links: Vec<NewLink>,
    pub remove_links: Vec<LinkRef>,
    pub status: Option<PersonStatus>,
    /// Cite this source for everything the edit adds or sets.
    pub cite: Option<CiteInput>,
}

fn err(issues: &mut Vec<Issue>, path: String, msg: &str) {
    issues.push(Issue::error(path, msg));
}

fn to_u32(n: i64) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

fn scalar(conn: &Connection, sql: &str, p: impl rusqlite::Params) -> Result<u32> {
    Ok(to_u32(conn.query_row(sql, p, |r| r.get::<_, i64>(0))?))
}

/// The column that holds an optional person field. Fixed text only: it is spliced into SQL.
fn current_value_sql(f: PersonField) -> &'static str {
    match f {
        PersonField::DisplayName => "SELECT display_name FROM entities WHERE id = ?1",
        PersonField::Summary => "SELECT summary FROM entities WHERE id = ?1",
        PersonField::GivenName => "SELECT given_name FROM person_details WHERE entity_id = ?1",
        PersonField::MiddleName => "SELECT middle_name FROM person_details WHERE entity_id = ?1",
        PersonField::FamilyName => "SELECT family_name FROM person_details WHERE entity_id = ?1",
        PersonField::NameSuffix => "SELECT name_suffix FROM person_details WHERE entity_id = ?1",
        PersonField::BirthDate => "SELECT birth_date FROM person_details WHERE entity_id = ?1",
        PersonField::DeathDate => "SELECT death_date FROM person_details WHERE entity_id = ?1",
    }
}

impl PersonEdit {
    /// Can anything in this edit carry a citation?
    fn is_citable(&self) -> bool {
        !self.set.is_empty()
            || !self.add_aliases.is_empty()
            || !self.add_fields.is_empty()
            || self.define_fields.iter().any(|d| d.value.is_some())
            || !self.add_notes.is_empty()
            || !self.add_links.is_empty()
    }

    fn cites(&self, field: Option<&str>) -> Vec<CiteSection> {
        match &self.cite {
            Some(c) => vec![CiteSection {
                field: field.map(str::to_string),
                source: SOURCE_KEY.into(),
                credibility: c.credibility.clone(),
                locator: c.locator.clone(),
                excerpt: None,
            }],
            None => Vec::new(),
        }
    }

    /// The edit as an import template: merge into `merge`, or create a new person.
    fn to_template(&self, merge: Option<Uuid>) -> PersonTemplate {
        let mut p = PersonSection {
            mode: Some(if merge.is_some() { "merge" } else { "create" }.into()),
            uuid: merge.map(|u| u.hyphenated().to_string()),
            tags: self.add_tags.clone(),
            ..Default::default()
        };
        for (f, v) in &self.set {
            let v = Some(v.clone());
            match f {
                PersonField::DisplayName => p.display_name = v,
                PersonField::Summary => p.summary = v,
                PersonField::GivenName => p.given_name = v,
                PersonField::MiddleName => p.middle_name = v,
                PersonField::FamilyName => p.family_name = v,
                PersonField::NameSuffix => p.name_suffix = v,
                PersonField::BirthDate => p.birth_date = v,
                PersonField::DeathDate => p.death_date = v,
            }
            p.cite.extend(self.cites(Some(f.as_str())));
        }
        let mut sources = BTreeMap::new();
        if let (Some(c), true) = (&self.cite, self.is_citable()) {
            sources.insert(
                SOURCE_KEY.to_string(),
                SourceSection {
                    kind: c.kind.clone(),
                    title: c.title.clone(),
                    uri: c.uri.clone(),
                    content_sha256: None,
                    author: None,
                    published_on: None,
                    retrieved_at: None,
                    reliability: c.reliability.clone(),
                    notes: None,
                },
            );
        } else {
            p.cite.clear();
        }
        let cite_here = self.cite.is_some() && self.is_citable();
        let cites = |field: Option<&str>| {
            if cite_here {
                self.cites(field)
            } else {
                Vec::new()
            }
        };
        PersonTemplate {
            schema: SCHEMA.into(),
            person: p,
            aliases: self
                .add_aliases
                .iter()
                .map(|a| AliasSection {
                    kind: a.kind.clone(),
                    value: a.value.clone(),
                    platform: a.platform.clone(),
                    valid_from: a.valid_from.clone(),
                    valid_to: a.valid_to.clone(),
                    cite: cites(None),
                })
                .collect(),
            fields: self
                .add_fields
                .iter()
                .map(|f| FieldSection {
                    key: f.key.clone(),
                    value: toml::Value::String(f.value.clone()),
                    label: f.label.clone(),
                    valid_from: f.valid_from.clone(),
                    valid_to: f.valid_to.clone(),
                    cite: cites(None),
                })
                .collect(),
            notes: self
                .add_notes
                .iter()
                .map(|n| NoteSection {
                    title: n.title.clone(),
                    body: n.body.clone(),
                    pinned: n.pinned,
                    cite: cites(None),
                })
                .collect(),
            relationships: self
                .add_links
                .iter()
                .map(|l| RelationshipSection {
                    edge_type: l.edge_type.clone(),
                    to: TargetSection {
                        name: None,
                        uuid: Some(l.to.hyphenated().to_string()),
                    },
                    description: l.description.clone(),
                    valid_from: l.valid_from.clone(),
                    valid_to: l.valid_to.clone(),
                    weight: None,
                    cite: cites(None),
                })
                .collect(),
            sources,
        }
    }

    fn with_definitions(
        &self,
        vault: &Vault,
        who: Option<Uuid>,
    ) -> Result<(PersonTemplate, Vec<Op>)> {
        let ops = vault.field_definition_ops(who, &self.create_sections, &self.define_fields)?;
        let mut tpl = self.to_template(who);
        let keys = ops.iter().filter_map(|op| match op {
            Op::FieldDefine { key, .. } => Some(key),
            _ => None,
        });
        for (key, def) in keys.zip(&self.define_fields) {
            if let Some(value) = &def.value {
                tpl.fields.push(FieldSection {
                    key: key.clone(),
                    value: toml::Value::String(value.clone()),
                    label: None,
                    valid_from: None,
                    valid_to: None,
                    cite: self.cites(None),
                });
            }
        }
        Ok((tpl, ops))
    }
}

/// The key the one source of an edit goes under in the template it is turned into.
const SOURCE_KEY: &str = "cli";

impl Vault {
    /// `(entity id, rev, display name)` of one person, live or (for a restore) soft-deleted.
    fn person_row(&self, who: Uuid, deleted: bool) -> Result<(i64, i64, String)> {
        let sql = if deleted {
            "SELECT id, rev, display_name FROM entities WHERE uuid = ?1 AND kind = 'person' AND deleted_at IS NOT NULL"
        } else {
            "SELECT id, rev, display_name FROM entities WHERE uuid = ?1 AND kind = 'person' AND deleted_at IS NULL"
        };
        self.conn()
            .query_row(sql, [who.hyphenated().to_string()], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .optional()?
            .ok_or(CoreError::InvalidQuery("no person has that id"))
    }

    /// Plan an edit of one live person. Errors with [`CoreError::Validation`] listing every
    /// problem found, so one run shows them all.
    pub fn plan_person_edit(&self, who: Uuid, edit: &PersonEdit) -> Result<Plan> {
        let conn = self.conn();
        let (eid, _rev, _name) = self.person_row(who, false)?;
        let mut issues: Vec<Issue> = Vec::new();

        // ---- additions and new values: the import pipeline does the validating
        if edit.cite.is_some() && !edit.is_citable() {
            err(
                &mut issues,
                "cite".into(),
                "nothing in this edit can carry a source (tags and removals cannot)",
            );
        }
        let (tpl, definitions) = edit.with_definitions(self, Some(who))?;
        let built = match self.plan_from_template_with_defs(
            &tpl,
            &BuildOptions {
                merge_into: Some(who),
                base_dir: None,
            },
            None,
            definitions,
        ) {
            Ok(b) => Some(b),
            Err(CoreError::Validation(i)) => {
                issues.extend(i);
                None
            }
            Err(e) => return Err(e),
        };
        // add and remove in one edit must not disagree about relationships
        let added_links: BTreeSet<(String, Uuid)> = edit
            .add_links
            .iter()
            .map(|l| (l.edge_type.clone(), l.to))
            .collect();

        // ---- removals, resolved against the stored rows
        let mut ops: Vec<Op> = Vec::new();

        let mut cleared: BTreeSet<&'static str> = BTreeSet::new();
        for (i, f) in edit.clear.iter().enumerate() {
            let path = format!("clear[{i}]");
            if *f == PersonField::DisplayName {
                err(
                    &mut issues,
                    path,
                    "the display name cannot be cleared; set a new one instead",
                );
                continue;
            }
            if edit.set.iter().any(|(g, _)| g == f) {
                err(&mut issues, path, "this field is both set and cleared");
                continue;
            }
            if !cleared.insert(f.as_str()) {
                continue;
            }
            let old: Option<String> = conn
                .query_row(current_value_sql(*f), [eid], |r| {
                    r.get::<_, Option<String>>(0)
                })
                .optional()?
                .flatten();
            if let Some(old) = old {
                let citations = scalar(
                    conn,
                    "SELECT count(*) FROM citations WHERE entity_id = ?1 AND entity_field = ?2",
                    params![eid, f.as_str()],
                )?;
                ops.push(Op::PersonClear {
                    field: *f,
                    old,
                    citations,
                });
            }
        }

        let added_tags: BTreeSet<String> = edit.add_tags.iter().map(|t| t.to_lowercase()).collect();
        let mut seen_tags: BTreeSet<i64> = BTreeSet::new();
        for (i, t) in edit.remove_tags.iter().enumerate() {
            let path = format!("remove_tags[{i}]");
            if added_tags.contains(&t.to_lowercase()) {
                err(&mut issues, path, "the same tag is both added and removed");
                continue;
            }
            let found: Option<(i64, String)> = conn
                .query_row(
                    "SELECT t.id, t.name FROM tags t JOIN entity_tags et ON et.tag_id = t.id \
                     WHERE et.entity_id = ?1 AND t.name = ?2",
                    params![eid, t],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            match found {
                None => err(&mut issues, path, "this person does not have that tag"),
                Some((tag_id, name)) => {
                    if seen_tags.insert(tag_id) {
                        ops.push(Op::TagUnlink { tag_id, name });
                    }
                }
            }
        }

        let added_aliases: BTreeSet<(String, String)> = edit
            .add_aliases
            .iter()
            .map(|a| (a.kind.clone(), norm_text(&a.value)))
            .collect();
        let mut seen_alias: BTreeSet<i64> = BTreeSet::new();
        for (i, r) in edit.remove_aliases.iter().enumerate() {
            let path = format!("remove_aliases[{i}]");
            let found: Vec<(i64, String, String, Option<String>)> = {
                let mut stmt = conn.prepare(
                    "SELECT id, kind, value, platform FROM aliases \
                     WHERE entity_id = ?1 AND norm_value = ?2 \
                       AND (?3 IS NULL OR kind = ?3) \
                       AND (?4 IS NULL OR lower(COALESCE(platform, '')) = lower(?4)) \
                     LIMIT 2",
                )?;
                stmt.query_map(
                    params![eid, norm_text(&r.value), r.kind, r.platform],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )?
                .collect::<rusqlite::Result<_>>()?
            };
            match found.len() {
                0 => err(&mut issues, path, "this person has no such alias"),
                1 => {
                    let (id, kind, value, platform) = found.into_iter().next().unwrap_or_default();
                    if added_aliases.contains(&(kind.clone(), norm_text(&value))) {
                        err(
                            &mut issues,
                            path,
                            "the same alias is both added and removed",
                        );
                    } else if seen_alias.insert(id) {
                        let citations = scalar(
                            conn,
                            "SELECT count(*) FROM citations WHERE alias_id = ?1",
                            [id],
                        )?;
                        ops.push(Op::AliasRemove {
                            id,
                            kind,
                            value,
                            platform,
                            citations,
                        });
                    }
                }
                _ => err(
                    &mut issues,
                    path,
                    "more than one alias matches; also give its kind (and platform)",
                ),
            }
        }

        let added_fields: BTreeSet<(String, String)> = {
            let mut s = BTreeSet::new();
            for f in &edit.add_fields {
                let vt: Option<String> = conn
                    .query_row(
                        "SELECT value_type FROM field_defs WHERE key = ?1",
                        [&f.key],
                        |r| r.get(0),
                    )
                    .optional()?;
                if let Some(vt) = vt
                    && check_value(&vt, &f.value).is_ok()
                {
                    s.insert((f.key.clone(), norm_value(&vt, &f.value)));
                }
            }
            s
        };
        let mut seen_field: BTreeSet<i64> = BTreeSet::new();
        for (i, r) in edit.remove_fields.iter().enumerate() {
            let path = format!("remove_fields[{i}]");
            let vt: Option<String> = conn
                .query_row(
                    "SELECT value_type FROM field_defs WHERE key = ?1",
                    [&r.key],
                    |row| row.get(0),
                )
                .optional()?;
            let Some(vt) = vt else {
                err(
                    &mut issues,
                    format!("{path}.key"),
                    "unknown field key (not in this vault's field registry)",
                );
                continue;
            };
            if let Err(why) = check_value(&vt, &r.value) {
                err(&mut issues, format!("{path}.value"), why);
                continue;
            }
            let norm = norm_value(&vt, &r.value);
            if added_fields.contains(&(r.key.clone(), norm.clone())) {
                err(
                    &mut issues,
                    path,
                    "the same field value is both added and removed",
                );
                continue;
            }
            let found: Option<(i64, Option<String>, String, Option<String>)> = conn
                .query_row(
                    "SELECT f.id, f.label, f.value, e.uuid FROM custom_fields f LEFT JOIN entities e ON e.id = f.ref_entity_id \
                     WHERE f.entity_id = ?1 AND f.field_key = ?2 AND f.norm_value = ?3",
                    params![eid, r.key, norm],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )
                .optional()?;
            match found {
                None => err(&mut issues, path, "this person has no such field value"),
                Some((id, label, value, reference)) => {
                    if seen_field.insert(id) {
                        let citations = scalar(
                            conn,
                            "SELECT count(*) FROM citations WHERE custom_field_id = ?1",
                            [id],
                        )?;
                        ops.push(Op::FieldRemove {
                            id,
                            key: r.key.clone(),
                            label,
                            value,
                            ref_person: reference.and_then(|u| Uuid::parse_str(&u).ok()),
                            citations,
                        });
                    }
                }
            }
        }

        let mut seen_note: BTreeSet<i64> = BTreeSet::new();
        for (i, text) in edit.remove_notes.iter().enumerate() {
            let path = format!("remove_notes[{i}]");
            let Some((start, end)) = crate::vault::people::id_patterns(text) else {
                err(
                    &mut issues,
                    path,
                    "not a note id (use at least 8 characters from the start or end of its UUID)",
                );
                continue;
            };
            let found: Vec<(i64, String, Option<String>, String)> = {
                let mut stmt = conn.prepare(&format!(
                    "SELECT id, uuid, title, body_md FROM notes \
                     WHERE entity_id = ?3 AND deleted_at IS NULL AND {} LIMIT 2",
                    crate::vault::people::ID_MATCH
                ))?;
                stmt.query_map(params![start, end, eid], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
                })?
                .collect::<rusqlite::Result<_>>()?
            };
            match found.len() {
                0 => err(&mut issues, path, "this person has no such note"),
                1 => {
                    let (id, uuid, title, body) = found.into_iter().next().unwrap_or_default();
                    if let Ok(uuid) = Uuid::parse_str(&uuid)
                        && seen_note.insert(id)
                    {
                        ops.push(Op::NoteRemove {
                            id,
                            uuid,
                            title,
                            chars: to_u32(i64::try_from(body.chars().count()).unwrap_or(i64::MAX)),
                        });
                    }
                }
                _ => err(
                    &mut issues,
                    path,
                    "that id matches more than one note; type more of it",
                ),
            }
        }

        if let Some(new) = edit.status {
            let old: String =
                conn.query_row("SELECT status FROM entities WHERE id = ?1", [eid], |r| {
                    r.get(0)
                })?;
            if old != new.as_str() {
                ops.push(Op::StatusSet {
                    old,
                    new: new.as_str().to_string(),
                });
            }
        }

        let mut seen_link: BTreeSet<i64> = BTreeSet::new();
        for (i, r) in edit.remove_links.iter().enumerate() {
            let path = format!("remove_links[{i}]");
            if added_links.contains(&(r.edge_type.clone(), r.other)) {
                err(
                    &mut issues,
                    path,
                    "the same relationship is both added and removed",
                );
                continue;
            }
            let known: Option<Option<String>> = conn
                .query_row(
                    "SELECT inverse_key FROM edge_types WHERE key = ?1",
                    [&r.edge_type],
                    |row| row.get(0),
                )
                .optional()?;
            let Some(inverse) = known else {
                err(
                    &mut issues,
                    format!("{path}.type"),
                    "unknown relationship type",
                );
                continue;
            };
            let other: Option<(i64, String)> = conn
                .query_row(
                    "SELECT id, display_name FROM entities WHERE uuid = ?1",
                    [r.other.hyphenated().to_string()],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            let Some((oid, oname)) = other else {
                err(&mut issues, format!("{path}.to"), "no person has that id");
                continue;
            };
            // the relation as stored: this -> other with the type, or other -> this with the
            // inverse type (a "parent of" seen from the other side is a "child of")
            let rows: Vec<(i64, String, String)> = {
                let mut stmt = conn.prepare(
                    "SELECT ed.id, ed.edge_type, \
                            CASE WHEN ed.from_entity_id = ?1 THEN et.label ELSE COALESCE(inv.label, et.label) END \
                     FROM edges ed \
                     JOIN edge_types et ON et.key = ed.edge_type \
                     LEFT JOIN edge_types inv ON inv.key = et.inverse_key \
                     WHERE (ed.from_entity_id = ?1 AND ed.to_entity_id = ?2 AND ed.edge_type = ?3) \
                        OR (ed.from_entity_id = ?2 AND ed.to_entity_id = ?1 AND ed.edge_type = COALESCE(?4, ?3)) \
                     ORDER BY ed.id",
                )?;
                stmt.query_map(params![eid, oid, r.edge_type, inverse], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                })?
                .collect::<rusqlite::Result<_>>()?
            };
            if rows.is_empty() {
                err(
                    &mut issues,
                    path,
                    "these two people have no such relationship",
                );
                continue;
            }
            for (id, edge_type, label) in rows {
                if seen_link.insert(id) {
                    let citations = scalar(
                        conn,
                        "SELECT count(*) FROM citations WHERE edge_id = ?1",
                        [id],
                    )?;
                    ops.push(Op::LinkRemove {
                        id,
                        edge_type,
                        label,
                        other_uuid: r.other,
                        other_name: oname.clone(),
                        citations,
                    });
                }
            }
        }

        if issues.iter().any(|i| i.severity == Severity::Error) {
            return Err(CoreError::Validation(issues));
        }
        let Some(built) = built else {
            return Err(CoreError::Validation(issues));
        };

        // removals first, then what the import pipeline built
        let mut body = built.body;
        ops.append(&mut body.ops);
        body.ops = ops;
        body.origin = "cli";
        Plan::new(body, built.warnings, built.duplicates)
    }

    /// Plan a new person. The edit must set a display name; removals and clears make no sense on
    /// a person who does not exist yet. Duplicate warnings come with the plan, as for an import.
    pub fn plan_person_add(&self, edit: &PersonEdit) -> Result<Plan> {
        let mut issues: Vec<Issue> = Vec::new();
        if edit.cite.is_some() && !edit.is_citable() {
            err(
                &mut issues,
                "cite".into(),
                "nothing in this edit can carry a source",
            );
        }
        if !edit.clear.is_empty()
            || !edit.remove_tags.is_empty()
            || !edit.remove_aliases.is_empty()
            || !edit.remove_fields.is_empty()
            || !edit.remove_notes.is_empty()
            || !edit.remove_links.is_empty()
        {
            err(
                &mut issues,
                "remove".into(),
                "a new person has nothing to remove",
            );
        }
        let (tpl, definitions) = edit.with_definitions(self, None)?;
        let built = match self.plan_from_template_with_defs(
            &tpl,
            &BuildOptions::default(),
            None,
            definitions,
        ) {
            Ok(b) => Some(b),
            Err(CoreError::Validation(i)) => {
                issues.extend(i);
                None
            }
            Err(e) => return Err(e),
        };
        if issues.iter().any(|i| i.severity == Severity::Error) {
            return Err(CoreError::Validation(issues));
        }
        let Some(built) = built else {
            return Err(CoreError::Validation(issues));
        };
        let mut body = built.body;
        if let Some(status) = edit.status
            && status != PersonStatus::Active
        {
            // a new person starts active; "archived on arrival" is not offered
            return Err(CoreError::Validation(vec![Issue::error(
                "status",
                "a new person starts active",
            )]));
        }
        body.origin = "cli";
        Plan::new(body, built.warnings, built.duplicates)
    }

    /// Plan hiding a person from lists and search. Nothing is erased (that is purge, later).
    pub fn plan_person_delete(&self, who: Uuid) -> Result<Plan> {
        let conn = self.conn();
        let (id, rev, name) = self.person_row(who, false)?;
        let op = Op::PersonDelete {
            aliases: scalar(
                conn,
                "SELECT count(*) FROM aliases WHERE entity_id = ?1",
                [id],
            )?,
            fields: scalar(
                conn,
                "SELECT count(*) FROM custom_fields WHERE entity_id = ?1",
                [id],
            )?,
            notes: scalar(
                conn,
                "SELECT count(*) FROM notes WHERE entity_id = ?1 AND deleted_at IS NULL",
                [id],
            )?,
            relationships: scalar(
                conn,
                "SELECT count(*) FROM edges WHERE from_entity_id = ?1 OR to_entity_id = ?1",
                [id],
            )?,
        };
        Plan::new(
            PlanBody {
                target: Target::Merge {
                    uuid: who,
                    entity_id: id,
                    expected_rev: rev,
                    display_name: name,
                    deleted: false,
                },
                ops: vec![op],
                input_sha256: None,
                origin: "cli",
            },
            Vec::new(),
            Vec::new(),
        )
    }

    /// Plan erasing a person for good: a live or an already hidden one. The caller must
    /// get the person's typed-name confirmation before this plan is confirmed.
    pub fn plan_person_purge(&self, who: Uuid) -> Result<Plan> {
        let conn = self.conn();
        let uuid_s = who.hyphenated().to_string();
        let (id, rev, name, deleted): (i64, i64, String, bool) = conn
            .query_row(
                "SELECT id, rev, display_name, deleted_at IS NOT NULL FROM entities WHERE uuid = ?1 AND kind = 'person'",
                [&uuid_s],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?
            .ok_or(CoreError::InvalidQuery("no person has that id"))?;
        let c = super::purge::counts(conn, id, &uuid_s)?;
        Plan::new(
            PlanBody {
                target: Target::Merge {
                    uuid: who,
                    entity_id: id,
                    expected_rev: rev,
                    display_name: name,
                    deleted,
                },
                ops: vec![Op::PersonPurge {
                    attachments: c.attachments,
                    aliases: c.aliases,
                    fields: c.fields,
                    person_refs: c.person_refs,
                    notes: c.notes,
                    relationships: c.relationships,
                    citations: c.citations,
                    sources: c.sources,
                    tags: c.tags,
                    history: c.history,
                }],
                input_sha256: None,
                origin: "cli",
            },
            vec![
                Issue::warning(
                    "purge",
                    "this erases the person for good and cannot be undone",
                ),
                Issue::warning(
                    "purge",
                    "backups and exported files are NOT erased; delete those copies yourself",
                ),
            ],
            Vec::new(),
        )
    }

    /// Plan bringing a soft-deleted person back.
    pub fn plan_person_restore(&self, who: Uuid) -> Result<Plan> {
        let (id, rev, name) = self.person_row(who, true)?;
        Plan::new(
            PlanBody {
                target: Target::Merge {
                    uuid: who,
                    entity_id: id,
                    expected_rev: rev,
                    display_name: name,
                    deleted: true,
                },
                ops: vec![Op::PersonRestore],
                input_sha256: None,
                origin: "cli",
            },
            Vec::new(),
            Vec::new(),
        )
    }
}

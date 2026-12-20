//! Read a structured plaintext export into an in-memory staging database. The normal merge
//! planner validates and compares it with the live vault; staging has no filesystem path and
//! never produces a confirmation token or writes to the live vault.
use super::{Vault, export::BUNDLE_SCHEMA, now_ms};
use crate::{
    CoreError, MergeProposal, Result,
    db::{migrate, pragmas},
    plan::{
        PersonTemplate, Severity,
        build::datetime_ms,
        norm::{check_value, norm_text, norm_value, valid_key},
        template::{
            AliasSection, CiteSection, FieldSection, NoteSection, PersonSection,
            RelationshipSection, SCHEMA, SourceSection, field_text,
        },
    },
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::Read,
    path::Path,
};
use uuid::Uuid;
use zeroize::Zeroizing;

const MAX_BYTES: usize = 16 * 1024 * 1024;
const MAX_PEOPLE: usize = 500;
fn bad() -> CoreError {
    CoreError::InvalidQuery("the structured export is invalid or contains unsupported data")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Bundle {
    schema: String,
    #[serde(rename = "exported_on")]
    _exported_on: Option<String>,
    #[serde(rename = "notice")]
    _notice: Option<String>,
    people: Vec<Entry>,
    #[serde(default)]
    field_defs: Vec<Definition>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    uuid: Uuid,
    status: String,
    person: PersonSection,
    #[serde(default)]
    aliases: Vec<AliasSection>,
    #[serde(default)]
    fields: Vec<FieldSection>,
    #[serde(default)]
    notes: Vec<NoteSection>,
    #[serde(default)]
    relationships: Vec<RelationshipSection>,
    #[serde(default)]
    sources: BTreeMap<String, SourceSection>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Definition {
    key: String,
    label: String,
    value_type: String,
    multi: bool,
    searchable: bool,
    section: Option<String>,
    #[serde(default)]
    options: Vec<String>,
    scope: String,
    scope_tag: Option<String>,
    scope_person: Option<Uuid>,
}

fn parse(text: &str) -> Result<Bundle> {
    let mut value = if text.trim_start().starts_with('{') {
        let json: serde_json::Value = serde_json::from_str(text).map_err(|_| bad())?;
        toml::Value::try_from(json).map_err(|_| bad())?
    } else {
        toml::from_str(text).map_err(|_| bad())?
    };
    if let Some(entries) = value.get_mut("people").and_then(toml::Value::as_array_mut) {
        for entry in entries {
            if let Some(sources) = entry.get_mut("sources").and_then(toml::Value::as_table_mut) {
                for (_, source) in sources.iter_mut() {
                    if let Some(date) = source.get_mut("retrieved_at")
                        && let Some(text) = date.as_str()
                    {
                        *date = toml::Value::Datetime(text.parse().map_err(|_| bad())?);
                    }
                }
            }
        }
    }
    let bundle: Bundle = value.try_into().map_err(|_| bad())?;
    if bundle.schema != BUNDLE_SCHEMA
        || bundle.people.is_empty()
        || bundle.people.len() > MAX_PEOPLE
        || bundle.field_defs.len() > 1000
    {
        return Err(bad());
    }
    Ok(bundle)
}

fn validate(entry: &Entry) -> Result<()> {
    if entry.uuid.is_nil()
        || !matches!(entry.status.as_str(), "active" | "archived")
        || entry.person.mode.is_some()
        || entry.person.uuid.is_some()
    {
        return Err(bad());
    }
    let mut relationships = entry.relationships.clone();
    // An export carries both the UUID and a display label; the import validator expects just
    // one locator. UUID is authoritative, with the display label used only in preview/export.
    for r in &mut relationships {
        if r.to.uuid.is_some() {
            r.to.name = None;
        }
    }
    let template = PersonTemplate {
        schema: SCHEMA.into(),
        person: entry.person.clone(),
        aliases: entry.aliases.clone(),
        fields: entry.fields.clone(),
        notes: entry.notes.clone(),
        relationships,
        sources: entry.sources.clone(),
    };
    if template
        .validate_static()
        .iter()
        .any(|i| i.severity == Severity::Error)
    {
        return Err(bad());
    }
    Ok(())
}

enum Fact {
    Person(i64),
    Alias(i64),
    Field(i64),
    Note(i64),
    Edge(i64),
}
fn cite(
    conn: &Connection,
    fact: Fact,
    citations: &[CiteSection],
    sources: &BTreeMap<String, i64>,
    now: i64,
) -> Result<()> {
    for c in citations {
        let sid = sources.get(&c.source).ok_or_else(bad)?;
        let (entity, alias, field, note, edge) = match fact {
            Fact::Person(id) => (Some(id), None, None, None, None),
            Fact::Alias(id) => (None, Some(id), None, None, None),
            Fact::Field(id) => (None, None, Some(id), None, None),
            Fact::Note(id) => (None, None, None, Some(id), None),
            Fact::Edge(id) => (None, None, None, None, Some(id)),
        };
        conn.execute("INSERT INTO citations(source_id,entity_id,entity_field,alias_id,custom_field_id,note_id,edge_id,credibility,locator,excerpt,created_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",params![sid,entity,c.field,alias,field,note,edge,c.credibility.as_deref().unwrap_or("cannot_judge"),c.locator,c.excerpt,now])?;
    }
    Ok(())
}

fn definitions(
    conn: &Connection,
    defs: &[Definition],
    ids: &BTreeMap<Uuid, i64>,
    now: i64,
) -> Result<()> {
    let mut seen = BTreeSet::new();
    for d in defs {
        if !seen.insert(&d.key)
            || !valid_key(&d.key)
            || d.label.trim().is_empty()
            || d.label.chars().count() > 200
            || d.label.chars().any(char::is_control)
            || !matches!(d.scope.as_str(), "all" | "tag" | "person")
        {
            return Err(bad());
        }
        if (d.value_type == "choice") != !d.options.is_empty()
            || d.options.len() > 50
            || d.options.iter().any(|o| {
                o.trim().is_empty() || o.chars().count() > 64 || o.chars().any(char::is_control)
            })
            || d.options.iter().collect::<BTreeSet<_>>().len() != d.options.len()
        {
            return Err(bad());
        }
        let section = if let Some(section) = &d.section {
            conn.execute(
                "INSERT OR IGNORE INTO field_sections(name,created_at) VALUES (?1,?2)",
                params![section, now],
            )?;
            Some(conn.query_row(
                "SELECT id FROM field_sections WHERE name=?1",
                [section],
                |r| r.get::<_, i64>(0),
            )?)
        } else {
            None
        };
        let tag = if d.scope == "tag" {
            d.scope_tag
                .as_ref()
                .map(|t| {
                    conn.query_row("SELECT id FROM tags WHERE name=?1", [t], |r| {
                        r.get::<_, i64>(0)
                    })
                    .optional()
                })
                .transpose()?
                .flatten()
        } else {
            None
        };
        let person = if d.scope == "person" {
            d.scope_person.and_then(|u| ids.get(&u).copied())
        } else {
            None
        };
        let scope = if tag.is_some() {
            "tag"
        } else if person.is_some() {
            "person"
        } else {
            "all"
        };
        let options = if d.value_type == "choice" {
            Some(serde_json::to_string(&d.options).map_err(|_| bad())?)
        } else {
            None
        };
        conn.execute("INSERT INTO field_defs(key,label,value_type,multi,searchable,section_id,options_json,scope,scope_tag_id,scope_entity_id,created_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11) ON CONFLICT(key) DO UPDATE SET label=excluded.label,value_type=excluded.value_type,multi=excluded.multi,searchable=excluded.searchable,section_id=excluded.section_id,options_json=excluded.options_json,scope=excluded.scope,scope_tag_id=excluded.scope_tag_id,scope_entity_id=excluded.scope_entity_id",params![d.key,d.label,d.value_type,d.multi,d.searchable,section,options,scope,tag,person,now])?;
    }
    Ok(())
}

fn stage(conn: &Connection, local: &Connection, bundle: Bundle) -> Result<u32> {
    let now = now_ms();
    let mut ids = BTreeMap::new();
    let mut skipped = 0u32;
    for entry in &bundle.people {
        validate(entry)?;
        if ids.contains_key(&entry.uuid) {
            return Err(bad());
        }
        let p = &entry.person;
        let name = p.display_name.as_deref().ok_or_else(bad)?;
        conn.execute("INSERT INTO entities(uuid,kind,display_name,sort_key,summary,status,created_at,updated_at) VALUES (?1,'person',?2,?3,?4,?5,?6,?6)",params![entry.uuid.to_string(),name,norm_text(name),p.summary,entry.status,now])?;
        let id = conn.last_insert_rowid();
        ids.insert(entry.uuid, id);
        conn.execute("INSERT INTO person_details(entity_id,given_name,middle_name,family_name,name_suffix,birth_date,death_date) VALUES (?1,?2,?3,?4,?5,?6,?7)",params![id,p.given_name,p.middle_name,p.family_name,p.name_suffix,p.birth_date,p.death_date])?;
        for tag in &p.tags {
            conn.execute(
                "INSERT OR IGNORE INTO tags(name,created_at) VALUES (?1,?2)",
                params![tag, now],
            )?;
            conn.execute("INSERT OR IGNORE INTO entity_tags(entity_id,tag_id,created_at) SELECT ?1,id,?2 FROM tags WHERE name=?3",params![id,now,tag])?;
        }
    }
    definitions(conn, &bundle.field_defs, &ids, now)?;
    for entry in bundle.people {
        let id = *ids.get(&entry.uuid).ok_or_else(bad)?;
        let mut sources = BTreeMap::new();
        for (key, s) in entry.sources {
            conn.execute("INSERT INTO sources(uuid,kind,title,uri,content_sha256,author,published_on,retrieved_at,reliability,notes,created_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",params![Uuid::now_v7().to_string(),s.kind,s.title,s.uri,s.content_sha256,s.author,s.published_on,s.retrieved_at.as_ref().and_then(datetime_ms),s.reliability.as_deref().unwrap_or("F"),s.notes,now])?;
            sources.insert(key, conn.last_insert_rowid());
        }
        cite(conn, Fact::Person(id), &entry.person.cite, &sources, now)?;
        for a in entry.aliases {
            conn.execute("INSERT INTO aliases(entity_id,kind,value,norm_value,platform,valid_from,valid_to,created_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",params![id,a.kind,a.value,norm_text(&a.value),a.platform,a.valid_from,a.valid_to,now])?;
            cite(
                conn,
                Fact::Alias(conn.last_insert_rowid()),
                &a.cite,
                &sources,
                now,
            )?;
        }
        for f in entry.fields {
            let (kind, multi, options): (String, bool, Option<String>) = conn
                .query_row(
                    "SELECT value_type,multi,options_json FROM field_defs WHERE key=?1",
                    [&f.key],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?
                .ok_or_else(bad)?;
            let value = field_text(&f.value).ok_or_else(bad)?;
            check_value(&kind, &value).map_err(|_| bad())?;
            let norm = norm_value(&kind, &value);
            if kind == "choice"
                && !options
                    .as_deref()
                    .and_then(|s| serde_json::from_str::<Vec<String>>(s).ok())
                    .is_some_and(|o| o.contains(&norm))
            {
                return Err(bad());
            }
            if !multi
                && conn
                    .query_row(
                        "SELECT 1 FROM custom_fields WHERE entity_id=?1 AND field_key=?2",
                        params![id, f.key],
                        |_| Ok(()),
                    )
                    .optional()?
                    .is_some()
            {
                return Err(bad());
            }
            let (value, reference) = if kind == "person" {
                let target = Uuid::parse_str(&value).map_err(|_| bad())?;
                let Some(other) = ids.get(&target).copied().filter(|o| *o != id) else {
                    skipped += 1;
                    continue;
                };
                (
                    conn.query_row(
                        "SELECT display_name FROM entities WHERE id=?1",
                        [other],
                        |r| r.get(0),
                    )?,
                    Some(other),
                )
            } else {
                (value, None)
            };
            conn.execute("INSERT INTO custom_fields(entity_id,field_key,value,norm_value,label,valid_from,valid_to,ref_entity_id,created_at,updated_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?9)",params![id,f.key,value,norm,f.label,f.valid_from,f.valid_to,reference,now])?;
            cite(
                conn,
                Fact::Field(conn.last_insert_rowid()),
                &f.cite,
                &sources,
                now,
            )?;
        }
        // v1 plaintext bundles carry no note IDs. Match an identical local note at most once;
        // otherwise use a new identity. Changed note text cannot be identified as the same note.
        let mut reused = BTreeSet::new();
        for n in entry.notes {
            let mut st=local.prepare("SELECT n.uuid FROM notes n JOIN entities e ON e.id=n.entity_id WHERE e.uuid=?1 AND n.title IS ?2 AND n.body_md=?3 AND n.pinned=?4 ORDER BY n.id")?;
            let existing = st
                .query_map(
                    params![entry.uuid.to_string(), n.title, n.body, n.pinned],
                    |r| r.get::<_, String>(0),
                )?
                .collect::<rusqlite::Result<Vec<_>>>()?
                .into_iter()
                .find(|u| reused.insert(u.clone()));
            let note_id = existing.unwrap_or_else(|| Uuid::now_v7().to_string());
            conn.execute("INSERT INTO notes(uuid,entity_id,title,body_md,pinned,created_at,updated_at) VALUES (?1,?2,?3,?4,?5,?6,?6)",params![note_id,id,n.title,n.body,n.pinned,now])?;
            cite(
                conn,
                Fact::Note(conn.last_insert_rowid()),
                &n.cite,
                &sources,
                now,
            )?;
        }
        for r in entry.relationships {
            let target =
                r.to.uuid
                    .as_ref()
                    .and_then(|u| Uuid::parse_str(u).ok())
                    .and_then(|u| ids.get(&u).copied());
            let Some(other) = target.filter(|o| *o != id) else {
                skipped += 1;
                continue;
            };
            let symmetric: bool = conn
                .query_row(
                    "SELECT symmetric FROM edge_types WHERE key=?1",
                    [&r.edge_type],
                    |r| r.get(0),
                )
                .optional()?
                .ok_or_else(bad)?;
            let (a, b) = if symmetric && id > other {
                (other, id)
            } else {
                (id, other)
            };
            conn.execute("INSERT INTO edges(uuid,from_entity_id,to_entity_id,edge_type,description,valid_from,valid_to,weight,created_at,updated_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?9)",params![Uuid::now_v7().to_string(),a,b,r.edge_type,r.description,r.valid_from,r.valid_to,r.weight,now])?;
            cite(
                conn,
                Fact::Edge(conn.last_insert_rowid()),
                &r.cite,
                &sources,
                now,
            )?;
        }
    }
    Ok(skipped)
}

impl Vault {
    /// Plaintext import is a reviewable merge proposal. No temporary plaintext file and no live
    /// vault writes occur during this step. The received IDs match the normal merge semantics.
    pub fn prepare_bundle_import(&self, path: &Path) -> Result<MergeProposal> {
        let mut text = Zeroizing::new(String::new());
        File::open(path)?
            .take(MAX_BYTES as u64 + 1)
            .read_to_string(&mut text)?;
        if text.len() > MAX_BYTES {
            return Err(CoreError::InvalidQuery("structured export exceeds 16 MiB"));
        }
        let hash = hex::encode(Sha256::digest(text.as_bytes()));
        let bundle = parse(&text)?;
        let mut conn = Connection::open_in_memory()?;
        pragmas::apply_pre_key(&conn)?;
        pragmas::apply_cipher(&conn)?;
        pragmas::apply_runtime(&conn)?;
        migrate::migrate(&mut conn)?;
        let skipped = stage(&conn, self.conn(), bundle).map_err(|_| bad())?;
        self.prepare_merge_connection(
            &conn,
            "Plaintext structured export".into(),
            hash,
            true,
            skipped,
        )
    }
}

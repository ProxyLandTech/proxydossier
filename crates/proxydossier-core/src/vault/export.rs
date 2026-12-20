//! Plaintext export (`pd export`): people written out as readable TOML or JSON.
//!
//! The result is NOT encrypted. Everything here only reads the vault; the person who runs the
//! command is asked to confirm at the console before [`write_export_file`] puts anything on disk.
//!
//! File layout, the same for both formats: a bundle (`proxydossier.export/1`) holding a list of
//! people. Each entry has the same sections as an import template (`person`, `aliases`, `fields`,
//! `notes`, `relationships`, `sources`) plus the person's `uuid` and `status`. A relationship is
//! written once: on the person it starts from, or, when the other person is not in the export, on
//! this person's side with the inverse type, so a single-person export keeps its relationships.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};

use rusqlite::{OptionalExtension, params};
use serde_json::{Map, Value, json};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::Vault;
use super::recovery::{check_recovery_dir, today_ymd};
use crate::db::fsguard;
use crate::error::{CoreError, Result};

pub const BUNDLE_SCHEMA: &str = "proxydossier.export/1";
pub const TOML_SUFFIX: &str = ".pdx.toml";
pub const JSON_SUFFIX: &str = ".pdx.json";
const NOTICE: &str = "PROXYDOSSIER PLAINTEXT EXPORT";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormat {
    Toml,
    Json,
}

impl ExportFormat {
    pub fn suffix(self) -> &'static str {
        match self {
            Self::Toml => TOML_SUFFIX,
            Self::Json => JSON_SUFFIX,
        }
    }
}

/// Which people to export (live people only; hidden ones are never exported).
#[derive(Debug, Clone)]
pub enum ExportSelection {
    People(Vec<Uuid>),
    Tag(String),
    All,
}

/// What an export holds, as counts (safe to show before anything is written).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExportSummary {
    pub people: usize,
    pub aliases: usize,
    pub fields: usize,
    pub notes: usize,
    pub relationships: usize,
    pub sources: usize,
    pub citations: usize,
}

/// The export text, held in memory only, and wiped when dropped.
pub struct PlaintextExport {
    format: ExportFormat,
    text: Zeroizing<String>,
    pub summary: ExportSummary,
}

impl PlaintextExport {
    pub fn format(&self) -> ExportFormat {
        self.format
    }
    pub fn text(&self) -> &str {
        &self.text
    }
}

#[derive(Debug, Clone)]
pub struct ExportWritten {
    pub path: PathBuf,
    /// True when the program itself made the file owner-only (Unix). On Windows the file takes
    /// its folder's permissions, so the folder should be private.
    pub owner_only_enforced: bool,
}

fn put(map: &mut Map<String, Value>, key: &str, v: Option<String>) {
    if let Some(s) = v {
        map.insert(key.to_string(), Value::String(s));
    }
}

/// One citation row, before its source is given a key.
struct CiteRow {
    source_id: i64,
    credibility: String,
    locator: Option<String>,
    excerpt: Option<String>,
    field: Option<String>,
}

impl Vault {
    /// Read the selected people into export text. Writes nothing.
    pub fn build_export(
        &self,
        selection: &ExportSelection,
        format: ExportFormat,
    ) -> Result<PlaintextExport> {
        let conn = self.conn();
        let ids: Vec<(i64, String)> = match selection {
            ExportSelection::All => {
                let mut st = conn.prepare(
                    "SELECT id, uuid FROM entities WHERE kind = 'person' AND deleted_at IS NULL \
                     ORDER BY sort_key, id",
                )?;
                st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect::<rusqlite::Result<_>>()?
            }
            ExportSelection::Tag(tag) => {
                let mut st = conn.prepare(
                    "SELECT e.id, e.uuid FROM entities e \
                     WHERE e.kind = 'person' AND e.deleted_at IS NULL AND EXISTS ( \
                       SELECT 1 FROM entity_tags et JOIN tags t ON t.id = et.tag_id \
                       WHERE et.entity_id = e.id AND t.name = ?1) \
                     ORDER BY e.sort_key, e.id",
                )?;
                st.query_map([tag], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect::<rusqlite::Result<_>>()?
            }
            ExportSelection::People(list) => {
                let mut out: Vec<(i64, String)> = Vec::new();
                let mut seen = HashSet::new();
                for u in list {
                    if !seen.insert(*u) {
                        continue;
                    }
                    let row: Option<(i64, String)> = conn
                        .query_row(
                            "SELECT id, uuid FROM entities \
                             WHERE uuid = ?1 AND kind = 'person' AND deleted_at IS NULL",
                            [u.hyphenated().to_string()],
                            |r| Ok((r.get(0)?, r.get(1)?)),
                        )
                        .optional()?;
                    match row {
                        Some(r) => out.push(r),
                        None => return Err(CoreError::InvalidQuery("no person has that id")),
                    }
                }
                out
            }
        };
        if ids.is_empty() {
            return Err(CoreError::InvalidQuery("no people match what was selected"));
        }
        let in_set: HashSet<i64> = ids.iter().map(|(id, _)| *id).collect();

        let mut summary = ExportSummary::default();
        let mut people = Vec::with_capacity(ids.len());
        for (id, uuid) in &ids {
            people.push(self.export_one(*id, uuid, &in_set, &mut summary)?);
        }
        summary.people = people.len();

        let selected_uuids: HashSet<_> = ids.iter().map(|(_, uuid)| uuid.as_str()).collect();
        let selected_tags: HashSet<_> = people
            .iter()
            .flat_map(|p| p["person"]["tags"].as_array().into_iter().flatten())
            .filter_map(Value::as_str)
            .map(str::to_ascii_lowercase)
            .collect();
        let mut definitions = Vec::new();
        for d in self.field_defs()? {
            let used = people.iter().any(|p| {
                p["fields"]
                    .as_array()
                    .is_some_and(|fields| fields.iter().any(|f| f["key"] == d.key))
            });
            let scope_person = d
                .scope_person
                .filter(|u| selected_uuids.contains(u.as_str()));
            let scope_tag = d
                .scope_tag
                .filter(|t| selected_tags.contains(&t.to_ascii_lowercase()));
            if !used && d.scope != "all" && scope_person.is_none() && scope_tag.is_none() {
                continue;
            }
            let mut def = Map::new();
            def.insert("key".into(), json!(d.key));
            def.insert("label".into(), json!(d.label));
            def.insert("value_type".into(), json!(d.value_type));
            def.insert("multi".into(), json!(d.multi));
            def.insert("searchable".into(), json!(d.searchable));
            put(&mut def, "section", d.section);
            if !d.options.is_empty() {
                def.insert("options".into(), json!(d.options));
            }
            let scope = if (d.scope == "person" && scope_person.is_none())
                || (d.scope == "tag" && scope_tag.is_none())
            {
                "all"
            } else {
                &d.scope
            };
            def.insert("scope".into(), json!(scope));
            put(&mut def, "scope_tag", scope_tag);
            put(&mut def, "scope_person", scope_person);
            definitions.push(Value::Object(def));
        }
        let bundle = json!({
            "schema": BUNDLE_SCHEMA,
            "exported_on": today_ymd(),
            "people": people,
            "field_defs": definitions,
        });
        let text = match format {
            ExportFormat::Json => {
                let mut b = bundle;
                if let Some(m) = b.as_object_mut() {
                    // JSON has no comments, so the warning is a key (first, via rebuild below).
                    m.insert(
                        "notice".into(),
                        Value::String(format!("{NOTICE}: not encrypted")),
                    );
                }
                serde_json::to_string_pretty(&b).map_err(|_| CoreError::NotAVault)? + "\n"
            }
            ExportFormat::Toml => {
                let mut t = toml::Value::try_from(&bundle).map_err(|_| CoreError::NotAVault)?;
                retag_datetimes(&mut t);
                let body = toml::to_string(&t).map_err(|_| CoreError::NotAVault)?;
                format!(
                    "# {NOTICE}\n# This file is NOT encrypted. Anyone who can read it can read everything in it.\n# Keep it somewhere private and delete it when you are done.\n\n{body}"
                )
            }
        };
        Ok(PlaintextExport {
            format,
            text: Zeroizing::new(text),
            summary,
        })
    }

    fn export_one(
        &self,
        id: i64,
        uuid: &str,
        in_set: &HashSet<i64>,
        summary: &mut ExportSummary,
    ) -> Result<Value> {
        let conn = self.conn();
        let mut entry = Map::new();
        entry.insert("uuid".into(), Value::String(uuid.to_string()));

        #[allow(clippy::type_complexity)]
        let head: (
            String,
            Option<String>,
            String,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
        ) = conn.query_row(
            "SELECT e.display_name, e.summary, e.status, d.given_name, d.middle_name, \
                    d.family_name, d.name_suffix, d.birth_date, d.death_date \
             FROM entities e LEFT JOIN person_details d ON d.entity_id = e.id WHERE e.id = ?1",
            [id],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                    r.get(8)?,
                ))
            },
        )?;
        entry.insert("status".into(), Value::String(head.2.clone()));

        // sources used by this person's citations get short keys src1, src2, ...
        let mut keys: BTreeMap<i64, String> = BTreeMap::new();
        let mut cites_of = |col: &str, rid: i64| -> Result<Vec<Value>> {
            let rows = self.cite_rows(col, rid)?;
            let mut out = Vec::new();
            for c in rows {
                let n = keys.len() + 1;
                let key = keys.entry(c.source_id).or_insert_with(|| format!("src{n}"));
                let mut m = Map::new();
                put(&mut m, "field", c.field);
                m.insert("source".into(), Value::String(key.clone()));
                m.insert("credibility".into(), Value::String(c.credibility));
                put(&mut m, "locator", c.locator);
                put(&mut m, "excerpt", c.excerpt);
                summary.citations += 1;
                out.push(Value::Object(m));
            }
            Ok(out)
        };

        // ---- person
        let mut person = Map::new();
        person.insert("display_name".into(), Value::String(head.0));
        put(&mut person, "given_name", head.3);
        put(&mut person, "middle_name", head.4);
        put(&mut person, "family_name", head.5);
        put(&mut person, "name_suffix", head.6);
        put(&mut person, "birth_date", head.7);
        put(&mut person, "death_date", head.8);
        put(&mut person, "summary", head.1);
        let tags: Vec<String> = {
            let mut st = conn.prepare(
                "SELECT t.name FROM entity_tags et JOIN tags t ON t.id = et.tag_id \
                 WHERE et.entity_id = ?1 ORDER BY t.name",
            )?;
            st.query_map([id], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?
        };
        if !tags.is_empty() {
            person.insert("tags".into(), json!(tags));
        }
        let pc = cites_of("entity_id", id)?;
        if !pc.is_empty() {
            person.insert("cite".into(), Value::Array(pc));
        }
        entry.insert("person".into(), Value::Object(person));

        // ---- aliases
        let mut aliases = Vec::new();
        {
            let mut st = conn.prepare(
                "SELECT id, kind, value, platform, valid_from, valid_to FROM aliases \
                 WHERE entity_id = ?1 ORDER BY id",
            )?;
            let rows: Vec<_> = st
                .query_map([id], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, Option<String>>(3)?,
                        r.get::<_, Option<String>>(4)?,
                        r.get::<_, Option<String>>(5)?,
                    ))
                })?
                .collect::<rusqlite::Result<_>>()?;
            for (aid, kind, value, platform, from, to) in rows {
                let mut m = Map::new();
                m.insert("kind".into(), Value::String(kind));
                m.insert("value".into(), Value::String(value));
                put(&mut m, "platform", platform);
                put(&mut m, "valid_from", from);
                put(&mut m, "valid_to", to);
                let c = cites_of("alias_id", aid)?;
                if !c.is_empty() {
                    m.insert("cite".into(), Value::Array(c));
                }
                aliases.push(Value::Object(m));
            }
        }
        summary.aliases += aliases.len();
        if !aliases.is_empty() {
            entry.insert("aliases".into(), Value::Array(aliases));
        }

        // ---- fields
        let mut fields = Vec::new();
        {
            let mut st = conn.prepare(
                "SELECT f.id, f.field_key, CASE WHEN d.value_type = 'person' THEN e.uuid ELSE f.value END, f.label, f.valid_from, f.valid_to
                 FROM custom_fields f JOIN field_defs d ON d.key = f.field_key
                 LEFT JOIN entities e ON e.id = f.ref_entity_id AND e.deleted_at IS NULL
                 WHERE f.entity_id = ?1 AND (d.value_type <> 'person' OR e.id IS NOT NULL) ORDER BY f.field_key, f.sort_order, f.id",
            )?;
            let rows: Vec<_> = st
                .query_map([id], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, Option<String>>(3)?,
                        r.get::<_, Option<String>>(4)?,
                        r.get::<_, Option<String>>(5)?,
                    ))
                })?
                .collect::<rusqlite::Result<_>>()?;
            for (fid, key, value, label, from, to) in rows {
                let mut m = Map::new();
                m.insert("key".into(), Value::String(key));
                m.insert("value".into(), Value::String(value));
                put(&mut m, "label", label);
                put(&mut m, "valid_from", from);
                put(&mut m, "valid_to", to);
                let c = cites_of("custom_field_id", fid)?;
                if !c.is_empty() {
                    m.insert("cite".into(), Value::Array(c));
                }
                fields.push(Value::Object(m));
            }
        }
        summary.fields += fields.len();
        if !fields.is_empty() {
            entry.insert("fields".into(), Value::Array(fields));
        }

        // ---- notes
        let mut notes = Vec::new();
        {
            let mut st = conn.prepare(
                "SELECT id, title, body_md, pinned FROM notes \
                 WHERE entity_id = ?1 AND deleted_at IS NULL ORDER BY id",
            )?;
            let rows: Vec<_> = st
                .query_map([id], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, Option<String>>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, i64>(3)? != 0,
                    ))
                })?
                .collect::<rusqlite::Result<_>>()?;
            for (nid, title, body, pinned) in rows {
                let mut m = Map::new();
                put(&mut m, "title", title);
                m.insert("body".into(), Value::String(body));
                if pinned {
                    m.insert("pinned".into(), Value::Bool(true));
                }
                let c = cites_of("note_id", nid)?;
                if !c.is_empty() {
                    m.insert("cite".into(), Value::Array(c));
                }
                notes.push(Value::Object(m));
            }
        }
        summary.notes += notes.len();
        if !notes.is_empty() {
            entry.insert("notes".into(), Value::Array(notes));
        }

        // ---- relationships (each edge once; see the module comment)
        let mut rels = Vec::new();
        {
            let mut st = conn.prepare(
                "SELECT ed.id, ed.from_entity_id, ed.to_entity_id, ed.edge_type, et.inverse_key, \
                        ed.valid_from, ed.valid_to, ed.weight, ed.description, o.uuid, o.display_name \
                 FROM edges ed \
                 JOIN edge_types et ON et.key = ed.edge_type \
                 JOIN entities o ON o.id = CASE WHEN ed.from_entity_id = ?1 THEN ed.to_entity_id ELSE ed.from_entity_id END \
                 WHERE (ed.from_entity_id = ?1 OR ed.to_entity_id = ?1) AND o.deleted_at IS NULL \
                 ORDER BY ed.id",
            )?;
            #[allow(clippy::type_complexity)]
            let rows: Vec<(
                i64,
                i64,
                i64,
                String,
                Option<String>,
                Option<String>,
                Option<String>,
                Option<f64>,
                Option<String>,
                String,
                String,
            )> = st
                .query_map([id], |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                        r.get(8)?,
                        r.get(9)?,
                        r.get(10)?,
                    ))
                })?
                .collect::<rusqlite::Result<_>>()?;
            for (eid, from_id, to_id, ty, inverse, vf, vt, weight, desc, o_uuid, o_name) in rows {
                let outgoing = from_id == id;
                let other_id = if outgoing { to_id } else { from_id };
                let edge_type = if outgoing {
                    ty
                } else if in_set.contains(&other_id) {
                    continue; // the other person's entry carries it
                } else if let Some(inv) = inverse {
                    inv
                } else {
                    continue; // no way to say it from this side
                };
                let mut m = Map::new();
                m.insert("type".into(), Value::String(edge_type));
                m.insert("to".into(), json!({ "name": o_name, "uuid": o_uuid }));
                put(&mut m, "description", desc);
                put(&mut m, "valid_from", vf);
                put(&mut m, "valid_to", vt);
                if let Some(w) = weight {
                    m.insert("weight".into(), json!(w));
                }
                let c = cites_of("edge_id", eid)?;
                if !c.is_empty() {
                    m.insert("cite".into(), Value::Array(c));
                }
                rels.push(Value::Object(m));
            }
        }
        summary.relationships += rels.len();
        if !rels.is_empty() {
            entry.insert("relationships".into(), Value::Array(rels));
        }

        // ---- sources used by those citations
        if !keys.is_empty() {
            let mut sources = Map::new();
            let by_key: HashMap<&String, i64> = keys.iter().map(|(i, k)| (k, *i)).collect();
            let mut ordered: Vec<(&String, i64)> = by_key.into_iter().collect();
            ordered.sort_by_key(|(_, i)| keys.get(i).cloned());
            for (key, sid) in ordered {
                #[allow(clippy::type_complexity)]
                let row: (
                    String,
                    String,
                    Option<String>,
                    Option<String>,
                    Option<String>,
                    Option<String>,
                    Option<i64>,
                    String,
                    Option<String>,
                ) = conn.query_row(
                    "SELECT kind, title, uri, content_sha256, author, published_on, retrieved_at, \
                            reliability, notes FROM sources WHERE id = ?1",
                    [sid],
                    |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                            r.get(5)?,
                            r.get(6)?,
                            r.get(7)?,
                            r.get(8)?,
                        ))
                    },
                )?;
                let mut m = Map::new();
                m.insert("kind".into(), Value::String(row.0));
                m.insert("title".into(), Value::String(row.1));
                put(&mut m, "uri", row.2);
                put(&mut m, "content_sha256", row.3);
                put(&mut m, "author", row.4);
                put(&mut m, "published_on", row.5);
                if let Some(ms) = row.6 {
                    put(&mut m, "retrieved_at", rfc3339_from_ms(ms));
                }
                m.insert("reliability".into(), Value::String(row.7));
                put(&mut m, "notes", row.8);
                sources.insert(key.clone(), Value::Object(m));
            }
            summary.sources += sources.len();
            entry.insert("sources".into(), Value::Object(sources));
        }

        Ok(Value::Object(entry))
    }

    fn cite_rows(&self, col: &str, id: i64) -> Result<Vec<CiteRow>> {
        // `col` is one of a fixed set chosen in this module, never user text.
        let mut st = self.conn().prepare(&format!(
            "SELECT source_id, credibility, locator, excerpt, entity_field \
             FROM citations WHERE {col} = ?1 ORDER BY id"
        ))?;
        let rows = st.query_map(params![id], |r| {
            Ok(CiteRow {
                source_id: r.get(0)?,
                credibility: r.get(1)?,
                locator: r.get(2)?,
                excerpt: r.get(3)?,
                field: r.get(4)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }
}

fn rfc3339_from_ms(ms: i64) -> Option<String> {
    use time::format_description::well_known::Rfc3339;
    let nanos = i128::from(ms).checked_mul(1_000_000)?;
    time::OffsetDateTime::from_unix_timestamp_nanos(nanos)
        .ok()?
        .format(&Rfc3339)
        .ok()
}

/// In TOML, `retrieved_at` must be a real datetime (that is what the import template expects).
fn retag_datetimes(v: &mut toml::Value) {
    let Some(people) = v.get_mut("people").and_then(toml::Value::as_array_mut) else {
        return;
    };
    for p in people {
        let Some(src) = p.get_mut("sources").and_then(toml::Value::as_table_mut) else {
            continue;
        };
        for (_, s) in src.iter_mut() {
            if let Some(slot) = s.get_mut("retrieved_at")
                && let Some(text) = slot.as_str()
                && let Ok(dt) = text.parse::<toml::value::Datetime>()
            {
                *slot = toml::Value::Datetime(dt);
            }
        }
    }
}

/// Check where an export would go, without writing anything. Refuses: a name that does not end
/// in the format's suffix, a missing folder, the vault's own folder, a git repository, a
/// cloud-synced folder. Returns the full path the file would get.
pub fn check_export_destination(
    path: &Path,
    vault_dir: &Path,
    format: ExportFormat,
) -> Result<PathBuf> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or(CoreError::ExportRefused("the file name is not usable"))?
        .to_ascii_lowercase();
    if !name.ends_with(format.suffix()) {
        return Err(CoreError::ExportRefused(match format {
            ExportFormat::Toml => "the file name must end in .pdx.toml",
            ExportFormat::Json => "the file name must end in .pdx.json",
        }));
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let dir = check_recovery_dir(parent, vault_dir).map_err(|e| match e {
        CoreError::RecoveryFileRefused(why) => CoreError::ExportRefused(why),
        CoreError::Io(std::io::ErrorKind::NotFound) => {
            CoreError::ExportRefused("the folder does not exist")
        }
        other => other,
    })?;
    if fsguard::is_cloud_synced(&dir) {
        return Err(CoreError::ExportRefused(
            "it is in a cloud-synced folder; a plaintext file would be uploaded",
        ));
    }
    let target = dir.join(
        path.file_name()
            .ok_or(CoreError::ExportRefused("the file name is not usable"))?,
    );
    if target.exists() {
        return Err(CoreError::ExportRefused(
            "that file already exists; choose a new name",
        ));
    }
    Ok(target)
}

/// Write the export to `path` (checked with [`check_export_destination`]). Never overwrites.
/// On Unix the file is created owner-only.
pub fn write_export_file(
    path: &Path,
    vault_dir: &Path,
    export: &PlaintextExport,
) -> Result<ExportWritten> {
    let target = check_export_destination(path, vault_dir, export.format)?;

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true); // never overwrite
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&target).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            CoreError::ExportRefused("that file already exists; choose a new name")
        } else {
            CoreError::from(e)
        }
    })?;
    f.write_all(export.text.as_bytes())?;
    f.sync_all()?;
    Ok(ExportWritten {
        path: target,
        owner_only_enforced: cfg!(unix),
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use secrecy::SecretString;

    use super::*;
    use crate::plan::{BuildOptions, ConfirmToken};
    use crate::vault::kdf::KdfParams;
    use crate::vault::{InitOptions, VaultName, VaultPaths};

    fn vault() -> (tempfile::TempDir, Vault) {
        let tmp = tempfile::tempdir().unwrap();
        let pass = SecretString::from("Vq7!mR2#xLp9$wTz-ocean-lantern".to_string());
        let opts = InitOptions {
            with_recovery: false,
            kdf: Some(KdfParams::FLOOR),
            ..InitOptions::new(VaultName::new("T").unwrap())
        };
        let v = Vault::init(VaultPaths::in_dir(tmp.path().join("v")), &pass, opts)
            .unwrap()
            .vault;
        (tmp, v)
    }

    /// What the CLI does after a human types "y".
    fn import(v: &Vault, text: &str) -> Uuid {
        let p = v
            .plan_person_import(text, &BuildOptions::default())
            .unwrap();
        let token = ConfirmToken::from_human_confirmation(p.sha256());
        v.apply(p.confirm(token).unwrap()).unwrap().person
    }

    const JANE: &str = r#"
schema = "proxydossier.person/1"
[person]
display_name = "Jane Q. Example"
given_name = "Jane"
family_name = "Example"
birth_date = "1984-06"
summary = "Vendor contact."
tags = ["vendor", "case-2026-014"]
cite = [{ field = "birth_date", source = "s1", credibility = "probable", excerpt = "born June 1984" }]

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
pinned = true

[sources.s1]
kind = "document"
title = "Intake form"
content_sha256 = "9f2c000000000000000000000000000000000000000000000000000000000041"
reliability = "B"

[sources.s2]
kind = "url"
title = "Team page"
uri = "https://example.org/about"
retrieved_at = 2026-12-10T15:04:00Z
reliability = "C"
"#;

    const JOHN: &str =
        "schema = \"proxydossier.person/1\"\n[person]\ndisplay_name = \"John Example\"\n";

    /// Jane (rich) and John, with "Jane is a parent of John".
    fn two_linked_people() -> (tempfile::TempDir, Vault, Uuid, Uuid) {
        let (t, v) = vault();
        let john = import(&v, JOHN);
        let jane = import(
            &v,
            &format!(
                "{JANE}\n[[relationships]]\ntype = \"parent\"\nto = {{ name = \"John Example\" }}\ndescription = \"Mother\"\n"
            ),
        );
        (t, v, jane, john)
    }

    fn parsed(e: &PlaintextExport) -> Value {
        match e.format() {
            ExportFormat::Json => serde_json::from_str(e.text()).unwrap(),
            ExportFormat::Toml => {
                let t: toml::Value = toml::from_str(e.text()).unwrap();
                serde_json::to_value(t).unwrap()
            }
        }
    }

    #[test]
    fn exported_people_can_be_imported_into_another_vault_and_export_the_same() {
        let (_t, v, _jane, _john) = two_linked_people();
        let first = v
            .build_export(&ExportSelection::All, ExportFormat::Toml)
            .unwrap();
        let bundle = parsed(&first);
        assert_eq!(bundle["schema"], BUNDLE_SCHEMA);

        // people without relationships first, so every target exists when the next one arrives
        let mut entries: Vec<Value> = bundle["people"].as_array().unwrap().clone();
        entries.sort_by_key(|e| e.get("relationships").is_some());
        let (_t2, v2) = vault();
        for mut e in entries {
            let m = e.as_object_mut().unwrap();
            m.remove("uuid");
            m.remove("status");
            m.insert("schema".into(), "proxydossier.person/1".into());
            if let Some(rels) = m.get_mut("relationships").and_then(Value::as_array_mut) {
                for r in rels {
                    if let Some(to) = r.get_mut("to").and_then(Value::as_object_mut) {
                        to.remove("uuid"); // another vault has other ids; the name finds them
                    }
                }
            }
            let mut t = toml::Value::try_from(Value::Object(m.clone())).unwrap();
            retag_datetimes_in_person(&mut t);
            import(&v2, &toml::to_string(&t).unwrap());
        }

        let second = v2
            .build_export(&ExportSelection::All, ExportFormat::Toml)
            .unwrap();
        assert_eq!(first.summary, second.summary);
        let strip = |mut b: Value| {
            for p in b["people"].as_array_mut().unwrap() {
                let m = p.as_object_mut().unwrap();
                m.remove("uuid");
                if let Some(rels) = m.get_mut("relationships").and_then(Value::as_array_mut) {
                    for r in rels {
                        r["to"].as_object_mut().unwrap().remove("uuid");
                    }
                }
            }
            b
        };
        assert_eq!(strip(parsed(&first)), strip(parsed(&second)));
    }

    #[test]
    fn structured_bundle_import_reviews_both_formats_and_preserves_people_and_links() {
        let (_t, v, jane, john) = two_linked_people();
        for format in [ExportFormat::Toml, ExportFormat::Json] {
            let exported = v.build_export(&ExportSelection::All, format).unwrap();
            let temp = tempfile::tempdir().unwrap();
            let path = temp.path().join(format!("fixture{}", format.suffix()));
            std::fs::write(&path, exported.text()).unwrap();
            let (_dest, receiver) = vault();
            let proposal = receiver.prepare_bundle_import(&path).unwrap();
            assert_eq!(proposal.counts().new, 2);
            assert!(
                receiver
                    .list_people(&crate::ListOptions::default())
                    .unwrap()
                    .is_empty()
            );
            let mut selection = crate::MergeSelection::new();
            selection.accept(jane);
            selection.accept(john);
            let plan = proposal.plan(&selection).unwrap();
            let token = ConfirmToken::from_human_confirmation(plan.sha256());
            receiver.apply_merge(plan.confirm(token).unwrap()).unwrap();
            assert_eq!(
                receiver
                    .list_people(&crate::ListOptions::default())
                    .unwrap()
                    .len(),
                2
            );
            assert_eq!(
                receiver
                    .person_detail(jane, false)
                    .unwrap()
                    .relationships
                    .len(),
                1
            );
            assert_eq!(
                receiver.person_detail(jane, false).unwrap().notes.len(),
                v.person_detail(jane, false).unwrap().notes.len()
            );
            let repeated = receiver.prepare_bundle_import(&path).unwrap();
            assert_eq!(repeated.counts().same, 2);
        }
    }

    /// The test's own stand-in for the importer's datetime typing of a single person.
    fn retag_datetimes_in_person(t: &mut toml::Value) {
        let Some(src) = t.get_mut("sources").and_then(toml::Value::as_table_mut) else {
            return;
        };
        for (_, s) in src.iter_mut() {
            if let Some(slot) = s.get_mut("retrieved_at")
                && let Some(text) = slot.as_str()
                && let Ok(dt) = text.parse::<toml::value::Datetime>()
            {
                *slot = toml::Value::Datetime(dt);
            }
        }
    }

    #[test]
    fn the_summary_counts_what_is_in_the_file() {
        let (_t, v, jane, _john) = two_linked_people();
        let e = v
            .build_export(&ExportSelection::People(vec![jane]), ExportFormat::Json)
            .unwrap();
        assert_eq!(
            e.summary,
            ExportSummary {
                people: 1,
                aliases: 1,
                fields: 1,
                notes: 1,
                relationships: 1,
                sources: 2,
                citations: 3,
            }
        );
    }

    #[test]
    fn a_relationship_is_written_once_and_a_single_person_keeps_theirs() {
        let (_t, v, jane, john) = two_linked_people();
        let all = v
            .build_export(&ExportSelection::All, ExportFormat::Json)
            .unwrap();
        assert_eq!(all.summary.relationships, 1);

        // John alone: the edge starts at Jane, so it is written from John's side, inverse type
        let only_john = v
            .build_export(&ExportSelection::People(vec![john]), ExportFormat::Json)
            .unwrap();
        let b = parsed(&only_john);
        let rel = &b["people"][0]["relationships"][0];
        let inverse: String = v
            .conn()
            .query_row(
                "SELECT inverse_key FROM edge_types WHERE key = 'parent'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(rel["type"], inverse);
        assert_eq!(rel["to"]["uuid"], jane.hyphenated().to_string());
    }

    #[test]
    fn hidden_people_and_unknown_ids_are_not_exported() {
        let (_t, v, _jane, john) = two_linked_people();
        let plan = v.plan_person_delete(john).unwrap();
        let token = ConfirmToken::from_human_confirmation(plan.sha256());
        v.apply(plan.confirm(token).unwrap()).unwrap();

        let all = v
            .build_export(&ExportSelection::All, ExportFormat::Json)
            .unwrap();
        assert_eq!(all.summary.people, 1);
        assert!(
            !all.text().contains("John Example"),
            "a hidden person is not named anywhere"
        );
        assert_eq!(all.summary.relationships, 0);
        assert!(matches!(
            v.build_export(&ExportSelection::People(vec![john]), ExportFormat::Json),
            Err(CoreError::InvalidQuery(_))
        ));
        assert!(matches!(
            v.build_export(
                &ExportSelection::People(vec![Uuid::now_v7()]),
                ExportFormat::Json
            ),
            Err(CoreError::InvalidQuery(_))
        ));
        assert!(matches!(
            v.build_export(
                &ExportSelection::Tag("nothing-has-this".into()),
                ExportFormat::Json
            ),
            Err(CoreError::InvalidQuery(_))
        ));
        let tagged = v
            .build_export(&ExportSelection::Tag("vendor".into()), ExportFormat::Json)
            .unwrap();
        assert_eq!(tagged.summary.people, 1);
    }

    #[test]
    fn both_formats_carry_the_plaintext_warning() {
        let (_t, v, _j, _o) = two_linked_people();
        let toml_text = v
            .build_export(&ExportSelection::All, ExportFormat::Toml)
            .unwrap();
        assert!(
            toml_text
                .text()
                .starts_with("# PROXYDOSSIER PLAINTEXT EXPORT\n")
        );
        let json_text = v
            .build_export(&ExportSelection::All, ExportFormat::Json)
            .unwrap();
        let j = parsed(&json_text);
        assert!(
            j["notice"]
                .as_str()
                .unwrap()
                .starts_with("PROXYDOSSIER PLAINTEXT EXPORT")
        );
        // the date source stays a real TOML datetime, and a plain string in JSON
        assert!(
            toml_text
                .text()
                .contains("retrieved_at = 2026-12-10T15:04:00Z")
        );
        assert_eq!(
            j["people"][0]["sources"]["src2"]["retrieved_at"],
            "2026-12-10T15:04:00Z"
        );
    }

    #[test]
    fn the_file_is_only_written_to_a_safe_new_place() {
        let (t, v, _j, _o) = two_linked_people();
        let e = v
            .build_export(&ExportSelection::All, ExportFormat::Toml)
            .unwrap();
        let out = tempfile::tempdir().unwrap();
        let vdir = v.paths().dir().to_path_buf();

        // wrong suffix, wrong format's suffix
        for bad in ["people.toml", "people.pdx.json", "people.txt"] {
            assert!(matches!(
                write_export_file(&out.path().join(bad), &vdir, &e),
                Err(CoreError::ExportRefused(_))
            ));
        }
        // inside the vault folder, missing folder
        assert!(matches!(
            write_export_file(&vdir.join("people.pdx.toml"), &vdir, &e),
            Err(CoreError::ExportRefused(_))
        ));
        assert!(matches!(
            write_export_file(&out.path().join("nope").join("people.pdx.toml"), &vdir, &e),
            Err(CoreError::ExportRefused(_))
        ));
        // inside a git repository
        std::fs::create_dir(t.path().join(".git")).unwrap();
        assert!(matches!(
            write_export_file(&t.path().join("people.pdx.toml"), &vdir, &e),
            Err(CoreError::ExportRefused(_))
        ));

        // a good place; then never overwritten
        let target = out.path().join("People.PDX.toml");
        let w = write_export_file(&target, &vdir, &e).unwrap();
        assert_eq!(std::fs::read_to_string(&w.path).unwrap(), e.text());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&w.path).unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0, "group/other must have no access");
            assert!(w.owner_only_enforced);
        }
        assert!(matches!(
            write_export_file(&target, &vdir, &e),
            Err(CoreError::ExportRefused(_))
        ));
    }
}

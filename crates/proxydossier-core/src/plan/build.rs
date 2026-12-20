//! Resolve a parsed template against a vault into a [`Plan`]. Read-only: nothing is written.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read as _;
use std::path::{Path, PathBuf};

use rusqlite::{OptionalExtension, params};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::model::{CiteSpec, Duplicate, Op, PersonField, Plan, PlanBody, Target};
use super::norm::{check_value, norm_text, norm_value};
use super::template::{CiteSection, Issue, PersonTemplate, Severity, field_text};
use crate::error::{CoreError, Result};
use crate::vault::Vault;

#[derive(Debug, Clone, Default)]
pub struct BuildOptions {
    /// Merge into this person instead of creating one (`--merge-into`).
    pub merge_into: Option<Uuid>,
    /// Folder that relative `file:` source paths are resolved against (and confined to).
    pub base_dir: Option<PathBuf>,
}

/// Seconds-resolution check and conversion of a full TOML datetime to Unix milliseconds.
pub fn datetime_ms(dt: &toml::value::Datetime) -> Option<i64> {
    let d = dt.date?;
    let t = dt.time?;
    let off = dt.offset?;
    let date = time::Date::from_calendar_date(
        i32::from(d.year),
        time::Month::try_from(d.month).ok()?,
        d.day,
    )
    .ok()?;
    let tm = time::Time::from_hms(t.hour, t.minute, t.second.unwrap_or(0)).ok()?;
    let seconds = match off {
        toml::value::Offset::Z => 0,
        toml::value::Offset::Custom { minutes } => i32::from(minutes) * 60,
    };
    let off = time::UtcOffset::from_whole_seconds(seconds).ok()?;
    let ts = time::PrimitiveDateTime::new(date, tm)
        .assume_offset(off)
        .unix_timestamp();
    ts.checked_mul(1000)
}

fn hash_local_file(base: &Path, uri: &str) -> std::result::Result<String, &'static str> {
    let rest = uri.strip_prefix("file:").ok_or("not a file: uri")?;
    let rest = rest.strip_prefix("//").unwrap_or(rest);
    let candidate = Path::new(rest);
    let full = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        base.join(candidate)
    };
    let base = std::fs::canonicalize(base).map_err(|_| "base folder is not reachable")?;
    let full = std::fs::canonicalize(full).map_err(|_| "file is not reachable")?;
    if !full.starts_with(&base) {
        return Err("file is outside the folder the template is in");
    }
    let meta = std::fs::metadata(&full).map_err(|_| "file is not reachable")?;
    if !meta.is_file() || meta.len() > 2 * 1024 * 1024 * 1024 {
        return Err("not a regular file, or larger than 2 GiB");
    }
    let mut f = std::fs::File::open(&full).map_err(|_| "file is not readable")?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf).map_err(|_| "file is not readable")?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

/// Is this exact citation (same source, fact and grading) already stored?
fn cite_stored(
    conn: &rusqlite::Connection,
    source_id: Option<i64>,
    col: &str,
    id: i64,
    field: Option<&str>,
    c: &CiteSpec,
) -> Result<bool> {
    let Some(sid) = source_id else {
        return Ok(false);
    };
    Ok(conn
        .query_row(
            &format!(
                "SELECT 1 FROM citations WHERE source_id = ?1 AND {col} = ?2 AND COALESCE(entity_field,'') = COALESCE(?3,'') \
                 AND credibility = ?4 AND COALESCE(locator,'') = COALESCE(?5,'') AND COALESCE(excerpt,'') = COALESCE(?6,'')"
            ),
            params![sid, id, field, c.credibility, c.locator, c.excerpt],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

struct Existing {
    id: i64,
    rev: i64,
    uuid: Uuid,
    display_name: String,
    summary: Option<String>,
    given: Option<String>,
    middle: Option<String>,
    family: Option<String>,
    suffix: Option<String>,
    birth: Option<String>,
    death: Option<String>,
}

impl Vault {
    /// Find one live person from a full UUID or an unambiguous prefix of at least 8 characters
    /// (the short ids shown by `pd search` and in duplicate warnings). Read-only.
    pub fn resolve_person(&self, text: &str) -> Result<Uuid> {
        self.resolve_person_in(text, false)
    }

    /// Like [`Vault::resolve_person`], but among people that were soft-deleted (for a restore).
    pub fn resolve_deleted_person(&self, text: &str) -> Result<Uuid> {
        self.resolve_person_in(text, true)
    }

    fn resolve_person_in(&self, text: &str, deleted: bool) -> Result<Uuid> {
        let Some((start, end)) = crate::vault::people::id_patterns(text) else {
            return Err(CoreError::InvalidQuery(
                "not a person id (use at least 8 characters from the start or end of its UUID)",
            ));
        };
        let mut stmt = self.conn().prepare(&format!(
            "SELECT uuid FROM entities WHERE kind = 'person' AND (deleted_at IS NOT NULL) = ?3 AND {} LIMIT 2",
            crate::vault::people::ID_MATCH
        ))?;
        let found: Vec<String> = stmt
            .query_map(rusqlite::params![start, end, deleted], |r| r.get(0))?
            .collect::<std::result::Result<_, _>>()?;
        match found.as_slice() {
            [one] => Uuid::parse_str(one).map_err(|_| CoreError::InvalidQuery("not a person id")),
            [] => Err(CoreError::InvalidQuery("no person has that id")),
            _ => Err(CoreError::InvalidQuery(
                "that id matches more than one person; type more of it",
            )),
        }
    }

    /// Parse + validate + resolve `text` into a plan. Errors are [`CoreError::Validation`] with
    /// every problem found (so one run shows them all).
    pub fn plan_person_import(&self, text: &str, opts: &BuildOptions) -> Result<Plan> {
        let tpl = PersonTemplate::parse(text).map_err(CoreError::Validation)?;
        let input_sha = hex::encode(Sha256::digest(text.as_bytes()));
        self.plan_from_template(&tpl, opts, Some(input_sha))
    }

    pub fn plan_from_template(
        &self,
        tpl: &PersonTemplate,
        opts: &BuildOptions,
        input_sha256: Option<String>,
    ) -> Result<Plan> {
        self.plan_from_template_with_defs(tpl, opts, input_sha256, Vec::new())
    }

    pub(super) fn plan_from_template_with_defs(
        &self,
        tpl: &PersonTemplate,
        opts: &BuildOptions,
        input_sha256: Option<String>,
        definition_ops: Vec<Op>,
    ) -> Result<Plan> {
        let mut issues = tpl.validate_static();
        let conn = self.conn();
        let mut ops: Vec<Op> = Vec::new();
        let mut dups: Vec<Duplicate> = Vec::new();
        let err = |issues: &mut Vec<Issue>, p: String, m: &str| issues.push(Issue::error(p, m));

        // ------------------------------------------------------------ target
        let tpl_uuid = tpl
            .person
            .uuid
            .as_deref()
            .and_then(|u| Uuid::parse_str(u).ok());
        let merge_uuid = match (opts.merge_into, tpl_uuid) {
            (Some(a), Some(b)) if a != b => {
                err(
                    &mut issues,
                    "person.uuid".into(),
                    "differs from --merge-into",
                );
                None
            }
            (Some(a), _) => Some(a),
            (None, b) => b,
        };
        let wants_merge = tpl.person.mode.as_deref() == Some("merge") || opts.merge_into.is_some();
        if opts.merge_into.is_some() && tpl.person.mode.as_deref().unwrap_or("create") == "create" {
            issues.push(Issue::warning(
                "person.mode",
                "mode is \"create\" but --merge-into was given: merging",
            ));
        }
        if wants_merge && merge_uuid.is_none() && !issues.iter().any(|i| i.path == "person.uuid") {
            err(
                &mut issues,
                "person.uuid".into(),
                "merge needs a uuid in the file or --merge-into",
            );
        }

        let existing: Option<Existing> = if wants_merge {
            match merge_uuid {
                Some(u) => {
                    let row = conn
                        .query_row(
                            "SELECT e.id, e.rev, e.display_name, e.summary, d.given_name, d.middle_name, \
                                    d.family_name, d.name_suffix, d.birth_date, d.death_date \
                             FROM entities e LEFT JOIN person_details d ON d.entity_id = e.id \
                             WHERE e.uuid = ?1 AND e.kind = 'person' AND e.deleted_at IS NULL",
                            [u.hyphenated().to_string()],
                            |r| {
                                Ok(Existing {
                                    id: r.get(0)?,
                                    rev: r.get(1)?,
                                    uuid: u,
                                    display_name: r.get(2)?,
                                    summary: r.get(3)?,
                                    given: r.get(4)?,
                                    middle: r.get(5)?,
                                    family: r.get(6)?,
                                    suffix: r.get(7)?,
                                    birth: r.get(8)?,
                                    death: r.get(9)?,
                                })
                            },
                        )
                        .optional()?;
                    if row.is_none() {
                        err(
                            &mut issues,
                            "person.uuid".into(),
                            "no such person in this vault",
                        );
                    }
                    row
                }
                None => None,
            }
        } else {
            None
        };

        let new_uuid = Uuid::now_v7();
        let target = match &existing {
            Some(e) => Target::Merge {
                uuid: e.uuid,
                entity_id: e.id,
                expected_rev: e.rev,
                display_name: e.display_name.clone(),
                deleted: false,
            },
            None => Target::Create { uuid: new_uuid },
        };
        let entity_id = existing.as_ref().map(|e| e.id);

        // ------------------------------------------------------------ sources (only cited ones)
        let cited: BTreeSet<&str> = tpl
            .person
            .cite
            .iter()
            .chain(tpl.aliases.iter().flat_map(|a| &a.cite))
            .chain(tpl.fields.iter().flat_map(|f| &f.cite))
            .chain(tpl.notes.iter().flat_map(|n| &n.cite))
            .chain(tpl.relationships.iter().flat_map(|r| &r.cite))
            .map(|c| c.source.as_str())
            .collect();
        for (key, s) in &tpl.sources {
            if !cited.contains(key.as_str()) {
                continue;
            }
            let mut sha = s.content_sha256.clone();
            if sha.is_none()
                && let Some(uri) = s.uri.as_deref()
                && uri.starts_with("file:")
            {
                match opts.base_dir.as_deref().map(|b| hash_local_file(b, uri)) {
                    Some(Ok(h)) => sha = Some(h),
                    Some(Err(why)) => issues.push(Issue::warning(
                        format!("sources.{key}.uri"),
                        format!("not hashed: {why}"),
                    )),
                    None => issues.push(Issue::warning(
                        format!("sources.{key}.uri"),
                        "not hashed: no folder to resolve it against",
                    )),
                }
            }
            let found: Option<String> = match (&sha, &s.uri) {
                (Some(h), _) => conn
                    .query_row(
                        "SELECT uuid FROM sources WHERE content_sha256 = ?1 LIMIT 1",
                        [h],
                        |r| r.get(0),
                    )
                    .optional()?,
                (None, Some(u)) => conn
                    .query_row(
                        "SELECT uuid FROM sources WHERE uri = ?1 AND title = ?2 LIMIT 1",
                        params![u, s.title],
                        |r| r.get(0),
                    )
                    .optional()?,
                // no address and no hash: the same kind and title, also without either, is the same
                // source (this keeps re-importing a template idempotent); the preview shows it as
                // "already in the vault; reused" so a human can see the match.
                (None, None) => conn
                    .query_row(
                        "SELECT uuid FROM sources WHERE kind = ?1 AND title = ?2 AND uri IS NULL AND content_sha256 IS NULL LIMIT 1",
                        params![s.kind, s.title],
                        |r| r.get(0),
                    )
                    .optional()?,
            };
            ops.push(Op::Source {
                key: key.clone(),
                existing: found.and_then(|u| Uuid::parse_str(&u).ok()),
                kind: s.kind.clone(),
                title: s.title.clone(),
                uri: s.uri.clone(),
                content_sha256: sha,
                author: s.author.clone(),
                published_on: s.published_on.clone(),
                retrieved_at_ms: s.retrieved_at.as_ref().and_then(datetime_ms),
                reliability: s.reliability.clone().unwrap_or_else(|| "F".into()),
                notes: s.notes.clone(),
            });
        }
        // stored ids of reused sources, to spot citations that are already there
        let mut stored_src: BTreeMap<String, i64> = BTreeMap::new();
        for op in &ops {
            if let Op::Source {
                key,
                existing: Some(u),
                ..
            } = op
                && let Some(id) = conn
                    .query_row(
                        "SELECT id FROM sources WHERE uuid = ?1",
                        [u.hyphenated().to_string()],
                        |r| r.get::<_, i64>(0),
                    )
                    .optional()?
            {
                stored_src.insert(key.clone(), id);
            }
        }
        let prune = |list: Vec<CiteSpec>,
                     col: &str,
                     id: Option<i64>,
                     field: Option<&str>|
         -> Result<Vec<CiteSpec>> {
            let Some(id) = id else { return Ok(list) };
            let mut keep = Vec::new();
            for c in list {
                if !cite_stored(conn, stored_src.get(&c.source).copied(), col, id, field, &c)? {
                    keep.push(c);
                }
            }
            Ok(keep)
        };
        let cites = |list: &[CiteSection]| -> Vec<CiteSpec> {
            list.iter()
                .map(|c| CiteSpec {
                    source: c.source.clone(),
                    credibility: c
                        .credibility
                        .clone()
                        .unwrap_or_else(|| "cannot_judge".into()),
                    locator: c.locator.clone(),
                    excerpt: c.excerpt.clone(),
                })
                .collect()
        };

        // ------------------------------------------------------------ person
        let p = &tpl.person;
        let display = p.display_name.clone().or_else(|| tpl.derived_name());
        match &existing {
            None => ops.push(Op::PersonCreate {
                display_name: display.clone().unwrap_or_default(),
                given_name: p.given_name.clone(),
                middle_name: p.middle_name.clone(),
                family_name: p.family_name.clone(),
                name_suffix: p.name_suffix.clone(),
                birth_date: p.birth_date.clone(),
                death_date: p.death_date.clone(),
                summary: p.summary.clone(),
            }),
            Some(e) => {
                let current = |f: PersonField| -> Option<&str> {
                    match f {
                        PersonField::DisplayName => Some(e.display_name.as_str()),
                        PersonField::Summary => e.summary.as_deref(),
                        PersonField::GivenName => e.given.as_deref(),
                        PersonField::MiddleName => e.middle.as_deref(),
                        PersonField::FamilyName => e.family.as_deref(),
                        PersonField::NameSuffix => e.suffix.as_deref(),
                        PersonField::BirthDate => e.birth.as_deref(),
                        PersonField::DeathDate => e.death.as_deref(),
                    }
                };
                for (f, val) in [
                    (PersonField::DisplayName, &p.display_name),
                    (PersonField::Summary, &p.summary),
                    (PersonField::GivenName, &p.given_name),
                    (PersonField::MiddleName, &p.middle_name),
                    (PersonField::FamilyName, &p.family_name),
                    (PersonField::NameSuffix, &p.name_suffix),
                    (PersonField::BirthDate, &p.birth_date),
                    (PersonField::DeathDate, &p.death_date),
                ] {
                    if let Some(new) = val
                        && current(f) != Some(new.as_str())
                    {
                        ops.push(Op::PersonSet {
                            field: f,
                            old: current(f).map(str::to_string),
                            new: new.clone(),
                        });
                    }
                }
            }
        }

        // ------------------------------------------------------------ aliases
        for a in &tpl.aliases {
            let norm = norm_text(&a.value);
            let found = match entity_id {
                Some(id) => conn
                    .query_row(
                        "SELECT id FROM aliases WHERE entity_id = ?1 AND kind = ?2 AND norm_value = ?3",
                        params![id, a.kind, norm],
                        |r| r.get(0),
                    )
                    .optional()?,
                None => None,
            };
            ops.push(Op::Alias {
                kind: a.kind.clone(),
                value: a.value.clone(),
                norm,
                platform: a.platform.clone(),
                valid_from: a.valid_from.clone(),
                valid_to: a.valid_to.clone(),
                existing: found,
                cites: prune(cites(&a.cite), "alias_id", found, None)?,
            });
        }

        // ------------------------------------------------------------ fields
        let mut defs: BTreeMap<_, _> = self
            .field_defs()?
            .into_iter()
            .map(|d| (d.key, (d.value_type, d.multi, d.options)))
            .collect();
        for op in &definition_ops {
            if let Op::FieldDefine {
                key,
                value_type,
                options,
                ..
            } = op
            {
                defs.insert(key.clone(), (value_type.clone(), true, options.clone()));
            }
        }
        ops.extend(definition_ops);
        let mut seen_fields: BTreeSet<(String, String)> = BTreeSet::new();
        let mut single_counts: BTreeMap<&str, usize> = BTreeMap::new();
        for (i, f) in tpl.fields.iter().enumerate() {
            let path = format!("fields[{i}]");
            let Some((vtype, multi, options)) = defs.get(&f.key) else {
                if crate::plan::norm::valid_key(&f.key) {
                    err(
                        &mut issues,
                        format!("{path}.key"),
                        "unknown field key (not in this vault's field registry)",
                    );
                }
                continue;
            };
            let Some(text) = field_text(&f.value) else {
                continue;
            };
            if let Err(why) = check_value(vtype, &text) {
                err(&mut issues, format!("{path}.value"), why);
                continue;
            }
            let norm = norm_value(vtype, &text);
            if vtype == "choice" && !options.contains(&norm) {
                err(
                    &mut issues,
                    format!("{path}.value"),
                    "select one of the field's options",
                );
                continue;
            }
            let (text, ref_person) = if vtype == "person" {
                let Ok(uuid) = Uuid::parse_str(&text) else {
                    continue;
                };
                if Some(uuid) == merge_uuid {
                    err(
                        &mut issues,
                        format!("{path}.value"),
                        "a person cannot refer to themselves",
                    );
                    continue;
                }
                let name: Option<String> = conn.query_row("SELECT display_name FROM entities WHERE uuid = ?1 AND kind = 'person' AND deleted_at IS NULL", [uuid.to_string()], |r| r.get(0)).optional()?;
                let Some(name) = name else {
                    err(
                        &mut issues,
                        format!("{path}.value"),
                        "select a live person in this vault",
                    );
                    continue;
                };
                (name, Some(uuid))
            } else if vtype == "choice" {
                (norm.clone(), None)
            } else {
                (text, None)
            };
            if !seen_fields.insert((f.key.clone(), norm.clone())) {
                err(
                    &mut issues,
                    path.clone(),
                    "duplicate field value in this file",
                );
                continue;
            }
            let found: Option<i64> = match entity_id {
                Some(id) => conn
                    .query_row(
                        "SELECT id FROM custom_fields WHERE entity_id = ?1 AND field_key = ?2 AND norm_value = ?3",
                        params![id, f.key, norm],
                        |r| r.get(0),
                    )
                    .optional()?,
                None => None,
            };
            if !multi {
                *single_counts.entry(f.key.as_str()).or_insert(0) += 1;
                if single_counts.get(f.key.as_str()).copied().unwrap_or(0) > 1 {
                    err(
                        &mut issues,
                        path.clone(),
                        "this field holds one value only, but the file gives several",
                    );
                }
                if let (Some(id), None) = (entity_id, found) {
                    let other: Option<i64> = conn
                        .query_row(
                            "SELECT id FROM custom_fields WHERE entity_id = ?1 AND field_key = ?2 LIMIT 1",
                            params![id, f.key],
                            |r| r.get(0),
                        )
                        .optional()?;
                    if other.is_some() {
                        err(
                            &mut issues,
                            path.clone(),
                            "this field holds one value only and the person already has a different one",
                        );
                    }
                }
            }
            ops.push(Op::Field {
                key: f.key.clone(),
                label: f.label.clone(),
                value: text,
                norm,
                ref_person,
                valid_from: f.valid_from.clone(),
                valid_to: f.valid_to.clone(),
                existing: found,
                cites: prune(cites(&f.cite), "custom_field_id", found, None)?,
            });
        }

        // ------------------------------------------------------------ tags
        for t in &p.tags {
            let tag_id: Option<i64> = conn
                .query_row("SELECT id FROM tags WHERE name = ?1", [t], |r| r.get(0))
                .optional()?;
            let linked = match (entity_id, tag_id) {
                (Some(e), Some(tg)) => conn
                    .query_row(
                        "SELECT 1 FROM entity_tags WHERE entity_id = ?1 AND tag_id = ?2",
                        params![e, tg],
                        |_| Ok(()),
                    )
                    .optional()?
                    .is_some(),
                _ => false,
            };
            ops.push(Op::Tag {
                name: t.clone(),
                existing: tag_id,
                linked,
            });
        }

        // ------------------------------------------------------------ notes
        for n in &tpl.notes {
            let found: Option<i64> = match entity_id {
                Some(id) => conn
                    .query_row(
                        "SELECT id FROM notes WHERE entity_id = ?1 AND body_md = ?2 AND COALESCE(title,'') = COALESCE(?3,'') AND deleted_at IS NULL",
                        params![id, n.body, n.title],
                        |r| r.get(0),
                    )
                    .optional()?,
                None => None,
            };
            ops.push(Op::Note {
                title: n.title.clone(),
                body: n.body.clone(),
                pinned: n.pinned,
                existing: found,
                cites: prune(cites(&n.cite), "note_id", found, None)?,
            });
        }

        // ------------------------------------------------------------ relationships
        let mut seen_rel: BTreeSet<(String, Uuid)> = BTreeSet::new();
        for (i, r) in tpl.relationships.iter().enumerate() {
            let path = format!("relationships[{i}]");
            let symmetric: Option<bool> = conn
                .query_row(
                    "SELECT symmetric FROM edge_types WHERE key = ?1",
                    [&r.edge_type],
                    |row| Ok(row.get::<_, i64>(0)? != 0),
                )
                .optional()?;
            if symmetric.is_none() {
                if crate::plan::norm::valid_key(&r.edge_type) {
                    err(
                        &mut issues,
                        format!("{path}.type"),
                        "unknown relationship type",
                    );
                }
                continue;
            }
            let target_row: Option<(i64, String, String)> = {
                let mut found: Vec<(i64, String, String)> = Vec::new();
                let sql_u = "SELECT id, uuid, display_name FROM entities WHERE uuid = ?1 AND kind = 'person' AND deleted_at IS NULL";
                let sql_n = "SELECT id, uuid, display_name FROM entities WHERE sort_key = ?1 AND kind = 'person' AND deleted_at IS NULL LIMIT 3";
                let (sql, key) = match (&r.to.uuid, &r.to.name) {
                    (Some(u), _) => (
                        sql_u,
                        Uuid::parse_str(u)
                            .map(|x| x.hyphenated().to_string())
                            .unwrap_or_default(),
                    ),
                    (None, Some(n)) => (sql_n, norm_text(n)),
                    _ => continue,
                };
                let mut stmt = conn.prepare(sql)?;
                let rows =
                    stmt.query_map([key], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
                for row in rows {
                    found.push(row?);
                }
                match found.len() {
                    0 => {
                        err(
                            &mut issues,
                            format!("{path}.to"),
                            "no such person in this vault",
                        );
                        None
                    }
                    1 => found.pop(),
                    _ => {
                        err(
                            &mut issues,
                            format!("{path}.to"),
                            "matches more than one person; use their uuid",
                        );
                        None
                    }
                }
            };
            let Some((other_id, other_uuid, other_name)) = target_row else {
                continue;
            };
            let other_uuid = Uuid::parse_str(&other_uuid).map_err(|_| CoreError::NotAVault)?;
            if Some(other_id) == entity_id {
                err(
                    &mut issues,
                    format!("{path}.to"),
                    "a person cannot be related to themselves",
                );
                continue;
            }
            if !seen_rel.insert((r.edge_type.clone(), other_uuid)) {
                err(
                    &mut issues,
                    path.clone(),
                    "duplicate relationship in this file",
                );
                continue;
            }
            let found: Option<i64> = match entity_id {
                Some(me) => conn
                    .query_row(
                        "SELECT id FROM edges WHERE edge_type = ?3 AND \
                         ((from_entity_id = ?1 AND to_entity_id = ?2) OR (?4 = 1 AND from_entity_id = ?2 AND to_entity_id = ?1))",
                        params![me, other_id, r.edge_type, i64::from(symmetric == Some(true))],
                        |row| row.get(0),
                    )
                    .optional()?,
                None => None,
            };
            ops.push(Op::Edge {
                edge_type: r.edge_type.clone(),
                other_uuid,
                other_id,
                other_name,
                description: r.description.clone(),
                valid_from: r.valid_from.clone(),
                valid_to: r.valid_to.clone(),
                weight: r.weight,
                existing: found,
                cites: prune(cites(&r.cite), "edge_id", found, None)?,
            });
        }

        // ------------------------------------------------------------ person-level citations
        for c in &p.cite {
            if let Some(f) = c.field.as_deref().and_then(PersonField::parse) {
                let one = prune(
                    cites(std::slice::from_ref(c)),
                    "entity_id",
                    entity_id,
                    Some(f.as_str()),
                )?;
                if let Some(cite) = one.into_iter().next() {
                    ops.push(Op::PersonCite { field: f, cite });
                }
            }
        }

        // ------------------------------------------------------------ stop on errors
        if issues.iter().any(|i| i.severity == Severity::Error) {
            return Err(CoreError::Validation(issues));
        }

        // ------------------------------------------------------------ duplicate hints (create only)
        if existing.is_none() {
            dups = self.find_duplicates(display.as_deref().unwrap_or(""), &ops)?;
        }

        let warnings: Vec<Issue> = issues
            .into_iter()
            .filter(|i| i.severity == Severity::Warning)
            .collect();
        Plan::new(
            PlanBody {
                target,
                ops,
                input_sha256,
                origin: "import",
            },
            warnings,
            dups,
        )
    }

    fn find_duplicates(&self, display: &str, ops: &[Op]) -> Result<Vec<Duplicate>> {
        let conn = self.conn();
        let me = norm_text(display);
        let mut by_uuid: BTreeMap<String, (f64, Duplicate)> = BTreeMap::new();
        let mut bump =
            |uuid: String, name: String, birth: Option<String>, strength: f64, reason: String| {
                let Ok(u) = Uuid::parse_str(&uuid) else {
                    return;
                };
                let entry = by_uuid.entry(uuid).or_insert_with(|| {
                    (
                        0.0,
                        Duplicate {
                            uuid: u,
                            display_name: name,
                            birth_date: birth,
                            reasons: Vec::new(),
                        },
                    )
                });
                if strength > entry.0 {
                    entry.0 = strength;
                }
                if !entry.1.reasons.contains(&reason) {
                    entry.1.reasons.push(reason);
                }
            };
        {
            let mut stmt = conn.prepare(
                "SELECT e.uuid, e.display_name, e.sort_key, d.birth_date FROM entities e \
                 LEFT JOIN person_details d ON d.entity_id = e.id WHERE e.kind = 'person' AND e.deleted_at IS NULL",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Option<String>>(3)?,
                ))
            })?;
            for row in rows {
                let (u, name, key, birth) = row?;
                let score = strsim::jaro_winkler(&me, &key);
                if !me.is_empty() && score >= 0.92 {
                    bump(u, name, birth, score, format!("similar name ({score:.2})"));
                }
            }
        }
        for op in ops {
            match op {
                Op::Field { key, norm, .. } if matches!(key.as_str(), "email" | "phone") => {
                    let mut stmt = conn.prepare(
                        "SELECT e.uuid, e.display_name, d.birth_date FROM custom_fields cf \
                         JOIN entities e ON e.id = cf.entity_id AND e.deleted_at IS NULL AND e.kind = 'person' \
                         LEFT JOIN person_details d ON d.entity_id = e.id \
                         WHERE cf.field_key = ?1 AND cf.norm_value = ?2",
                    )?;
                    let rows = stmt.query_map(params![key, norm], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, Option<String>>(2)?,
                        ))
                    })?;
                    for row in rows {
                        let (u, n, b) = row?;
                        bump(u, n, b, 1.0, format!("same {key}"));
                    }
                }
                Op::Alias {
                    kind,
                    norm,
                    platform,
                    ..
                } if kind == "handle" => {
                    let mut stmt = conn.prepare(
                        "SELECT e.uuid, e.display_name, d.birth_date FROM aliases a \
                         JOIN entities e ON e.id = a.entity_id AND e.deleted_at IS NULL AND e.kind = 'person' \
                         LEFT JOIN person_details d ON d.entity_id = e.id \
                         WHERE a.kind = 'handle' AND a.norm_value = ?1 AND COALESCE(a.platform,'') = COALESCE(?2,'')",
                    )?;
                    let rows = stmt.query_map(params![norm, platform], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, Option<String>>(2)?,
                        ))
                    })?;
                    for row in rows {
                        let (u, n, b) = row?;
                        bump(u, n, b, 1.0, "same handle".to_string());
                    }
                }
                _ => {}
            }
        }
        let mut list: Vec<(f64, Duplicate)> = by_uuid.into_values().collect();
        list.sort_by(|a, b| {
            b.0.total_cmp(&a.0)
                .then_with(|| a.1.display_name.cmp(&b.1.display_name))
        });
        Ok(list.into_iter().take(5).map(|(_, d)| d).collect())
    }
}

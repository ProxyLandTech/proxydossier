//! The TOML import template (`proxydossier.person/1`) and its offline validation.
//!
//! Parsing never echoes values: serde/toml type errors quote the offending value, so only the
//! location and a fixed message are kept.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::norm::{valid_key, valid_partial_date, valid_tag};

pub const SCHEMA: &str = "proxydossier.person/1";
/// The commented example `pd template new person` writes.
pub const EXAMPLE: &str = include_str!("../../../../templates/person.toml");

pub const MAX_INPUT_BYTES: usize = 1024 * 1024;
const MAX_ITEMS: usize = 500;
const MAX_NAME: usize = 200;
const MAX_SUMMARY: usize = 5_000;
const MAX_NOTE: usize = 100_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Error,
    Warning,
}

/// A problem found in the input. `path` names the place (`aliases[1].kind`), `message` is a fixed
/// phrase: neither ever contains a value from the input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Issue {
    pub severity: Severity,
    pub path: String,
    pub message: String,
}

impl Issue {
    pub fn error(path: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            severity: Severity::Error,
            path: path.into(),
            message: message.into(),
        }
    }
    pub fn warning(path: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            severity: Severity::Warning,
            path: path.into(),
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersonTemplate {
    pub schema: String,
    pub person: PersonSection,
    #[serde(default)]
    pub aliases: Vec<AliasSection>,
    #[serde(default)]
    pub fields: Vec<FieldSection>,
    #[serde(default)]
    pub notes: Vec<NoteSection>,
    #[serde(default)]
    pub relationships: Vec<RelationshipSection>,
    #[serde(default)]
    pub sources: BTreeMap<String, SourceSection>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersonSection {
    pub mode: Option<String>,
    pub uuid: Option<String>,
    pub display_name: Option<String>,
    pub given_name: Option<String>,
    pub middle_name: Option<String>,
    pub family_name: Option<String>,
    pub name_suffix: Option<String>,
    pub birth_date: Option<String>,
    pub death_date: Option<String>,
    pub summary: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub cite: Vec<CiteSection>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CiteSection {
    /// Which person field this cites (person-level cites only).
    pub field: Option<String>,
    pub source: String,
    pub credibility: Option<String>,
    pub locator: Option<String>,
    pub excerpt: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AliasSection {
    pub kind: String,
    pub value: String,
    pub platform: Option<String>,
    pub valid_from: Option<String>,
    pub valid_to: Option<String>,
    #[serde(default)]
    pub cite: Vec<CiteSection>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldSection {
    pub key: String,
    pub value: toml::Value,
    pub label: Option<String>,
    pub valid_from: Option<String>,
    pub valid_to: Option<String>,
    #[serde(default)]
    pub cite: Vec<CiteSection>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NoteSection {
    pub title: Option<String>,
    pub body: String,
    #[serde(default)]
    pub pinned: bool,
    #[serde(default)]
    pub cite: Vec<CiteSection>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelationshipSection {
    #[serde(rename = "type")]
    pub edge_type: String,
    pub to: TargetSection,
    pub description: Option<String>,
    pub valid_from: Option<String>,
    pub valid_to: Option<String>,
    pub weight: Option<f64>,
    #[serde(default)]
    pub cite: Vec<CiteSection>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetSection {
    pub name: Option<String>,
    pub uuid: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceSection {
    pub kind: String,
    pub title: String,
    pub uri: Option<String>,
    pub content_sha256: Option<String>,
    pub author: Option<String>,
    pub published_on: Option<String>,
    pub retrieved_at: Option<toml::value::Datetime>,
    pub reliability: Option<String>,
    pub notes: Option<String>,
}

pub const ALIAS_KINDS: [&str; 7] = [
    "aka",
    "legal",
    "maiden",
    "nickname",
    "handle",
    "transliteration",
    "other",
];
pub const SOURCE_KINDS: [&str; 6] = [
    "url",
    "document",
    "record",
    "interview",
    "observation",
    "other",
];
pub const CREDIBILITY: [&str; 6] = [
    "confirmed",
    "probable",
    "possible",
    "doubtful",
    "improbable",
    "cannot_judge",
];
pub const PERSON_CITE_FIELDS: [&str; 8] = [
    "display_name",
    "summary",
    "given_name",
    "middle_name",
    "family_name",
    "name_suffix",
    "birth_date",
    "death_date",
];

impl PersonTemplate {
    /// Parse the TOML text. All failures are reported as issues without echoing values.
    pub fn parse(text: &str) -> Result<Self, Vec<Issue>> {
        if text.len() > MAX_INPUT_BYTES {
            return Err(vec![Issue::error("(file)", "input is larger than 1 MiB")]);
        }
        toml::from_str::<Self>(text).map_err(|e| vec![toml_parse_issue(text, &e)])
    }

    /// Everything that can be checked without a vault.
    pub fn validate_static(&self) -> Vec<Issue> {
        let mut v = Vec::new();
        let err = |v: &mut Vec<Issue>, p: String, m: &str| v.push(Issue::error(p, m));

        if self.schema != SCHEMA {
            err(
                &mut v,
                "schema".into(),
                "unsupported schema (expected proxydossier.person/1)",
            );
        }
        for (name, n) in [
            ("aliases", self.aliases.len()),
            ("fields", self.fields.len()),
            ("notes", self.notes.len()),
            ("relationships", self.relationships.len()),
            ("sources", self.sources.len()),
        ] {
            if n > MAX_ITEMS {
                err(&mut v, name.into(), "too many entries (limit 500)");
            }
        }

        // ---- person
        let p = &self.person;
        match p.mode.as_deref().unwrap_or("create") {
            "create" => {
                if p.uuid.is_some() {
                    err(
                        &mut v,
                        "person.uuid".into(),
                        "uuid is only for mode = \"merge\"",
                    );
                }
                if p.display_name
                    .as_deref()
                    .is_none_or(|s| s.trim().is_empty())
                    && self.derived_name().is_none()
                {
                    err(
                        &mut v,
                        "person.display_name".into(),
                        "a display_name (or given/family name) is required",
                    );
                }
            }
            "merge" => {
                // the target may also be given on the command line (--merge-into)
                if let Some(u) = &p.uuid
                    && uuid::Uuid::parse_str(u).is_err()
                {
                    err(&mut v, "person.uuid".into(), "not a valid uuid");
                }
            }
            _ => err(
                &mut v,
                "person.mode".into(),
                "mode must be \"create\" or \"merge\"",
            ),
        }
        for (name, val, max) in [
            ("display_name", &p.display_name, MAX_NAME),
            ("given_name", &p.given_name, MAX_NAME),
            ("middle_name", &p.middle_name, MAX_NAME),
            ("family_name", &p.family_name, MAX_NAME),
            ("name_suffix", &p.name_suffix, MAX_NAME),
            ("summary", &p.summary, MAX_SUMMARY),
        ] {
            if let Some(s) = val {
                if s.trim().is_empty() {
                    err(
                        &mut v,
                        format!("person.{name}"),
                        "must not be blank (leave it out instead)",
                    );
                } else if s.chars().count() > max {
                    err(&mut v, format!("person.{name}"), "too long");
                } else if name != "summary" && s.chars().any(char::is_control) {
                    err(
                        &mut v,
                        format!("person.{name}"),
                        "contains control characters",
                    );
                }
            }
        }
        for (name, val) in [("birth_date", &p.birth_date), ("death_date", &p.death_date)] {
            if let Some(d) = val
                && !valid_partial_date(d)
            {
                err(
                    &mut v,
                    format!("person.{name}"),
                    "not a valid date (YYYY, YYYY-MM or YYYY-MM-DD)",
                );
            }
        }
        let mut seen_tags = BTreeSet::new();
        for (i, t) in p.tags.iter().enumerate() {
            if !valid_tag(t) {
                err(
                    &mut v,
                    format!("person.tags[{i}]"),
                    "tag may use letters, digits and _ . / - only (max 64)",
                );
            } else if !seen_tags.insert(t.to_lowercase()) {
                err(&mut v, format!("person.tags[{i}]"), "duplicate tag");
            }
        }
        for (i, c) in p.cite.iter().enumerate() {
            self.check_cite(&mut v, &format!("person.cite[{i}]"), c, true);
        }

        // ---- aliases
        let mut seen = BTreeSet::new();
        for (i, a) in self.aliases.iter().enumerate() {
            let path = format!("aliases[{i}]");
            if !ALIAS_KINDS.contains(&a.kind.as_str()) {
                err(&mut v, format!("{path}.kind"), "unknown alias kind");
            }
            if a.value.trim().is_empty()
                || a.value.chars().count() > MAX_NAME
                || a.value.chars().any(char::is_control)
            {
                err(
                    &mut v,
                    format!("{path}.value"),
                    "must be 1-200 characters, no control characters",
                );
            }
            if a.platform.is_some() && a.kind != "handle" {
                err(
                    &mut v,
                    format!("{path}.platform"),
                    "platform is only for kind = \"handle\"",
                );
            }
            if let Some(pl) = &a.platform
                && (pl.trim().is_empty() || pl.chars().count() > 64)
            {
                err(
                    &mut v,
                    format!("{path}.platform"),
                    "must be 1-64 characters",
                );
            }
            for (n, d) in [("valid_from", &a.valid_from), ("valid_to", &a.valid_to)] {
                if let Some(d) = d
                    && !valid_partial_date(d)
                {
                    err(&mut v, format!("{path}.{n}"), "not a valid date");
                }
            }
            if !seen.insert((a.kind.clone(), super::norm::norm_text(&a.value))) {
                err(&mut v, path.clone(), "duplicate alias in this file");
            }
            for (j, c) in a.cite.iter().enumerate() {
                self.check_cite(&mut v, &format!("{path}.cite[{j}]"), c, false);
            }
        }

        // ---- fields (type checks need the vault's field_defs: build step)
        for (i, f) in self.fields.iter().enumerate() {
            let path = format!("fields[{i}]");
            if !valid_key(&f.key) {
                err(&mut v, format!("{path}.key"), "invalid field key");
            }
            if field_text(&f.value).is_none() {
                err(
                    &mut v,
                    format!("{path}.value"),
                    "must be a single string, number, boolean or date",
                );
            }
            if let Some(l) = &f.label
                && (l.trim().is_empty() || l.chars().count() > 64)
            {
                err(&mut v, format!("{path}.label"), "must be 1-64 characters");
            }
            for (n, d) in [("valid_from", &f.valid_from), ("valid_to", &f.valid_to)] {
                if let Some(d) = d
                    && !valid_partial_date(d)
                {
                    err(&mut v, format!("{path}.{n}"), "not a valid date");
                }
            }
            for (j, c) in f.cite.iter().enumerate() {
                self.check_cite(&mut v, &format!("{path}.cite[{j}]"), c, false);
            }
        }

        // ---- notes
        for (i, n) in self.notes.iter().enumerate() {
            let path = format!("notes[{i}]");
            if n.body.trim().is_empty() {
                err(&mut v, format!("{path}.body"), "must not be empty");
            } else if n.body.chars().count() > MAX_NOTE {
                err(
                    &mut v,
                    format!("{path}.body"),
                    "too long (limit 100000 characters)",
                );
            }
            if let Some(t) = &n.title
                && (t.trim().is_empty() || t.chars().count() > MAX_NAME)
            {
                err(&mut v, format!("{path}.title"), "must be 1-200 characters");
            }
            for (j, c) in n.cite.iter().enumerate() {
                self.check_cite(&mut v, &format!("{path}.cite[{j}]"), c, false);
            }
        }

        // ---- relationships
        for (i, r) in self.relationships.iter().enumerate() {
            let path = format!("relationships[{i}]");
            if !valid_key(&r.edge_type) {
                err(
                    &mut v,
                    format!("{path}.type"),
                    "invalid relationship type key",
                );
            }
            match (&r.to.name, &r.to.uuid) {
                (Some(n), None) if !n.trim().is_empty() => {}
                (None, Some(u)) if uuid::Uuid::parse_str(u).is_ok() => {}
                (None, Some(_)) => err(&mut v, format!("{path}.to.uuid"), "not a valid uuid"),
                _ => err(
                    &mut v,
                    format!("{path}.to"),
                    "give exactly one of name or uuid",
                ),
            }
            if let Some(w) = r.weight
                && !(0.0..=1.0).contains(&w)
            {
                err(&mut v, format!("{path}.weight"), "must be between 0 and 1");
            }
            if let Some(d) = &r.description
                && (d.trim().is_empty() || d.chars().count() > 1_000)
            {
                err(
                    &mut v,
                    format!("{path}.description"),
                    "must be 1-1000 characters",
                );
            }
            for (n, d) in [("valid_from", &r.valid_from), ("valid_to", &r.valid_to)] {
                if let Some(d) = d
                    && !valid_partial_date(d)
                {
                    err(&mut v, format!("{path}.{n}"), "not a valid date");
                }
            }
            for (j, c) in r.cite.iter().enumerate() {
                self.check_cite(&mut v, &format!("{path}.cite[{j}]"), c, false);
            }
        }

        // ---- sources
        let mut used = BTreeSet::new();
        let all_cites = self
            .person
            .cite
            .iter()
            .chain(self.aliases.iter().flat_map(|a| &a.cite))
            .chain(self.fields.iter().flat_map(|f| &f.cite))
            .chain(self.notes.iter().flat_map(|n| &n.cite))
            .chain(self.relationships.iter().flat_map(|r| &r.cite));
        for c in all_cites {
            used.insert(c.source.as_str());
        }
        for (key, s) in &self.sources {
            let path = format!("sources.{key}");
            if !valid_key(key) {
                err(
                    &mut v,
                    path.clone(),
                    "source key must be lowercase letters, digits, _ or .",
                );
            }
            if !SOURCE_KINDS.contains(&s.kind.as_str()) {
                err(&mut v, format!("{path}.kind"), "unknown source kind");
            }
            if s.title.trim().is_empty() || s.title.chars().count() > MAX_NAME {
                err(&mut v, format!("{path}.title"), "must be 1-200 characters");
            }
            if let Some(u) = &s.uri
                && (u.trim().is_empty()
                    || u.chars().count() > 2_000
                    || u.chars().any(char::is_control))
            {
                err(
                    &mut v,
                    format!("{path}.uri"),
                    "must be 1-2000 characters, no control characters",
                );
            }
            if let Some(h) = &s.content_sha256
                && !(h.len() == 64
                    && h.bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
            {
                err(
                    &mut v,
                    format!("{path}.content_sha256"),
                    "must be 64 lowercase hex characters",
                );
            }
            if let Some(d) = &s.published_on
                && !valid_partial_date(d)
            {
                err(&mut v, format!("{path}.published_on"), "not a valid date");
            }
            if let Some(r) = &s.reliability
                && !matches!(r.as_str(), "A" | "B" | "C" | "D" | "E" | "F")
            {
                err(
                    &mut v,
                    format!("{path}.reliability"),
                    "must be A, B, C, D, E or F",
                );
            }
            if let Some(dt) = &s.retrieved_at
                && super::build::datetime_ms(dt).is_none()
            {
                err(
                    &mut v,
                    format!("{path}.retrieved_at"),
                    "needs a full date and time with a zone, e.g. 2026-12-10T15:04:00Z",
                );
            }
            if !used.contains(key.as_str()) {
                v.push(Issue::warning(path, "source is never cited"));
            }
        }
        v
    }

    fn check_cite(&self, v: &mut Vec<Issue>, path: &str, c: &CiteSection, person_level: bool) {
        if !self.sources.contains_key(&c.source) {
            v.push(Issue::error(
                format!("{path}.source"),
                "refers to a source that is not defined under [sources]",
            ));
        }
        if let Some(cr) = &c.credibility
            && !CREDIBILITY.contains(&cr.as_str())
        {
            v.push(Issue::error(
                format!("{path}.credibility"),
                "must be confirmed, probable, possible, doubtful, improbable or cannot_judge",
            ));
        }
        match (&c.field, person_level) {
            (Some(f), true) if !PERSON_CITE_FIELDS.contains(&f.as_str()) => {
                v.push(Issue::error(
                    format!("{path}.field"),
                    "not a citable person field",
                ));
            }
            (None, true) => v.push(Issue::error(
                format!("{path}.field"),
                "a person-level cite needs a field",
            )),
            (Some(_), false) => v.push(Issue::error(
                format!("{path}.field"),
                "field is only for person-level cites",
            )),
            _ => {}
        }
        for (n, val, max) in [
            ("locator", &c.locator, 200usize),
            ("excerpt", &c.excerpt, 2_000),
        ] {
            if let Some(s) = val
                && (s.trim().is_empty() || s.chars().count() > max)
            {
                v.push(Issue::error(format!("{path}.{n}"), "empty or too long"));
            }
        }
    }

    /// `display_name` if given, otherwise the name parts joined.
    pub fn derived_name(&self) -> Option<String> {
        let p = &self.person;
        let parts: Vec<&str> = [
            &p.given_name,
            &p.middle_name,
            &p.family_name,
            &p.name_suffix,
        ]
        .into_iter()
        .filter_map(|o| o.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
        (!parts.is_empty()).then(|| parts.join(" "))
    }
}

/// A TOML scalar as the text that will be stored.
pub fn field_text(v: &toml::Value) -> Option<String> {
    match v {
        toml::Value::String(s) => Some(s.clone()),
        toml::Value::Integer(i) => Some(i.to_string()),
        toml::Value::Float(f) if f.is_finite() => Some(f.to_string()),
        toml::Value::Boolean(b) => Some(b.to_string()),
        toml::Value::Datetime(d) => Some(d.to_string()),
        _ => None,
    }
}

/// One issue for a TOML syntax or type error, naming only the line and column. Only messages that
/// name keys (never values) are passed through, so a mistyped value is never echoed.
pub fn toml_parse_issue(text: &str, e: &toml::de::Error) -> Issue {
    let (line, col) = e
        .span()
        .map(|s| {
            let before = &text[..s.start.min(text.len())];
            let line = before.matches('\n').count() + 1;
            let col = before.rsplit('\n').next().map_or(0, |l| l.chars().count()) + 1;
            (line, col)
        })
        .unwrap_or((0, 0));
    let msg = e.message();
    let safe = msg.starts_with("unknown field")
        || msg.starts_with("missing field")
        || msg.starts_with("duplicate key");
    let message = if safe {
        msg.lines().next().unwrap_or("invalid input").to_string()
    } else {
        "invalid value or wrong type".to_string()
    };
    Issue::error(format!("line {line}, column {col}"), message)
}

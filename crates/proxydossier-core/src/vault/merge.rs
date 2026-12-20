//! Vault merge.
//!
//! A received hand-off copy ([`HandoffImport`]) is merged into the receiving person's own,
//! unlocked vault in four steps, none of which writes anything until the last:
//!
//! 1. [`Vault::prepare_merge`] reads both databases and builds a [`MergeProposal`]: every received
//!    person is matched by uuid and classed as new, changed, same, purged here or hidden here,
//!    with what would be added and which single-valued facts differ (conflicts).
//! 2. [`MergeProposal::plan`] turns the person's choices ([`MergeSelection`]) into a
//!    [`MergePlan`] that holds the resolved, owned operations and one SHA-256 over them. A
//!    conflict without a choice is refused: nothing is picked silently.
//! 3. [`MergePlan::confirm`] binds a [`ConfirmToken`] (made only after a person said yes) to that
//!    hash.
//! 4. [`Vault::apply_merge`] writes everything in ONE `BEGIN IMMEDIATE` transaction with one
//!    change set. It never reads the hand-off file again, so the hash covers exactly what is
//!    written, and it re-checks that nothing it relies on changed since the plan was made.
//!
//! Least trust: local data is never changed unless the person picks "theirs" for a
//! conflict; people purged here never come back; people hidden here are left alone; anything the
//! file holds that fails the same checks as a TOML import is left out and counted. Errors and the
//! change-set summary carry ids and counts only.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::handoff::HandoffImport;
use super::{Vault, now_ms};
use crate::error::{CoreError, Result};
use crate::plan::apply::{
    ApplyCounts, CiteTarget, LogRow, add_citation, exists, guard, remove_citations,
    remove_person_citations, tagged,
};
use crate::plan::model::{CiteSpec, ConfirmToken, PersonField};
use crate::plan::norm::{
    check_value, norm_text, norm_value, valid_key, valid_partial_date, valid_tag,
};
use crate::plan::template::{ALIAS_KINDS, CREDIBILITY, SOURCE_KINDS};

const MAX_NAME: usize = 200;
const MAX_SUMMARY: usize = 5_000;
const MAX_NOTE: usize = 100_000;
const MAX_URI: usize = 2_000;
/// How many lookalikes are listed for one received person.
const MAX_LOOKALIKES: usize = 5;
/// Same threshold as import's duplicate warning.
const LOOKALIKE_NAME_SCORE: f64 = 0.92;

const PERSON_FIELDS: [PersonField; 8] = [
    PersonField::DisplayName,
    PersonField::Summary,
    PersonField::GivenName,
    PersonField::MiddleName,
    PersonField::FamilyName,
    PersonField::NameSuffix,
    PersonField::BirthDate,
    PersonField::DeathDate,
];

// ---------------------------------------------------------------------------------- public types

/// The person's answer to one conflict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Pick {
    /// Keep what this vault has.
    Mine,
    /// Take what the received copy has.
    Theirs,
    /// Keep both (notes only: the received note is added as a second note).
    Both,
}

/// What a received person turned out to be, compared with this vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PersonOutcome {
    /// Not in this vault. Can be added.
    New,
    /// In this vault; the copy adds something or differs. Can be merged.
    Changed,
    /// In this vault; nothing to add.
    Same,
    /// Purged from this vault earlier. Never brought back.
    PurgedHere,
    /// Hidden (soft-deleted) in this vault. Left alone.
    HiddenHere,
}

impl PersonOutcome {
    /// Can the person be selected for a merge?
    pub fn can_merge(self) -> bool {
        matches!(self, Self::New | Self::Changed)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdditionKind {
    PersonField,
    Alias,
    Field,
    Tag,
    Note,
    Relationship,
    Attachment,
}

/// One thing the merge would add to a person.
#[derive(Debug, Clone)]
pub struct AdditionView {
    pub kind: AdditionKind,
    /// What it is called: a person field name, an alias kind, a field key, `tag`, a note title or a
    /// relationship type.
    pub label: String,
    pub value: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictKind {
    PersonField,
    Field,
    Note,
}

/// A fact that both vaults have with different values. The person must choose.
#[derive(Debug, Clone)]
pub struct ConflictView {
    /// Pass this to [`MergeSelection::pick`].
    pub id: usize,
    pub kind: ConflictKind,
    pub label: String,
    pub mine: String,
    pub theirs: String,
    /// Only notes can keep both.
    pub allows_both: bool,
}

/// A local person who looks like a received one (by name, email, phone or handle).
#[derive(Debug, Clone)]
pub struct Lookalike {
    pub uuid: Uuid,
    pub display_name: String,
    pub reasons: Vec<String>,
}

/// Counts of received items that were left out, and why. Never any values.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SkippedCounts {
    /// Records that are not people (organisations, places, accounts).
    pub other_records: u32,
    /// Items that failed the checks an import applies, or use a definition this vault disagrees with.
    pub invalid: u32,
    /// Relationships left out: an end is missing, hidden, purged or not merged, or the type is unknown.
    pub relationships: u32,
    /// Notes left out: hidden here, or their id belongs to something else here.
    pub notes: u32,
    pub attachments: u32,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProposalCounts {
    pub new: u32,
    pub changed: u32,
    pub same: u32,
    pub purged_here: u32,
    pub hidden_here: u32,
}

/// One received person and what merging them would do.
#[derive(Debug, Clone)]
pub struct PersonProposal {
    pub uuid: Uuid,
    pub display_name: String,
    pub outcome: PersonOutcome,
    pub lookalikes: Vec<Lookalike>,
    pub additions: Vec<AdditionView>,
    pub conflicts: Vec<ConflictView>,
    data: PersonData,
}

/// The person's choices: which people to merge, and a pick for every conflict of those people.
#[derive(Debug, Clone, Default)]
pub struct MergeSelection {
    accepted: BTreeSet<Uuid>,
    picks: BTreeMap<(Uuid, usize), Pick>,
}

impl MergeSelection {
    pub fn new() -> Self {
        Self::default()
    }

    /// Merge this person.
    pub fn accept(&mut self, person: Uuid) {
        self.accepted.insert(person);
    }

    /// Answer one conflict of an accepted person (`conflict` is [`ConflictView::id`]).
    pub fn pick(&mut self, person: Uuid, conflict: usize, pick: Pick) {
        self.picks.insert((person, conflict), pick);
    }

    pub fn is_empty(&self) -> bool {
        self.accepted.is_empty()
    }
}

/// What a plan would write, in totals.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MergeTotals {
    pub people_new: u32,
    pub people_changed: u32,
    pub person_fields: u32,
    pub aliases: u32,
    pub fields: u32,
    pub tags: u32,
    pub notes: u32,
    pub relationships: u32,
    pub attachments: u32,
    /// Local values replaced because the person picked "theirs".
    pub replaced: u32,
}

/// One person in a plan, with the lines the preview shows (`+` adds, `~` replaces).
#[derive(Debug, Clone)]
pub struct PlannedPerson {
    pub uuid: Uuid,
    pub display_name: String,
    pub created: bool,
    pub lines: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct MergeOutcome {
    /// `None` when the plan had nothing to write.
    pub change_set: Option<Uuid>,
    pub counts: ApplyCounts,
}

// ---------------------------------------------------------------------------------- data

#[derive(Debug, Clone, Serialize)]
struct CiteData {
    source: Uuid,
    credibility: String,
    locator: Option<String>,
    excerpt: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct SourceData {
    uuid: Uuid,
    kind: String,
    title: String,
    uri: Option<String>,
    content_sha256: Option<String>,
    author: Option<String>,
    published_on: Option<String>,
    retrieved_at: Option<i64>,
    reliability: String,
    notes: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct FieldDef {
    key: String,
    label: String,
    value_type: String,
    multi: bool,
    searchable: bool,
    section: Option<String>,
    options: Vec<String>,
    scope: String,
    scope_tag: Option<String>,
    scope_person: Option<Uuid>,
}

#[derive(Debug, Clone, Serialize)]
struct AliasData {
    kind: String,
    value: String,
    norm: String,
    platform: Option<String>,
    valid_from: Option<String>,
    valid_to: Option<String>,
    cites: Vec<CiteData>,
}

#[derive(Debug, Clone, Serialize)]
struct FieldData {
    key: String,
    label: Option<String>,
    value: String,
    norm: String,
    ref_person: Option<Uuid>,
    valid_from: Option<String>,
    valid_to: Option<String>,
    sort_order: i64,
    cites: Vec<CiteData>,
}

#[derive(Debug, Clone, Serialize)]
struct TagData {
    name: String,
    color: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct NoteData {
    uuid: Uuid,
    title: Option<String>,
    body: String,
    pinned: bool,
    cites: Vec<CiteData>,
}

#[derive(Debug, Clone, Serialize)]
struct EdgeData {
    uuid: Uuid,
    from: Uuid,
    to: Uuid,
    edge_type: String,
    valid_from: Option<String>,
    valid_to: Option<String>,
    weight: Option<f64>,
    description: Option<String>,
    cites: Vec<CiteData>,
}

#[derive(Debug, Clone, Serialize)]
struct NewPerson {
    display_name: String,
    status: String,
    given_name: Option<String>,
    middle_name: Option<String>,
    family_name: Option<String>,
    name_suffix: Option<String>,
    birth_date: Option<String>,
    death_date: Option<String>,
    summary: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize)]
struct LocalRef {
    entity_id: i64,
    rev: i64,
}

#[derive(Debug, Clone, Serialize)]
struct SetField {
    field: PersonField,
    old: Option<String>,
    new: String,
    cites: Vec<CiteData>,
}

#[derive(Debug, Clone)]
enum ConflictBody {
    Person {
        field: PersonField,
        old: String,
        new: String,
        cites: Vec<CiteData>,
    },
    Field {
        local_id: i64,
        theirs: FieldData,
    },
    FieldDefinition {
        theirs: FieldData,
    },
    Note {
        local_id: i64,
        theirs: NoteData,
    },
}

#[derive(Debug, Clone, Default)]
struct PersonData {
    local: Option<LocalRef>,
    create: Option<NewPerson>,
    create_cites: Vec<(PersonField, CiteData)>,
    sets: Vec<SetField>,
    aliases: Vec<AliasData>,
    fields: Vec<FieldData>,
    tags: Vec<TagData>,
    notes: Vec<NoteData>,
    attachments: Vec<super::attachments::MergeFile>,
    conflicts: Vec<ConflictBody>,
}

#[derive(Debug, Clone)]
struct EdgeCandidate {
    data: EdgeData,
}

// ---------------------------------------------------------------------------------- proposal

/// What merging a received copy could do. Built by [`Vault::prepare_merge`]; read-only.
#[derive(Debug)]
pub struct MergeProposal {
    source_vault_name: String,
    file_sha: String,
    people: Vec<PersonProposal>,
    edges: Vec<EdgeCandidate>,
    sources: BTreeMap<Uuid, SourceData>,
    new_field_defs: BTreeMap<String, FieldDef>,
    live_local: BTreeSet<Uuid>,
    local_tags: BTreeSet<String>,
    skipped: SkippedCounts,
    plaintext_bundle: bool,
}

impl MergeProposal {
    /// Every received person, in name order.
    pub fn people(&self) -> &[PersonProposal] {
        &self.people
    }

    /// The vault name stored in the received copy (the sender's choice; untrusted text).
    pub fn source_vault_name(&self) -> &str {
        &self.source_vault_name
    }

    /// SHA-256 of the received database, lowercase hex.
    pub fn file_hash_hex(&self) -> &str {
        &self.file_sha
    }

    pub fn skipped(&self) -> SkippedCounts {
        self.skipped
    }

    pub fn counts(&self) -> ProposalCounts {
        let mut c = ProposalCounts::default();
        for p in &self.people {
            match p.outcome {
                PersonOutcome::New => c.new += 1,
                PersonOutcome::Changed => c.changed += 1,
                PersonOutcome::Same => c.same += 1,
                PersonOutcome::PurgedHere => c.purged_here += 1,
                PersonOutcome::HiddenHere => c.hidden_here += 1,
            }
        }
        c
    }
}

fn plain(s: &str, max: usize, multiline: bool) -> bool {
    !s.trim().is_empty()
        && s.chars().count() <= max
        && !s
            .chars()
            .any(|c| c.is_control() && !(multiline && (c == '\n' || c == '\t')))
}

/// An optional received text: `None` when absent or blank, `None` plus a count when it fails the
/// checks.
fn keep(s: Option<String>, max: usize, multiline: bool, skipped: &mut u32) -> Option<String> {
    let s = s?;
    if s.trim().is_empty() {
        return None;
    }
    if plain(&s, max, multiline) {
        Some(s)
    } else {
        *skipped += 1;
        None
    }
}

fn keep_date(s: Option<String>, skipped: &mut u32) -> Option<String> {
    let s = s?;
    if s.is_empty() {
        return None;
    }
    if valid_partial_date(&s) {
        Some(s)
    } else {
        *skipped += 1;
        None
    }
}

fn parse_uuid(s: &str) -> Option<Uuid> {
    Uuid::parse_str(s).ok()
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

type LocalNote = (i64, i64, Option<String>, String, i64, Option<i64>);

struct RecvPerson {
    id: i64,
    uuid: Uuid,
    display_name: String,
    status: String,
    summary: Option<String>,
    given_name: Option<String>,
    middle_name: Option<String>,
    family_name: Option<String>,
    name_suffix: Option<String>,
    birth_date: Option<String>,
    death_date: Option<String>,
}

impl RecvPerson {
    fn get(&self, f: PersonField) -> Option<&str> {
        match f {
            PersonField::DisplayName => Some(self.display_name.as_str()),
            PersonField::Summary => self.summary.as_deref(),
            PersonField::GivenName => self.given_name.as_deref(),
            PersonField::MiddleName => self.middle_name.as_deref(),
            PersonField::FamilyName => self.family_name.as_deref(),
            PersonField::NameSuffix => self.name_suffix.as_deref(),
            PersonField::BirthDate => self.birth_date.as_deref(),
            PersonField::DeathDate => self.death_date.as_deref(),
        }
    }
}

struct LocalPerson {
    id: i64,
    rev: i64,
    deleted: bool,
    values: BTreeMap<&'static str, Option<String>>,
}

impl LocalPerson {
    fn get(&self, f: PersonField) -> Option<&str> {
        self.values
            .get(f.as_str())
            .and_then(|v| v.as_deref())
            .filter(|s| !s.trim().is_empty())
    }
}

fn local_person(conn: &Connection, uuid: &str) -> Result<Option<LocalPerson>> {
    let row = conn
        .query_row(
            "SELECT e.id, e.rev, e.deleted_at, e.display_name, e.summary, d.given_name, \
             d.middle_name, d.family_name, d.name_suffix, d.birth_date, d.death_date \
             FROM entities e LEFT JOIN person_details d ON d.entity_id = e.id \
             WHERE e.uuid = ?1 AND e.kind = 'person'",
            [uuid],
            |r| {
                let mut values: BTreeMap<&'static str, Option<String>> = BTreeMap::new();
                values.insert("display_name", Some(r.get::<_, String>(3)?));
                values.insert("summary", r.get(4)?);
                values.insert("given_name", r.get(5)?);
                values.insert("middle_name", r.get(6)?);
                values.insert("family_name", r.get(7)?);
                values.insert("name_suffix", r.get(8)?);
                values.insert("birth_date", r.get(9)?);
                values.insert("death_date", r.get(10)?);
                Ok(LocalPerson {
                    id: r.get(0)?,
                    rev: r.get(1)?,
                    deleted: r.get::<_, Option<i64>>(2)?.is_some(),
                    values,
                })
            },
        )
        .optional()?;
    Ok(row)
}

/// A purge leaves a tombstone: a history row with op `purge` for the person's uuid.
fn purged_here(conn: &Connection, uuid: &str) -> Result<bool> {
    Ok(conn
        .query_row(
            "SELECT 1 FROM change_log WHERE op = 'purge' AND entity = 'entities' AND entity_ref = ?1 LIMIT 1",
            [uuid],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

fn field_defs(conn: &Connection) -> Result<BTreeMap<String, FieldDef>> {
    let mut st = conn.prepare("SELECT d.key, d.label, d.value_type, d.multi, d.searchable, s.name, d.options_json, d.scope, t.name, e.uuid
        FROM field_defs d LEFT JOIN field_sections s ON s.id = d.section_id LEFT JOIN tags t ON t.id = d.scope_tag_id LEFT JOIN entities e ON e.id = d.scope_entity_id")?;
    let rows = st.query_map([], |r| {
        Ok(FieldDef {
            key: r.get(0)?,
            label: r.get(1)?,
            value_type: r.get(2)?,
            multi: r.get::<_, i64>(3)? != 0,
            searchable: r.get::<_, i64>(4)? != 0,
            section: r.get(5)?,
            options: super::people::options_from_row(r, 6)?,
            scope: r.get(7)?,
            scope_tag: r.get(8)?,
            scope_person: r.get::<_, Option<String>>(9)?.and_then(|u| parse_uuid(&u)),
        })
    })?;
    let mut map = BTreeMap::new();
    for d in rows {
        let d = d?;
        map.insert(d.key.clone(), d);
    }
    Ok(map)
}

struct LookalikeIndex {
    people: Vec<(Uuid, String, String)>,
    contacts: BTreeMap<(String, String), Vec<usize>>,
    handles: BTreeMap<(String, String), Vec<usize>>,
}

impl LookalikeIndex {
    fn build(conn: &Connection) -> Result<Self> {
        let mut people = Vec::new();
        let mut by_id: BTreeMap<i64, usize> = BTreeMap::new();
        {
            let mut st = conn.prepare(
                "SELECT id, uuid, display_name, sort_key FROM entities \
                 WHERE kind = 'person' AND deleted_at IS NULL",
            )?;
            let rows = st.query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                ))
            })?;
            for row in rows {
                let (id, u, name, key) = row?;
                if let Some(u) = parse_uuid(&u) {
                    by_id.insert(id, people.len());
                    people.push((u, name, key));
                }
            }
        }
        let mut contacts: BTreeMap<(String, String), Vec<usize>> = BTreeMap::new();
        {
            let mut st = conn.prepare(
                "SELECT entity_id, field_key, norm_value FROM custom_fields \
                 WHERE field_key IN ('email','phone')",
            )?;
            let rows = st.query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })?;
            for row in rows {
                let (eid, key, norm) = row?;
                if let Some(&i) = by_id.get(&eid) {
                    contacts.entry((key, norm)).or_default().push(i);
                }
            }
        }
        let mut handles: BTreeMap<(String, String), Vec<usize>> = BTreeMap::new();
        {
            let mut st = conn.prepare(
                "SELECT entity_id, norm_value, COALESCE(platform,'') FROM aliases WHERE kind = 'handle'",
            )?;
            let rows = st.query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })?;
            for row in rows {
                let (eid, norm, platform) = row?;
                if let Some(&i) = by_id.get(&eid) {
                    handles.entry((norm, platform)).or_default().push(i);
                }
            }
        }
        Ok(Self {
            people,
            contacts,
            handles,
        })
    }

    fn find(&self, name: &str, data: &PersonData) -> Vec<Lookalike> {
        let me = norm_text(name);
        let mut found: BTreeMap<usize, (f64, Vec<String>)> = BTreeMap::new();
        let mut add = |i: usize, score: f64, reason: String| {
            let e = found.entry(i).or_insert((0.0, Vec::new()));
            if score > e.0 {
                e.0 = score;
            }
            if !e.1.contains(&reason) {
                e.1.push(reason);
            }
        };
        if !me.is_empty() {
            for (i, (_, _, key)) in self.people.iter().enumerate() {
                let score = strsim::jaro_winkler(&me, key);
                if score >= LOOKALIKE_NAME_SCORE {
                    add(i, score, format!("similar name ({score:.2})"));
                }
            }
        }
        for f in &data.fields {
            if !matches!(f.key.as_str(), "email" | "phone") {
                continue;
            }
            if let Some(list) = self.contacts.get(&(f.key.clone(), f.norm.clone())) {
                for &i in list {
                    add(i, 1.0, format!("same {}", f.key));
                }
            }
        }
        for a in &data.aliases {
            if a.kind == "handle" {
                let k = (a.norm.clone(), a.platform.clone().unwrap_or_default());
                if let Some(list) = self.handles.get(&k) {
                    for &i in list {
                        add(i, 1.0, "same handle".to_string());
                    }
                }
            }
        }
        let mut list: Vec<(f64, Lookalike)> = found
            .into_iter()
            .filter_map(|(i, (score, reasons))| {
                let (u, n, _) = self.people.get(i)?;
                Some((
                    score,
                    Lookalike {
                        uuid: *u,
                        display_name: n.clone(),
                        reasons,
                    },
                ))
            })
            .collect();
        list.sort_by(|a, b| {
            b.0.total_cmp(&a.0)
                .then_with(|| a.1.display_name.cmp(&b.1.display_name))
        });
        list.into_iter()
            .take(MAX_LOOKALIKES)
            .map(|(_, l)| l)
            .collect()
    }
}

/// Reads the received database and compares it with this vault.
struct Builder<'a> {
    recv: &'a Connection,
    local: &'a Connection,
    local_defs: BTreeMap<String, FieldDef>,
    recv_defs: BTreeMap<String, FieldDef>,
    sources: BTreeMap<Uuid, SourceData>,
    new_field_defs: BTreeMap<String, FieldDef>,
    skipped: SkippedCounts,
}

impl Builder<'_> {
    /// Citations of one fact in the received copy. `col` is one of a fixed set of column names.
    fn cites(&mut self, col: &str, id: i64, entity_field: Option<&str>) -> Result<Vec<CiteData>> {
        let mut sql = format!(
            "SELECT c.credibility, c.locator, c.excerpt, s.uuid, s.kind, s.title, s.uri, \
             s.content_sha256, s.author, s.published_on, s.retrieved_at, s.reliability, s.notes \
             FROM citations c JOIN sources s ON s.id = c.source_id WHERE c.{col} = ?1"
        );
        if entity_field.is_some() {
            sql.push_str(" AND c.entity_field = ?2");
        }
        sql.push_str(" ORDER BY c.id");
        let mut st = self.recv.prepare(&sql)?;
        type Raw = (
            String,
            Option<String>,
            Option<String>,
            String,
            String,
            String,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<i64>,
            String,
            Option<String>,
        );
        let map = |r: &rusqlite::Row<'_>| -> rusqlite::Result<Raw> {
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
                r.get(11)?,
                r.get(12)?,
            ))
        };
        let rows: Vec<Raw> = match entity_field {
            Some(f) => st
                .query_map(params![id, f], map)?
                .collect::<rusqlite::Result<_>>()?,
            None => st
                .query_map(params![id], map)?
                .collect::<rusqlite::Result<_>>()?,
        };
        let mut out = Vec::new();
        for (
            cred,
            locator,
            excerpt,
            suuid,
            kind,
            title,
            uri,
            sha,
            author,
            published,
            retrieved,
            rel,
            notes,
        ) in rows
        {
            let mut bad = 0u32;
            let ok = CREDIBILITY.contains(&cred.as_str())
                && SOURCE_KINDS.contains(&kind.as_str())
                && plain(&title, MAX_NAME, false)
                && matches!(rel.as_str(), "A" | "B" | "C" | "D" | "E" | "F")
                && sha.as_deref().is_none_or(is_hex64);
            let Some(suuid) = parse_uuid(&suuid).filter(|_| ok) else {
                self.skipped.invalid += 1;
                continue;
            };
            let locator = keep(locator, MAX_NAME, false, &mut bad);
            let excerpt = keep(excerpt, MAX_SUMMARY, true, &mut bad);
            let uri = keep(uri, MAX_URI, false, &mut bad);
            let author = keep(author, MAX_NAME, false, &mut bad);
            let published = keep_date(published, &mut bad);
            let notes = keep(notes, MAX_SUMMARY, true, &mut bad);
            self.skipped.invalid += bad;
            self.sources.entry(suuid).or_insert(SourceData {
                uuid: suuid,
                kind,
                title,
                uri,
                content_sha256: sha,
                author,
                published_on: published,
                retrieved_at: retrieved,
                reliability: rel,
                notes,
            });
            out.push(CiteData {
                source: suuid,
                credibility: cred,
                locator,
                excerpt,
            });
        }
        Ok(out)
    }

    fn recv_person(&mut self, r: &rusqlite::Row<'_>) -> rusqlite::Result<Option<RecvPerson>> {
        let uuid: String = r.get(1)?;
        let name: String = r.get(2)?;
        let mut bad = 0u32;
        let Some(uuid) = parse_uuid(&uuid) else {
            self.skipped.invalid += 1;
            return Ok(None);
        };
        if !plain(&name, MAX_NAME, false) {
            self.skipped.invalid += 1;
            return Ok(None);
        }
        let p = RecvPerson {
            id: r.get(0)?,
            uuid,
            display_name: name,
            status: r.get(10)?,
            summary: keep(r.get(3)?, MAX_SUMMARY, true, &mut bad),
            given_name: keep(r.get(4)?, MAX_NAME, false, &mut bad),
            middle_name: keep(r.get(5)?, MAX_NAME, false, &mut bad),
            family_name: keep(r.get(6)?, MAX_NAME, false, &mut bad),
            name_suffix: keep(r.get(7)?, MAX_NAME, false, &mut bad),
            birth_date: keep_date(r.get(8)?, &mut bad),
            death_date: keep_date(r.get(9)?, &mut bad),
        };
        self.skipped.invalid += bad;
        Ok(Some(p))
    }

    fn received_people(&mut self) -> Result<Vec<RecvPerson>> {
        let mut st = self.recv.prepare(
            "SELECT e.id, e.uuid, e.display_name, e.summary, d.given_name, d.middle_name, \
             d.family_name, d.name_suffix, d.birth_date, d.death_date,e.status \
             FROM entities e LEFT JOIN person_details d ON d.entity_id = e.id \
             WHERE e.kind = 'person' ORDER BY e.id",
        )?;
        let mut rows = st.query([])?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            if let Some(p) = self.recv_person(r)? {
                out.push(p);
            }
        }
        Ok(out)
    }

    /// The definition to use for a field key, and whether this vault lacks it.
    fn def_for(&mut self, key: &str) -> Option<FieldDef> {
        if let Some(d) = self.local_defs.get(key)
            && !self.def_clashes(key)
        {
            return Some(d.clone());
        }
        let mut d = self.recv_defs.get(key)?.clone();
        if valid_key(&d.key)
            && plain(&d.label, MAX_NAME, false)
            && matches!(
                d.value_type.as_str(),
                "text"
                    | "long_text"
                    | "date"
                    | "number"
                    | "bool"
                    | "url"
                    | "email"
                    | "phone"
                    | "json"
                    | "choice"
                    | "person"
            )
            && d.section.as_ref().is_none_or(|s| plain(s, 64, false))
            && (d.value_type != "choice"
                || (!d.options.is_empty()
                    && d.options.len() <= 50
                    && d.options.iter().all(|o| plain(o, 64, false))
                    && d.options.iter().collect::<BTreeSet<_>>().len() == d.options.len()))
        {
            if self.def_clashes(key) {
                let base = format!("{}_received", &key[..key.len().min(46)]);
                let mut candidate = base.clone();
                let mut n = 2;
                loop {
                    let have = self
                        .local_defs
                        .get(&candidate)
                        .or_else(|| self.new_field_defs.get(&candidate));
                    match have {
                        None => break,
                        Some(h)
                            if h.value_type == d.value_type
                                && h.options == d.options
                                && h.label == d.label =>
                        {
                            return Some(h.clone());
                        }
                        _ => {
                            candidate = format!("{base}_{n}");
                            n += 1;
                        }
                    }
                }
                d.key = candidate;
            }
            self.new_field_defs.insert(d.key.clone(), d.clone());
            Some(d)
        } else {
            None
        }
    }

    /// Does the received definition disagree with this vault's about the value type?
    fn def_clashes(&self, key: &str) -> bool {
        match (self.local_defs.get(key), self.recv_defs.get(key)) {
            (Some(l), Some(r)) => l.value_type != r.value_type || l.options != r.options,
            _ => false,
        }
    }

    fn person_data(
        &mut self,
        p: &RecvPerson,
        local: Option<&LocalPerson>,
    ) -> Result<(PersonData, Vec<AdditionView>, Vec<ConflictView>)> {
        let mut data = PersonData {
            local: local.map(|l| LocalRef {
                entity_id: l.id,
                rev: l.rev,
            }),
            ..PersonData::default()
        };
        let mut adds: Vec<AdditionView> = Vec::new();
        let mut conflicts: Vec<ConflictView> = Vec::new();
        let mut person_cites: BTreeMap<&'static str, Vec<CiteData>> = BTreeMap::new();
        for f in PERSON_FIELDS {
            person_cites.insert(f.as_str(), self.cites("entity_id", p.id, Some(f.as_str()))?);
        }

        // ---- the person's own fields
        match local {
            None => {
                data.create = Some(NewPerson {
                    display_name: p.display_name.clone(),
                    status: p.status.clone(),
                    given_name: p.given_name.clone(),
                    middle_name: p.middle_name.clone(),
                    family_name: p.family_name.clone(),
                    name_suffix: p.name_suffix.clone(),
                    birth_date: p.birth_date.clone(),
                    death_date: p.death_date.clone(),
                    summary: p.summary.clone(),
                });
                for f in PERSON_FIELDS {
                    if let Some(c) = person_cites.get(f.as_str()) {
                        for c in c {
                            data.create_cites.push((f, c.clone()));
                        }
                    }
                }
            }
            Some(l) => {
                for f in PERSON_FIELDS {
                    let Some(theirs) = p.get(f) else { continue };
                    let cites = person_cites.get(f.as_str()).cloned().unwrap_or_default();
                    match l.get(f) {
                        None => {
                            data.sets.push(SetField {
                                field: f,
                                old: None,
                                new: theirs.to_string(),
                                cites,
                            });
                            adds.push(AdditionView {
                                kind: AdditionKind::PersonField,
                                label: f.as_str().to_string(),
                                value: theirs.to_string(),
                            });
                        }
                        Some(mine) if mine != theirs => {
                            let id = data.conflicts.len();
                            data.conflicts.push(ConflictBody::Person {
                                field: f,
                                old: mine.to_string(),
                                new: theirs.to_string(),
                                cites,
                            });
                            conflicts.push(ConflictView {
                                id,
                                kind: ConflictKind::PersonField,
                                label: f.as_str().to_string(),
                                mine: mine.to_string(),
                                theirs: theirs.to_string(),
                                allows_both: false,
                            });
                        }
                        Some(_) => {}
                    }
                }
            }
        }

        // ---- aliases
        {
            let mut st = self.recv.prepare(
                "SELECT id, kind, value, platform, valid_from, valid_to FROM aliases \
                 WHERE entity_id = ?1 ORDER BY id",
            )?;
            type AliasRow = (
                i64,
                String,
                String,
                Option<String>,
                Option<String>,
                Option<String>,
            );
            let rows: Vec<AliasRow> = st
                .query_map([p.id], |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                })?
                .collect::<rusqlite::Result<_>>()?;
            for (id, kind, value, platform, from, to) in rows {
                let mut bad = 0u32;
                if !ALIAS_KINDS.contains(&kind.as_str()) || !plain(&value, MAX_NAME, false) {
                    self.skipped.invalid += 1;
                    continue;
                }
                let norm = norm_text(&value);
                if let Some(l) = local {
                    let here = self
                        .local
                        .query_row(
                            "SELECT 1 FROM aliases WHERE entity_id = ?1 AND kind = ?2 AND norm_value = ?3",
                            params![l.id, kind, norm],
                            |_| Ok(()),
                        )
                        .optional()?
                        .is_some();
                    if here {
                        continue;
                    }
                }
                let platform = keep(platform, MAX_NAME, false, &mut bad);
                let valid_from = keep_date(from, &mut bad);
                let valid_to = keep_date(to, &mut bad);
                self.skipped.invalid += bad;
                let cites = self.cites("alias_id", id, None)?;
                adds.push(AdditionView {
                    kind: AdditionKind::Alias,
                    label: kind.clone(),
                    value: value.clone(),
                });
                data.aliases.push(AliasData {
                    kind,
                    value,
                    norm,
                    platform,
                    valid_from,
                    valid_to,
                    cites,
                });
            }
        }

        // ---- custom fields
        {
            let mut st = self.recv.prepare(
                "SELECT f.id, f.field_key, f.value, f.label, f.valid_from, f.valid_to, f.sort_order, e.uuid
                 FROM custom_fields f LEFT JOIN entities e ON e.id = f.ref_entity_id AND e.kind = 'person' AND e.deleted_at IS NULL WHERE f.entity_id = ?1 ORDER BY f.id",
            )?;
            type Row = (
                i64,
                String,
                String,
                Option<String>,
                Option<String>,
                Option<String>,
                i64,
                Option<String>,
            );
            let rows: Vec<Row> = st
                .query_map([p.id], |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                    ))
                })?
                .collect::<rusqlite::Result<_>>()?;
            for (id, key, value, label, from, to, order, reference) in rows {
                let clash = self.def_clashes(&key);
                let Some(def) = self.def_for(&key) else {
                    self.skipped.invalid += 1;
                    continue;
                };
                let ref_person = reference.as_deref().and_then(parse_uuid);
                let input = if def.value_type == "person" {
                    reference.as_deref().unwrap_or("")
                } else {
                    &value
                };
                if check_value(&def.value_type, input).is_err()
                    || (def.value_type == "person") != ref_person.is_some()
                    || ref_person == Some(p.uuid)
                    || (def.value_type == "choice"
                        && !def.options.contains(&norm_value("choice", input)))
                {
                    self.skipped.invalid += 1;
                    continue;
                }
                let norm = norm_value(&def.value_type, input);
                let mut bad = 0u32;
                let label = keep(label, MAX_NAME, false, &mut bad);
                let valid_from = keep_date(from, &mut bad);
                let valid_to = keep_date(to, &mut bad);
                self.skipped.invalid += bad;
                let mut theirs = FieldData {
                    key: def.key.clone(),
                    label,
                    value: value.clone(),
                    norm: norm.clone(),
                    ref_person,
                    valid_from,
                    valid_to,
                    sort_order: order,
                    cites: Vec::new(),
                };
                let mut conflict_with: Option<(i64, String)> = None;
                if let Some(l) = local {
                    let rows: Vec<(i64, String, String)> = {
                        let mut s = self.local.prepare(
                            "SELECT id, value, norm_value FROM custom_fields \
                             WHERE entity_id = ?1 AND field_key = ?2 ORDER BY id",
                        )?;
                        s.query_map(params![l.id, def.key], |r| {
                            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                        })?
                        .collect::<rusqlite::Result<_>>()?
                    };
                    if rows.iter().any(|(_, _, n)| *n == norm) {
                        continue;
                    }
                    if !def.multi
                        && let Some((lid, lval, _)) = rows.into_iter().next()
                    {
                        conflict_with = Some((lid, lval));
                    }
                }
                theirs.cites = self.cites("custom_field_id", id, None)?;
                if clash {
                    let cid = data.conflicts.len();
                    conflicts.push(ConflictView {
                        id: cid,
                        kind: ConflictKind::Field,
                        label: format!("Field definition: {key}"),
                        mine: format!("Keep existing {} field", self.local_defs[&key].value_type),
                        theirs: format!(
                            "Add separate {} field ({}): {value}",
                            def.value_type, def.key
                        ),
                        allows_both: false,
                    });
                    data.conflicts
                        .push(ConflictBody::FieldDefinition { theirs });
                    continue;
                }
                match conflict_with {
                    Some((local_id, mine)) => {
                        let cid = data.conflicts.len();
                        conflicts.push(ConflictView {
                            id: cid,
                            kind: ConflictKind::Field,
                            label: key,
                            mine,
                            theirs: value,
                            allows_both: false,
                        });
                        data.conflicts
                            .push(ConflictBody::Field { local_id, theirs });
                    }
                    None => {
                        adds.push(AdditionView {
                            kind: AdditionKind::Field,
                            label: key,
                            value,
                        });
                        data.fields.push(theirs);
                    }
                }
            }
        }

        // ---- tags
        {
            let mut st = self.recv.prepare(
                "SELECT t.name, t.color FROM entity_tags et JOIN tags t ON t.id = et.tag_id \
                 WHERE et.entity_id = ?1 ORDER BY t.name",
            )?;
            let rows: Vec<(String, Option<String>)> = st
                .query_map([p.id], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?;
            for (name, color) in rows {
                if !valid_tag(&name) {
                    self.skipped.invalid += 1;
                    continue;
                }
                if let Some(l) = local {
                    let linked = self
                        .local
                        .query_row(
                            "SELECT 1 FROM entity_tags et JOIN tags t ON t.id = et.tag_id \
                             WHERE et.entity_id = ?1 AND t.name = ?2",
                            params![l.id, name],
                            |_| Ok(()),
                        )
                        .optional()?
                        .is_some();
                    if linked {
                        continue;
                    }
                }
                let color = color.filter(|c| {
                    c.len() == 7
                        && c.starts_with('#')
                        && c[1..].bytes().all(|b| b.is_ascii_hexdigit())
                });
                adds.push(AdditionView {
                    kind: AdditionKind::Tag,
                    label: "tag".to_string(),
                    value: name.clone(),
                });
                data.tags.push(TagData { name, color });
            }
        }

        // ---- notes
        {
            let mut st = self.recv.prepare(
                "SELECT id, uuid, title, body_md, pinned FROM notes WHERE entity_id = ?1 ORDER BY id",
            )?;
            type Row = (i64, String, Option<String>, String, i64);
            let rows: Vec<Row> = st
                .query_map([p.id], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
                })?
                .collect::<rusqlite::Result<_>>()?;
            for (id, nuuid, title, body, pinned) in rows {
                let Some(nuuid) = parse_uuid(&nuuid) else {
                    self.skipped.invalid += 1;
                    continue;
                };
                let mut bad = 0u32;
                let title = keep(title, MAX_NAME, false, &mut bad);
                self.skipped.invalid += bad;
                if !plain(&body, MAX_NOTE, true) {
                    self.skipped.invalid += 1;
                    continue;
                }
                let here: Option<LocalNote> = self
                    .local
                    .query_row(
                        "SELECT id, entity_id, title, body_md, pinned, deleted_at FROM notes WHERE uuid = ?1",
                        [nuuid.hyphenated().to_string()],
                        |r| {
                            Ok((
                                r.get(0)?,
                                r.get(1)?,
                                r.get(2)?,
                                r.get(3)?,
                                r.get(4)?,
                                r.get(5)?,
                            ))
                        },
                    )
                    .optional()?;
                let mut theirs = NoteData {
                    uuid: nuuid,
                    title: title.clone(),
                    body: body.clone(),
                    pinned: pinned != 0,
                    cites: Vec::new(),
                };
                match here {
                    None => {
                        theirs.cites = self.cites("note_id", id, None)?;
                        adds.push(AdditionView {
                            kind: AdditionKind::Note,
                            label: title.unwrap_or_else(|| "note".to_string()),
                            value: body,
                        });
                        data.notes.push(theirs);
                    }
                    Some((lid, leid, ltitle, lbody, lpinned, deleted)) => {
                        let same_owner = local.is_some_and(|l| l.id == leid);
                        if deleted.is_some() || !same_owner {
                            self.skipped.notes += 1;
                        } else if ltitle == title
                            && lbody == body
                            && (lpinned != 0) == (pinned != 0)
                        {
                            // the same note: nothing to do
                        } else {
                            theirs.cites = self.cites("note_id", id, None)?;
                            let cid = data.conflicts.len();
                            conflicts.push(ConflictView {
                                id: cid,
                                kind: ConflictKind::Note,
                                label: title.unwrap_or_else(|| "note".to_string()),
                                mine: lbody,
                                theirs: body,
                                allows_both: true,
                            });
                            data.conflicts.push(ConflictBody::Note {
                                local_id: lid,
                                theirs,
                            });
                        }
                    }
                }
            }
        }
        Ok((data, adds, conflicts))
    }
}

impl Vault {
    /// Compare a received hand-off copy with this vault. Read-only.
    ///
    /// The received file is untrusted input: every value goes through the same checks as a TOML
    /// import, and anything that fails is left out and counted in [`MergeProposal::skipped`].
    pub fn prepare_merge(&self, received: &HandoffImport) -> Result<MergeProposal> {
        let recv = received.open_received()?;
        self.prepare_merge_connection(
            &recv,
            received.summary().vault_name.clone(),
            received.file_sha256_hex(),
            false,
            0,
        )
    }

    pub(crate) fn prepare_merge_connection(
        &self,
        recv: &Connection,
        source_vault_name: String,
        file_sha: String,
        plaintext_bundle: bool,
        initially_skipped: u32,
    ) -> Result<MergeProposal> {
        let local = self.conn();
        let mut b = Builder {
            recv,
            local,
            local_defs: field_defs(local)?,
            recv_defs: field_defs(recv)?,
            sources: BTreeMap::new(),
            new_field_defs: BTreeMap::new(),
            skipped: SkippedCounts {
                invalid: initially_skipped,
                ..Default::default()
            },
        };
        let other: i64 = recv.query_row(
            "SELECT count(*) FROM entities WHERE kind <> 'person'",
            [],
            |r| r.get(0),
        )?;
        b.skipped.other_records = u32::try_from(other).unwrap_or(u32::MAX);

        let index = LookalikeIndex::build(local)?;
        let mut people: Vec<PersonProposal> = Vec::new();
        let mut attachment_budget = 128 * 1024 * 1024;
        for p in b.received_people()? {
            let uuid_text = p.uuid.hyphenated().to_string();
            let here = local_person(local, &uuid_text)?;
            let (outcome, built) = match &here {
                Some(l) if l.deleted => (PersonOutcome::HiddenHere, None),
                None if purged_here(local, &uuid_text)? => (PersonOutcome::PurgedHere, None),
                other => {
                    let mut built = b.person_data(&p, other.as_ref())?;
                    let (files, skipped) = super::attachments::merge_files(
                        recv,
                        local,
                        p.uuid,
                        &mut attachment_budget,
                    )?;
                    b.skipped.attachments += skipped;
                    for f in &files {
                        built.1.push(AdditionView {
                            kind: AdditionKind::Attachment,
                            label: "file".into(),
                            value: f.title.clone(),
                        });
                    }
                    built.0.attachments = files;
                    let changed =
                        !built.1.is_empty() || !built.2.is_empty() || built.0.create.is_some();
                    let outcome = if other.is_none() {
                        PersonOutcome::New
                    } else if changed {
                        PersonOutcome::Changed
                    } else {
                        PersonOutcome::Same
                    };
                    (outcome, Some(built))
                }
            };
            let (data, additions, conflicts) = built.unwrap_or_default();
            let lookalikes = if outcome == PersonOutcome::New {
                index.find(&p.display_name, &data)
            } else {
                Vec::new()
            };
            people.push(PersonProposal {
                uuid: p.uuid,
                display_name: p.display_name,
                outcome,
                lookalikes,
                additions,
                conflicts,
                data,
            });
        }
        people.sort_by(|a, c| {
            norm_text(&a.display_name)
                .cmp(&norm_text(&c.display_name))
                .then_with(|| a.uuid.cmp(&c.uuid))
        });

        // ---- relationships between people
        let state: BTreeMap<Uuid, PersonOutcome> =
            people.iter().map(|p| (p.uuid, p.outcome)).collect();
        let names: BTreeMap<Uuid, String> = people
            .iter()
            .map(|p| (p.uuid, p.display_name.clone()))
            .collect();
        let mut edges: Vec<EdgeCandidate> = Vec::new();
        {
            let mut st = recv.prepare(
                "SELECT g.id, g.uuid, fa.uuid, tb.uuid, g.edge_type, g.valid_from, g.valid_to, \
                 g.weight, g.description FROM edges g \
                 JOIN entities fa ON fa.id = g.from_entity_id AND fa.kind = 'person' \
                 JOIN entities tb ON tb.id = g.to_entity_id AND tb.kind = 'person' ORDER BY g.id",
            )?;
            type Row = (
                i64,
                String,
                String,
                String,
                String,
                Option<String>,
                Option<String>,
                Option<f64>,
                Option<String>,
            );
            let rows: Vec<Row> = st
                .query_map([], |r| {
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
                })?
                .collect::<rusqlite::Result<_>>()?;
            for (id, euuid, from, to, edge_type, vf, vt, weight, description) in rows {
                let (Some(euuid), Some(from), Some(to)) =
                    (parse_uuid(&euuid), parse_uuid(&from), parse_uuid(&to))
                else {
                    b.skipped.relationships += 1;
                    continue;
                };
                let usable = |u: &Uuid| {
                    matches!(
                        state.get(u),
                        Some(PersonOutcome::New | PersonOutcome::Changed | PersonOutcome::Same)
                    )
                };
                let symmetric: Option<bool> = local
                    .query_row(
                        "SELECT symmetric FROM edge_types WHERE key = ?1",
                        [&edge_type],
                        |r| Ok(r.get::<_, i64>(0)? != 0),
                    )
                    .optional()?;
                let mut bad = 0u32;
                let vf = keep_date(vf, &mut bad);
                let vt = keep_date(vt, &mut bad);
                let description = keep(description, MAX_SUMMARY, true, &mut bad);
                b.skipped.invalid += bad;
                let weight_ok = weight.is_none_or(|w| w.is_finite() && (0.0..=1.0).contains(&w));
                let Some(symmetric) =
                    symmetric.filter(|_| from != to && usable(&from) && usable(&to) && weight_ok)
                else {
                    b.skipped.relationships += 1;
                    continue;
                };
                // already here (same id, or same pair and type)?
                let (fs, ts) = (from.hyphenated().to_string(), to.hyphenated().to_string());
                let pair = "SELECT 1 FROM edges g JOIN entities a ON a.id = g.from_entity_id \
                            JOIN entities b ON b.id = g.to_entity_id \
                            WHERE a.uuid = ?1 AND b.uuid = ?2 AND g.edge_type = ?3";
                let mut have = local
                    .query_row(
                        "SELECT 1 FROM edges WHERE uuid = ?1",
                        [euuid.hyphenated().to_string()],
                        |_| Ok(()),
                    )
                    .optional()?
                    .is_some()
                    || local
                        .query_row(pair, params![fs, ts, edge_type], |_| Ok(()))
                        .optional()?
                        .is_some();
                if !have && symmetric {
                    have = local
                        .query_row(pair, params![ts, fs, edge_type], |_| Ok(()))
                        .optional()?
                        .is_some();
                }
                if have {
                    continue;
                }
                let cites = b.cites("edge_id", id, None)?;
                edges.push(EdgeCandidate {
                    data: EdgeData {
                        uuid: euuid,
                        from,
                        to,
                        edge_type,
                        valid_from: vf,
                        valid_to: vt,
                        weight,
                        description,
                        cites,
                    },
                });
            }
        }
        for e in &edges {
            let line = format!(
                "{} -[{}]-> {}",
                names.get(&e.data.from).map_or("?", String::as_str),
                e.data.edge_type,
                names.get(&e.data.to).map_or("?", String::as_str)
            );
            for end in [e.data.from, e.data.to] {
                if let Some(p) = people.iter_mut().find(|p| p.uuid == end) {
                    p.additions.push(AdditionView {
                        kind: AdditionKind::Relationship,
                        label: e.data.edge_type.clone(),
                        value: line.clone(),
                    });
                    // a relationship between two people already here makes a "same" person
                    // mergeable; one that comes with a new person is merged with that person
                    let end_new = state.get(&e.data.from) == Some(&PersonOutcome::New)
                        || state.get(&e.data.to) == Some(&PersonOutcome::New);
                    if p.outcome == PersonOutcome::Same && !end_new {
                        p.outcome = PersonOutcome::Changed;
                    }
                }
            }
        }

        let live_local = local
            .prepare("SELECT uuid FROM entities WHERE kind = 'person' AND deleted_at IS NULL")?
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?
            .iter()
            .filter_map(|u| parse_uuid(u))
            .collect();
        let local_tags = local
            .prepare("SELECT name FROM tags")?
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(MergeProposal {
            source_vault_name,
            file_sha,
            people,
            edges,
            sources: b.sources,
            new_field_defs: b.new_field_defs,
            live_local,
            local_tags,
            skipped: b.skipped,
            plaintext_bundle,
        })
    }
}

// ---------------------------------------------------------------------------------- plan

#[derive(Debug, Clone, Serialize)]
struct ProvSource {
    uuid: Uuid,
    title: String,
    notes: String,
}

#[derive(Debug, Clone, Serialize)]
struct ResolvedPerson {
    uuid: Uuid,
    display_name: String,
    existing: Option<LocalRef>,
    create: Option<NewPerson>,
    create_cites: Vec<(PersonField, CiteData)>,
    sets: Vec<SetField>,
    aliases: Vec<AliasData>,
    fields: Vec<FieldData>,
    replaced_fields: Vec<(i64, FieldData)>,
    tags: Vec<TagData>,
    notes: Vec<NoteData>,
    attachments: Vec<super::attachments::MergeFile>,
    replaced_notes: Vec<(i64, NoteData)>,
}

#[derive(Debug, Clone, Serialize)]
struct PlanBody {
    file_sha256: String,
    plaintext_bundle: bool,
    provenance: ProvSource,
    sources: Vec<SourceData>,
    field_defs: Vec<FieldDef>,
    people: Vec<ResolvedPerson>,
    edges: Vec<EdgeData>,
}

/// A resolved, validated, *unconfirmed* merge. Cannot be applied until a person confirms it.
#[derive(Debug, Clone)]
pub struct MergePlan {
    body: PlanBody,
    sha256: String,
    planned: Vec<PlannedPerson>,
    totals: MergeTotals,
    lookalikes: Vec<(Uuid, Vec<Lookalike>)>,
}

/// Proof that a person confirmed a specific merge plan.
#[derive(Debug)]
pub struct ConfirmedMerge {
    plan: MergePlan,
}

impl MergePlan {
    /// Hash of exactly what will be written (shown to the user, stored in the audit trail).
    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    pub fn is_empty(&self) -> bool {
        self.body.people.is_empty() && self.body.edges.is_empty()
    }

    pub fn people(&self) -> &[PlannedPerson] {
        &self.planned
    }

    pub fn totals(&self) -> MergeTotals {
        self.totals
    }

    /// Local people who look like a person this plan adds (a warning only).
    pub fn lookalikes(&self) -> &[(Uuid, Vec<Lookalike>)] {
        &self.lookalikes
    }

    /// Turn the plan into something that can be applied. The token must have been made for this
    /// exact plan (same hash) after a human said yes.
    pub fn confirm(self, token: ConfirmToken) -> Result<ConfirmedMerge> {
        if token.plan_sha256() != self.sha256 {
            return Err(CoreError::PlanMismatch);
        }
        Ok(ConfirmedMerge { plan: self })
    }
}

fn shorten(s: &str, max: usize) -> String {
    let one: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if one.chars().count() <= max {
        one
    } else {
        let cut: String = one.chars().take(max.saturating_sub(1)).collect();
        format!("{cut}…")
    }
}

impl MergeProposal {
    /// Resolve the person's choices into a plan. Pure: nothing is read or written.
    ///
    /// Refused (nothing built) when a selected person cannot be merged, when a conflict of a
    /// selected person has no pick, or when "both" is picked where it is not allowed.
    pub fn plan(&self, sel: &MergeSelection) -> Result<MergePlan> {
        let by_uuid: BTreeMap<Uuid, &PersonProposal> =
            self.people.iter().map(|p| (p.uuid, p)).collect();
        for u in &sel.accepted {
            let p = by_uuid.get(u).ok_or(CoreError::MergeRefused(
                "a selected person is not in the file",
            ))?;
            if !p.outcome.can_merge() {
                return Err(CoreError::MergeRefused(
                    "a selected person cannot be merged (purged or hidden here, or nothing to add)",
                ));
            }
        }

        let mut resolved: Vec<ResolvedPerson> = Vec::new();
        let available: BTreeSet<_> = self
            .live_local
            .iter()
            .copied()
            .chain(
                self.people
                    .iter()
                    .filter(|p| sel.accepted.contains(&p.uuid) && p.outcome == PersonOutcome::New)
                    .map(|p| p.uuid),
            )
            .collect();
        let mut planned: Vec<PlannedPerson> = Vec::new();
        let mut totals = MergeTotals::default();
        let mut lookalikes: Vec<(Uuid, Vec<Lookalike>)> = Vec::new();
        for p in self
            .people
            .iter()
            .filter(|p| sel.accepted.contains(&p.uuid))
        {
            let d = &p.data;
            let mut r = ResolvedPerson {
                uuid: p.uuid,
                display_name: p.display_name.clone(),
                existing: d.local,
                create: d.create.clone(),
                create_cites: d.create_cites.clone(),
                sets: d.sets.clone(),
                aliases: d.aliases.clone(),
                fields: d.fields.clone(),
                replaced_fields: Vec::new(),
                tags: d.tags.clone(),
                notes: d.notes.clone(),
                attachments: d.attachments.clone(),
                replaced_notes: Vec::new(),
            };
            let mut lines: Vec<String> = Vec::new();
            let before = r.fields.len();
            r.fields
                .retain(|f| f.ref_person.is_none_or(|u| available.contains(&u)));
            let mut omitted = before - r.fields.len();
            for (id, c) in d.conflicts.iter().enumerate() {
                let pick = sel
                    .picks
                    .get(&(p.uuid, id))
                    .copied()
                    .ok_or(CoreError::MergeRefused("a conflict has no choice"))?;
                match (c, pick) {
                    (_, Pick::Mine) => {}
                    (
                        ConflictBody::Person {
                            field,
                            old,
                            new,
                            cites,
                        },
                        Pick::Theirs,
                    ) => {
                        r.sets.push(SetField {
                            field: *field,
                            old: Some(old.clone()),
                            new: new.clone(),
                            cites: cites.clone(),
                        });
                        lines.push(format!(
                            "~ {}: {} -> {} (theirs)",
                            field.as_str(),
                            shorten(old, 60),
                            shorten(new, 60)
                        ));
                        totals.replaced += 1;
                    }
                    (ConflictBody::Field { local_id, theirs }, Pick::Theirs) => {
                        if theirs.ref_person.is_some_and(|u| !available.contains(&u)) {
                            omitted += 1;
                            continue;
                        }
                        r.replaced_fields.push((*local_id, theirs.clone()));
                        lines.push(format!(
                            "~ {}: replaced by {} (theirs)",
                            theirs.key,
                            shorten(&theirs.value, 60)
                        ));
                        totals.replaced += 1;
                    }
                    (ConflictBody::FieldDefinition { theirs }, Pick::Theirs) => {
                        if theirs.ref_person.is_some_and(|u| !available.contains(&u)) {
                            omitted += 1;
                            continue;
                        }
                        r.fields.push(theirs.clone());
                        lines.push(format!(
                            "+ {}: separate field with received type",
                            theirs.key
                        ));
                    }
                    (ConflictBody::Note { local_id, theirs }, Pick::Theirs) => {
                        r.replaced_notes.push((*local_id, theirs.clone()));
                        lines.push("~ note: replaced by the received text (theirs)".to_string());
                        totals.replaced += 1;
                    }
                    (ConflictBody::Note { theirs, .. }, Pick::Both) => {
                        let mut n = theirs.clone();
                        n.uuid = Uuid::now_v7();
                        r.notes.push(n);
                        lines.push("+ note: the received text kept as a second note".to_string());
                    }
                    (_, Pick::Both) => {
                        return Err(CoreError::MergeRefused(
                            "this conflict cannot keep both values",
                        ));
                    }
                }
            }
            for s in &d.sets {
                lines.push(format!("+ {}: {}", s.field.as_str(), shorten(&s.new, 60)));
            }
            for a in &d.aliases {
                lines.push(format!("+ alias ({}): {}", a.kind, shorten(&a.value, 60)));
            }
            for f in d
                .fields
                .iter()
                .filter(|f| f.ref_person.is_none_or(|u| available.contains(&u)))
            {
                lines.push(format!("+ {}: {}", f.key, shorten(&f.value, 60)));
            }
            for t in &d.tags {
                lines.push(format!("+ tag: {}", t.name));
            }
            for n in &d.notes {
                lines.push(format!(
                    "+ note: {}",
                    shorten(n.title.as_deref().unwrap_or("(untitled)"), 60)
                ));
            }
            for f in &d.attachments {
                lines.push(format!("+ attachment: {}", shorten(&f.title, 60)));
            }
            if omitted != 0 {
                lines.push(format!(
                    "{omitted} person field links omitted because their targets are unavailable"
                ));
            }
            if d.create.is_some() {
                totals.people_new += 1;
                lookalikes.push((p.uuid, p.lookalikes.clone()));
            } else {
                totals.people_changed += 1;
            }
            totals.person_fields += u32::try_from(r.sets.len()).unwrap_or(u32::MAX);
            totals.aliases += u32::try_from(r.aliases.len()).unwrap_or(u32::MAX);
            totals.fields +=
                u32::try_from(r.fields.len() + r.replaced_fields.len()).unwrap_or(u32::MAX);
            totals.tags += u32::try_from(r.tags.len()).unwrap_or(u32::MAX);
            totals.notes +=
                u32::try_from(r.notes.len() + r.replaced_notes.len()).unwrap_or(u32::MAX);
            totals.attachments += u32::try_from(r.attachments.len()).unwrap_or(u32::MAX);
            planned.push(PlannedPerson {
                uuid: p.uuid,
                display_name: p.display_name.clone(),
                created: d.create.is_some(),
                lines,
            });
            resolved.push(r);
        }

        // relationships: both ends must be here or merged now, and at least one end merged now
        let accepted_new: BTreeSet<Uuid> = self
            .people
            .iter()
            .filter(|p| sel.accepted.contains(&p.uuid) && p.outcome == PersonOutcome::New)
            .map(|p| p.uuid)
            .collect();
        let new_ones: BTreeSet<Uuid> = self
            .people
            .iter()
            .filter(|p| p.outcome == PersonOutcome::New)
            .map(|p| p.uuid)
            .collect();
        let mut edges: Vec<EdgeData> = Vec::new();
        for e in &self.edges {
            let d = &e.data;
            let ends_ok = [d.from, d.to]
                .iter()
                .all(|u| !new_ones.contains(u) || accepted_new.contains(u));
            let touched = sel.accepted.contains(&d.from) || sel.accepted.contains(&d.to);
            if ends_ok && touched {
                edges.push(d.clone());
                totals.relationships += 1;
                for end in [d.from, d.to] {
                    if let Some(pp) = planned.iter_mut().find(|p| p.uuid == end) {
                        pp.lines.push(format!("+ relationship: {}", d.edge_type));
                    }
                }
            }
        }

        // what the plan needs from the file
        let mut source_ids: BTreeSet<Uuid> = BTreeSet::new();
        let mut note = |c: &CiteData| {
            source_ids.insert(c.source);
        };
        let mut used_keys: BTreeSet<String> = BTreeSet::new();
        for r in &resolved {
            r.create_cites.iter().for_each(|(_, c)| note(c));
            r.sets.iter().flat_map(|s| &s.cites).for_each(&mut note);
            r.aliases.iter().flat_map(|a| &a.cites).for_each(&mut note);
            for f in r
                .fields
                .iter()
                .chain(r.replaced_fields.iter().map(|(_, f)| f))
            {
                f.cites.iter().for_each(&mut note);
                used_keys.insert(f.key.clone());
            }
            r.notes.iter().flat_map(|n| &n.cites).for_each(&mut note);
            r.replaced_notes
                .iter()
                .flat_map(|(_, n)| &n.cites)
                .for_each(&mut note);
        }
        edges.iter().flat_map(|e| &e.cites).for_each(&mut note);
        let sources: Vec<SourceData> = source_ids
            .iter()
            .filter_map(|u| self.sources.get(u).cloned())
            .collect();
        let mut field_defs: Vec<FieldDef> = used_keys
            .iter()
            .filter_map(|k| self.new_field_defs.get(k).cloned())
            .collect();
        let tags: BTreeSet<_> = self
            .local_tags
            .iter()
            .map(|t| t.to_ascii_lowercase())
            .chain(
                resolved
                    .iter()
                    .flat_map(|p| p.tags.iter().map(|t| t.name.to_ascii_lowercase())),
            )
            .collect();
        for d in &mut field_defs {
            let reset = d.scope_person.is_some_and(|u| !available.contains(&u))
                || d.scope_tag
                    .as_ref()
                    .is_some_and(|t| !tags.contains(&t.to_ascii_lowercase()));
            if reset {
                d.scope = "all".into();
                d.scope_person = None;
                d.scope_tag = None;
            }
            if let Some(p) = planned.iter_mut().find(|p| {
                resolved.iter().any(|r| {
                    r.uuid == p.uuid
                        && r.fields
                            .iter()
                            .chain(r.replaced_fields.iter().map(|(_, f)| f))
                            .any(|f| f.key == d.key)
                })
            }) {
                p.lines.push(format!(
                    "+ field definition {} ({}, scope {}{})",
                    d.label,
                    d.value_type,
                    d.scope,
                    if reset {
                        "; reset because scope target is unavailable"
                    } else {
                        ""
                    }
                ));
            }
        }

        let date = time::OffsetDateTime::now_utc().date();
        let provenance = ProvSource {
            uuid: Uuid::now_v7(),
            title: if self.plaintext_bundle {
                format!("Structured export imported {date}")
            } else {
                format!("Vault copy \"{}\" merged {date}", self.source_vault_name)
            },
            notes: format!(
                "Merged from a received file (hash {}).",
                self.file_sha.get(..12).unwrap_or(&self.file_sha)
            ),
        };
        let body = PlanBody {
            file_sha256: self.file_sha.clone(),
            plaintext_bundle: self.plaintext_bundle,
            provenance,
            sources,
            field_defs,
            people: resolved,
            edges,
        };
        let bytes = serde_json::to_vec(&body).map_err(|_| CoreError::Crypto)?;
        let sha256 = hex::encode(Sha256::digest(&bytes));
        Ok(MergePlan {
            body,
            sha256,
            planned,
            totals,
            lookalikes,
        })
    }
}

// ---------------------------------------------------------------------------------- apply

fn cite_spec(c: &CiteData) -> CiteSpec {
    CiteSpec {
        source: c.source.hyphenated().to_string(),
        credibility: c.credibility.clone(),
        locator: c.locator.clone(),
        excerpt: c.excerpt.clone(),
    }
}

struct Run<'a, 'b> {
    tx: &'a Transaction<'b>,
    now: i64,
    counts: ApplyCounts,
    logs: Vec<(Option<Uuid>, LogRow)>,
    source_ids: BTreeMap<String, i64>,
    prov_key: String,
}

impl Run<'_, '_> {
    /// Cite every received source, plus the provenance source, for one added fact.
    fn cite(&mut self, person: Uuid, target: &CiteTarget, cites: &[CiteData]) -> Result<()> {
        let mut specs: Vec<CiteSpec> = cites.iter().map(cite_spec).collect();
        specs.push(CiteSpec {
            source: self.prov_key.clone(),
            credibility: "cannot_judge".to_string(),
            locator: None,
            excerpt: None,
        });
        let mut local_logs: Vec<LogRow> = Vec::new();
        for c in &specs {
            let sid = *self
                .source_ids
                .get(&c.source)
                .ok_or(CoreError::Conflict("the plan is malformed"))?;
            add_citation(
                self.tx,
                sid,
                target,
                c,
                self.now,
                &mut local_logs,
                &mut self.counts,
            )?;
        }
        self.logs
            .extend(local_logs.into_iter().map(|l| (Some(person), l)));
        Ok(())
    }

    fn log(&mut self, person: Option<Uuid>, row: LogRow) {
        self.logs.push((person, row));
    }
}

fn set_person_field(tx: &Transaction<'_>, id: i64, field: PersonField, new: &str) -> Result<()> {
    match field {
        PersonField::DisplayName => {
            tx.execute(
                "UPDATE entities SET display_name = ?1, sort_key = ?2 WHERE id = ?3",
                params![new, norm_text(new), id],
            )?;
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
                &format!("UPDATE person_details SET {col} = ?1 WHERE entity_id = ?2"),
                params![new, id],
            )?;
        }
    }
    Ok(())
}

fn entity_id_of(tx: &Transaction<'_>, uuid: Uuid) -> Result<i64> {
    tx.query_row(
        "SELECT id FROM entities WHERE uuid = ?1 AND kind = 'person' AND deleted_at IS NULL",
        [uuid.hyphenated().to_string()],
        |r| r.get(0),
    )
    .optional()?
    .ok_or(CoreError::Conflict(
        "a person this plan relies on was removed after the plan was made",
    ))
}

impl Vault {
    /// Write a confirmed merge plan. All or nothing.
    pub fn apply_merge(&self, confirmed: ConfirmedMerge) -> Result<MergeOutcome> {
        let plan = confirmed.plan;
        if plan.is_empty() {
            return Ok(MergeOutcome {
                change_set: None,
                counts: ApplyCounts::default(),
            });
        }
        let body = &plan.body;
        let now = now_ms();
        let tx = Transaction::new_unchecked(self.conn(), TransactionBehavior::Immediate)?;
        let mut run = Run {
            tx: &tx,
            now,
            counts: ApplyCounts::default(),
            logs: Vec::new(),
            source_ids: BTreeMap::new(),
            prov_key: "provenance".to_string(),
        };
        let mut staged = super::attachments::StagedFiles::default();

        // ---- nothing may have moved since the plan was made
        for p in &body.people {
            let us = p.uuid.hyphenated().to_string();
            match p.existing {
                None => {
                    if exists(&tx, "SELECT 1 FROM entities WHERE uuid = ?1", [&us])? {
                        return Err(CoreError::Conflict("a person's id is already in use"));
                    }
                    if purged_here(&tx, &us)? {
                        return Err(CoreError::Conflict(
                            "a person was purged after the plan was made",
                        ));
                    }
                }
                Some(l) => {
                    let row: Option<(i64, Option<i64>)> = tx
                        .query_row(
                            "SELECT rev, deleted_at FROM entities WHERE id = ?1 AND uuid = ?2",
                            params![l.entity_id, us],
                            |r| Ok((r.get(0)?, r.get(1)?)),
                        )
                        .optional()?;
                    match row {
                        Some((rev, None)) if rev == l.rev => {}
                        _ => {
                            return Err(CoreError::Conflict(
                                "a person was changed or removed after the plan was made",
                            ));
                        }
                    }
                }
            }
        }

        // ---- provenance source, then the received sources, then missing field definitions
        {
            let pv = &body.provenance;
            guard(tx.execute(
                "INSERT INTO sources(uuid, kind, title, notes, reliability, created_at) \
                 VALUES (?1, 'other', ?2, ?3, 'F', ?4)",
                params![pv.uuid.hyphenated().to_string(), pv.title, pv.notes, now],
            ))?;
            run.source_ids
                .insert(run.prov_key.clone(), tx.last_insert_rowid());
            run.counts.sources += 1;
            run.log(
                None,
                LogRow {
                    op: "insert",
                    table: "sources",
                    reference: pv.uuid.hyphenated().to_string(),
                    before: None,
                    after: Some(json!({"kind": "other", "title": pv.title, "notes": pv.notes, "reliability": "F"})),
                },
            );
        }
        for s in &body.sources {
            let key = s.uuid.hyphenated().to_string();
            let id: Option<i64> = tx
                .query_row("SELECT id FROM sources WHERE uuid = ?1", [&key], |r| {
                    r.get(0)
                })
                .optional()?;
            let id = match id {
                Some(id) => id,
                None => {
                    guard(tx.execute(
                        "INSERT INTO sources(uuid, kind, title, uri, content_sha256, author, published_on, retrieved_at, reliability, notes, created_at) \
                         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
                        params![key, s.kind, s.title, s.uri, s.content_sha256, s.author, s.published_on, s.retrieved_at, s.reliability, s.notes, now],
                    ))?;
                    run.counts.sources += 1;
                    run.log(
                        None,
                        LogRow {
                            op: "insert",
                            table: "sources",
                            reference: key.clone(),
                            before: None,
                            after: Some(json!({"kind": s.kind, "title": s.title, "uri": s.uri, "content_sha256": s.content_sha256, "author": s.author, "published_on": s.published_on, "retrieved_at": s.retrieved_at, "reliability": s.reliability, "notes": s.notes})),
                        },
                    );
                    tx.last_insert_rowid()
                }
            };
            run.source_ids.insert(key, id);
        }
        // ---- the people
        for p in &body.people {
            apply_person(&mut run, p)?;
            for file in &p.attachments {
                let person = entity_id_of(&tx, p.uuid)?;
                staged.add(&tx, self.paths(), person, file, now)?;
                run.counts.attachments += 1;
                run.counts.sources += 1;
                run.log(
                    Some(p.uuid),
                    LogRow {
                        op: "insert",
                        table: "attachments",
                        reference: file.uuid.to_string(),
                        before: None,
                        after: Some(json!({"person":p.uuid})),
                    },
                );
            }
        }

        for d in &body.field_defs {
            let section_id = if let Some(name) = &d.section {
                tx.execute(
                    "INSERT OR IGNORE INTO field_sections(name, created_at) VALUES (?1,?2)",
                    params![name, now],
                )?;
                Some(tx.query_row(
                    "SELECT id FROM field_sections WHERE name = ?1",
                    [name],
                    |r| r.get::<_, i64>(0),
                )?)
            } else {
                None
            };
            let tag_id = d
                .scope_tag
                .as_ref()
                .map(|t| {
                    tx.query_row("SELECT id FROM tags WHERE name = ?1", [t], |r| {
                        r.get::<_, i64>(0)
                    })
                })
                .transpose()?;
            let person_id = d.scope_person.map(|u| entity_id_of(&tx, u)).transpose()?;
            let options = if d.value_type == "choice" {
                Some(serde_json::to_string(&d.options).map_err(|_| CoreError::Crypto)?)
            } else {
                None
            };
            let n = guard(tx.execute(
                "INSERT INTO field_defs(key, label, value_type, multi, searchable, section_id, options_json, scope, scope_tag_id, scope_entity_id, created_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
                params![d.key, d.label, d.value_type, i64::from(d.multi), i64::from(d.searchable), section_id, options, d.scope, tag_id, person_id, now],
            ))?;
            let have: String = tx.query_row(
                "SELECT value_type FROM field_defs WHERE key = ?1",
                [&d.key],
                |r| r.get(0),
            )?;
            if have != d.value_type {
                return Err(CoreError::Conflict(
                    "a field definition changed after the plan was made",
                ));
            }
            if n == 1 {
                run.log(
                    None,
                    LogRow {
                        op: "insert",
                        table: "field_defs",
                        reference: d.key.clone(),
                        before: None,
                        after: Some(
                            json!({"label": d.label, "value_type": d.value_type, "multi": d.multi, "section": d.section, "options": d.options, "scope": d.scope, "scope_person": d.scope_person, "scope_tag": d.scope_tag}),
                        ),
                    },
                );
            }
        }

        for p in &body.people {
            apply_fields(&mut run, p)?;
        }

        // ---- relationships (after every person exists)
        for e in &body.edges {
            let from = entity_id_of(&tx, e.from)?;
            let to = entity_id_of(&tx, e.to)?;
            let symmetric: bool = tx
                .query_row(
                    "SELECT symmetric FROM edge_types WHERE key = ?1",
                    [&e.edge_type],
                    |r| Ok(r.get::<_, i64>(0)? != 0),
                )
                .optional()?
                .ok_or(CoreError::Conflict("a relationship type was removed"))?;
            let (a, b) = if symmetric && from > to {
                (to, from)
            } else {
                (from, to)
            };
            let dup = exists(
                &tx,
                "SELECT 1 FROM edges WHERE uuid = ?1 OR (from_entity_id = ?2 AND to_entity_id = ?3 AND edge_type = ?4)",
                params![e.uuid.hyphenated().to_string(), a, b, e.edge_type],
            )?;
            if dup {
                continue;
            }
            guard(tx.execute(
                "INSERT INTO edges(uuid, from_entity_id, to_entity_id, edge_type, valid_from, valid_to, weight, description, created_at, updated_at) \
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?9)",
                params![e.uuid.hyphenated().to_string(), a, b, e.edge_type, e.valid_from, e.valid_to, e.weight, e.description, now],
            ))?;
            let id = tx.last_insert_rowid();
            run.counts.relationships += 1;
            run.log(
                Some(e.from),
                LogRow {
                    op: "insert",
                    table: "edges",
                    reference: e.uuid.hyphenated().to_string(),
                    before: None,
                    after: Some(json!({"edge_type": e.edge_type, "other": e.to.hyphenated().to_string(), "description": e.description, "valid_from": e.valid_from, "valid_to": e.valid_to, "weight": e.weight})),
                },
            );
            run.cite(e.from, &CiteTarget::Edge(id), &e.cites)?;
        }

        // ---- audit trail: one change set, counts only
        let c = &run.counts;
        let summary = format!(
            "merge: {} people added, {} updated; {} aliases, {} fields, {} tags, {} notes, {} relationships, {} sources, {} citations; {} aliases/fields/notes replaced; {} attachments",
            c.people_created,
            c.people_updated,
            c.aliases,
            c.fields,
            c.tags,
            c.notes,
            c.relationships,
            c.sources,
            c.citations,
            c.fields_removed + c.notes_removed,
            c.attachments,
        );
        let cs_uuid = Uuid::now_v7();
        tx.execute(
            "INSERT INTO change_sets(uuid, origin, action, plan_sha256, input_sha256, summary, confirmed_at) \
             VALUES (?1,?2,'apply',?3,?4,?5,?6)",
            params![cs_uuid.hyphenated().to_string(),if body.plaintext_bundle{"import"}else{"vault_import"}, plan.sha256, body.file_sha256, summary, now],
        )?;
        let cs_id = tx.last_insert_rowid();
        for (person, l) in &run.logs {
            let (before, after): (Option<String>, Option<String>) = match person {
                Some(u) => (
                    tagged(l.table, &l.before, *u),
                    tagged(l.table, &l.after, *u),
                ),
                None => (
                    l.before.as_ref().map(Value::to_string),
                    l.after.as_ref().map(Value::to_string),
                ),
            };
            tx.execute(
                "INSERT INTO change_log(change_set_id, op, entity, entity_ref, before_json, after_json) VALUES (?1,?2,?3,?4,?5,?6)",
                params![cs_id, l.op, l.table, l.reference, before, after],
            )?;
        }
        let counts = run.counts.clone();
        drop(run);
        tx.commit()?;
        staged.commit();
        tracing::info!(change_set = %cs_uuid, "merge applied");
        Ok(MergeOutcome {
            change_set: Some(cs_uuid),
            counts,
        })
    }
}

/// Does merging this existing person change any of their own rows (not just relationships)?
fn has_row_changes(p: &ResolvedPerson) -> bool {
    !(p.sets.is_empty()
        && p.aliases.is_empty()
        && p.fields.is_empty()
        && p.replaced_fields.is_empty()
        && p.tags.is_empty()
        && p.notes.is_empty()
        && p.attachments.is_empty()
        && p.replaced_notes.is_empty())
}

fn apply_person(run: &mut Run<'_, '_>, p: &ResolvedPerson) -> Result<()> {
    let tx = run.tx;
    let now = run.now;
    let us = p.uuid.hyphenated().to_string();

    // the person's row
    let entity_id = match (&p.create, p.existing) {
        (Some(n), None) => {
            guard(tx.execute(
                "INSERT INTO entities(uuid, kind, display_name, sort_key, summary,status, created_at, updated_at) VALUES (?1,'person',?2,?3,?4,?5,?6,?6)",
                params![us, n.display_name, norm_text(&n.display_name), n.summary,n.status, now],
            ))?;
            let id = tx.last_insert_rowid();
            guard(tx.execute(
                "INSERT INTO person_details(entity_id, given_name, middle_name, family_name, name_suffix, birth_date, death_date) VALUES (?1,?2,?3,?4,?5,?6,?7)",
                params![id, n.given_name, n.middle_name, n.family_name, n.name_suffix, n.birth_date, n.death_date],
            ))?;
            run.counts.people_created += 1;
            run.log(
                Some(p.uuid),
                LogRow {
                    op: "insert",
                    table: "entities",
                    reference: us.clone(),
                    before: None,
                    after: Some(json!({"kind": "person", "display_name": n.display_name, "summary": n.summary, "given_name": n.given_name, "middle_name": n.middle_name, "family_name": n.family_name, "name_suffix": n.name_suffix, "birth_date": n.birth_date, "death_date": n.death_date})),
                },
            );
            let mut fields_cited: BTreeSet<&'static str> = BTreeSet::new();
            for (f, c) in &p.create_cites {
                fields_cited.insert(f.as_str());
                run.cite(p.uuid, &CiteTarget::Entity(id, *f), std::slice::from_ref(c))?;
            }
            // provenance on the name, if no received citation already gave it one
            if !fields_cited.contains("display_name") {
                run.cite(
                    p.uuid,
                    &CiteTarget::Entity(id, PersonField::DisplayName),
                    &[],
                )?;
            }
            id
        }
        (None, Some(l)) if !has_row_changes(p) => l.entity_id,
        (None, Some(l)) => {
            let n = tx.execute(
                "UPDATE entities SET rev = rev + 1, updated_at = ?1 WHERE id = ?2 AND rev = ?3",
                params![now, l.entity_id, l.rev],
            )?;
            if n != 1 {
                return Err(CoreError::Conflict(
                    "a person was changed after the plan was made",
                ));
            }
            run.counts.people_updated += 1;
            run.log(
                Some(p.uuid),
                LogRow {
                    op: "update",
                    table: "entities",
                    reference: us.clone(),
                    before: Some(json!({"rev": l.rev})),
                    after: Some(json!({"rev": l.rev + 1})),
                },
            );
            l.entity_id
        }
        _ => return Err(CoreError::Conflict("the plan is malformed")),
    };

    // person fields set (additions, and conflicts the person settled with "theirs")
    for s in &p.sets {
        if s.old.is_some() {
            let mut local_logs: Vec<LogRow> = Vec::new();
            let removed = remove_person_citations(tx, entity_id, s.field, &mut local_logs)?;
            run.counts.citations_removed += removed;
            run.logs
                .extend(local_logs.into_iter().map(|l| (Some(p.uuid), l)));
        }
        set_person_field(tx, entity_id, s.field, &s.new)?;
        run.log(
            Some(p.uuid),
            LogRow {
                op: "update",
                table: "entities",
                reference: us.clone(),
                before: Some(json!({ s.field.as_str(): s.old })),
                after: Some(json!({ s.field.as_str(): s.new })),
            },
        );
        run.cite(p.uuid, &CiteTarget::Entity(entity_id, s.field), &s.cites)?;
    }

    // aliases
    for a in &p.aliases {
        guard(tx.execute(
            "INSERT INTO aliases(entity_id, kind, value, norm_value, platform, valid_from, valid_to, created_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
            params![entity_id, a.kind, a.value, a.norm, a.platform, a.valid_from, a.valid_to, now],
        ))?;
        let id = tx.last_insert_rowid();
        run.counts.aliases += 1;
        run.log(
            Some(p.uuid),
            LogRow {
                op: "insert",
                table: "aliases",
                reference: format!("aliases:{id}"),
                before: None,
                after: Some(json!({"kind": a.kind, "value": a.value, "platform": a.platform, "valid_from": a.valid_from, "valid_to": a.valid_to})),
            },
        );
        run.cite(p.uuid, &CiteTarget::Alias(id), &a.cites)?;
    }

    // tags
    for t in &p.tags {
        tx.execute(
            "INSERT OR IGNORE INTO tags(name, color, created_at) VALUES (?1, ?2, ?3)",
            params![t.name, t.color, now],
        )?;
        let tag_id: i64 = tx.query_row("SELECT id FROM tags WHERE name = ?1", [&t.name], |r| {
            r.get(0)
        })?;
        let n = tx.execute(
            "INSERT OR IGNORE INTO entity_tags(entity_id, tag_id, created_at) VALUES (?1,?2,?3)",
            params![entity_id, tag_id, now],
        )?;
        if n == 1 {
            run.counts.tags += 1;
            run.log(
                Some(p.uuid),
                LogRow {
                    op: "insert",
                    table: "entity_tags",
                    reference: format!("entity_tags:{entity_id}:{tag_id}"),
                    before: None,
                    after: Some(json!({"tag": t.name})),
                },
            );
        }
    }

    // notes: replaced ones update the local note in place
    for (local_id, n) in &p.replaced_notes {
        let old: Option<(Option<String>, String, String)> = tx
            .query_row(
                "SELECT title, body_md, uuid FROM notes WHERE id = ?1 AND entity_id = ?2 AND deleted_at IS NULL",
                params![local_id, entity_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((otitle, obody, ouuid)) = old else {
            return Err(CoreError::Conflict(
                "a note was removed after the plan was made",
            ));
        };
        let mut local_logs: Vec<LogRow> = Vec::new();
        let removed = remove_citations(tx, "note_id", *local_id, &mut local_logs)?;
        run.counts.citations_removed += removed;
        run.logs
            .extend(local_logs.into_iter().map(|l| (Some(p.uuid), l)));
        tx.execute(
            "UPDATE notes SET title = ?1, body_md = ?2, pinned = ?3, rev = rev + 1, updated_at = ?4 WHERE id = ?5",
            params![n.title, n.body, i64::from(n.pinned), now, local_id],
        )?;
        run.counts.notes_removed += 1;
        run.counts.notes += 1;
        run.log(
            Some(p.uuid),
            LogRow {
                op: "update",
                table: "notes",
                reference: ouuid,
                before: Some(json!({"title": otitle, "body_md": obody})),
                after: Some(json!({"title": n.title, "body_md": n.body, "pinned": n.pinned})),
            },
        );
        run.cite(p.uuid, &CiteTarget::Note(*local_id), &n.cites)?;
    }
    for n in &p.notes {
        guard(tx.execute(
            "INSERT INTO notes(uuid, entity_id, title, body_md, pinned, created_at, updated_at) VALUES (?1,?2,?3,?4,?5,?6,?6)",
            params![n.uuid.hyphenated().to_string(), entity_id, n.title, n.body, i64::from(n.pinned), now],
        ))?;
        let id = tx.last_insert_rowid();
        run.counts.notes += 1;
        run.log(
            Some(p.uuid),
            LogRow {
                op: "insert",
                table: "notes",
                reference: n.uuid.hyphenated().to_string(),
                before: None,
                after: Some(json!({"title": n.title, "body_md": n.body, "pinned": n.pinned})),
            },
        );
        run.cite(p.uuid, &CiteTarget::Note(id), &n.cites)?;
    }
    Ok(())
}

fn apply_fields(run: &mut Run<'_, '_>, p: &ResolvedPerson) -> Result<()> {
    let tx = run.tx;
    let entity_id = entity_id_of(tx, p.uuid)?;
    // custom fields: replaced ones first (the old row goes, the received one is added)
    for (local_id, f) in &p.replaced_fields {
        let old: Option<(String, String, Option<String>)> = tx
            .query_row(
                "SELECT f.field_key, f.value, e.uuid FROM custom_fields f LEFT JOIN entities e ON e.id = f.ref_entity_id WHERE f.id = ?1 AND f.entity_id = ?2",
                params![local_id, entity_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((okey, oval, reference)) = old else {
            return Err(CoreError::Conflict(
                "a field was removed after the plan was made",
            ));
        };
        let mut local_logs: Vec<LogRow> = Vec::new();
        let removed = remove_citations(tx, "custom_field_id", *local_id, &mut local_logs)?;
        run.counts.citations_removed += removed;
        tx.execute("DELETE FROM custom_fields WHERE id = ?1", [local_id])?;
        run.counts.fields_removed += 1;
        run.logs
            .extend(local_logs.into_iter().map(|l| (Some(p.uuid), l)));
        run.log(
            Some(p.uuid),
            LogRow {
                op: "delete",
                table: "custom_fields",
                reference: format!("custom_fields:{local_id}"),
                before: Some(json!({"field_key": okey, "value": oval, "ref_person": reference})),
                after: None,
            },
        );
        insert_field(run, p.uuid, entity_id, f)?;
    }
    for f in &p.fields {
        insert_field(run, p.uuid, entity_id, f)?;
    }

    Ok(())
}

fn insert_field(run: &mut Run<'_, '_>, person: Uuid, entity_id: i64, f: &FieldData) -> Result<()> {
    let ref_id = f.ref_person.map(|u| entity_id_of(run.tx, u)).transpose()?;
    let (value_type, options): (String, Option<String>) = run.tx.query_row(
        "SELECT value_type, options_json FROM field_defs WHERE key = ?1",
        [&f.key],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    if value_type == "choice"
        && !options
            .as_ref()
            .and_then(|o| serde_json::from_str::<Vec<String>>(o).ok())
            .is_some_and(|o| o.contains(&f.norm))
    {
        return Err(CoreError::Conflict(
            "the field options changed after the plan was made",
        ));
    }
    if (value_type == "person") != ref_id.is_some() {
        return Err(CoreError::Conflict(
            "the field type changed after the plan was made",
        ));
    }
    let value: String = if let Some(id) = ref_id {
        run.tx.query_row(
            "SELECT display_name FROM entities WHERE id = ?1",
            [id],
            |r| r.get(0),
        )?
    } else {
        f.value.clone()
    };
    guard(run.tx.execute(
        "INSERT INTO custom_fields(entity_id, field_key, value, norm_value, label, valid_from, valid_to, sort_order, created_at, updated_at, ref_entity_id) \
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?9,?10)",
        params![entity_id, f.key, value, f.norm, f.label, f.valid_from, f.valid_to, f.sort_order, run.now, ref_id],
    ))?;
    let id = run.tx.last_insert_rowid();
    run.counts.fields += 1;
    run.log(
        Some(person),
        LogRow {
            op: "insert",
            table: "custom_fields",
            reference: format!("custom_fields:{id}"),
            before: None,
            after: Some(json!({"field_key": f.key, "value": value, "label": f.label, "valid_from": f.valid_from, "valid_to": f.valid_to, "ref_person": f.ref_person})),
        },
    );
    run.cite(person, &CiteTarget::Field(id), &f.cites)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use std::fs;
    use std::path::{Path, PathBuf};

    use secrecy::SecretString;

    use super::*;
    use crate::plan::edit::{NewAlias, NewField, NewNote, PersonEdit};
    use crate::plan::{BuildOptions, ConfirmToken};
    use crate::vault::handoff::open_handoff_in;
    use crate::vault::kdf::KdfParams;
    use crate::vault::{InitOptions, VaultName, VaultPaths};

    const PASS: &str = "Vq7!mR2#xLp9$wTz-ocean-lantern";
    const TRANSFER: &str = "kD4&nB8^yHs3!qUe-river-marble";
    const OTHER_PASS: &str = "rT9#bV3$mQw7-copper-heron";

    fn pw(s: &str) -> SecretString {
        SecretString::from(s.to_string())
    }

    const JANE: &str = r#"
schema = "proxydossier.person/1"
[person]
display_name = "Jane Q. Example"
given_name = "Jane"
summary = "Vendor contact."
tags = ["vendor"]
cite = [{ field = "summary", source = "s1", credibility = "probable" }]
[[fields]]
key = "email"
value = "jane@example.org"
[[notes]]
title = "Intake"
body = "Prefers email."
[sources.s1]
kind = "document"
title = "Intake form"
reliability = "B"
"#;

    const JOHN: &str = r#"
schema = "proxydossier.person/1"
[person]
display_name = "John Roe"
summary = "Colleague."
[[relationships]]
type = "colleague"
to = { name = "Jane Q. Example" }
"#;

    const MIA: &str = r#"
schema = "proxydossier.person/1"
[person]
display_name = "Mia Newcomer"
summary = "Joined later."
tags = ["vendor", "fresh"]
cite = [{ field = "summary", source = "m1", credibility = "possible", locator = "p.1" }]
[[aliases]]
kind = "handle"
platform = "github"
value = "mianew"
[[fields]]
key = "email"
value = "mia@example.net"
[[notes]]
title = "Hello"
body = "First contact."
[[relationships]]
type = "friend"
to = { name = "Jane Q. Example" }
[sources.m1]
kind = "url"
title = "Team page"
uri = "https://example.org/team"
reliability = "C"
"#;

    const NICK: &str = r#"
schema = "proxydossier.person/1"
[person]
display_name = "Nick Other"
[[relationships]]
type = "friend"
to = { name = "Mia Newcomer" }
"#;

    struct Rig {
        _tmp: tempfile::TempDir,
        dir: PathBuf,
        /// The sender's vault: the one the files come from.
        a: Vault,
        /// The receiver's vault: where merges go. Starts as a copy of `a` made by a hand-off.
        b: Vault,
        jane: Uuid,
    }

    fn import(v: &Vault, text: &str) -> Uuid {
        let p = v
            .plan_person_import(text, &BuildOptions::default())
            .unwrap();
        let t = ConfirmToken::from_human_confirmation(p.sha256());
        v.apply(p.confirm(t).unwrap()).unwrap().person
    }

    fn edit(v: &Vault, who: Uuid, e: &PersonEdit) {
        let p = v.plan_person_edit(who, e).unwrap();
        let t = ConfirmToken::from_human_confirmation(p.sha256());
        v.apply(p.confirm(t).unwrap()).unwrap();
    }

    fn rig() -> Rig {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let opts = InitOptions {
            kdf: Some(KdfParams::FLOOR),
            ..InitOptions::new(VaultName::new("Case Files").unwrap())
        };
        let a = Vault::init(VaultPaths::in_dir(dir.join("a")), &pw(PASS), opts)
            .unwrap()
            .vault;
        let jane = import(&a, JANE);
        import(&a, JOHN);
        let file = export(&a, &dir, "first.pdvault");
        let imp = open_handoff_in(&file, &pw(TRANSFER), &dir).unwrap();
        let b = imp
            .commit(VaultPaths::in_dir(dir.join("b")), &pw(OTHER_PASS), false)
            .unwrap()
            .vault;
        Rig {
            _tmp: tmp,
            dir,
            a,
            b,
            jane,
        }
    }

    fn export(v: &Vault, dir: &Path, name: &str) -> PathBuf {
        let out = dir.join("out");
        fs::create_dir_all(&out).unwrap();
        v.prepare_handoff_export(&out.join(name))
            .unwrap()
            .seal(&pw(TRANSFER))
            .unwrap()
            .path
    }

    fn proposal(r: &Rig, name: &str) -> MergeProposal {
        let file = export(&r.a, &r.dir, name);
        let imp = open_handoff_in(&file, &pw(TRANSFER), &r.dir).unwrap();
        r.b.prepare_merge(&imp).unwrap()
    }

    fn person<'a>(p: &'a MergeProposal, name: &str) -> &'a PersonProposal {
        p.people()
            .iter()
            .find(|x| x.display_name == name)
            .unwrap_or_else(|| panic!("no {name}"))
    }

    fn merge(v: &Vault, plan: MergePlan) -> Result<MergeOutcome> {
        let t = ConfirmToken::from_human_confirmation(plan.sha256());
        v.apply_merge(plan.confirm(t)?)
    }

    fn n(v: &Vault, sql: &str) -> i64 {
        v.conn().query_row(sql, [], |r| r.get(0)).unwrap()
    }

    fn texts(v: &Vault, sql: &str) -> Vec<String> {
        let mut st = v.conn().prepare(sql).unwrap();
        st.query_map([], |r| r.get::<_, String>(0))
            .unwrap()
            .map(|x| x.unwrap())
            .collect()
    }

    fn pick_all(p: &MergeProposal, name: &str, pick: Pick) -> MergeSelection {
        let who = person(p, name);
        let mut sel = MergeSelection::new();
        sel.accept(who.uuid);
        for c in &who.conflicts {
            sel.pick(who.uuid, c.id, pick);
        }
        sel
    }

    #[test]
    fn custom_field_definitions_and_person_links_survive_copy_and_merge() {
        use crate::plan::NewFieldDef;
        let r = rig();
        let mia = import(&r.a, MIA);
        let def = |label: &str, value_type: &str, value: String| NewFieldDef {
            label: label.into(),
            value_type: value_type.into(),
            section: Some("Background".into()),
            options: Vec::new(),
            scope: "all".into(),
            scope_tag: None,
            value: Some(value),
        };
        edit(
            &r.b,
            r.jane,
            &PersonEdit {
                define_fields: vec![def("Priority", "text", "Urgent".into())],
                ..Default::default()
            },
        );
        edit(
            &r.a,
            r.jane,
            &PersonEdit {
                define_fields: vec![
                    NewFieldDef {
                        options: vec!["High".into(), "Low".into()],
                        scope: "tag".into(),
                        scope_tag: Some("vendor".into()),
                        ..def("Priority", "choice", "High".into())
                    },
                    NewFieldDef {
                        scope: "person".into(),
                        ..def("Contact person", "person", mia.to_string())
                    },
                ],
                ..Default::default()
            },
        );
        let p = proposal(&r, "fields.pdvault");
        let jane = person(&p, "Jane Q. Example");
        assert!(
            jane.conflicts
                .iter()
                .any(|c| c.label.contains("Field definition"))
        );
        let mut sel = pick_all(&p, "Jane Q. Example", Pick::Theirs);
        sel.accept(mia);
        merge(&r.b, p.plan(&sel).unwrap()).unwrap();
        let d = r.b.person_detail(r.jane, false).unwrap();
        assert!(
            d.fields
                .iter()
                .any(|f| f.key == "priority" && f.value == "Urgent")
        );
        assert!(d.fields.iter().any(|f| f.key == "priority_received"
            && f.options == ["High", "Low"]
            && f.value == "High"
            && f.section.as_deref() == Some("Background")));
        assert!(
            d.fields.iter().any(|f| f.key == "contact_person"
                && f.ref_person.as_ref().is_some_and(|(u, _)| *u == mia))
        );
        assert!(
            r.b.fields_for(r.jane)
                .unwrap()
                .iter()
                .any(|f| f.key == "contact_person" && f.scope == "person")
        );
        assert!(
            r.b.fields_for(mia)
                .unwrap()
                .iter()
                .any(|f| f.key == "priority_received" && f.scope == "tag")
        );
        assert!(r.b.check().unwrap().is_ok());
    }

    // ---------------------------------------------------------------- new people

    #[test]
    fn a_new_person_comes_with_provenance_and_one_change_set() {
        let r = rig();
        import(&r.a, MIA);
        let p = proposal(&r, "second.pdvault");
        assert_eq!(person(&p, "Mia Newcomer").outcome, PersonOutcome::New);
        assert_eq!(person(&p, "Jane Q. Example").outcome, PersonOutcome::Same);
        assert_eq!(p.counts().new, 1);

        let plan = p.plan(&pick_all(&p, "Mia Newcomer", Pick::Mine)).unwrap();
        assert_eq!(plan.totals().people_new, 1);
        let before = n(&r.b, "SELECT count(*) FROM change_sets");
        let out = merge(&r.b, plan).unwrap();
        assert!(out.change_set.is_some());
        assert_eq!(out.counts.people_created, 1);
        assert_eq!(n(&r.b, "SELECT count(*) FROM change_sets"), before + 1);

        // her data is there, including the relationship to Jane (already here)
        let mia = "SELECT id FROM entities WHERE display_name = 'Mia Newcomer'";
        assert_eq!(
            n(
                &r.b,
                &format!("SELECT count(*) FROM aliases WHERE entity_id = ({mia})")
            ),
            1
        );
        assert_eq!(
            n(
                &r.b,
                &format!("SELECT count(*) FROM custom_fields WHERE entity_id = ({mia})")
            ),
            1
        );
        assert_eq!(
            n(
                &r.b,
                &format!("SELECT count(*) FROM notes WHERE entity_id = ({mia})")
            ),
            1
        );
        assert_eq!(
            n(
                &r.b,
                &format!("SELECT count(*) FROM entity_tags WHERE entity_id = ({mia})")
            ),
            2
        );
        assert_eq!(n(&r.b, "SELECT count(*) FROM edges"), 2);

        // one change set, origin and summary as agreed
        let (origin, summary): (String, String) =
            r.b.conn()
                .query_row(
                    "SELECT origin, summary FROM change_sets ORDER BY id DESC LIMIT 1",
                    [],
                    |x| Ok((x.get(0)?, x.get(1)?)),
                )
                .unwrap();
        assert_eq!(origin, "vault_import");
        assert!(summary.starts_with("merge:"));
        assert!(!summary.contains("Mia"));

        // the provenance source exists and is cited, cannot_judge, on her name
        assert_eq!(
            n(
                &r.b,
                "SELECT count(*) FROM sources WHERE title LIKE 'Vault copy \"Case Files\" merged %'"
            ),
            1
        );
        assert!(
            n(
                &r.b,
                "SELECT count(*) FROM citations c JOIN sources s ON s.id = c.source_id \
                 WHERE s.title LIKE 'Vault copy%' AND c.credibility = 'cannot_judge'"
            ) >= 5
        );
        // her own citation came along
        assert_eq!(
            n(
                &r.b,
                "SELECT count(*) FROM sources WHERE title = 'Team page'"
            ),
            1
        );

        // search sees her, and the vault is healthy
        let hits =
            r.b.search("Newcomer", &crate::vault::search::SearchOptions::default())
                .unwrap();
        assert!(hits.iter().any(|h| h.display_name == "Mia Newcomer"));
        assert!(r.b.check().unwrap().is_ok());
    }

    #[test]
    fn nothing_selected_writes_nothing() {
        let r = rig();
        import(&r.a, MIA);
        let p = proposal(&r, "second.pdvault");
        let plan = p.plan(&MergeSelection::new()).unwrap();
        assert!(plan.is_empty());
        let before = n(&r.b, "SELECT count(*) FROM change_sets");
        let out = merge(&r.b, plan).unwrap();
        assert!(out.change_set.is_none());
        assert_eq!(n(&r.b, "SELECT count(*) FROM change_sets"), before);
        assert_eq!(n(&r.b, "SELECT count(*) FROM entities"), 2);
    }

    // ---------------------------------------------------------------- changed people

    #[test]
    fn a_changed_person_only_gets_additions() {
        let r = rig();
        edit(
            &r.a,
            r.jane,
            &PersonEdit {
                add_aliases: vec![NewAlias {
                    kind: "handle".into(),
                    value: "janeq".into(),
                    platform: Some("github".into()),
                    valid_from: None,
                    valid_to: None,
                }],
                add_fields: vec![NewField {
                    key: "email".into(),
                    value: "jane@second.example".into(),
                    label: None,
                    valid_from: None,
                    valid_to: None,
                }],
                add_tags: vec!["extra".into()],
                add_notes: vec![NewNote {
                    title: Some("Call".into()),
                    body: "Called on Monday.".into(),
                    pinned: false,
                }],
                ..PersonEdit::default()
            },
        );
        let p = proposal(&r, "second.pdvault");
        let jane = person(&p, "Jane Q. Example");
        assert_eq!(jane.outcome, PersonOutcome::Changed);
        assert!(jane.conflicts.is_empty());
        assert_eq!(jane.additions.len(), 4);

        let rev: i64 = n(
            &r.b,
            "SELECT rev FROM entities WHERE display_name = 'Jane Q. Example'",
        );
        let plan = p
            .plan(&pick_all(&p, "Jane Q. Example", Pick::Mine))
            .unwrap();
        merge(&r.b, plan).unwrap();
        let j = "(SELECT id FROM entities WHERE display_name = 'Jane Q. Example')";
        assert_eq!(
            n(
                &r.b,
                &format!("SELECT count(*) FROM aliases WHERE entity_id = {j}")
            ),
            1
        );
        assert_eq!(
            n(
                &r.b,
                &format!("SELECT count(*) FROM custom_fields WHERE entity_id = {j}")
            ),
            2
        );
        assert_eq!(
            n(
                &r.b,
                &format!("SELECT count(*) FROM notes WHERE entity_id = {j}")
            ),
            2
        );
        assert_eq!(
            n(
                &r.b,
                &format!("SELECT count(*) FROM entity_tags WHERE entity_id = {j}")
            ),
            2
        );
        assert_eq!(
            n(
                &r.b,
                "SELECT rev FROM entities WHERE display_name = 'Jane Q. Example'"
            ),
            rev + 1
        );
        // what was there before is untouched
        assert_eq!(
            texts(
                &r.b,
                "SELECT summary FROM entities WHERE display_name = 'Jane Q. Example'"
            ),
            ["Vendor contact."]
        );
        // a second proposal now sees nothing left to add
        let again = proposal(&r, "third.pdvault");
        assert_eq!(
            person(&again, "Jane Q. Example").outcome,
            PersonOutcome::Same
        );
        assert!(r.b.check().unwrap().is_ok());
    }

    // ---------------------------------------------------------------- conflicts

    fn conflicted() -> Rig {
        let r = rig();
        // the sender changes Jane's summary and her note; the receiver has the old versions
        r.a.conn()
            .execute_batch(
                "UPDATE entities SET summary = 'Senior vendor contact.' WHERE display_name = 'Jane Q. Example';\
                 UPDATE notes SET body_md = 'Prefers phone.' WHERE title = 'Intake';",
            )
            .unwrap();
        r
    }

    #[test]
    fn a_conflict_without_a_choice_is_refused() {
        let r = conflicted();
        let p = proposal(&r, "second.pdvault");
        let jane = person(&p, "Jane Q. Example");
        assert_eq!(jane.conflicts.len(), 2);
        let mut sel = MergeSelection::new();
        sel.accept(jane.uuid);
        assert!(matches!(p.plan(&sel), Err(CoreError::MergeRefused(_))));
        // both is refused for a plain field, allowed for a note
        let summary = jane
            .conflicts
            .iter()
            .find(|c| c.label == "summary")
            .unwrap();
        let note = jane.conflicts.iter().find(|c| c.allows_both).unwrap();
        sel.pick(jane.uuid, summary.id, Pick::Both);
        sel.pick(jane.uuid, note.id, Pick::Mine);
        assert!(matches!(p.plan(&sel), Err(CoreError::MergeRefused(_))));
    }

    #[test]
    fn mine_keeps_everything_here() {
        let r = conflicted();
        let p = proposal(&r, "second.pdvault");
        let plan = p
            .plan(&pick_all(&p, "Jane Q. Example", Pick::Mine))
            .unwrap();
        merge(&r.b, plan).unwrap();
        assert_eq!(
            texts(
                &r.b,
                "SELECT summary FROM entities WHERE display_name = 'Jane Q. Example'"
            ),
            ["Vendor contact."]
        );
        assert_eq!(texts(&r.b, "SELECT body_md FROM notes"), ["Prefers email."]);
    }

    #[test]
    fn theirs_replaces_and_swaps_the_citations_of_that_fact() {
        let r = conflicted();
        let p = proposal(&r, "second.pdvault");
        let plan = p
            .plan(&pick_all(&p, "Jane Q. Example", Pick::Theirs))
            .unwrap();
        assert_eq!(plan.totals().replaced, 2);
        merge(&r.b, plan).unwrap();
        assert_eq!(
            texts(
                &r.b,
                "SELECT summary FROM entities WHERE display_name = 'Jane Q. Example'"
            ),
            ["Senior vendor contact."]
        );
        assert_eq!(texts(&r.b, "SELECT body_md FROM notes"), ["Prefers phone."]);
        // the old summary's citation went with the old value; the new one is cited to the merge
        assert_eq!(
            n(
                &r.b,
                "SELECT count(*) FROM citations WHERE entity_field = 'summary' \
                 AND source_id IN (SELECT id FROM sources WHERE title LIKE 'Vault copy%')"
            ),
            1
        );
        assert!(r.b.check().unwrap().is_ok());
    }

    #[test]
    fn both_keeps_a_note_twice() {
        let r = conflicted();
        let p = proposal(&r, "second.pdvault");
        let jane = person(&p, "Jane Q. Example");
        let mut sel = MergeSelection::new();
        sel.accept(jane.uuid);
        for c in &jane.conflicts {
            sel.pick(
                jane.uuid,
                c.id,
                if c.allows_both {
                    Pick::Both
                } else {
                    Pick::Mine
                },
            );
        }
        merge(&r.b, p.plan(&sel).unwrap()).unwrap();
        let mut bodies = texts(&r.b, "SELECT body_md FROM notes");
        bodies.sort();
        assert_eq!(bodies, ["Prefers email.", "Prefers phone."]);
        assert_eq!(n(&r.b, "SELECT count(DISTINCT uuid) FROM notes"), 2);
    }

    #[test]
    fn a_single_value_field_that_differs_is_a_conflict() {
        let r = rig();
        for v in [&r.a, &r.b] {
            v.conn()
                .execute_batch(
                    "INSERT INTO field_defs(key, label, value_type, multi, searchable) \
                     VALUES ('pronouns', 'Pronouns', 'text', 0, 1)",
                )
                .unwrap();
        }
        let ins = |v: &Vault, val: &str| {
            v.conn()
                .execute(
                    "INSERT INTO custom_fields(entity_id, field_key, value, norm_value, created_at, updated_at) \
                     SELECT id, 'pronouns', ?1, ?2, 1, 1 FROM entities WHERE display_name = 'Jane Q. Example'",
                    params![val, norm_text(val)],
                )
                .unwrap();
        };
        ins(&r.a, "she/her");
        ins(&r.b, "they/them");
        let p = proposal(&r, "second.pdvault");
        let jane = person(&p, "Jane Q. Example");
        assert_eq!(jane.conflicts.len(), 1);
        assert_eq!(jane.conflicts[0].kind, ConflictKind::Field);
        let plan = p
            .plan(&pick_all(&p, "Jane Q. Example", Pick::Theirs))
            .unwrap();
        merge(&r.b, plan).unwrap();
        assert_eq!(
            texts(
                &r.b,
                "SELECT value FROM custom_fields WHERE field_key = 'pronouns'"
            ),
            ["she/her"]
        );
    }

    // ---------------------------------------------------------------- people not to touch

    #[test]
    fn a_person_purged_here_is_never_brought_back() {
        let r = rig();
        let mia = import(&r.a, MIA);
        // the receiver takes Mia in, then purges her
        let p = proposal(&r, "second.pdvault");
        merge(
            &r.b,
            p.plan(&pick_all(&p, "Mia Newcomer", Pick::Mine)).unwrap(),
        )
        .unwrap();
        let purge = r.b.plan_person_purge(mia).unwrap();
        let t = ConfirmToken::from_human_confirmation(purge.sha256());
        r.b.apply(purge.confirm(t).unwrap()).unwrap();

        let p = proposal(&r, "third.pdvault");
        let who = person(&p, "Mia Newcomer");
        assert_eq!(who.outcome, PersonOutcome::PurgedHere);
        assert!(who.additions.is_empty());
        let mut sel = MergeSelection::new();
        sel.accept(mia);
        assert!(matches!(p.plan(&sel), Err(CoreError::MergeRefused(_))));
        assert_eq!(
            n(
                &r.b,
                "SELECT count(*) FROM entities WHERE display_name = 'Mia Newcomer'"
            ),
            0
        );
    }

    #[test]
    fn a_person_hidden_here_is_left_alone() {
        let r = rig();
        let john =
            r.b.conn()
                .query_row(
                    "SELECT uuid FROM entities WHERE display_name = 'John Roe'",
                    [],
                    |x| x.get::<_, String>(0),
                )
                .unwrap();
        let john = Uuid::parse_str(&john).unwrap();
        let del = r.b.plan_person_delete(john).unwrap();
        let t = ConfirmToken::from_human_confirmation(del.sha256());
        r.b.apply(del.confirm(t).unwrap()).unwrap();
        r.a.conn()
            .execute_batch(
                "UPDATE entities SET summary = 'Changed there.' WHERE display_name = 'John Roe'",
            )
            .unwrap();
        let p = proposal(&r, "second.pdvault");
        assert_eq!(person(&p, "John Roe").outcome, PersonOutcome::HiddenHere);
        assert!(!person(&p, "John Roe").outcome.can_merge());
        assert_eq!(
            texts(
                &r.b,
                "SELECT summary FROM entities WHERE display_name = 'John Roe'"
            ),
            ["Colleague."]
        );
    }

    #[test]
    fn a_lookalike_is_warned_about_and_stays_a_separate_person() {
        let r = rig();
        // a different person (own uuid) with Jane's email and almost her name
        import(
            &r.a,
            r#"
schema = "proxydossier.person/1"
[person]
display_name = "Jane Q Example"
[[fields]]
key = "email"
value = "jane@example.org"
"#,
        );
        let p = proposal(&r, "second.pdvault");
        let who = person(&p, "Jane Q Example");
        assert_eq!(who.outcome, PersonOutcome::New);
        assert_eq!(who.lookalikes.len(), 1);
        assert_eq!(who.lookalikes[0].display_name, "Jane Q. Example");
        let plan = p.plan(&pick_all(&p, "Jane Q Example", Pick::Mine)).unwrap();
        assert_eq!(plan.lookalikes().len(), 1);
        merge(&r.b, plan).unwrap();
        assert_eq!(
            n(&r.b, "SELECT count(*) FROM entities WHERE kind = 'person'"),
            3
        );
    }

    // ---------------------------------------------------------------- relationships

    #[test]
    fn a_relationship_needs_both_ends_here_or_merged_now() {
        let r = rig();
        import(&r.a, MIA);
        import(&r.a, NICK);
        let p = proposal(&r, "second.pdvault");

        // Mia only: Mia-Jane is added, Mia-Nick is not (Nick stays out)
        let plan = p.plan(&pick_all(&p, "Mia Newcomer", Pick::Mine)).unwrap();
        assert_eq!(plan.totals().relationships, 1);
        merge(&r.b, plan).unwrap();
        assert_eq!(n(&r.b, "SELECT count(*) FROM edges"), 2);

        // both: Nick's edge to Mia (now here) comes along
        let p = proposal(&r, "third.pdvault");
        let plan = p.plan(&pick_all(&p, "Nick Other", Pick::Mine)).unwrap();
        assert_eq!(plan.totals().relationships, 1);
        merge(&r.b, plan).unwrap();
        assert_eq!(n(&r.b, "SELECT count(*) FROM edges"), 3);
        assert!(r.b.check().unwrap().is_ok());
    }

    // ---------------------------------------------------------------- safety

    #[test]
    fn a_person_changed_after_the_plan_is_a_conflict_and_nothing_is_written() {
        let r = conflicted();
        let p = proposal(&r, "second.pdvault");
        let plan = p
            .plan(&pick_all(&p, "Jane Q. Example", Pick::Theirs))
            .unwrap();
        // someone edits Jane here after the plan was made
        edit(
            &r.b,
            r.jane,
            &PersonEdit {
                add_tags: vec!["late".into()],
                ..PersonEdit::default()
            },
        );
        let before = n(&r.b, "SELECT count(*) FROM change_sets");
        let err = merge(&r.b, plan).unwrap_err();
        assert!(matches!(err, CoreError::Conflict(_)));
        assert_eq!(n(&r.b, "SELECT count(*) FROM change_sets"), before);
        assert_eq!(
            n(
                &r.b,
                "SELECT count(*) FROM sources WHERE title LIKE 'Vault copy%'"
            ),
            0
        );
        assert_eq!(
            texts(
                &r.b,
                "SELECT summary FROM entities WHERE display_name = 'Jane Q. Example'"
            ),
            ["Vendor contact."]
        );
    }

    #[test]
    fn a_confirmation_for_another_plan_is_refused() {
        let r = rig();
        import(&r.a, MIA);
        let p = proposal(&r, "second.pdvault");
        let plan = p.plan(&pick_all(&p, "Mia Newcomer", Pick::Mine)).unwrap();
        let other = ConfirmToken::from_human_confirmation("0000");
        assert!(matches!(plan.confirm(other), Err(CoreError::PlanMismatch)));
        assert_eq!(n(&r.b, "SELECT count(*) FROM entities"), 2);
    }

    #[test]
    fn the_hash_follows_the_choices() {
        let r = conflicted();
        let p = proposal(&r, "second.pdvault");
        let mine = p
            .plan(&pick_all(&p, "Jane Q. Example", Pick::Mine))
            .unwrap();
        let theirs = p
            .plan(&pick_all(&p, "Jane Q. Example", Pick::Theirs))
            .unwrap();
        assert_ne!(mine.sha256(), theirs.sha256());
    }

    #[test]
    fn values_that_fail_the_import_checks_are_left_out_and_counted() {
        let r = rig();
        // the sender stores things an import would never accept
        r.a.conn()
            .execute(
                "INSERT INTO aliases(entity_id, kind, value, norm_value, created_at) \
                 SELECT id, 'nickname', 'bad\u{7}name', 'badname', 1 FROM entities WHERE display_name = 'Jane Q. Example'",
                [],
            )
            .unwrap();
        let p = proposal(&r, "second.pdvault");
        assert!(p.skipped().invalid >= 1);
        assert_eq!(person(&p, "Jane Q. Example").outcome, PersonOutcome::Same);
    }

    #[test]
    fn errors_carry_no_values() {
        let e = CoreError::MergeRefused("a conflict has no choice").to_string();
        assert!(!e.contains("Jane"));
        assert!(e.starts_with("the merge cannot go ahead"));
    }
}

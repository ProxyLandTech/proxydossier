//! The edit sheet: one person written out as a short TOML text that can be changed in any text
//! editor, and the reverse: an edited sheet turned back into an ordinary [`PersonEdit`].
//!
//! Nothing here writes to the vault. [`Vault::edit_sheet`] only reads, and
//! [`Vault::plan_person_edit_from_sheet`] only builds a plan: the same plan that `pd person edit`
//! with flags would build, so it is previewed and needs a human `y` like every other change.
//!
//! What a sheet can do:
//! * change a name part, a date or the summary, set it aside (status), change the tags;
//! * clear an optional person field by deleting its line;
//! * add an alias, field value, note or relationship by adding a block;
//! * remove one by deleting its block (the sources cited for it go with it).
//!
//! What it cannot do (the plan model has no "change in place"): an existing alias, field value or
//! relationship cannot have only its label, dates or description changed, and a note cannot have
//! only its pin changed. Those are refused by place, with the way round it: remove it in one edit
//! and add it in the next. A note whose title or text is changed is replaced (the old one is
//! hidden, a new one is added, the sources cited for the old one are dropped).
//!
//! Problems are reported by place and fixed message, never by value.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use rusqlite::params;
use serde::Deserialize;
use serde::de::Error as _;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::Vault;
use super::people::{NoteView, PersonDetail};
use crate::error::{CoreError, Result};
use crate::plan::norm::{norm_text, norm_value};
use crate::plan::template::{Issue, field_text, toml_parse_issue};
use crate::plan::{
    AliasRef, CiteInput, FieldRef, LinkRef, NewAlias, NewField, NewLink, NewNote, PersonEdit,
    PersonField, PersonStatus, Plan,
};

/// The `schema` line at the top of every sheet.
pub const SHEET_SCHEMA: &str = "proxydossier.edit/1";
/// A sheet larger than this is refused (a person with very many long notes needs several edits).
pub const MAX_SHEET_BYTES: usize = 4 * 1024 * 1024;

// ------------------------------------------------------------------------------------ writing

/// Characters that are written as `\uXXXX` so they stay visible and cannot reorder the text the
/// person reads: control characters and the invisible direction/format marks.
fn needs_escape(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

fn push_escaped(out: &mut String, c: char, multiline: bool) {
    match c {
        '\\' => out.push_str("\\\\"),
        '"' => out.push_str("\\\""),
        '\n' if multiline => out.push('\n'),
        '\t' if multiline => out.push('\t'),
        '\n' => out.push_str("\\n"),
        '\t' => out.push_str("\\t"),
        '\r' => out.push_str("\\r"),
        c if needs_escape(c) => {
            let _ = write!(out, "\\u{:04X}", u32::from(c));
        }
        c => out.push(c),
    }
}

/// `"text"` (a single-line basic string).
fn push_q(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        push_escaped(out, c, false);
    }
    out.push('"');
}

/// A string that may span lines. Single line: `"text"`. Several lines: a `"""` block, the text
/// starting on its own line.
fn push_text(out: &mut String, s: &str) {
    if !s.contains('\n') {
        push_q(out, s);
        return;
    }
    out.push_str("\"\"\"\n");
    for c in s.chars() {
        push_escaped(out, c, true);
    }
    out.push_str("\n\"\"\"");
}

/// `key = "value"`, or a commented-out `# key = ""` when there is no value.
fn push_line(out: &mut String, key: &str, val: Option<&str>, multiline: bool) {
    match val {
        Some(v) => {
            out.push_str(key);
            out.push_str(" = ");
            if multiline {
                push_text(out, v);
            } else {
                push_q(out, v);
            }
        }
        None => {
            out.push_str("# ");
            out.push_str(key);
            out.push_str(" = \"\"");
        }
    }
    out.push('\n');
}

/// Text for a `#` comment: one line, with anything odd replaced, so it can never end the comment.
fn comment_safe(s: &str) -> String {
    s.chars()
        .map(|c| if needs_escape(c) { '?' } else { c })
        .collect()
}

const HEADER: &str = "\
# ProxyDossier edit sheet. This file is plain text and is NOT encrypted.
#
# Change what you want, save the file and close the editor. Nothing is written to the vault
# until you have seen the plan and typed y.
#
#   * To change a value, edit it. To clear an optional value, delete its line.
#   * To remove an alias, field, note or relationship, delete its whole block.
#   * To add one, fill in one of the example blocks at the end (remove the leading # signs).
#   * An existing alias, field or relationship cannot be changed in place. Remove it in one edit,
#     then add the new version in the next. Pinning or unpinning a note works the same way.
#   * Changing a note's title or text replaces the note.
#   * Removing something also removes the sources cited for it.
#   * Lines that start with # are ignored.
";

const EXAMPLES: &str = "\
# ---- To add something, remove the leading \"# \" from the lines of one block and fill it in.
#
# [[aliases]]
# kind = \"aka\"       # aka, legal, maiden, nickname, handle, transliteration or other
# value = \"\"
# platform = \"\"      # only for kind = \"handle\", for example github
#
# [[fields]]
# key = \"email\"      # run `pd template new person` to see the field keys
# value = \"\"
# label = \"work\"
#
# [[notes]]
# title = \"Optional title\"
# body = \"The text of the note\"
#
# [[relationships]]
# type = \"friend\"    # \"parent\" means this person is the parent of the other person
# to = \"\"            # the other person's full id (see `pd person show`)
";

/// One relationship as seen from the person's own side.
struct CurLink {
    edge_type: String,
    other: Uuid,
    other_name: String,
    description: Option<String>,
    valid_from: Option<String>,
    valid_to: Option<String>,
}

impl Vault {
    /// The person's own side of every relationship (the type read from this person: `parent` on
    /// the parent, `child` on the child). Hidden people are left out, as everywhere else.
    fn sheet_links(&self, who: Uuid) -> Result<Vec<CurLink>> {
        let mut stmt = self.conn().prepare(
            "SELECT CASE WHEN ed.from_entity_id = me.id THEN ed.edge_type \
                         ELSE COALESCE(et.inverse_key, ed.edge_type) END, \
                    o.uuid, o.display_name, ed.description, ed.valid_from, ed.valid_to \
             FROM entities me \
             JOIN edges ed ON ed.from_entity_id = me.id OR ed.to_entity_id = me.id \
             JOIN edge_types et ON et.key = ed.edge_type \
             JOIN entities o ON o.id = CASE WHEN ed.from_entity_id = me.id \
                                            THEN ed.to_entity_id ELSE ed.from_entity_id END \
             WHERE me.uuid = ?1 AND me.kind = 'person' AND me.deleted_at IS NULL \
               AND o.deleted_at IS NULL \
             ORDER BY ed.id",
        )?;
        let rows = stmt.query_map(params![who.hyphenated().to_string()], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, Option<String>>(4)?,
                r.get::<_, Option<String>>(5)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (edge_type, other, other_name, description, valid_from, valid_to) = row?;
            out.push(CurLink {
                edge_type,
                other: Uuid::parse_str(&other).map_err(|_| CoreError::NotAVault)?,
                other_name,
                description,
                valid_from,
                valid_to,
            });
        }
        Ok(out)
    }

    /// The registry of field keys: `key -> (value type, may hold several values)`.
    fn sheet_field_defs(&self) -> Result<BTreeMap<String, (String, bool)>> {
        let mut stmt = self
            .conn()
            .prepare("SELECT key, value_type, multi FROM field_defs")?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)? != 0,
            ))
        })?;
        let mut out = BTreeMap::new();
        for row in rows {
            let (k, t, m) = row?;
            out.insert(k, (t, m));
        }
        Ok(out)
    }

    /// Write the person as an edit sheet (plaintext TOML, held in memory and wiped on drop).
    /// Reads only. Errors with [`CoreError::InvalidQuery`] if no live person has that id.
    pub fn edit_sheet(&self, who: Uuid) -> Result<Zeroizing<String>> {
        let d = self.person_detail(who, false)?;
        let links = self.sheet_links(who)?;
        let mut o = Zeroizing::new(String::new());
        let out: &mut String = &mut o;

        out.push_str(HEADER);
        out.push('\n');
        out.push_str("schema = ");
        push_q(out, SHEET_SCHEMA);
        out.push_str("\n\n[person]\n");
        push_line(out, "display_name", Some(&d.display_name), false);
        push_line(out, "given_name", d.given_name.as_deref(), false);
        push_line(out, "middle_name", d.middle_name.as_deref(), false);
        push_line(out, "family_name", d.family_name.as_deref(), false);
        push_line(out, "name_suffix", d.name_suffix.as_deref(), false);
        push_line(out, "birth_date", d.birth_date.as_deref(), false);
        push_line(out, "death_date", d.death_date.as_deref(), false);
        push_line(out, "summary", d.summary.as_deref(), true);
        out.push_str("# status: active, or archived (set aside, still found by search)\n");
        push_line(out, "status", Some(&d.status), false);
        out.push_str("tags = [");
        for (i, t) in d.tags.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            push_q(out, t);
        }
        out.push_str("]\n");

        for a in &d.aliases {
            out.push_str("\n[[aliases]]\n");
            push_line(out, "kind", Some(&a.kind), false);
            push_line(out, "value", Some(&a.value), false);
            push_line(out, "platform", a.platform.as_deref(), false);
            push_line(out, "valid_from", a.valid_from.as_deref(), false);
            push_line(out, "valid_to", a.valid_to.as_deref(), false);
        }
        for f in &d.fields {
            out.push_str("\n[[fields]]\n");
            push_line(out, "key", Some(&f.key), false);
            push_line(out, "value", Some(&f.input_value), false);
            push_line(out, "label", f.label.as_deref(), false);
            push_line(out, "valid_from", f.valid_from.as_deref(), false);
            push_line(out, "valid_to", f.valid_to.as_deref(), false);
        }
        for n in &d.notes {
            out.push_str("\n[[notes]]\n");
            out.push_str("# id identifies this note; leave it as it is\n");
            push_line(out, "id", Some(&n.uuid.hyphenated().to_string()), false);
            push_line(out, "title", n.title.as_deref(), false);
            out.push_str("pinned = ");
            out.push_str(if n.pinned { "true" } else { "false" });
            out.push('\n');
            out.push_str("body = ");
            push_text(out, &n.body);
            out.push('\n');
        }
        for l in &links {
            out.push_str("\n[[relationships]]\n");
            let _ = writeln!(out, "# the other person: {}", comment_safe(&l.other_name));
            push_line(out, "type", Some(&l.edge_type), false);
            push_line(out, "to", Some(&l.other.hyphenated().to_string()), false);
            push_line(out, "description", l.description.as_deref(), false);
            push_line(out, "valid_from", l.valid_from.as_deref(), false);
            push_line(out, "valid_to", l.valid_to.as_deref(), false);
        }
        out.push('\n');
        out.push_str(EXAMPLES);
        Ok(o)
    }
}

// ------------------------------------------------------------------------------------ reading

/// Text that may be typed as a quoted string, a bare number or a bare TOML date
/// (`birth_date = 1984-06-01` works without quotes).
#[derive(Debug, Clone)]
struct Loose(String);

impl<'de> Deserialize<'de> for Loose {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let v = toml::Value::deserialize(d)?;
        field_text(&v)
            .map(Loose)
            .ok_or_else(|| D::Error::custom("must be text"))
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SheetFile {
    schema: String,
    person: PersonPart,
    #[serde(default)]
    aliases: Vec<AliasPart>,
    #[serde(default)]
    fields: Vec<FieldPart>,
    #[serde(default)]
    notes: Vec<NotePart>,
    #[serde(default)]
    relationships: Vec<LinkPart>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersonPart {
    display_name: Option<String>,
    given_name: Option<String>,
    middle_name: Option<String>,
    family_name: Option<String>,
    name_suffix: Option<String>,
    birth_date: Option<Loose>,
    death_date: Option<Loose>,
    summary: Option<String>,
    status: Option<String>,
    #[serde(default)]
    tags: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AliasPart {
    kind: String,
    value: String,
    platform: Option<String>,
    valid_from: Option<Loose>,
    valid_to: Option<Loose>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FieldPart {
    key: String,
    value: Loose,
    label: Option<String>,
    valid_from: Option<Loose>,
    valid_to: Option<Loose>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NotePart {
    id: Option<String>,
    title: Option<String>,
    body: String,
    #[serde(default)]
    pinned: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LinkPart {
    #[serde(rename = "type")]
    edge_type: String,
    to: String,
    description: Option<String>,
    valid_from: Option<Loose>,
    valid_to: Option<Loose>,
}

/// Trimmed text, or `None` when it is missing or blank: a blank value means "no value".
fn blank_none(s: Option<&str>) -> Option<String> {
    s.map(str::trim)
        .filter(|t| !t.is_empty())
        .map(str::to_string)
}

fn loose(l: Option<&Loose>) -> Option<String> {
    blank_none(l.map(|x| x.0.as_str()))
}

/// Which sheet block each added item came from, so a problem the plan finds in "the third new
/// alias" is reported against the right block of the sheet.
#[derive(Debug, Default)]
struct Places {
    tags: Vec<usize>,
    aliases: Vec<usize>,
    fields: Vec<usize>,
    notes: Vec<usize>,
    links: Vec<usize>,
}

fn remap_path(path: &str, prefix: &str, map: &[usize]) -> Option<String> {
    let rest = path.strip_prefix(prefix)?;
    let end = rest.find(']')?;
    let n: usize = rest[..end].parse().ok()?;
    let at = map.get(n)?;
    Some(format!("{prefix}{at}{}", &rest[end..]))
}

impl Places {
    fn remap(&self, issues: Vec<Issue>) -> Vec<Issue> {
        issues
            .into_iter()
            .map(|mut i| {
                for (prefix, map) in [
                    ("aliases[", &self.aliases),
                    ("fields[", &self.fields),
                    ("notes[", &self.notes),
                    ("relationships[", &self.links),
                    ("person.tags[", &self.tags),
                ] {
                    if let Some(p) = remap_path(&i.path, prefix, map) {
                        i.path = p;
                        break;
                    }
                }
                i
            })
            .collect()
    }
}

/// What comparing the stored items of one kind with the sheet's items found.
struct GroupDiff<K> {
    /// Keys the sheet no longer has.
    removes: Vec<K>,
    /// Sheet positions of items the person does not have yet.
    adds: Vec<usize>,
    /// Sheet positions of items that match a stored one but differ in what cannot be changed in
    /// place.
    refused: Vec<usize>,
    /// `(later position, first position)` of sheet items that repeat one another.
    repeats: Vec<(usize, usize)>,
}

/// Compare stored `(key, full content)` pairs with the sheet's `(position, key, full content)`.
/// Same key and same content: nothing to do. Key only in the sheet: add. Key only in storage:
/// remove. Same key, different content: refused (no change in place).
fn diff_groups<K: Ord + Clone, F: Ord + Clone>(
    stored: Vec<(K, F)>,
    sheet: Vec<(usize, K, F)>,
) -> GroupDiff<K> {
    let mut cur: BTreeMap<K, Vec<F>> = BTreeMap::new();
    for (k, f) in stored {
        cur.entry(k).or_default().push(f);
    }
    let mut sh: BTreeMap<K, (usize, F)> = BTreeMap::new();
    let mut repeats = Vec::new();
    for (i, k, f) in sheet {
        match sh.get(&k) {
            Some((first, _)) => repeats.push((i, *first)),
            None => {
                sh.insert(k, (i, f));
            }
        }
    }
    let keys: BTreeSet<K> = cur.keys().chain(sh.keys()).cloned().collect();
    let mut d = GroupDiff {
        removes: Vec::new(),
        adds: Vec::new(),
        refused: Vec::new(),
        repeats,
    };
    for k in keys {
        match (cur.get(&k), sh.get(&k)) {
            (None, Some((i, _))) => d.adds.push(*i),
            (Some(_), None) => d.removes.push(k),
            (Some(c), Some((i, f))) => {
                if !c.contains(f) {
                    d.refused.push(*i);
                }
            }
            (None, None) => {}
        }
    }
    d.adds.sort_unstable();
    d.refused.sort_unstable();
    d
}

fn err(issues: &mut Vec<Issue>, path: String, msg: &str) {
    issues.push(Issue::error(path, msg));
}

fn lower_trim(s: &str) -> String {
    s.trim().to_lowercase()
}

type AliasKey = (String, String, String);
type AliasFull = (String, Option<String>, Option<String>, Option<String>);
type FieldKey = (String, String);
type FieldFull = (String, Option<String>, Option<String>, Option<String>);
type LinkKey = (String, Uuid);
type LinkFull = (Option<String>, Option<String>, Option<String>);

const NO_CHANGE_IN_PLACE: &str = "an existing entry cannot be changed in place; delete this block, run the edit, then add the new version in a second edit";

fn find_note<'a>(notes: &'a [NoteView], id: &str) -> Option<&'a NoteView> {
    let t = id.trim().to_ascii_lowercase();
    if t.len() < 8 || !t.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
        return None;
    }
    let mut hits = notes.iter().filter(|n| {
        let full = n.uuid.hyphenated().to_string();
        full == t
            || full.starts_with(&t)
            || (!t.contains('-') && n.uuid.simple().to_string().ends_with(&t))
    });
    let first = hits.next()?;
    hits.next().is_none().then_some(first)
}

impl Vault {
    /// Read an edited sheet and work out what changed against the person as stored now.
    fn diff_sheet(&self, who: Uuid, text: &str) -> Result<(PersonEdit, Places)> {
        let d: PersonDetail = self.person_detail(who, false)?;
        if text.len() > MAX_SHEET_BYTES {
            return Err(CoreError::Validation(vec![Issue::error(
                "(file)",
                "the sheet is larger than 4 MiB",
            )]));
        }
        // Windows editors save line ends as CRLF; a sheet never holds a raw CR (the writer escapes
        // it), so every CRLF here came from the editor.
        let normalized;
        let text = if text.contains("\r\n") {
            normalized = Zeroizing::new(text.replace("\r\n", "\n"));
            normalized.as_str()
        } else {
            text
        };
        let sheet: SheetFile = toml::from_str(text)
            .map_err(|e| CoreError::Validation(vec![toml_parse_issue(text, &e)]))?;

        let mut issues: Vec<Issue> = Vec::new();
        let mut edit = PersonEdit::default();
        let mut places = Places::default();

        if sheet.schema != SHEET_SCHEMA {
            err(
                &mut issues,
                "schema".into(),
                "unsupported schema (expected proxydossier.edit/1)",
            );
        }

        // ---- the person
        let p = &sheet.person;
        match blank_none(p.display_name.as_deref()) {
            None => err(
                &mut issues,
                "person.display_name".into(),
                "the display name cannot be empty (it cannot be cleared)",
            ),
            Some(n) if n != d.display_name.trim() => {
                edit.set.push((PersonField::DisplayName, n));
            }
            Some(_) => {}
        }
        let rows: [(PersonField, Option<String>, Option<&str>); 7] = [
            (
                PersonField::GivenName,
                blank_none(p.given_name.as_deref()),
                d.given_name.as_deref(),
            ),
            (
                PersonField::MiddleName,
                blank_none(p.middle_name.as_deref()),
                d.middle_name.as_deref(),
            ),
            (
                PersonField::FamilyName,
                blank_none(p.family_name.as_deref()),
                d.family_name.as_deref(),
            ),
            (
                PersonField::NameSuffix,
                blank_none(p.name_suffix.as_deref()),
                d.name_suffix.as_deref(),
            ),
            (
                PersonField::BirthDate,
                loose(p.birth_date.as_ref()),
                d.birth_date.as_deref(),
            ),
            (
                PersonField::DeathDate,
                loose(p.death_date.as_ref()),
                d.death_date.as_deref(),
            ),
            (
                PersonField::Summary,
                blank_none(p.summary.as_deref()),
                d.summary.as_deref(),
            ),
        ];
        for (field, new, old) in rows {
            let old = old.map(str::trim).filter(|s| !s.is_empty());
            match (old, new) {
                (Some(_), None) => edit.clear.push(field),
                (Some(o), Some(n)) if o != n => edit.set.push((field, n)),
                (None, Some(n)) => edit.set.push((field, n)),
                _ => {}
            }
        }
        if let Some(s) = blank_none(p.status.as_deref()) {
            match PersonStatus::parse(&s.to_lowercase()) {
                None => err(
                    &mut issues,
                    "person.status".into(),
                    "must be active or archived",
                ),
                Some(new) if new.as_str() != d.status => edit.status = Some(new),
                Some(_) => {}
            }
        }

        // ---- tags (compared without regard to case)
        let mut seen_tags: BTreeSet<String> = BTreeSet::new();
        for (i, t) in p.tags.iter().enumerate() {
            let t = t.trim();
            if !seen_tags.insert(t.to_lowercase()) {
                err(&mut issues, format!("person.tags[{i}]"), "duplicate tag");
                continue;
            }
            if !d.tags.iter().any(|c| c.to_lowercase() == t.to_lowercase()) {
                edit.add_tags.push(t.to_string());
                places.tags.push(i);
            }
        }
        for c in &d.tags {
            if !seen_tags.contains(&c.to_lowercase()) {
                edit.remove_tags.push(c.clone());
            }
        }

        // ---- aliases
        {
            let stored: Vec<(AliasKey, AliasFull)> = d
                .aliases
                .iter()
                .map(|a| {
                    (
                        (
                            a.kind.clone(),
                            norm_text(&a.value),
                            a.platform.as_deref().map(lower_trim).unwrap_or_default(),
                        ),
                        (
                            a.value.trim().to_string(),
                            blank_none(a.platform.as_deref()),
                            blank_none(a.valid_from.as_deref()),
                            blank_none(a.valid_to.as_deref()),
                        ),
                    )
                })
                .collect();
            let sheet_items: Vec<(usize, AliasKey, AliasFull)> = sheet
                .aliases
                .iter()
                .enumerate()
                .map(|(i, a)| {
                    let platform = blank_none(a.platform.as_deref());
                    (
                        i,
                        (
                            a.kind.clone(),
                            norm_text(&a.value),
                            platform.as_deref().map(lower_trim).unwrap_or_default(),
                        ),
                        (
                            a.value.trim().to_string(),
                            platform,
                            loose(a.valid_from.as_ref()),
                            loose(a.valid_to.as_ref()),
                        ),
                    )
                })
                .collect();
            let diff = diff_groups(stored, sheet_items);
            for (later, first) in &diff.repeats {
                err(
                    &mut issues,
                    format!("aliases[{later}]"),
                    &format!("the same alias is already in aliases[{first}]"),
                );
            }
            for i in &diff.refused {
                err(&mut issues, format!("aliases[{i}]"), NO_CHANGE_IN_PLACE);
            }
            for i in &diff.adds {
                if let Some(a) = sheet.aliases.get(*i) {
                    edit.add_aliases.push(NewAlias {
                        kind: a.kind.clone(),
                        value: a.value.trim().to_string(),
                        platform: blank_none(a.platform.as_deref()),
                        valid_from: loose(a.valid_from.as_ref()),
                        valid_to: loose(a.valid_to.as_ref()),
                    });
                    places.aliases.push(*i);
                }
            }
            for key in &diff.removes {
                if let Some(a) = d.aliases.iter().find(|a| {
                    a.kind == key.0
                        && norm_text(&a.value) == key.1
                        && a.platform.as_deref().map(lower_trim).unwrap_or_default() == key.2
                }) {
                    edit.remove_aliases.push(AliasRef {
                        value: a.value.clone(),
                        kind: Some(a.kind.clone()),
                        // Some("") matches only an alias with no platform, never "any platform"
                        platform: Some(a.platform.clone().unwrap_or_default()),
                    });
                }
            }
        }

        // ---- fields
        {
            let defs = self.sheet_field_defs()?;
            let norm_of = |key: &str, value: &str| -> String {
                defs.get(key)
                    .map_or_else(|| value.trim().to_string(), |(vt, _)| norm_value(vt, value))
            };
            let stored: Vec<(FieldKey, FieldFull)> = d
                .fields
                .iter()
                .map(|f| {
                    (
                        (f.key.clone(), norm_of(&f.key, &f.input_value)),
                        (
                            f.input_value.trim().to_string(),
                            blank_none(f.label.as_deref()),
                            blank_none(f.valid_from.as_deref()),
                            blank_none(f.valid_to.as_deref()),
                        ),
                    )
                })
                .collect();
            let sheet_items: Vec<(usize, FieldKey, FieldFull)> = sheet
                .fields
                .iter()
                .enumerate()
                .map(|(i, f)| {
                    (
                        i,
                        (f.key.clone(), norm_of(&f.key, &f.value.0)),
                        (
                            f.value.0.trim().to_string(),
                            blank_none(f.label.as_deref()),
                            loose(f.valid_from.as_ref()),
                            loose(f.valid_to.as_ref()),
                        ),
                    )
                })
                .collect();
            let diff = diff_groups(stored, sheet_items);
            for (later, first) in &diff.repeats {
                err(
                    &mut issues,
                    format!("fields[{later}]"),
                    &format!("the same field value is already in fields[{first}]"),
                );
            }
            for i in &diff.refused {
                err(&mut issues, format!("fields[{i}]"), NO_CHANGE_IN_PLACE);
            }
            for i in &diff.adds {
                let Some(f) = sheet.fields.get(*i) else {
                    continue;
                };
                let single = defs.get(&f.key).is_some_and(|(_, multi)| !multi);
                if single && d.fields.iter().any(|c| c.key == f.key) {
                    err(
                        &mut issues,
                        format!("fields[{i}]"),
                        "this field holds one value only; remove the old value in one edit, then add the new one in a second edit",
                    );
                    continue;
                }
                edit.add_fields.push(NewField {
                    key: f.key.clone(),
                    value: f.value.0.trim().to_string(),
                    label: blank_none(f.label.as_deref()),
                    valid_from: loose(f.valid_from.as_ref()),
                    valid_to: loose(f.valid_to.as_ref()),
                });
                places.fields.push(*i);
            }
            for key in &diff.removes {
                if let Some(f) = d
                    .fields
                    .iter()
                    .find(|f| f.key == key.0 && norm_of(&f.key, &f.input_value) == key.1)
                {
                    edit.remove_fields.push(FieldRef {
                        key: f.key.clone(),
                        value: f.input_value.clone(),
                    });
                }
            }
        }

        // ---- notes (identified by id; a changed note is replaced)
        {
            let mut used: BTreeSet<Uuid> = BTreeSet::new();
            for (i, n) in sheet.notes.iter().enumerate() {
                let title = blank_none(n.title.as_deref());
                let body = n.body.trim_end().to_string();
                if body.trim().is_empty() {
                    err(&mut issues, format!("notes[{i}].body"), "must not be empty");
                    continue;
                }
                let Some(id) = blank_none(n.id.as_deref()) else {
                    edit.add_notes.push(NewNote {
                        title,
                        body,
                        pinned: n.pinned,
                    });
                    places.notes.push(i);
                    continue;
                };
                let Some(cur) = find_note(&d.notes, &id) else {
                    err(
                        &mut issues,
                        format!("notes[{i}].id"),
                        "no note of this person has that id (to add a note, leave the id out)",
                    );
                    continue;
                };
                if !used.insert(cur.uuid) {
                    err(
                        &mut issues,
                        format!("notes[{i}].id"),
                        "another block already uses this note id",
                    );
                    continue;
                }
                let same_text =
                    blank_none(cur.title.as_deref()) == title && cur.body.trim_end() == body;
                if same_text && cur.pinned == n.pinned {
                    continue;
                }
                if same_text {
                    err(
                        &mut issues,
                        format!("notes[{i}].pinned"),
                        "pinning cannot be changed here; delete this note, run the edit, then add it again in a second edit",
                    );
                    continue;
                }
                edit.remove_notes.push(cur.uuid.hyphenated().to_string());
                edit.add_notes.push(NewNote {
                    title,
                    body,
                    pinned: n.pinned,
                });
                places.notes.push(i);
            }
            for cur in &d.notes {
                if !used.contains(&cur.uuid) {
                    edit.remove_notes.push(cur.uuid.hyphenated().to_string());
                }
            }
        }

        // ---- relationships
        {
            let links = self.sheet_links(who)?;
            let stored: Vec<(LinkKey, LinkFull)> = links
                .iter()
                .map(|l| {
                    (
                        (l.edge_type.clone(), l.other),
                        (
                            blank_none(l.description.as_deref()),
                            blank_none(l.valid_from.as_deref()),
                            blank_none(l.valid_to.as_deref()),
                        ),
                    )
                })
                .collect();
            let mut sheet_items: Vec<(usize, LinkKey, LinkFull)> = Vec::new();
            let mut targets: BTreeMap<usize, Uuid> = BTreeMap::new();
            for (i, l) in sheet.relationships.iter().enumerate() {
                let Ok(other) = Uuid::parse_str(l.to.trim()) else {
                    err(
                        &mut issues,
                        format!("relationships[{i}].to"),
                        "not a valid person id (give the full id)",
                    );
                    continue;
                };
                targets.insert(i, other);
                sheet_items.push((
                    i,
                    (l.edge_type.trim().to_string(), other),
                    (
                        blank_none(l.description.as_deref()),
                        loose(l.valid_from.as_ref()),
                        loose(l.valid_to.as_ref()),
                    ),
                ));
            }
            let diff = diff_groups(stored, sheet_items);
            for (later, first) in &diff.repeats {
                err(
                    &mut issues,
                    format!("relationships[{later}]"),
                    &format!("the same relationship is already in relationships[{first}]"),
                );
            }
            for i in &diff.refused {
                err(
                    &mut issues,
                    format!("relationships[{i}]"),
                    NO_CHANGE_IN_PLACE,
                );
            }
            for i in &diff.adds {
                if let (Some(l), Some(other)) = (sheet.relationships.get(*i), targets.get(i)) {
                    edit.add_links.push(NewLink {
                        edge_type: l.edge_type.trim().to_string(),
                        to: *other,
                        description: blank_none(l.description.as_deref()),
                        valid_from: loose(l.valid_from.as_ref()),
                        valid_to: loose(l.valid_to.as_ref()),
                    });
                    places.links.push(*i);
                }
            }
            for key in &diff.removes {
                edit.remove_links.push(LinkRef {
                    edge_type: key.0.clone(),
                    other: key.1,
                });
            }
        }

        if issues.is_empty() {
            Ok((edit, places))
        } else {
            Err(CoreError::Validation(issues))
        }
    }

    /// Turn an edited sheet into the edit it describes. Reads only. A problem with the sheet
    /// itself is a [`CoreError::Validation`] naming the place in the sheet.
    pub fn edit_from_sheet(&self, who: Uuid, text: &str) -> Result<PersonEdit> {
        self.diff_sheet(who, text).map(|(edit, _)| edit)
    }

    /// Build the plan for an edited sheet: [`Vault::edit_from_sheet`], then the ordinary
    /// [`Vault::plan_person_edit`]. Every item the edit adds or sets cites `cite`, when given.
    /// Problems the plan finds are reported against the block of the sheet they came from.
    /// Nothing is written; the plan still needs a human confirmation.
    pub fn plan_person_edit_from_sheet(
        &self,
        who: Uuid,
        text: &str,
        cite: Option<CiteInput>,
    ) -> Result<Plan> {
        let (mut edit, places) = self.diff_sheet(who, text)?;
        let nothing = edit.set.is_empty()
            && edit.clear.is_empty()
            && edit.status.is_none()
            && edit.add_tags.is_empty()
            && edit.remove_tags.is_empty()
            && edit.add_aliases.is_empty()
            && edit.remove_aliases.is_empty()
            && edit.add_fields.is_empty()
            && edit.remove_fields.is_empty()
            && edit.add_notes.is_empty()
            && edit.remove_notes.is_empty()
            && edit.add_links.is_empty()
            && edit.remove_links.is_empty();
        // an unchanged sheet is "nothing to change", not an error about a source with no facts
        edit.cite = if nothing { None } else { cite };
        match self.plan_person_edit(who, &edit) {
            Err(CoreError::Validation(issues)) => Err(CoreError::Validation(places.remap(issues))),
            other => other,
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use proptest::prelude::*;
    use secrecy::SecretString;

    use super::*;
    use crate::plan::template::Severity;
    use crate::plan::{BuildOptions, ConfirmToken, Op};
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

    fn sheet(v: &Vault, who: Uuid) -> String {
        v.edit_sheet(who).unwrap().to_string()
    }

    /// What the CLI does after a human types "y".
    fn commit(v: &Vault, p: Plan) -> Uuid {
        let token = ConfirmToken::from_human_confirmation(p.sha256());
        v.apply(p.confirm(token).unwrap()).unwrap().person
    }

    fn import(v: &Vault, text: &str) -> Uuid {
        let p = v
            .plan_person_import(text, &BuildOptions::default())
            .unwrap();
        commit(v, p)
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
reliability = "B"

[sources.s2]
kind = "url"
title = "Team page"
uri = "https://example.org/about"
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

    /// Replace `from` by `to` once, and fail loudly if `from` is not in the sheet.
    fn edited(sheet: &str, from: &str, to: &str) -> String {
        assert!(sheet.contains(from), "the sheet has no {from:?}");
        sheet.replacen(from, to, 1)
    }

    /// Remove the block that starts with `header` (blocks end at a blank line).
    fn drop_block(sheet: &str, header: &str) -> String {
        let start = sheet.find(header).expect("block present");
        let end = start + sheet[start..].find("\n\n").expect("block end") + 2;
        format!("{}{}", &sheet[..start], &sheet[end..])
    }

    fn issues_of(r: Result<Plan>) -> Vec<Issue> {
        match r {
            Err(CoreError::Validation(i)) => i,
            other => panic!("expected validation errors, got {other:?}"),
        }
    }

    fn has(i: &[Issue], path: &str) -> bool {
        i.iter()
            .any(|x| x.severity == Severity::Error && x.path == path)
    }

    #[test]
    fn an_untouched_sheet_changes_nothing() {
        let (_t, v, jane, john) = two_linked_people();
        for who in [jane, john] {
            let sheet = sheet(&v, who);
            let edit = v.edit_from_sheet(who, &sheet).unwrap();
            assert!(edit.set.is_empty() && edit.clear.is_empty() && edit.status.is_none());
            assert!(edit.add_tags.is_empty() && edit.remove_tags.is_empty());
            assert!(edit.add_aliases.is_empty() && edit.remove_aliases.is_empty());
            assert!(edit.add_fields.is_empty() && edit.remove_fields.is_empty());
            assert!(edit.add_notes.is_empty() && edit.remove_notes.is_empty());
            assert!(edit.add_links.is_empty() && edit.remove_links.is_empty());
            let plan = v.plan_person_edit_from_sheet(who, &sheet, None).unwrap();
            assert!(plan.is_empty());
        }
    }

    #[test]
    fn an_unchanged_sheet_with_a_source_is_still_just_nothing_to_change() {
        let (_t, v, jane, _john) = two_linked_people();
        let sheet = sheet(&v, jane);
        let cite = CiteInput {
            kind: "document".into(),
            title: "Memo".into(),
            uri: None,
            reliability: None,
            credibility: None,
            locator: None,
        };
        let plan = v
            .plan_person_edit_from_sheet(jane, &sheet, Some(cite))
            .unwrap();
        assert!(plan.is_empty());
    }

    #[test]
    fn a_sheet_saved_with_windows_line_ends_still_matches() {
        let (_t, v) = vault();
        let p = person_with_note(&v, "Crlf Person", "first line\nsecond line\n\nthird");
        let s = sheet(&v, p).replace('\n', "\r\n");
        let plan = v.plan_person_edit_from_sheet(p, &s, None).unwrap();
        assert!(plan.is_empty(), "{:?}", plan.ops());
    }

    #[test]
    fn the_sheet_lists_the_person_and_hints_at_what_is_empty() {
        let (_t, v, jane, john) = two_linked_people();
        let s = sheet(&v, jane);
        assert!(s.contains("schema = \"proxydossier.edit/1\""));
        assert!(s.contains("display_name = \"Jane Q. Example\""));
        assert!(s.contains("birth_date = \"1984-06\""));
        assert!(s.contains("# middle_name = \"\""));
        assert!(s.contains("tags = [\"case-2026-014\", \"vendor\"]"));
        assert!(s.contains("platform = \"github\""));
        assert!(s.contains("pinned = true"));
        assert!(s.contains("type = \"parent\""));
        assert!(s.contains("# the other person: John Example"));
        // John sees the same relationship from his side
        assert!(sheet(&v, john).contains("type = \"child\""));
    }

    #[test]
    fn changed_lines_become_sets_clears_tags_and_status() {
        let (_t, v, jane, _john) = two_linked_people();
        let s = sheet(&v, jane);
        let s = edited(
            &s,
            "summary = \"Vendor contact.\"",
            "summary = \"Main vendor contact.\"",
        );
        let s = edited(&s, "given_name = \"Jane\"\n", "");
        let s = edited(&s, "birth_date = \"1984-06\"", "birth_date = 1984-06-02");
        let s = edited(
            &s,
            "tags = [\"case-2026-014\", \"vendor\"]",
            "tags = [\"vendor\", \"Fresh\"]",
        );
        let s = edited(&s, "status = \"active\"", "status = \"archived\"");
        let e = v.edit_from_sheet(jane, &s).unwrap();
        assert!(
            e.set
                .contains(&(PersonField::Summary, "Main vendor contact.".into()))
        );
        assert!(
            e.set
                .contains(&(PersonField::BirthDate, "1984-06-02".into()))
        );
        assert_eq!(e.clear, vec![PersonField::GivenName]);
        assert_eq!(e.add_tags, vec!["Fresh".to_string()]);
        assert_eq!(e.remove_tags, vec!["case-2026-014".to_string()]);
        assert_eq!(e.status, Some(PersonStatus::Archived));

        // and it applies
        let cite = CiteInput {
            kind: "record".into(),
            title: "County record".into(),
            uri: None,
            reliability: Some("A".into()),
            credibility: Some("confirmed".into()),
            locator: None,
        };
        let plan = v.plan_person_edit_from_sheet(jane, &s, Some(cite)).unwrap();
        commit(&v, plan);
        let d = v.person_detail(jane, false).unwrap();
        assert_eq!(d.summary.as_deref(), Some("Main vendor contact."));
        assert_eq!(d.birth_date.as_deref(), Some("1984-06-02"));
        assert_eq!(d.given_name, None);
        assert_eq!(d.status, "archived");
        assert!(d.tags.iter().any(|t| t == "Fresh" || t == "fresh"));
        assert!(!d.tags.iter().any(|t| t == "case-2026-014"));
        assert!(
            d.person_cites
                .iter()
                .any(|c| c.field == "summary" && c.cite.source_title == "County record")
        );
    }

    #[test]
    fn blocks_added_and_deleted_become_adds_and_removals_with_the_source() {
        let (_t, v, jane, john) = two_linked_people();
        let s = sheet(&v, jane);
        let s = drop_block(&s, "[[aliases]]");
        let s = drop_block(&s, "[[fields]]");
        let s = drop_block(&s, "[[notes]]");
        let s = drop_block(&s, "[[relationships]]");
        let s = format!(
            "{s}\n[[aliases]]\nkind = \"nickname\"\nvalue = \"JQ\"\n\n\
             [[fields]]\nkey = \"city\"\nvalue = \"Dallas\"\n\n\
             [[notes]]\ntitle = \"Call\"\nbody = \"\"\"\nCalled on Monday.\n\nNo answer.\n\"\"\"\n\n\
             [[relationships]]\ntype = \"friend\"\nto = \"{}\"\n",
            john.hyphenated()
        );
        let e = v.edit_from_sheet(jane, &s).unwrap();
        assert_eq!(e.remove_aliases.len(), 1);
        assert_eq!(e.remove_aliases[0].value, "jqexample");
        assert_eq!(e.remove_fields.len(), 1);
        assert_eq!(e.remove_notes.len(), 1);
        assert_eq!(e.remove_links.len(), 1);
        assert_eq!(e.remove_links[0].edge_type, "parent");
        assert_eq!(e.add_aliases.len(), 1);
        assert_eq!(e.add_fields.len(), 1);
        assert_eq!(e.add_notes.len(), 1);
        assert_eq!(e.add_notes[0].body, "Called on Monday.\n\nNo answer.");
        assert_eq!(e.add_links.len(), 1);

        let cite = CiteInput {
            kind: "interview".into(),
            title: "Phone call".into(),
            uri: None,
            reliability: None,
            credibility: None,
            locator: None,
        };
        let plan = v.plan_person_edit_from_sheet(jane, &s, Some(cite)).unwrap();
        assert!(
            plan.ops()
                .iter()
                .any(|o| matches!(o, Op::LinkRemove { .. }))
        );
        assert!(
            plan.ops()
                .iter()
                .any(|o| matches!(o, Op::NoteRemove { .. }))
        );
        commit(&v, plan);
        let d = v.person_detail(jane, false).unwrap();
        assert_eq!(d.aliases.len(), 1);
        assert_eq!(d.aliases[0].value, "JQ");
        assert_eq!(d.aliases[0].cites[0].source_title, "Phone call");
        assert_eq!(d.fields.len(), 1);
        assert_eq!(d.fields[0].key, "city");
        assert_eq!(d.notes.len(), 1);
        assert_eq!(d.notes[0].title.as_deref(), Some("Call"));
        assert_eq!(d.relationships.len(), 1);
        assert_eq!(d.relationships[0].label, "Friend of");
    }

    #[test]
    fn a_changed_note_replaces_the_old_one() {
        let (_t, v, jane, _john) = two_linked_people();
        let s = sheet(&v, jane);
        let s = edited(&s, "Prefers email.", "Prefers phone.");
        let plan = v.plan_person_edit_from_sheet(jane, &s, None).unwrap();
        commit(&v, plan);
        let d = v.person_detail(jane, false).unwrap();
        assert_eq!(d.notes.len(), 1);
        assert_eq!(d.notes[0].body, "Prefers phone.");
        assert!(d.notes[0].pinned);
    }

    #[test]
    fn what_cannot_change_in_place_is_refused_by_place() {
        let (_t, v, jane, _john) = two_linked_people();
        let s = sheet(&v, jane);

        let a = edited(&s, "# valid_from = \"\"", "valid_from = \"2020\"");
        assert!(has(
            &issues_of(v.plan_person_edit_from_sheet(jane, &a, None)),
            "aliases[0]"
        ));

        let f = edited(&s, "label = \"work\"", "label = \"home\"");
        assert!(has(
            &issues_of(v.plan_person_edit_from_sheet(jane, &f, None)),
            "fields[0]"
        ));

        let l = edited(&s, "description = \"Mother\"", "description = \"Mum\"");
        assert!(has(
            &issues_of(v.plan_person_edit_from_sheet(jane, &l, None)),
            "relationships[0]"
        ));

        let n = edited(&s, "pinned = true", "pinned = false");
        assert!(has(
            &issues_of(v.plan_person_edit_from_sheet(jane, &n, None)),
            "notes[0].pinned"
        ));
    }

    #[test]
    fn a_field_that_holds_one_value_cannot_be_swapped_in_one_edit() {
        let (_t, v) = vault();
        v.conn()
            .execute(
                "INSERT INTO field_defs (key, label, value_type, multi, searchable) \
                 VALUES ('birthplace', 'Birthplace', 'text', 0, 1)",
                [],
            )
            .unwrap();
        let p = import(
            &v,
            "schema = \"proxydossier.person/1\"\n[person]\ndisplay_name = \"Sam One\"\n\n[[fields]]\nkey = \"birthplace\"\nvalue = \"Dallas\"\n",
        );
        let s = sheet(&v, p);
        let s = edited(&s, "value = \"Dallas\"", "value = \"Austin\"");
        let i = issues_of(v.plan_person_edit_from_sheet(p, &s, None));
        assert!(has(&i, "fields[0]"));
    }

    #[test]
    fn problems_the_plan_finds_name_the_block_in_the_sheet() {
        let (_t, v, jane, _john) = two_linked_people();
        let s = sheet(&v, jane);
        // aliases[0] is the stored one; the new good one is aliases[1], the bad one aliases[2]
        let s = format!(
            "{s}\n[[aliases]]\nkind = \"aka\"\nvalue = \"J. Example\"\n\n[[aliases]]\nkind = \"bogus\"\nvalue = \"Zed\"\n\n[[fields]]\nkey = \"nope_key\"\nvalue = \"x\"\n"
        );
        let i = issues_of(v.plan_person_edit_from_sheet(jane, &s, None));
        assert!(has(&i, "aliases[2].kind"), "{i:?}");
        assert!(!i.iter().any(|x| x.path.starts_with("aliases[1]")));
        assert!(has(&i, "fields[1].key"), "{i:?}");
    }

    #[test]
    fn sheet_problems_are_found_by_place() {
        let (_t, v, jane, _john) = two_linked_people();
        let s = sheet(&v, jane);

        let blank = edited(
            &s,
            "display_name = \"Jane Q. Example\"",
            "display_name = \"  \"",
        );
        assert!(has(
            &issues_of(v.plan_person_edit_from_sheet(jane, &blank, None)),
            "person.display_name"
        ));

        let schema = edited(&s, "proxydossier.edit/1", "proxydossier.edit/9");
        assert!(has(
            &issues_of(v.plan_person_edit_from_sheet(jane, &schema, None)),
            "schema"
        ));

        let status = edited(&s, "status = \"active\"", "status = \"gone\"");
        assert!(has(
            &issues_of(v.plan_person_edit_from_sheet(jane, &status, None)),
            "person.status"
        ));

        let id_line = s
            .lines()
            .find(|l| l.starts_with("id = "))
            .unwrap()
            .to_string();
        let bad_note = edited(&s, &id_line, "id = \"deadbeef\"");
        let i = issues_of(v.plan_person_edit_from_sheet(jane, &bad_note, None));
        assert!(i.iter().any(|x| x.path.starts_with("notes[")), "{i:?}");

        let dup = format!(
            "{s}\n[[aliases]]\nkind = \"handle\"\nplatform = \"GitHub\"\nvalue = \"JQExample\"\n"
        );
        assert!(has(
            &issues_of(v.plan_person_edit_from_sheet(jane, &dup, None)),
            "aliases[1]"
        ));

        let bad_to = format!("{s}\n[[relationships]]\ntype = \"friend\"\nto = \"not-an-id\"\n");
        assert!(has(
            &issues_of(v.plan_person_edit_from_sheet(jane, &bad_to, None)),
            "relationships[1].to"
        ));
    }

    #[test]
    fn a_broken_sheet_never_echoes_what_was_typed() {
        let (_t, v, jane, _john) = two_linked_people();
        let s = sheet(&v, jane);
        let secret = "ZXQSECRETVALUE";
        let broken = [
            edited(
                &s,
                "display_name = \"Jane Q. Example\"",
                &format!("display_name = {secret}"),
            ),
            edited(
                &s,
                "display_name = \"Jane Q. Example\"",
                &format!("display_name = [\"{secret}\"]"),
            ),
            edited(
                &s,
                "status = \"active\"",
                &format!("status = 12\nextra = \"{secret}\""),
            ),
            edited(&s, "pinned = true", &format!("pinned = \"{secret}\"")),
            format!("{s}\n[[aliases]]\nkind = 7\nvalue = \"{secret}\"\n"),
            format!("{s}\n[[relationships]]\ntype = \"friend\"\nto = \"{secret}\"\n"),
            edited(&s, "tags = [", &format!("tags = [\"{secret}!\", ")),
        ];
        for text in broken {
            let i = issues_of(v.plan_person_edit_from_sheet(jane, &text, None));
            assert!(!i.is_empty());
            let shown = format!("{i:?}");
            assert!(!shown.contains(secret), "a value leaked: {shown}");
        }
    }

    #[test]
    fn a_hidden_or_unknown_person_has_no_sheet() {
        let (_t, v, jane, john) = two_linked_people();
        assert!(matches!(
            v.edit_sheet(Uuid::now_v7()),
            Err(CoreError::InvalidQuery(_))
        ));
        let plan = v.plan_person_delete(john).unwrap();
        commit(&v, plan);
        assert!(matches!(
            v.edit_sheet(john),
            Err(CoreError::InvalidQuery(_))
        ));
        // Jane's relationship with the hidden John is left out of her sheet, and stays untouched
        let s = sheet(&v, jane);
        assert!(!s.contains("\n[[relationships]]\n"));
        assert!(
            v.plan_person_edit_from_sheet(jane, &s, None)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn the_other_side_of_a_relationship_can_remove_it() {
        let (_t, v, jane, john) = two_linked_people();
        let s = sheet(&v, john);
        let s = drop_block(&s, "[[relationships]]");
        let plan = v.plan_person_edit_from_sheet(john, &s, None).unwrap();
        assert!(
            plan.ops()
                .iter()
                .any(|o| matches!(o, Op::LinkRemove { .. }))
        );
        commit(&v, plan);
        assert!(
            v.person_detail(jane, false)
                .unwrap()
                .relationships
                .is_empty()
        );
    }

    /// Make a person whose note body is `body`, via the ordinary add path.
    fn person_with_note(v: &Vault, name: &str, body: &str) -> Uuid {
        let edit = PersonEdit {
            set: vec![(PersonField::DisplayName, name.to_string())],
            add_notes: vec![NewNote {
                title: Some("T \"quoted\" \\ title".into()),
                body: body.to_string(),
                pinned: false,
            }],
            ..Default::default()
        };
        commit(v, v.plan_person_add(&edit).unwrap())
    }

    #[test]
    fn awkward_text_survives_a_round_trip_unchanged() {
        let (_t, v) = vault();
        let body = "line one\r\nline \"two\" with \\ and \"\"\" and\ttab\n\u{202E}reversed\u{7f}end\n\nlast ends with a quote\"";
        let p = person_with_note(&v, "Zoë \"The\" O'Brien \\ Jr.", body);
        let s = sheet(&v, p);
        // invisible and control characters are shown as escapes, not written raw
        assert!(s.contains("\\u202E") && s.contains("\\u007F") && s.contains("\\r"));
        assert!(!s.contains('\u{202E}') && !s.contains('\u{7f}'));
        let plan = v.plan_person_edit_from_sheet(p, &s, None).unwrap();
        assert!(plan.is_empty(), "{:?}", plan.ops());
    }

    #[test]
    fn a_name_cannot_break_out_of_a_comment() {
        let (_t, v) = vault();
        let other = import(
            &v,
            "schema = \"proxydossier.person/1\"\n[person]\ndisplay_name = \"Evil\u{202E}Name\"\n",
        );
        let me = import(&v, JOHN);
        let edit = PersonEdit {
            add_links: vec![NewLink {
                edge_type: "friend".into(),
                to: other,
                description: None,
                valid_from: None,
                valid_to: None,
            }],
            ..Default::default()
        };
        commit(&v, v.plan_person_edit(me, &edit).unwrap());
        let s = sheet(&v, me);
        assert!(s.contains("# the other person: Evil?Name"));
        assert!(
            v.plan_person_edit_from_sheet(me, &s, None)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn any_note_text_round_trips() {
        let (_t, v) = vault();
        let mut runner = proptest::test_runner::TestRunner::new(ProptestConfig {
            cases: 40,
            ..ProptestConfig::default()
        });
        let strat = proptest::collection::vec(any::<char>(), 1..40);
        let n = std::cell::Cell::new(0u32);
        runner
            .run(&strat, |chars| {
                let body: String = chars.into_iter().filter(|c| *c != '\0').collect();
                prop_assume!(!body.trim().is_empty());
                n.set(n.get() + 1);
                let p = person_with_note(&v, &format!("Person {}", n.get()), &body);
                let s = sheet(&v, p);
                let plan = v.plan_person_edit_from_sheet(p, &s, None).unwrap();
                prop_assert!(plan.is_empty());
                Ok(())
            })
            .unwrap();
    }
}

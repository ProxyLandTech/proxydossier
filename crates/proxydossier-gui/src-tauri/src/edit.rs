//! Adding and changing people from the app. Same rule as the CLI and
//! the merge window: this file only *builds* a plan with core's `plan_person_add` and
//! `plan_person_edit`, shows it for review and holds it. Nothing is written until the person
//! presses Save in the review dialog, and that step lives in `confirm.rs` (`edit_confirm`).
//!
//! What the page sends is checked for shape and size here; every rule about values (dates,
//! emails, which fields exist, duplicates) is core's.

use std::collections::HashMap;

use proxydossier_core::plan::{
    AliasRef, CiteInput, FieldRef, LinkRef, NewAlias, NewField, NewFieldDef, NewLink, NewNote, Op,
    PersonEdit, PersonField, PersonStatus, Plan, Target,
};
use proxydossier_core::{CoreError, short_id};
use serde::{Deserialize, Serialize};
use tauri::State;
use uuid::Uuid;

use crate::error::{UiError, UiResult};
use crate::state::{AppState, EditSession};

/// Most items of one kind in one edit.
const MAX_ITEMS: usize = 50;
/// Longest single value (a note body may be long; everything else is far shorter in practice).
const MAX_VALUE_CHARS: usize = 20_000;
/// Longest short value (names, field values, titles).
const MAX_SHORT_CHARS: usize = 500;

#[derive(Debug, Deserialize)]
pub struct SetIn {
    pub field: String,
    pub value: String,
}

#[derive(Debug, Deserialize)]
pub struct FieldIn {
    pub key: String,
    pub value: String,
    pub label: Option<String>,
    pub valid_from: Option<String>,
    pub valid_to: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct FieldDefinitionIn {
    pub label: String,
    pub value_type: String,
    pub section: Option<String>,
    pub options: Vec<String>,
    pub scope: String,
    pub scope_tag: Option<String>,
    pub value: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct LinkIn {
    pub edge_type: String,
    pub other: String,
    pub description: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct AliasIn {
    pub kind: String,
    pub value: String,
    pub platform: Option<String>,
    pub valid_from: Option<String>,
    pub valid_to: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct NoteIn {
    pub title: Option<String>,
    pub body: String,
    pub pinned: bool,
}

#[derive(Debug, Deserialize)]
pub struct CiteIn {
    pub kind: String,
    pub title: String,
    pub locator: Option<String>,
}

/// One edit as the page describes it. `person` empty means "a new person".
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct EditIn {
    pub person: Option<String>,
    pub set: Vec<SetIn>,
    pub clear: Vec<String>,
    pub add_fields: Vec<FieldIn>,
    pub define_fields: Vec<FieldDefinitionIn>,
    pub create_sections: Vec<String>,
    pub add_links: Vec<LinkIn>,
    pub remove_links: Vec<LinkIn>,
    pub remove_fields: Vec<FieldIn>,
    pub add_aliases: Vec<AliasIn>,
    pub remove_aliases: Vec<AliasIn>,
    pub add_tags: Vec<String>,
    pub remove_tags: Vec<String>,
    pub add_notes: Vec<NoteIn>,
    pub remove_notes: Vec<String>,
    pub status: Option<String>,
    pub cite: Option<CiteIn>,
}

fn refused(message: &'static str) -> UiError {
    UiError::new("refused", message)
}

fn short_text(s: &str) -> UiResult<String> {
    if s.chars().count() > MAX_SHORT_CHARS {
        return Err(refused("one of the values is too long"));
    }
    Ok(s.trim().to_string())
}

fn opt_short(s: &Option<String>) -> UiResult<Option<String>> {
    match s {
        Some(v) => {
            let v = short_text(v)?;
            Ok((!v.is_empty()).then_some(v))
        }
        None => Ok(None),
    }
}

fn check_count<T>(v: &[T]) -> UiResult<()> {
    if v.len() > MAX_ITEMS {
        return Err(refused(
            "that edit has too many items; save it in smaller steps",
        ));
    }
    Ok(())
}

/// Turn the page's description into core's edit. Shape and size only; core checks the values.
fn to_edit(e: &EditIn) -> UiResult<PersonEdit> {
    check_count(&e.set)?;
    check_count(&e.clear)?;
    check_count(&e.add_fields)?;
    check_count(&e.define_fields)?;
    check_count(&e.create_sections)?;
    check_count(&e.add_links)?;
    check_count(&e.remove_links)?;
    check_count(&e.remove_fields)?;
    check_count(&e.add_aliases)?;
    check_count(&e.remove_aliases)?;
    check_count(&e.add_tags)?;
    check_count(&e.remove_tags)?;
    check_count(&e.add_notes)?;
    check_count(&e.remove_notes)?;
    let mut edit = PersonEdit::default();
    for s in &e.set {
        let f = PersonField::parse(&s.field).ok_or_else(|| refused("unknown person field"))?;
        edit.set.push((f, short_text(&s.value)?));
    }
    for c in &e.clear {
        let f = PersonField::parse(c).ok_or_else(|| refused("unknown person field"))?;
        edit.clear.push(f);
    }
    for f in &e.add_fields {
        if f.value.chars().count() > MAX_VALUE_CHARS {
            return Err(refused("one of the values is too long"));
        }
        edit.add_fields.push(NewField {
            key: short_text(&f.key)?,
            value: f.value.clone(),
            label: opt_short(&f.label)?,
            valid_from: opt_short(&f.valid_from)?,
            valid_to: opt_short(&f.valid_to)?,
        });
    }
    for d in &e.define_fields {
        check_count(&d.options)?;
        if d.value
            .as_ref()
            .is_some_and(|s| s.chars().count() > MAX_VALUE_CHARS)
        {
            return Err(refused("one of the values is too long"));
        }
        edit.define_fields.push(NewFieldDef {
            label: short_text(&d.label)?,
            value_type: short_text(&d.value_type)?,
            section: opt_short(&d.section)?,
            options: d
                .options
                .iter()
                .map(|s| short_text(s))
                .collect::<UiResult<_>>()?,
            scope: short_text(&d.scope)?,
            scope_tag: opt_short(&d.scope_tag)?,
            value: d.value.clone(),
        });
    }
    for name in &e.create_sections {
        edit.create_sections.push(short_text(name)?);
    }
    for l in &e.add_links {
        edit.add_links.push(NewLink {
            edge_type: short_text(&l.edge_type)?,
            to: Uuid::parse_str(&l.other).map_err(|_| refused("that is not a person id"))?,
            description: opt_short(&l.description)?,
            valid_from: None,
            valid_to: None,
        });
    }
    for l in &e.remove_links {
        edit.remove_links.push(LinkRef {
            edge_type: short_text(&l.edge_type)?,
            other: Uuid::parse_str(&l.other).map_err(|_| refused("that is not a person id"))?,
        });
    }
    for f in &e.remove_fields {
        // The stored value, exactly as it was shown, so core can find the row.
        if f.value.chars().count() > MAX_VALUE_CHARS {
            return Err(refused("one of the values is too long"));
        }
        edit.remove_fields.push(FieldRef {
            key: short_text(&f.key)?,
            value: f.value.clone(),
        });
    }
    for a in &e.add_aliases {
        edit.add_aliases.push(NewAlias {
            kind: short_text(&a.kind)?,
            value: short_text(&a.value)?,
            platform: opt_short(&a.platform)?,
            valid_from: opt_short(&a.valid_from)?,
            valid_to: opt_short(&a.valid_to)?,
        });
    }
    for a in &e.remove_aliases {
        edit.remove_aliases.push(AliasRef {
            value: a.value.clone(),
            kind: opt_short(&Some(a.kind.clone()))?,
            platform: opt_short(&a.platform)?,
        });
    }
    for t in &e.add_tags {
        edit.add_tags.push(short_text(t)?);
    }
    for t in &e.remove_tags {
        edit.remove_tags.push(short_text(t)?);
    }
    for n in &e.add_notes {
        if n.body.chars().count() > MAX_VALUE_CHARS {
            return Err(refused("that note is too long for one note; split it"));
        }
        edit.add_notes.push(NewNote {
            title: opt_short(&n.title)?,
            body: n.body.clone(),
            pinned: n.pinned,
        });
    }
    for id in &e.remove_notes {
        let id = Uuid::parse_str(id.trim()).map_err(|_| refused("that is not a note id"))?;
        edit.remove_notes.push(id.hyphenated().to_string());
    }
    edit.status = match e.status.as_deref() {
        None | Some("") => None,
        Some(s) => Some(PersonStatus::parse(s).ok_or_else(|| refused("unknown status"))?),
    };
    if let Some(c) = &e.cite {
        let title = short_text(&c.title)?;
        if !title.is_empty() {
            edit.cite = Some(CiteInput {
                kind: short_text(&c.kind)?,
                title,
                uri: None,
                reliability: None,
                credibility: None,
                locator: opt_short(&c.locator)?,
            });
        }
    }
    Ok(edit)
}

// ------------------------------------------------------------------ review view

/// One change in the review dialog: "Phone will change, before X, after Y".
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct ChangeOut {
    /// `changed`, `added` or `removed`.
    pub kind: &'static str,
    pub label: String,
    pub before: Option<String>,
    pub after: Option<String>,
}

#[derive(Debug, Serialize)]
/// The source named for an edit. Never graded.
pub struct SourceOut {
    pub title: String,
}

#[derive(Debug, Serialize)]
pub struct ProblemOut {
    pub path: String,
    pub message: String,
}

#[derive(Debug, Serialize)]
pub struct ReviewOut {
    /// Hash of the plan held for confirming. Empty when there are problems or nothing to save.
    pub sha256: String,
    pub person_name: String,
    pub is_new: bool,
    pub changes: Vec<ChangeOut>,
    pub source: Option<SourceOut>,
    /// People this one may already be ("looks like Jordan Sample: same name").
    pub duplicates: Vec<String>,
    pub warnings: Vec<String>,
    /// Problems that stop the plan; nothing is held when there are any.
    pub problems: Vec<ProblemOut>,
}

fn person_label(f: PersonField) -> &'static str {
    match f {
        PersonField::DisplayName => "Shown as",
        PersonField::Summary => "Summary",
        PersonField::GivenName => "First name",
        PersonField::MiddleName => "Middle name",
        PersonField::FamilyName => "Last name",
        PersonField::NameSuffix => "Suffix",
        PersonField::BirthDate => "Born",
        PersonField::DeathDate => "Died",
    }
}

fn alias_label(kind: &str) -> String {
    match kind {
        "aka" => "Also known as".into(),
        "legal" => "Legal name".into(),
        "maiden" => "Maiden name".into(),
        "nickname" => "Nickname".into(),
        "handle" => "Handle".into(),
        "transliteration" => "Other spelling".into(),
        _ => "Other name".into(),
    }
}

/// Read the plan's operations as before/after changes. A removed field and an added field with
/// the same key read as one change, as do a removed note and an added note.
fn changes(plan: &Plan, labels: &HashMap<String, String>) -> (Vec<ChangeOut>, Option<SourceOut>) {
    let field_label = |key: &str| {
        labels.get(key).cloned().unwrap_or_else(|| {
            let words = key.replace(['_', '.'], " ");
            let mut c = words.chars();
            c.next()
                .map(|f| f.to_uppercase().collect::<String>() + c.as_str())
                .unwrap_or_default()
        })
    };
    let mut out: Vec<ChangeOut> = Vec::new();
    let mut source: Option<SourceOut> = None;
    let mut removed_fields: Vec<(String, String)> = Vec::new();
    let mut removed_notes: Vec<String> = Vec::new();
    for op in plan.ops() {
        match op {
            Op::Source { title, .. } => {
                if source.is_none() {
                    source = Some(SourceOut {
                        title: title.clone(),
                    });
                }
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
                out.push(ChangeOut {
                    kind: "added",
                    label: "Name".into(),
                    before: None,
                    after: Some(display_name.clone()),
                });
                for (f, v) in [
                    (PersonField::GivenName, given_name),
                    (PersonField::MiddleName, middle_name),
                    (PersonField::FamilyName, family_name),
                    (PersonField::NameSuffix, name_suffix),
                    (PersonField::BirthDate, birth_date),
                    (PersonField::DeathDate, death_date),
                    (PersonField::Summary, summary),
                ] {
                    if let Some(v) = v {
                        out.push(ChangeOut {
                            kind: "added",
                            label: person_label(f).into(),
                            before: None,
                            after: Some(v.clone()),
                        });
                    }
                }
            }
            Op::PersonSet { field, old, new } => out.push(ChangeOut {
                kind: if old.is_some() { "changed" } else { "added" },
                label: person_label(*field).into(),
                before: old.clone(),
                after: Some(new.clone()),
            }),
            Op::PersonClear { field, old, .. } => out.push(ChangeOut {
                kind: "removed",
                label: person_label(*field).into(),
                before: Some(old.clone()),
                after: None,
            }),
            Op::FieldRemove { key, value, .. } => {
                removed_fields.push((key.clone(), value.clone()));
            }
            Op::SectionCreate { name } => out.push(ChangeOut {
                kind: "added",
                label: "Section".into(),
                before: None,
                after: Some(name.clone()),
            }),
            Op::FieldDefine {
                label,
                value_type,
                section,
                options,
                scope,
                scope_tag,
                ..
            } => {
                let shown = match scope.as_str() {
                    "person" => "Just this person".into(),
                    "tag" => format!("Everyone tagged #{}", scope_tag.as_deref().unwrap_or("")),
                    _ => "All people".into(),
                };
                out.push(ChangeOut {
                    kind: "added",
                    label: format!("Field {label}"),
                    before: None,
                    after: Some(format!(
                        "{value_type} · {} · {shown}{}",
                        section.as_deref().unwrap_or("Other fields"),
                        if options.is_empty() {
                            String::new()
                        } else {
                            format!(" · {}", options.join(", "))
                        }
                    )),
                });
            }
            Op::Edge {
                edge_type,
                other_name,
                description,
                existing,
                ..
            } if existing.is_none() => out.push(ChangeOut {
                kind: "added",
                label: format!("Relationship ({edge_type})"),
                before: None,
                after: Some(format!(
                    "{other_name}{}",
                    description
                        .as_ref()
                        .map(|d| format!(" · {d}"))
                        .unwrap_or_default()
                )),
            }),
            Op::LinkRemove {
                label, other_name, ..
            } => out.push(ChangeOut {
                kind: "removed",
                label: label.clone(),
                before: Some(other_name.clone()),
                after: None,
            }),
            Op::Field {
                key,
                value,
                existing,
                cites,
                ..
            } => {
                if existing.is_some() {
                    if !cites.is_empty() {
                        out.push(ChangeOut {
                            kind: "added",
                            label: format!("Source for {}", field_label(key)),
                            before: None,
                            after: Some(value.clone()),
                        });
                    }
                    continue;
                }
                if let Some(at) = removed_fields.iter().position(|(k, _)| k == key) {
                    let (_, old) = removed_fields.remove(at);
                    out.push(ChangeOut {
                        kind: "changed",
                        label: field_label(key),
                        before: Some(old),
                        after: Some(value.clone()),
                    });
                } else {
                    out.push(ChangeOut {
                        kind: "added",
                        label: field_label(key),
                        before: None,
                        after: Some(value.clone()),
                    });
                }
            }
            Op::Alias {
                kind,
                value,
                existing,
                ..
            } if existing.is_none() => out.push(ChangeOut {
                kind: "added",
                label: alias_label(kind),
                before: None,
                after: Some(value.clone()),
            }),
            Op::AliasRemove { kind, value, .. } => out.push(ChangeOut {
                kind: "removed",
                label: alias_label(kind),
                before: Some(value.clone()),
                after: None,
            }),
            Op::Tag { name, linked, .. } if !*linked => out.push(ChangeOut {
                kind: "added",
                label: "Tag".into(),
                before: None,
                after: Some(name.clone()),
            }),
            Op::TagUnlink { name, .. } => out.push(ChangeOut {
                kind: "removed",
                label: "Tag".into(),
                before: Some(name.clone()),
                after: None,
            }),
            Op::NoteRemove { title, .. } => {
                removed_notes.push(title.clone().unwrap_or_else(|| "Note".into()));
            }
            Op::Note {
                title,
                body,
                existing,
                pinned,
                ..
            } if existing.is_none() => {
                let name = title.clone().unwrap_or_else(|| "Note".into());
                let after = format!("{}{}", if *pinned { "Pinned · " } else { "" }, body);
                if let Some(at) = removed_notes.iter().position(|t| *t == name) {
                    removed_notes.remove(at);
                    out.push(ChangeOut {
                        kind: "changed",
                        label: format!("Note \u{201c}{name}\u{201d}"),
                        before: None,
                        after: Some(after),
                    });
                } else {
                    out.push(ChangeOut {
                        kind: "added",
                        label: format!("Note \u{201c}{name}\u{201d}"),
                        before: None,
                        after: Some(after),
                    });
                }
            }
            Op::StatusSet { old, new } => out.push(ChangeOut {
                kind: "changed",
                label: "Status".into(),
                before: Some(old.clone()),
                after: Some(new.clone()),
            }),
            _ => {}
        }
    }
    for (key, value) in removed_fields {
        out.push(ChangeOut {
            kind: "removed",
            label: field_label(&key),
            before: Some(value),
            after: None,
        });
    }
    for name in removed_notes {
        out.push(ChangeOut {
            kind: "removed",
            label: format!("Note \u{201c}{name}\u{201d}"),
            before: None,
            after: None,
        });
    }
    (out, source)
}

fn problems(issues: &[proxydossier_core::plan::Issue]) -> Vec<ProblemOut> {
    issues
        .iter()
        .map(|i| ProblemOut {
            path: i.path.clone(),
            message: i.message.clone(),
        })
        .collect()
}

/// Build the plan for an edit (or a new person), hold it, and describe it for the review dialog.
/// Problems come back as a list, so the page can show them next to the boxes; nothing is held then.
#[tauri::command]
pub async fn edit_review(state: State<'_, AppState>, edit: EditIn) -> UiResult<ReviewOut> {
    let who = match edit.person.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(id) => Some(Uuid::parse_str(id).map_err(|_| refused("that is not a person id"))?),
    };
    let core_edit = to_edit(&edit)?;
    let mut s = state.lock()?;
    s.edit = None;
    let vault = &s.vault()?.vault;
    let mut labels: HashMap<String, String> = HashMap::new();
    for d in vault.field_defs()? {
        labels.insert(d.key, d.label);
    }
    let built = match who {
        Some(id) => vault.plan_person_edit(id, &core_edit),
        None => vault.plan_person_add(&core_edit),
    };
    let plan = match built {
        Ok(p) => p.from_gui()?,
        Err(CoreError::Validation(issues)) => {
            return Ok(ReviewOut {
                sha256: String::new(),
                person_name: String::new(),
                is_new: who.is_none(),
                changes: Vec::new(),
                source: None,
                duplicates: Vec::new(),
                warnings: Vec::new(),
                problems: problems(&issues),
            });
        }
        Err(e) => return Err(e.into()),
    };
    let (person_name, is_new) = match plan.target() {
        Target::Merge { display_name, .. } => (display_name.clone(), false),
        Target::Create { .. } => (
            plan.ops()
                .iter()
                .find_map(|o| match o {
                    Op::PersonCreate { display_name, .. } => Some(display_name.clone()),
                    _ => None,
                })
                .unwrap_or_default(),
            true,
        ),
    };
    for op in plan.ops() {
        if let Op::FieldDefine { key, label, .. } = op {
            labels.insert(key.clone(), label.clone());
        }
    }
    let (changes, source) = changes(&plan, &labels);
    let duplicates = plan
        .duplicates
        .iter()
        .map(|d| format!("{} (id {})", d.display_name, short_id(&d.uuid)))
        .collect();
    let warnings = plan
        .warnings
        .iter()
        .map(|w| format!("{}: {}", w.path, w.message))
        .collect();
    let empty = plan.is_empty();
    let sha256 = if empty {
        String::new()
    } else {
        plan.sha256().to_string()
    };
    if !empty {
        s.edit = Some(EditSession { person: who, plan });
    }
    Ok(ReviewOut {
        sha256,
        person_name,
        is_new,
        changes,
        source,
        duplicates,
        warnings,
        problems: Vec::new(),
    })
}

/// Drop a reviewed edit without saving it.
#[tauri::command]
pub async fn edit_cancel(state: State<'_, AppState>) -> UiResult<()> {
    state.lock()?.edit = None;
    Ok(())
}

#[derive(Debug, Serialize)]
pub struct FieldDefOut {
    pub key: String,
    pub label: String,
    pub value_type: String,
    pub section: Option<String>,
    pub options: Vec<String>,
    pub scope: String,
    pub scope_tag: Option<String>,
    pub scope_person: Option<String>,
}

/// The fields this vault knows, for the Add field dialog.
#[tauri::command]
pub async fn field_types(state: State<'_, AppState>) -> UiResult<Vec<FieldDefOut>> {
    let s = state.lock()?;
    Ok(s.vault()?
        .vault
        .field_defs()?
        .into_iter()
        .map(|d| FieldDefOut {
            key: d.key,
            label: d.label,
            value_type: d.value_type,
            section: d.section,
            options: d.options,
            scope: d.scope,
            scope_tag: d.scope_tag,
            scope_person: d.scope_person,
        })
        .collect())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn page_input_is_shape_checked_before_core_sees_it() {
        let mut e = EditIn {
            set: vec![SetIn {
                field: "rowid".into(),
                value: "x".into(),
            }],
            ..EditIn::default()
        };
        assert!(to_edit(&e).is_err());
        e.set = vec![SetIn {
            field: "given_name".into(),
            value: "  Jordan ".into(),
        }];
        let edit = to_edit(&e).unwrap();
        assert_eq!(edit.set[0].1, "Jordan");

        e.remove_notes = vec!["not-a-uuid".into()];
        assert!(to_edit(&e).is_err());
        e.remove_notes.clear();

        e.status = Some("deleted".into());
        assert!(to_edit(&e).is_err());
        e.status = Some("archived".into());
        assert_eq!(to_edit(&e).unwrap().status, Some(PersonStatus::Archived));
        e.status = None;

        e.add_tags = vec!["t".into(); MAX_ITEMS + 1];
        assert!(to_edit(&e).is_err());
        e.add_tags.clear();

        e.add_fields = vec![FieldIn {
            key: "phone".into(),
            value: "9".repeat(MAX_VALUE_CHARS + 1),
            label: None,
            valid_from: None,
            valid_to: None,
        }];
        assert!(to_edit(&e).is_err());
    }

    #[test]
    fn a_source_with_no_title_is_left_out() {
        let e = EditIn {
            cite: Some(CiteIn {
                kind: "document".into(),
                title: "   ".into(),
                locator: None,
            }),
            ..EditIn::default()
        };
        assert!(to_edit(&e).unwrap().cite.is_none());
    }

    #[test]
    fn new_field_input_is_bounded_and_passed_to_core() {
        let mut e = EditIn {
            define_fields: vec![FieldDefinitionIn {
                label: "Priority".into(),
                value_type: "choice".into(),
                section: Some("Follow-up".into()),
                options: vec!["High".into(), "Low".into()],
                scope: "tag".into(),
                scope_tag: Some("vendor".into()),
                value: Some("High".into()),
            }],
            ..Default::default()
        };
        let core = to_edit(&e).unwrap();
        assert_eq!(core.define_fields[0].options, ["High", "Low"]);
        assert_eq!(core.define_fields[0].scope_tag.as_deref(), Some("vendor"));
        e.define_fields[0].options = vec!["x".into(); MAX_ITEMS + 1];
        assert!(to_edit(&e).is_err());
    }
}

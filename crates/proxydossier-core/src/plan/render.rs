//! Human-readable preview of a plan. Core produces the structure; the CLI or GUI draws it.

use std::collections::BTreeSet;

use super::model::{CiteSpec, Op, Plan, Target};

#[derive(Debug, Clone)]
pub struct PreviewLine {
    /// `+` new · `~` changed · `=` already there (only citations are added)
    pub marker: char,
    pub kind: String,
    pub text: String,
    pub note: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Preview {
    pub headline: String,
    pub duplicates: Vec<String>,
    pub warnings: Vec<String>,
    pub lines: Vec<PreviewLine>,
    pub totals: String,
    pub plan_sha256: String,
}

/// Replace control characters (terminal escapes, newlines) and cap the length.
pub fn clean(s: &str, max: Option<usize>) -> String {
    let flat: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    match max {
        Some(m) if flat.chars().count() > m => {
            let cut: String = flat.chars().take(m).collect();
            format!("{cut}…")
        }
        _ => flat,
    }
}

fn cite_note(cites: &[CiteSpec]) -> Option<String> {
    if cites.is_empty() {
        return None;
    }
    Some(
        cites
            .iter()
            .map(|c| {
                // Sources are recorded, never graded: name the source, not a rating.
                let mut s = c.source.clone();
                if let Some(l) = &c.locator {
                    s.push_str(&format!(" · {}", clean(l, Some(40))));
                }
                s
            })
            .collect::<Vec<_>>()
            .join("; "),
    )
}

fn removal_note(citations: u32) -> Option<String> {
    (citations > 0).then(|| {
        format!(
            "also removes {}",
            plural(citations as usize, "citation", "citations")
        )
    })
}

fn short(uuid: &uuid::Uuid) -> String {
    crate::vault::people::short_id(uuid)
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

impl Plan {
    /// `full = false` truncates long values; `true` is the "details" view.
    pub fn preview(&self, full: bool) -> Preview {
        let cap = if full { None } else { Some(60) };
        let mut lines = Vec::new();
        let (mut aliases, mut fields, mut notes, mut edges, mut sources, mut reused, mut citations) =
            (0, 0, 0, 0, 0, 0, 0usize);
        let (mut tags, mut new_tags) = (0, 0);
        let mut person_rows = 0;
        let mut cited_keys = BTreeSet::new();
        let (mut rm_aliases, mut rm_fields, mut rm_tags, mut rm_notes, mut cleared) =
            (0usize, 0usize, 0usize, 0usize, 0usize);
        let (mut rm_cites, mut deleted, mut restored, mut purged) =
            (0usize, 0usize, 0usize, 0usize);
        let mut rm_links = 0usize;

        for op in &self.body.ops {
            match op {
                Op::Source {
                    key,
                    existing,
                    kind,
                    title,
                    uri,
                    content_sha256,
                    retrieved_at_ms,
                    ..
                } => {
                    let mut t = format!("{kind} \"{}\"", clean(title, cap));
                    if let Some(u) = uri {
                        t.push_str(&format!("  {}", clean(u, cap)));
                    }
                    if let Some(h) = content_sha256 {
                        t.push_str(&format!(
                            "  sha256:{}…{}",
                            &h[..4.min(h.len())],
                            &h[h.len().saturating_sub(4)..]
                        ));
                    }
                    if let Some(ms) = retrieved_at_ms
                        && let Ok(d) = time::OffsetDateTime::from_unix_timestamp(ms / 1000)
                    {
                        t.push_str(&format!(
                            "  retrieved {:04}-{:02}-{:02}",
                            d.year(),
                            u8::from(d.month()),
                            d.day()
                        ));
                    }
                    if existing.is_some() {
                        reused += 1;
                        lines.push(PreviewLine {
                            marker: '=',
                            kind: format!("source {key}"),
                            text: t,
                            note: Some("already in the vault; reused".into()),
                        });
                    } else {
                        sources += 1;
                        lines.push(PreviewLine {
                            marker: '+',
                            kind: format!("source {key}"),
                            text: t,
                            note: None,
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
                    person_rows += 1;
                    lines.push(PreviewLine {
                        marker: '+',
                        kind: "person".into(),
                        text: format!("display_name  \"{}\"", clean(display_name, cap)),
                        note: None,
                    });
                    for (n, v) in [
                        ("given_name", given_name),
                        ("middle_name", middle_name),
                        ("family_name", family_name),
                        ("name_suffix", name_suffix),
                        ("birth_date", birth_date),
                        ("death_date", death_date),
                        ("summary", summary),
                    ] {
                        if let Some(v) = v {
                            lines.push(PreviewLine {
                                marker: '+',
                                kind: "person".into(),
                                text: format!("{n}  \"{}\"", clean(v, cap)),
                                note: None,
                            });
                        }
                    }
                }
                Op::PersonSet { field, old, new } => {
                    lines.push(PreviewLine {
                        marker: '~',
                        kind: "person".into(),
                        text: format!(
                            "{}  {} → \"{}\"",
                            field.as_str(),
                            old.as_deref().map_or("(empty)".to_string(), |o| format!(
                                "\"{}\"",
                                clean(o, cap)
                            )),
                            clean(new, cap)
                        ),
                        note: None,
                    });
                }
                Op::Alias {
                    kind,
                    value,
                    platform,
                    existing,
                    cites,
                    ..
                } => {
                    citations += cites.len();
                    let who = match platform {
                        Some(p) => format!("{kind} {p}:{}", clean(value, cap)),
                        None => format!("{kind} \"{}\"", clean(value, cap)),
                    };
                    if existing.is_none() {
                        aliases += 1;
                    }
                    lines.push(PreviewLine {
                        marker: if existing.is_some() { '=' } else { '+' },
                        kind: "alias".into(),
                        text: who,
                        note: cite_note(cites),
                    });
                }
                Op::Field {
                    key,
                    label,
                    value,
                    existing,
                    cites,
                    ..
                } => {
                    citations += cites.len();
                    if existing.is_none() {
                        fields += 1;
                    }
                    let k = match label {
                        Some(l) => format!("{key}[{}]", clean(l, Some(20))),
                        None => key.clone(),
                    };
                    lines.push(PreviewLine {
                        marker: if existing.is_some() { '=' } else { '+' },
                        kind: "field".into(),
                        text: format!("{k}  \"{}\"", clean(value, cap)),
                        note: cite_note(cites),
                    });
                }
                Op::SectionCreate { name } => lines.push(PreviewLine {
                    marker: '+',
                    kind: "section".into(),
                    text: clean(name, cap),
                    note: None,
                }),
                Op::FieldDefine {
                    label,
                    value_type,
                    section,
                    scope,
                    scope_tag,
                    options,
                    ..
                } => {
                    let shown = match scope.as_str() {
                        "person" => "just this person".into(),
                        "tag" => format!(
                            "everyone tagged {}",
                            clean(scope_tag.as_deref().unwrap_or(""), cap)
                        ),
                        _ => "all people".into(),
                    };
                    lines.push(PreviewLine {
                        marker: '+',
                        kind: "field definition".into(),
                        text: format!(
                            "{} ({value_type}, section {}, shown on {shown})",
                            clean(label, cap),
                            clean(section.as_deref().unwrap_or("Other fields"), cap)
                        ),
                        note: (!options.is_empty()).then(|| {
                            options
                                .iter()
                                .map(|o| clean(o, cap))
                                .collect::<Vec<_>>()
                                .join(", ")
                        }),
                    });
                }
                Op::Tag {
                    name,
                    existing,
                    linked,
                } => {
                    if !*linked {
                        tags += 1;
                        if existing.is_none() {
                            new_tags += 1;
                        }
                    }
                    lines.push(PreviewLine {
                        marker: if *linked { '=' } else { '+' },
                        kind: "tag".into(),
                        text: format!(
                            "{} ({})",
                            clean(name, cap),
                            if existing.is_some() { "exists" } else { "new" }
                        ),
                        note: None,
                    });
                }
                Op::Note {
                    title,
                    body,
                    existing,
                    cites,
                    ..
                } => {
                    citations += cites.len();
                    if existing.is_none() {
                        notes += 1;
                    }
                    let t = title.as_deref().map_or("(untitled)".to_string(), |t| {
                        format!("\"{}\"", clean(t, cap))
                    });
                    lines.push(PreviewLine {
                        marker: if existing.is_some() { '=' } else { '+' },
                        kind: "note".into(),
                        text: format!("{t} ({} chars)", body.chars().count()),
                        note: cite_note(cites),
                    });
                }
                Op::Edge {
                    edge_type,
                    other_uuid,
                    other_name,
                    existing,
                    cites,
                    description,
                    ..
                } => {
                    citations += cites.len();
                    if existing.is_none() {
                        edges += 1;
                    }
                    let mut t = format!(
                        "{edge_type} → {} \"{}\"",
                        short(other_uuid),
                        clean(other_name, cap)
                    );
                    if let Some(d) = description {
                        t.push_str(&format!("  ({})", clean(d, cap)));
                    }
                    lines.push(PreviewLine {
                        marker: if existing.is_some() { '=' } else { '+' },
                        kind: "relationship".into(),
                        text: t,
                        note: cite_note(cites),
                    });
                }
                Op::PersonCite { field, cite } => {
                    citations += 1;
                    cited_keys.insert(field.as_str());
                    lines.push(PreviewLine {
                        marker: '+',
                        kind: "citation".into(),
                        text: format!("person.{}", field.as_str()),
                        note: cite_note(std::slice::from_ref(cite)),
                    });
                }
                Op::PersonClear {
                    field,
                    old,
                    citations,
                } => {
                    cleared += 1;
                    rm_cites += *citations as usize;
                    lines.push(PreviewLine {
                        marker: '-',
                        kind: "person".into(),
                        text: format!("{}  \"{}\" cleared", field.as_str(), clean(old, cap)),
                        note: removal_note(*citations),
                    });
                }
                Op::AliasRemove {
                    kind,
                    value,
                    platform,
                    citations,
                    ..
                } => {
                    rm_aliases += 1;
                    rm_cites += *citations as usize;
                    let who = match platform {
                        Some(p) => format!("{kind} {p}:{}", clean(value, cap)),
                        None => format!("{kind} \"{}\"", clean(value, cap)),
                    };
                    lines.push(PreviewLine {
                        marker: '-',
                        kind: "alias".into(),
                        text: who,
                        note: removal_note(*citations),
                    });
                }
                Op::FieldRemove {
                    key,
                    label,
                    value,
                    citations,
                    ..
                } => {
                    rm_fields += 1;
                    rm_cites += *citations as usize;
                    let k = match label {
                        Some(l) => format!("{key}[{}]", clean(l, Some(20))),
                        None => key.clone(),
                    };
                    lines.push(PreviewLine {
                        marker: '-',
                        kind: "field".into(),
                        text: format!("{k}  \"{}\"", clean(value, cap)),
                        note: removal_note(*citations),
                    });
                }
                Op::TagUnlink { name, .. } => {
                    rm_tags += 1;
                    lines.push(PreviewLine {
                        marker: '-',
                        kind: "tag".into(),
                        text: clean(name, cap),
                        note: Some("the tag itself stays in the vault".into()),
                    });
                }
                Op::NoteRemove {
                    uuid, title, chars, ..
                } => {
                    rm_notes += 1;
                    let t = title.as_deref().map_or("(untitled)".to_string(), |t| {
                        format!("\"{}\"", clean(t, cap))
                    });
                    lines.push(PreviewLine {
                        marker: '-',
                        kind: "note".into(),
                        text: format!("{} {t} ({chars} chars)", short(uuid)),
                        note: Some("hidden, not erased".into()),
                    });
                }
                Op::PersonDelete {
                    aliases,
                    fields,
                    notes,
                    relationships,
                } => {
                    deleted += 1;
                    lines.push(PreviewLine {
                        marker: '-',
                        kind: "person".into(),
                        text: "hidden from lists and search".into(),
                        note: Some(format!(
                            "keeps {}, {}, {}, {}; the data stays encrypted in the vault and in backups; undo with pd person restore",
                            plural(*aliases as usize, "alias", "aliases"),
                            plural(*fields as usize, "field", "fields"),
                            plural(*notes as usize, "note", "notes"),
                            plural(*relationships as usize, "relationship", "relationships"),
                        )),
                    });
                }
                Op::StatusSet { old, new } => {
                    lines.push(PreviewLine {
                        marker: '~',
                        kind: "person".into(),
                        text: format!("status  {old} → {new}"),
                        note: (new == "archived")
                            .then(|| "set aside; still found by search".to_string()),
                    });
                }
                Op::LinkRemove {
                    label,
                    other_uuid,
                    other_name,
                    citations,
                    ..
                } => {
                    rm_links += 1;
                    rm_cites += *citations as usize;
                    lines.push(PreviewLine {
                        marker: '-',
                        kind: "relationship".into(),
                        text: format!(
                            "{} ({}) {}",
                            clean(label, cap),
                            short(other_uuid),
                            clean(other_name, cap)
                        ),
                        note: removal_note(*citations),
                    });
                }
                Op::PersonPurge {
                    attachments,
                    aliases,
                    fields,
                    person_refs,
                    notes,
                    relationships,
                    citations,
                    sources,
                    tags,
                    history,
                } => {
                    purged += 1;
                    lines.push(PreviewLine {
                        marker: '-',
                        kind: "PURGE".into(),
                        text: "the person and everything stored about them, for good".into(),
                        note: Some(format!(
                            "erases {}, {}, {}, {}, {}, {}, {}, {}; blanks {} in the audit log; clears {}",
                            plural(*attachments as usize, "attachment", "attachments"),
                            plural(*aliases as usize, "alias", "aliases"),
                            plural(*fields as usize, "field", "fields"),
                            plural(*notes as usize, "note", "notes"),
                            plural(*relationships as usize, "relationship", "relationships"),
                            plural(*citations as usize, "citation", "citations"),
                            plural(
                                *sources as usize,
                                "source used only here",
                                "sources used only here"
                            ),
                            plural(*tags as usize, "tag used only here", "tags used only here"),
                            plural(*history as usize, "history row", "history rows"),
                            plural(*person_refs as usize, "person field link", "person field links"),
                        )),
                    });
                }
                Op::PersonRestore => {
                    restored += 1;
                    lines.push(PreviewLine {
                        marker: '+',
                        kind: "person".into(),
                        text: "visible again in lists and search".into(),
                        note: None,
                    });
                }
            }
        }

        let headline = match &self.body.target {
            Target::Create { .. } => {
                let name = self
                    .body
                    .ops
                    .iter()
                    .find_map(|o| {
                        if let Op::PersonCreate { display_name, .. } = o {
                            Some(display_name.as_str())
                        } else {
                            None
                        }
                    })
                    .unwrap_or("");
                format!("create person \"{}\"", clean(name, cap))
            }
            Target::Merge {
                uuid, display_name, ..
            } => {
                let verb = if self.body.origin == "import" {
                    "merge into person"
                } else if purged > 0 {
                    "PURGE person"
                } else if deleted > 0 {
                    "delete person"
                } else if restored > 0 {
                    "restore person"
                } else {
                    "edit person"
                };
                format!("{verb} {} \"{}\"", short(uuid), clean(display_name, cap))
            }
        };
        let duplicates = self
            .duplicates
            .iter()
            .map(|d| {
                format!(
                    "{}  \"{}\"{}  [{}]",
                    d.uuid.hyphenated(),
                    clean(&d.display_name, cap),
                    d.birth_date
                        .as_deref()
                        .map_or(String::new(), |b| format!("  born {b}")),
                    d.reasons.join(", ")
                )
            })
            .collect();
        let warnings = self
            .warnings
            .iter()
            .map(|w| format!("{}: {}", w.path, w.message))
            .collect();

        let mut parts = Vec::new();
        if person_rows > 0 {
            parts.push(plural(person_rows, "person", "people"));
        }
        for (n, one, many) in [(aliases, "alias", "aliases"), (fields, "field", "fields")] {
            if n > 0 {
                parts.push(plural(n, one, many));
            }
        }
        if tags > 0 {
            parts.push(format!("{} ({new_tags} new)", plural(tags, "tag", "tags")));
        }
        for (n, one, many) in [
            (notes, "note", "notes"),
            (edges, "relationship", "relationships"),
        ] {
            if n > 0 {
                parts.push(plural(n, one, many));
            }
        }
        if sources > 0 || (reused > 0 && !parts.is_empty()) {
            let mut s = plural(sources, "new source", "new sources");
            if reused > 0 {
                s.push_str(&format!(" + {reused} reused"));
            }
            parts.push(s);
        }
        if citations > 0 {
            parts.push(plural(citations, "citation", "citations"));
        }
        for (n, one, many) in [
            (rm_aliases, "alias", "aliases"),
            (rm_fields, "field", "fields"),
            (rm_tags, "tag", "tags"),
            (rm_notes, "note", "notes"),
            (rm_links, "relationship", "relationships"),
            (rm_cites, "citation", "citations"),
        ] {
            if n > 0 {
                parts.push(format!("{} removed", plural(n, one, many)));
            }
        }
        if cleared > 0 {
            parts.push(format!(
                "{} cleared",
                plural(cleared, "person field", "person fields")
            ));
        }
        if deleted > 0 {
            parts.push("1 person deleted".to_string());
        }
        if purged > 0 {
            parts.push("1 person purged".to_string());
        }
        if restored > 0 {
            parts.push("1 person restored".to_string());
        }
        let changed = lines.iter().filter(|l| l.marker == '~').count();
        if changed > 0 {
            parts.push(format!("{changed} changed"));
        }
        let totals = if parts.is_empty() {
            "nothing new".to_string()
        } else {
            parts.join(" · ")
        };
        Preview {
            headline,
            duplicates,
            warnings,
            lines,
            totals,
            plan_sha256: self.sha256.clone(),
        }
    }
}

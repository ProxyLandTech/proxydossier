//! `pd person`: list, show, and every change to a person already in the vault.
//!
//! Reading (`list`, `show`) just prints. Every change builds a plan in `proxydossier-core` and
//! hands it to the review step in `confirm.rs`, which shows it and writes only after a human
//! types `y` at the console. There is no `--yes`, `--force` or `--apply-plan`.
//! No SQL or validation rules live here.

use std::path::PathBuf;

use anyhow::{Result, bail};
use clap::{Args, Subcommand, ValueEnum, builder::PossibleValuesParser};
use proxydossier_core::plan::template::{ALIAS_KINDS, SOURCE_KINDS};
use proxydossier_core::plan::{
    AliasRef, CiteInput, FieldRef, LinkRef, NewAlias, NewField, NewLink, NewNote, PersonEdit,
    PersonField, PersonStatus, Plan,
};
use proxydossier_core::vault::people::{CiteView, LIST_MAX_LIMIT};
use proxydossier_core::{CoreError, ListOptions, ListSort, PersonDetail, Vault, short_id};
use uuid::Uuid;

use crate::search_cmd::clean_for_terminal;
use crate::{confirm, prompt, session, sheet_edit};

#[derive(Subcommand)]
pub enum PersonAction {
    /// Add a new person (name flags, or --interactive to be asked step by step).
    Add(Box<AddArgs>),
    /// List people (newest changes first with --sort updated).
    List(ListArgs),
    /// Show everything stored about one person.
    Show(ShowArgs),
    /// Change names, dates or the summary; clear optional fields.
    Edit(Box<EditArgs>),
    /// Hide a person from lists and search (undo with `restore`); with --purge, erase them for good.
    Rm(RmArgs),
    /// Bring back a person hidden with `rm`.
    Restore(IdArgs),
    /// Add or remove an alias (other names, handles).
    Alias {
        #[command(subcommand)]
        action: AliasAction,
    },
    /// Add or remove a field value (email, phone, city, ...).
    Field {
        #[command(subcommand)]
        action: FieldAction,
    },
    /// Add or remove tags.
    Tag {
        #[command(subcommand)]
        action: TagAction,
    },
    /// Add or remove notes.
    Note {
        #[command(subcommand)]
        action: NoteAction,
    },
    /// Link two people (parent, spouse, colleague, ...) or remove a link.
    Link {
        #[command(subcommand)]
        action: LinkAction,
    },
}

#[derive(Clone, Copy, ValueEnum)]
pub enum SortArg {
    Name,
    Updated,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum StatusArg {
    Active,
    Archived,
}

impl From<StatusArg> for PersonStatus {
    fn from(s: StatusArg) -> Self {
        match s {
            StatusArg::Active => PersonStatus::Active,
            StatusArg::Archived => PersonStatus::Archived,
        }
    }
}

/// Where the facts being added came from. All optional; if any is given, `--source-title` is
/// needed. The same source is cited on everything the command adds or sets.
#[derive(Args, Default)]
pub struct SourceArgs {
    /// Name of the source, e.g. "Marriage record, Dallas County".
    #[arg(long, value_name = "TITLE")]
    source_title: Option<String>,
    #[arg(long, value_name = "KIND", value_parser = PossibleValuesParser::new(SOURCE_KINDS))]
    source_kind: Option<String>,
    /// Where it can be found again (a link or a file name).
    #[arg(long, value_name = "URI")]
    source_uri: Option<String>,
    /// Page, timestamp or section inside the source.
    #[arg(long)]
    locator: Option<String>,
}

impl SourceArgs {
    fn cite(&self) -> Result<Option<CiteInput>> {
        let Some(title) = self.source_title.clone() else {
            if self.source_kind.is_some() || self.source_uri.is_some() || self.locator.is_some() {
                bail!("a source needs a name: add --source-title");
            }
            return Ok(None);
        };
        Ok(Some(CiteInput {
            kind: self
                .source_kind
                .clone()
                .unwrap_or_else(|| "document".into()),
            title,
            uri: self.source_uri.clone(),
            // Sources are recorded, never graded: the stored defaults apply.
            reliability: None,
            credibility: None,
            locator: self.locator.clone(),
        }))
    }
}

#[derive(Args)]
pub struct ListArgs {
    /// Only people with this tag.
    #[arg(long)]
    tag: Option<String>,
    #[arg(long, value_enum, default_value = "name")]
    sort: SortArg,
    /// Only active or only archived people (default: both).
    #[arg(long, value_enum)]
    status: Option<StatusArg>,
    /// List the hidden (removed) people instead.
    #[arg(long)]
    deleted: bool,
    #[arg(long, default_value_t = 50, value_parser = clap::value_parser!(u32).range(1..=i64::from(LIST_MAX_LIMIT)))]
    limit: u32,
}

#[derive(Args)]
pub struct ShowArgs {
    /// The person's UUID, or 8 or more characters from its start or end (the short id `pd search` prints).
    #[arg(value_name = "ID")]
    who: String,
    /// Also show where each fact came from (source and locator).
    #[arg(long)]
    with_sources: bool,
}

#[derive(Args)]
pub struct Common {
    /// Show the plan and stop. Nothing is written. (Still asks for the passphrase.)
    #[arg(long)]
    dry_run: bool,
}

#[derive(Args)]
pub struct RmArgs {
    /// The person's UUID, or 8 or more characters from its start or end.
    #[arg(value_name = "ID")]
    who: String,
    /// Erase the person and everything stored about them for good. You will be asked to type
    /// their name. Backups and exported files are not erased.
    #[arg(long)]
    purge: bool,
    #[command(flatten)]
    common: Common,
}

#[derive(Args)]
pub struct IdArgs {
    /// The person's UUID, or 8 or more characters from its start or end.
    #[arg(value_name = "ID")]
    who: String,
    #[command(flatten)]
    common: Common,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum ClearField {
    Summary,
    GivenName,
    MiddleName,
    FamilyName,
    NameSuffix,
    BirthDate,
    DeathDate,
}

impl From<ClearField> for PersonField {
    fn from(c: ClearField) -> Self {
        match c {
            ClearField::Summary => PersonField::Summary,
            ClearField::GivenName => PersonField::GivenName,
            ClearField::MiddleName => PersonField::MiddleName,
            ClearField::FamilyName => PersonField::FamilyName,
            ClearField::NameSuffix => PersonField::NameSuffix,
            ClearField::BirthDate => PersonField::BirthDate,
            ClearField::DeathDate => PersonField::DeathDate,
        }
    }
}

#[derive(Args)]
pub struct EditArgs {
    /// The person's UUID, or 8 or more characters from its start or end.
    #[arg(value_name = "ID")]
    who: String,
    #[arg(long)]
    display_name: Option<String>,
    #[arg(long)]
    given_name: Option<String>,
    #[arg(long)]
    middle_name: Option<String>,
    #[arg(long)]
    family_name: Option<String>,
    #[arg(long)]
    name_suffix: Option<String>,
    /// YYYY, YYYY-MM or YYYY-MM-DD.
    #[arg(long)]
    birth_date: Option<String>,
    #[arg(long)]
    death_date: Option<String>,
    #[arg(long)]
    summary: Option<String>,
    /// Empty this field (repeat for several). Removes the sources cited for it.
    #[arg(long, value_enum, value_name = "FIELD")]
    clear: Vec<ClearField>,
    /// Archive (set aside; still found by search) or reactivate the person.
    #[arg(long, value_enum)]
    status: Option<StatusArg>,
    /// Change the person in your text editor instead: names, dates, summary, status, tags,
    /// aliases, fields, notes and relationships all in one text file. You see the plan and
    /// confirm before anything is saved. The editor is the VISUAL or EDITOR setting.
    #[arg(
        long,
        conflicts_with_all = [
            "display_name", "given_name", "middle_name", "family_name", "name_suffix",
            "birth_date", "death_date", "summary", "clear", "status",
        ]
    )]
    editor: bool,
    #[command(flatten)]
    source: SourceArgs,
    #[command(flatten)]
    common: Common,
}

#[derive(Subcommand)]
pub enum AliasAction {
    /// Add an alias. Leave the value out and you are asked at the terminal.
    Add(Box<AliasAddArgs>),
    /// Remove an alias (and the sources cited for it).
    Rm(AliasRmArgs),
}

#[derive(Args)]
pub struct AliasAddArgs {
    #[arg(value_name = "ID")]
    who: String,
    value: Option<String>,
    #[arg(long, default_value = "aka", value_parser = PossibleValuesParser::new(ALIAS_KINDS))]
    kind: String,
    /// Where it is used (for handles), e.g. github.
    #[arg(long)]
    platform: Option<String>,
    #[arg(long)]
    valid_from: Option<String>,
    #[arg(long)]
    valid_to: Option<String>,
    #[command(flatten)]
    source: SourceArgs,
    #[command(flatten)]
    common: Common,
}

#[derive(Args)]
pub struct AliasRmArgs {
    #[arg(value_name = "ID")]
    who: String,
    value: Option<String>,
    /// Needed only when the same value is stored under two kinds.
    #[arg(long, value_parser = PossibleValuesParser::new(ALIAS_KINDS))]
    kind: Option<String>,
    #[arg(long)]
    platform: Option<String>,
    #[command(flatten)]
    common: Common,
}

#[derive(Subcommand)]
pub enum FieldAction {
    /// Add a value for a field key (see `pd template new` for the keys). Value is asked for if left out.
    Add(Box<FieldAddArgs>),
    /// Remove one field value (and the sources cited for it).
    Rm(FieldRmArgs),
}

#[derive(Args)]
pub struct FieldAddArgs {
    #[arg(value_name = "ID")]
    who: String,
    /// The field key, e.g. email, phone, city.
    key: String,
    value: Option<String>,
    /// A label for this value, e.g. work.
    #[arg(long)]
    label: Option<String>,
    #[arg(long)]
    valid_from: Option<String>,
    #[arg(long)]
    valid_to: Option<String>,
    #[command(flatten)]
    source: SourceArgs,
    #[command(flatten)]
    common: Common,
}

#[derive(Args)]
pub struct FieldRmArgs {
    #[arg(value_name = "ID")]
    who: String,
    key: String,
    value: Option<String>,
    #[command(flatten)]
    common: Common,
}

#[derive(Subcommand)]
pub enum TagAction {
    Add(TagArgs),
    Rm(TagArgs),
}

#[derive(Args)]
pub struct TagArgs {
    #[arg(value_name = "ID")]
    who: String,
    /// One or more tags.
    #[arg(required = true)]
    tags: Vec<String>,
    #[command(flatten)]
    common: Common,
}

#[derive(Subcommand)]
pub enum NoteAction {
    /// Add a note. Leave --body out and you are asked for one line at the terminal.
    Add(Box<NoteAddArgs>),
    /// Hide a note (use the id `pd person show` prints).
    Rm(NoteRmArgs),
}

#[derive(Args)]
pub struct NoteAddArgs {
    #[arg(value_name = "ID")]
    who: String,
    #[arg(long)]
    title: Option<String>,
    #[arg(long)]
    body: Option<String>,
    #[arg(long)]
    pinned: bool,
    #[command(flatten)]
    source: SourceArgs,
    #[command(flatten)]
    common: Common,
}

#[derive(Args)]
pub struct NoteRmArgs {
    #[arg(value_name = "ID")]
    who: String,
    /// The note's id as `pd person show` prints it (or 8 or more characters from its UUID).
    note: String,
    #[command(flatten)]
    common: Common,
}

#[derive(Subcommand)]
pub enum LinkAction {
    /// Link this person to another (e.g. `--type parent --to <ID>`: this person is the parent).
    Add(Box<LinkAddArgs>),
    /// Remove a link between two people (and the sources cited for it).
    Rm(LinkRmArgs),
}

#[derive(Args)]
pub struct LinkAddArgs {
    #[arg(value_name = "ID")]
    who: String,
    /// Link type: parent, child, spouse, friend, colleague, ...
    #[arg(long = "type", value_name = "TYPE")]
    edge_type: String,
    /// The other person: UUID, or 8 or more characters from its start or end.
    #[arg(long, value_name = "ID")]
    to: String,
    #[arg(long)]
    description: Option<String>,
    #[arg(long)]
    valid_from: Option<String>,
    #[arg(long)]
    valid_to: Option<String>,
    #[command(flatten)]
    source: SourceArgs,
    #[command(flatten)]
    common: Common,
}

#[derive(Args)]
pub struct LinkRmArgs {
    #[arg(value_name = "ID")]
    who: String,
    /// The link type, as seen from this person.
    #[arg(long = "type", value_name = "TYPE")]
    edge_type: String,
    #[arg(long, value_name = "ID")]
    to: String,
    #[command(flatten)]
    common: Common,
}

#[derive(Args)]
pub struct AddArgs {
    /// Display name. Leave out with --interactive to be asked.
    #[arg(value_name = "NAME")]
    name: Option<String>,
    /// Ask for everything step by step at the terminal.
    #[arg(long, short = 'i')]
    interactive: bool,
    #[arg(long)]
    given_name: Option<String>,
    #[arg(long)]
    middle_name: Option<String>,
    #[arg(long)]
    family_name: Option<String>,
    #[arg(long)]
    name_suffix: Option<String>,
    /// YYYY, YYYY-MM or YYYY-MM-DD.
    #[arg(long)]
    birth_date: Option<String>,
    #[arg(long)]
    death_date: Option<String>,
    #[arg(long)]
    summary: Option<String>,
    /// A tag (repeat for several).
    #[arg(long = "tag", value_name = "TAG")]
    tags: Vec<String>,
    /// An alias (repeat for several; kind "aka").
    #[arg(long = "alias", value_name = "VALUE")]
    aliases: Vec<String>,
    /// A field value as key=value, e.g. email=a@b.org (repeat for several).
    #[arg(long = "field", value_name = "KEY=VALUE")]
    fields: Vec<String>,
    /// A note (repeat for several).
    #[arg(long = "note", value_name = "TEXT")]
    notes: Vec<String>,
    #[command(flatten)]
    source: SourceArgs,
    #[command(flatten)]
    common: Common,
}

pub fn run(cli_vault: Option<PathBuf>, json: bool, action: PersonAction) -> Result<()> {
    match action {
        PersonAction::Add(a) => add(cli_vault, json, *a),
        PersonAction::List(a) => list(cli_vault, json, &a),
        PersonAction::Show(a) => show(cli_vault, json, &a),
        PersonAction::Edit(a) if a.editor => edit_in_editor(cli_vault, json, &a),
        PersonAction::Edit(a) => {
            let mut edit = edit_from_args(&a);
            edit.cite = a.source.cite()?;
            if edit.set.is_empty() && edit.clear.is_empty() && edit.status.is_none() {
                bail!(
                    "nothing to change: give at least one field (--display-name, ...), --clear FIELD or --status"
                );
            }
            change(cli_vault, json, &a.who, &a.common, |v, id| {
                v.plan_person_edit(id, &edit)
            })
        }
        PersonAction::Rm(a) if a.purge => {
            let vault = open_for_change(cli_vault)?;
            let id = vault.resolve_person_for_purge(&a.who)?;
            finish(&vault, json, &a.common, vault.plan_person_purge(id))
        }
        PersonAction::Rm(a) => change(cli_vault, json, &a.who, &a.common, |v, id| {
            v.plan_person_delete(id)
        }),
        PersonAction::Restore(a) => {
            let vault = open_for_change(cli_vault)?;
            let id = vault.resolve_deleted_person(&a.who)?;
            finish(&vault, json, &a.common, vault.plan_person_restore(id))
        }
        PersonAction::Alias { action } => match action {
            AliasAction::Add(a) => {
                let value = value_or_ask(a.value, "Alias")?;
                let edit = PersonEdit {
                    add_aliases: vec![NewAlias {
                        kind: a.kind,
                        value,
                        platform: a.platform,
                        valid_from: a.valid_from,
                        valid_to: a.valid_to,
                    }],
                    cite: a.source.cite()?,
                    ..Default::default()
                };
                change(cli_vault, json, &a.who, &a.common, |v, id| {
                    v.plan_person_edit(id, &edit)
                })
            }
            AliasAction::Rm(a) => {
                let value = value_or_ask(a.value, "Alias to remove")?;
                let edit = PersonEdit {
                    remove_aliases: vec![AliasRef {
                        value,
                        kind: a.kind,
                        platform: a.platform,
                    }],
                    ..Default::default()
                };
                change(cli_vault, json, &a.who, &a.common, |v, id| {
                    v.plan_person_edit(id, &edit)
                })
            }
        },
        PersonAction::Field { action } => match action {
            FieldAction::Add(a) => {
                let value = value_or_ask(a.value, "Value")?;
                let edit = PersonEdit {
                    add_fields: vec![NewField {
                        key: a.key,
                        value,
                        label: a.label,
                        valid_from: a.valid_from,
                        valid_to: a.valid_to,
                    }],
                    cite: a.source.cite()?,
                    ..Default::default()
                };
                change(cli_vault, json, &a.who, &a.common, |v, id| {
                    v.plan_person_edit(id, &edit)
                })
            }
            FieldAction::Rm(a) => {
                let value = value_or_ask(a.value, "Value to remove")?;
                let edit = PersonEdit {
                    remove_fields: vec![FieldRef { key: a.key, value }],
                    ..Default::default()
                };
                change(cli_vault, json, &a.who, &a.common, |v, id| {
                    v.plan_person_edit(id, &edit)
                })
            }
        },
        PersonAction::Tag { action } => match action {
            TagAction::Add(a) => {
                let edit = PersonEdit {
                    add_tags: a.tags,
                    ..Default::default()
                };
                change(cli_vault, json, &a.who, &a.common, |v, id| {
                    v.plan_person_edit(id, &edit)
                })
            }
            TagAction::Rm(a) => {
                let edit = PersonEdit {
                    remove_tags: a.tags,
                    ..Default::default()
                };
                change(cli_vault, json, &a.who, &a.common, |v, id| {
                    v.plan_person_edit(id, &edit)
                })
            }
        },
        PersonAction::Note { action } => match action {
            NoteAction::Add(a) => {
                let body = value_or_ask(a.body, "Note")?;
                let edit = PersonEdit {
                    add_notes: vec![NewNote {
                        title: a.title,
                        body,
                        pinned: a.pinned,
                    }],
                    cite: a.source.cite()?,
                    ..Default::default()
                };
                change(cli_vault, json, &a.who, &a.common, |v, id| {
                    v.plan_person_edit(id, &edit)
                })
            }
            NoteAction::Rm(a) => {
                let edit = PersonEdit {
                    remove_notes: vec![a.note],
                    ..Default::default()
                };
                change(cli_vault, json, &a.who, &a.common, |v, id| {
                    v.plan_person_edit(id, &edit)
                })
            }
        },
        PersonAction::Link { action } => match action {
            LinkAction::Add(a) => {
                let cite = a.source.cite()?;
                change(cli_vault, json, &a.who, &a.common, |v, id| {
                    let to = v.resolve_person(&a.to)?;
                    v.plan_person_edit(
                        id,
                        &PersonEdit {
                            add_links: vec![NewLink {
                                edge_type: a.edge_type.clone(),
                                to,
                                description: a.description.clone(),
                                valid_from: a.valid_from.clone(),
                                valid_to: a.valid_to.clone(),
                            }],
                            cite,
                            ..Default::default()
                        },
                    )
                })
            }
            LinkAction::Rm(a) => change(cli_vault, json, &a.who, &a.common, |v, id| {
                let other = v.resolve_person(&a.to)?;
                v.plan_person_edit(
                    id,
                    &PersonEdit {
                        remove_links: vec![LinkRef {
                            edge_type: a.edge_type.clone(),
                            other,
                        }],
                        ..Default::default()
                    },
                )
            }),
        },
    }
}

// ------------------------------------------------------------------------------------ adding

/// Build the new person from flags (and, with `--interactive`, from answers typed at the
/// terminal), then hand the plan to the confirm step. All checking happens in the core.
fn add(cli_vault: Option<PathBuf>, json: bool, a: AddArgs) -> Result<()> {
    let mut edit = PersonEdit {
        cite: a.source.cite()?,
        add_tags: a.tags.clone(),
        ..Default::default()
    };
    for (field, value) in [
        (PersonField::DisplayName, &a.name),
        (PersonField::GivenName, &a.given_name),
        (PersonField::MiddleName, &a.middle_name),
        (PersonField::FamilyName, &a.family_name),
        (PersonField::NameSuffix, &a.name_suffix),
        (PersonField::BirthDate, &a.birth_date),
        (PersonField::DeathDate, &a.death_date),
        (PersonField::Summary, &a.summary),
    ] {
        if let Some(v) = value {
            edit.set.push((field, v.clone()));
        }
    }
    for v in &a.aliases {
        edit.add_aliases.push(NewAlias {
            kind: "aka".into(),
            value: v.clone(),
            platform: None,
            valid_from: None,
            valid_to: None,
        });
    }
    for f in &a.fields {
        let Some((key, value)) = f.split_once('=') else {
            bail!("--field needs key=value (for example email=a@b.org)");
        };
        edit.add_fields.push(NewField {
            key: key.trim().to_string(),
            value: value.to_string(),
            label: None,
            valid_from: None,
            valid_to: None,
        });
    }
    for n in &a.notes {
        edit.add_notes.push(NewNote {
            title: None,
            body: n.clone(),
            pinned: false,
        });
    }
    if a.interactive {
        prompt::require_tty()?;
        ask_everything(&mut edit)?;
    } else if a.name.is_none() {
        bail!("give a name (pd person add \"Jane Q. Example\") or use --interactive");
    }
    let vault = open_for_change(cli_vault)?;
    let built = vault.plan_person_add(&edit);
    let plan = confirm::plan_or_report(json, built, "This person")?;
    confirm::review(
        &vault,
        plan,
        a.common.dry_run,
        json,
        Some("Find them with `pd person list --sort updated`."),
    )
}

/// Fill in what is still missing by asking, one question at a time. A blank answer skips.
fn ask_everything(edit: &mut PersonEdit) -> Result<()> {
    let has = |e: &PersonEdit, f: PersonField| e.set.iter().any(|(k, _)| *k == f);
    if !has(edit, PersonField::DisplayName) {
        let name = prompt::line("Display name (required)", None)?;
        edit.set.push((PersonField::DisplayName, name));
    }
    for (field, label) in [
        (PersonField::GivenName, "Given name (blank to skip)"),
        (PersonField::MiddleName, "Middle name"),
        (PersonField::FamilyName, "Family name"),
        (PersonField::NameSuffix, "Name suffix (Jr., III, ...)"),
        (PersonField::BirthDate, "Born (YYYY, YYYY-MM or YYYY-MM-DD)"),
        (PersonField::DeathDate, "Died"),
        (PersonField::Summary, "One-line summary"),
    ] {
        if !has(edit, field) {
            let v = prompt::line(label, None)?;
            if !v.trim().is_empty() {
                edit.set.push((field, v));
            }
        }
    }
    let tags = prompt::line("Tags (comma-separated, blank to skip)", None)?;
    edit.add_tags.extend(
        tags.split(',')
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty()),
    );
    loop {
        let value = prompt::line("Alias (other name or handle; blank to finish)", None)?;
        if value.trim().is_empty() {
            break;
        }
        let kind = pick("  kind", &ALIAS_KINDS)?;
        let platform = if kind == "handle" {
            let p = prompt::line("  platform (e.g. github; blank for none)", None)?;
            (!p.trim().is_empty()).then_some(p)
        } else {
            None
        };
        edit.add_aliases.push(NewAlias {
            kind,
            value,
            platform,
            valid_from: None,
            valid_to: None,
        });
    }
    loop {
        let key = prompt::line("Field key (email, phone, city, ...; blank to finish)", None)?;
        if key.trim().is_empty() {
            break;
        }
        let value = prompt::line("  value", None)?;
        edit.add_fields.push(NewField {
            key: key.trim().to_string(),
            value,
            label: None,
            valid_from: None,
            valid_to: None,
        });
    }
    loop {
        let body = prompt::line("Note (one line; blank to finish)", None)?;
        if body.trim().is_empty() {
            break;
        }
        edit.add_notes.push(NewNote {
            title: None,
            body,
            pinned: false,
        });
    }
    if edit.cite.is_none() {
        let title = prompt::line("Source for these facts (name; blank for none)", None)?;
        if !title.trim().is_empty() {
            let kind = pick("  kind", &SOURCE_KINDS)?;
            let uri = prompt::line("  link or file name (blank for none)", None)?;
            let locator = prompt::line("  page or section (blank for none)", None)?;
            // Sources are recorded, never graded.
            edit.cite = Some(CiteInput {
                kind,
                title,
                uri: (!uri.trim().is_empty()).then_some(uri),
                reliability: None,
                credibility: None,
                locator: (!locator.trim().is_empty()).then_some(locator),
            });
        }
    }
    Ok(())
}

/// Pick one of a short list with the arrow keys.
fn pick(label: &str, items: &[&str]) -> Result<String> {
    let i = dialoguer::Select::new()
        .with_prompt(label)
        .items(items)
        .default(0)
        .interact()?;
    Ok(items.get(i).copied().unwrap_or_default().to_string())
}

fn edit_from_args(a: &EditArgs) -> PersonEdit {
    let mut set = Vec::new();
    for (field, value) in [
        (PersonField::DisplayName, &a.display_name),
        (PersonField::GivenName, &a.given_name),
        (PersonField::MiddleName, &a.middle_name),
        (PersonField::FamilyName, &a.family_name),
        (PersonField::NameSuffix, &a.name_suffix),
        (PersonField::BirthDate, &a.birth_date),
        (PersonField::DeathDate, &a.death_date),
        (PersonField::Summary, &a.summary),
    ] {
        if let Some(v) = value {
            set.push((field, v.clone()));
        }
    }
    PersonEdit {
        set,
        clear: a.clear.iter().map(|c| PersonField::from(*c)).collect(),
        status: a.status.map(PersonStatus::from),
        ..Default::default()
    }
}

/// A value given on the command line, or asked for at the terminal (so it can stay out of the
/// shell history).
fn value_or_ask(given: Option<String>, label: &str) -> Result<String> {
    match given {
        Some(v) => Ok(v),
        None => {
            prompt::require_tty()?;
            prompt::line(label, None)
        }
    }
}

/// Writing commands need a person at a console for the passphrase and the confirmation.
fn open_for_change(cli_vault: Option<PathBuf>) -> Result<Vault> {
    session::open_vault_via_console(cli_vault)
}

fn change(
    cli_vault: Option<PathBuf>,
    json: bool,
    who: &str,
    common: &Common,
    build: impl FnOnce(&Vault, Uuid) -> Result<Plan, CoreError>,
) -> Result<()> {
    let vault = open_for_change(cli_vault)?;
    let id = vault.resolve_person(who)?;
    finish(&vault, json, common, build(&vault, id))
}

/// `pd person edit ID --editor`: the whole person as a text sheet in the person's own editor.
/// The terminal check comes first, so nothing is unlocked or written on a pipe.
fn edit_in_editor(cli_vault: Option<PathBuf>, json: bool, a: &EditArgs) -> Result<()> {
    if json {
        bail!("--editor needs a terminal and cannot be combined with --json");
    }
    prompt::require_console()?;
    let cite = a.source.cite()?;
    let vault = open_for_change(cli_vault)?;
    let id = vault.resolve_person(&a.who)?;
    let mut editing = sheet_edit::EditorSession::begin(&vault, id, cite)?;
    let first = editing.next_plan(&vault)?;
    let mut reopen = || editing.next_plan(&vault);
    confirm::review_editable(&vault, first, a.common.dry_run, false, None, &mut reopen)
}

fn finish(
    vault: &Vault,
    json: bool,
    common: &Common,
    built: Result<Plan, CoreError>,
) -> Result<()> {
    let plan = confirm::plan_or_report(json, built, "This change")?;
    confirm::review(vault, plan, common.dry_run, json, None)?;
    Ok(())
}

// ------------------------------------------------------------------------------------ reading

fn list(cli_vault: Option<PathBuf>, json: bool, a: &ListArgs) -> Result<()> {
    prompt::require_tty()?;
    let vault = session::open_vault(cli_vault, false)?;
    let people = vault.list_people(&ListOptions {
        tag: a.tag.clone(),
        sort: match a.sort {
            SortArg::Name => ListSort::Name,
            SortArg::Updated => ListSort::Updated,
        },
        deleted: a.deleted,
        status: a.status.map(PersonStatus::from),
        updated_since: None,
        limit: a.limit,
    })?;
    if json {
        println!("{}", serde_json::to_string(&people)?);
        return Ok(());
    }
    if people.is_empty() {
        println!("No people.");
        return Ok(());
    }
    for p in &people {
        let mut line = format!(
            "{}  {}",
            short_id(&p.uuid),
            clean_for_terminal(&p.display_name)
        );
        if let Some(b) = &p.birth_date {
            line.push_str(&format!("  b. {}", clean_for_terminal(b)));
        }
        if p.status == "archived" {
            line.push_str("  (archived)");
        }
        if !p.tags.is_empty() {
            let tags: Vec<String> = p.tags.iter().map(|t| clean_for_terminal(t)).collect();
            line.push_str(&format!("  [{}]", tags.join(", ")));
        }
        println!("{line}");
    }
    println!("{} person(s).", people.len());
    Ok(())
}

fn show(cli_vault: Option<PathBuf>, json: bool, a: &ShowArgs) -> Result<()> {
    prompt::require_tty()?;
    let vault = session::open_vault(cli_vault, false)?;
    let id = match vault.resolve_person(&a.who) {
        Ok(id) => id,
        Err(first) => vault.resolve_deleted_person(&a.who).map_err(|_| first)?,
    };
    let d = vault.person_detail(id, true)?;
    if json {
        println!("{}", serde_json::to_string(&d)?);
    } else {
        print!("{}", render_detail(&d, a.with_sources));
    }
    Ok(())
}

fn cite_text(c: &CiteView) -> String {
    let t = clean_for_terminal;
    let mut s = format!("{} ({})", t(&c.source_title), t(&c.source_kind));
    if let Some(l) = &c.locator {
        s.push_str(&format!(", {}", t(l)));
    }
    s
}

fn codes(cites: &[CiteView]) -> String {
    if cites.is_empty() {
        String::new()
    } else {
        // How many sources back the fact; sources are never graded.
        match cites.len() {
            1 => "  [1 source]".to_string(),
            n => format!("  [{n} sources]"),
        }
    }
}

fn sources(out: &mut String, cites: &[CiteView], with: bool) {
    if with {
        for c in cites {
            out.push_str(&format!("      from: {}\n", cite_text(c)));
        }
    }
}

/// Human view of a person. Everything printed is cleaned of terminal control and bidi characters.
fn render_detail(d: &PersonDetail, with_sources: bool) -> String {
    let c = clean_for_terminal;
    let mut o = String::new();
    o.push_str(&format!(
        "\n{}{}\n  id {}   rev {}\n",
        c(&d.display_name),
        if d.deleted {
            "   (removed; `pd person restore` brings back)"
        } else if d.status == "archived" {
            "   (archived)"
        } else {
            ""
        },
        d.uuid.hyphenated(),
        d.rev
    ));
    let names = [
        ("given", &d.given_name),
        ("middle", &d.middle_name),
        ("family", &d.family_name),
        ("suffix", &d.name_suffix),
        ("born", &d.birth_date),
        ("died", &d.death_date),
    ];
    for (label, v) in names {
        if let Some(v) = v {
            let cites: Vec<CiteView> = d
                .person_cites
                .iter()
                .filter(|p| {
                    p.field
                        == match label {
                            "given" => "given_name",
                            "middle" => "middle_name",
                            "family" => "family_name",
                            "suffix" => "name_suffix",
                            "born" => "birth_date",
                            _ => "death_date",
                        }
                })
                .map(|p| p.cite.clone())
                .collect();
            o.push_str(&format!("  {label:<7}{}{}\n", c(v), codes(&cites)));
            sources(&mut o, &cites, with_sources);
        }
    }
    if let Some(s) = &d.summary {
        let cites: Vec<CiteView> = d
            .person_cites
            .iter()
            .filter(|p| p.field == "summary")
            .map(|p| p.cite.clone())
            .collect();
        o.push_str(&format!("  summary {}{}\n", c(s), codes(&cites)));
        sources(&mut o, &cites, with_sources);
    }
    if !d.tags.is_empty() {
        let tags: Vec<String> = d.tags.iter().map(|t| c(t)).collect();
        o.push_str(&format!("  tags    {}\n", tags.join(", ")));
    }
    if !d.aliases.is_empty() {
        o.push_str("\nAliases\n");
        for a in &d.aliases {
            let mut line = format!("  {:<16}{}", c(&a.kind), c(&a.value));
            if let Some(p) = &a.platform {
                line.push_str(&format!("  @{}", c(p)));
            }
            line.push_str(&dates(&a.valid_from, &a.valid_to));
            line.push_str(&codes(&a.cites));
            o.push_str(&line);
            o.push('\n');
            sources(&mut o, &a.cites, with_sources);
        }
    }
    if !d.fields.is_empty() {
        o.push_str("\nFields\n");
        for f in &d.fields {
            let mut line = format!("  {:<16}{}", c(&f.field_label), c(&f.value));
            if let Some(l) = &f.label {
                line.push_str(&format!("  ({})", c(l)));
            }
            line.push_str(&dates(&f.valid_from, &f.valid_to));
            line.push_str(&codes(&f.cites));
            o.push_str(&line);
            o.push('\n');
            sources(&mut o, &f.cites, with_sources);
        }
    }
    if !d.notes.is_empty() {
        o.push_str("\nNotes\n");
        for n in &d.notes {
            o.push_str(&format!(
                "  {}  {}{}{}\n",
                short_id(&n.uuid),
                n.title.as_deref().map(c).unwrap_or_default(),
                if n.pinned { "  (pinned)" } else { "" },
                codes(&n.cites)
            ));
            for l in n.body.lines() {
                o.push_str(&format!("      {}\n", c(l)));
            }
            sources(&mut o, &n.cites, with_sources);
        }
    }
    if !d.relationships.is_empty() {
        o.push_str("\nRelationships\n");
        for r in &d.relationships {
            o.push_str(&format!(
                "  {:<16}{}  ({}){}",
                c(&r.label),
                c(&r.other_name),
                short_id(&r.other_uuid),
                codes(&r.cites)
            ));
            o.push('\n');
            if let Some(desc) = &r.description {
                o.push_str(&format!("      {}\n", c(desc)));
            }
            sources(&mut o, &r.cites, with_sources);
        }
    }
    if !with_sources && has_cites(d) {
        o.push_str("\n[ ] shows how many sources back a fact. Add --with-sources to see them.\n");
    }
    o
}

fn dates(from: &Option<String>, to: &Option<String>) -> String {
    let c = clean_for_terminal;
    match (from, to) {
        (None, None) => String::new(),
        (f, t) => format!(
            "  {}..{}",
            f.as_deref().map(c).unwrap_or_default(),
            t.as_deref().map(c).unwrap_or_default()
        ),
    }
}

fn has_cites(d: &PersonDetail) -> bool {
    !d.person_cites.is_empty()
        || d.aliases.iter().any(|a| !a.cites.is_empty())
        || d.fields.iter().any(|a| !a.cites.is_empty())
        || d.notes.iter().any(|a| !a.cites.is_empty())
        || d.relationships.iter().any(|a| !a.cites.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proxydossier_core::vault::people::{AliasView, PersonCiteView};

    fn detail() -> PersonDetail {
        PersonDetail {
            uuid: Uuid::nil(),
            display_name: "A\u{202E}B\u{1b}[31m".into(),
            given_name: None,
            middle_name: None,
            family_name: None,
            name_suffix: None,
            birth_date: Some("1984".into()),
            death_date: None,
            summary: None,
            deleted: false,
            status: "active".into(),
            rev: 1,
            created_at_ms: 0,
            updated_at_ms: 0,
            tags: vec!["t\u{1b}".into()],
            aliases: vec![AliasView {
                kind: "aka".into(),
                value: "x\u{1b}[2Jy".into(),
                platform: None,
                valid_from: None,
                valid_to: None,
                cites: vec![],
            }],
            fields: vec![],
            notes: vec![],
            relationships: vec![],
            person_cites: vec![PersonCiteView {
                field: "birth_date".into(),
                cite: CiteView {
                    source_uuid: Uuid::nil(),
                    source_title: "S\u{1b}".into(),
                    source_kind: "document".into(),
                    reliability: "B".into(),
                    credibility: "probable".into(),
                    locator: Some("p.2".into()),
                    source_notes: None,
                    source_added_ms: 0,
                },
            }],
        }
    }

    #[test]
    fn show_output_is_cleaned_and_shows_codes() {
        let out = render_detail(&detail(), true);
        assert!(
            !out.contains('\u{1b}') && !out.contains('\u{202E}'),
            "{out:?}"
        );
        // Sources are never graded: a count, and the source's name with --with-sources.
        assert!(out.contains("[1 source]"));
        assert!(out.contains("from: S"));
        assert!(!out.contains("B2"));
        let short = render_detail(&detail(), false);
        assert!(!short.contains("from:"));
        assert!(short.contains("--with-sources"));
    }
}

//! The Diff/Merge window: open a received `.pdvault` copy, show what it would add and where
//! it conflicts, collect the person's picks, and build a plan. Nothing here writes to the vault:
//! applying a plan happens only in `confirm.rs`, after the person confirms that exact plan.
//!
//! Everything read from the received file is untrusted text. It is passed to the page as data and
//! the page only ever sets it as text (never as markup).

use std::collections::BTreeSet;

use proxydossier_core::{
    AdditionKind, ConflictKind, MergePlan, MergeProposal, MergeSelection, PersonOutcome, Pick,
    open_handoff,
};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, State, WebviewWindow};
use tauri_plugin_dialog::DialogExt;
use uuid::Uuid;

use crate::error::{UiError, UiResult};
use crate::state::{AppState, MergeSession};

// ---------------------------------------------------------------------------------- views

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct CountsView {
    pub new: u32,
    pub changed: u32,
    pub same: u32,
    pub purged_here: u32,
    pub hidden_here: u32,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct SkippedView {
    pub other_records: u32,
    pub invalid: u32,
    pub relationships: u32,
    pub notes: u32,
    pub attachments: u32,
}

#[derive(Debug, Serialize)]
pub struct LookalikeView {
    pub name: String,
    pub reasons: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct AdditionItem {
    pub kind: &'static str,
    pub label: String,
    pub value: String,
}

#[derive(Debug, Serialize)]
pub struct ConflictItem {
    pub id: usize,
    pub kind: &'static str,
    pub label: String,
    pub mine: String,
    pub theirs: String,
    pub allows_both: bool,
}

#[derive(Debug, Serialize)]
pub struct PersonView {
    pub uuid: String,
    pub name: String,
    /// `new`, `changed`, `same`, `purged_here` or `hidden_here`.
    pub outcome: &'static str,
    pub can_merge: bool,
    pub lookalikes: Vec<LookalikeView>,
    pub additions: Vec<AdditionItem>,
    pub conflicts: Vec<ConflictItem>,
}

#[derive(Debug, Serialize)]
pub struct ProposalView {
    pub file_name: String,
    /// The vault name stored in the received copy: the sender's choice, untrusted text.
    pub source_vault: String,
    pub file_hash_short: String,
    pub counts: CountsView,
    pub skipped: SkippedView,
    pub people: Vec<PersonView>,
}

pub fn outcome_word(o: PersonOutcome) -> &'static str {
    match o {
        PersonOutcome::New => "new",
        PersonOutcome::Changed => "changed",
        PersonOutcome::Same => "same",
        PersonOutcome::PurgedHere => "purged_here",
        PersonOutcome::HiddenHere => "hidden_here",
    }
}

fn addition_word(k: AdditionKind) -> &'static str {
    match k {
        AdditionKind::PersonField => "person_field",
        AdditionKind::Alias => "alias",
        AdditionKind::Field => "field",
        AdditionKind::Tag => "tag",
        AdditionKind::Note => "note",
        AdditionKind::Relationship => "relationship",
        AdditionKind::Attachment => "attachment",
    }
}

fn conflict_word(k: ConflictKind) -> &'static str {
    match k {
        ConflictKind::PersonField => "person_field",
        ConflictKind::Field => "field",
        ConflictKind::Note => "note",
    }
}

pub fn proposal_view(file_name: &str, p: &MergeProposal) -> ProposalView {
    let c = p.counts();
    let s = p.skipped();
    let hash = p.file_hash_hex();
    ProposalView {
        file_name: file_name.to_string(),
        source_vault: p.source_vault_name().to_string(),
        file_hash_short: hash.chars().take(12).collect(),
        counts: CountsView {
            new: c.new,
            changed: c.changed,
            same: c.same,
            purged_here: c.purged_here,
            hidden_here: c.hidden_here,
        },
        skipped: SkippedView {
            other_records: s.other_records,
            invalid: s.invalid,
            relationships: s.relationships,
            notes: s.notes,
            attachments: s.attachments,
        },
        people: p
            .people()
            .iter()
            .map(|person| PersonView {
                uuid: person.uuid.hyphenated().to_string(),
                name: person.display_name.clone(),
                outcome: outcome_word(person.outcome),
                can_merge: person.outcome.can_merge(),
                lookalikes: person
                    .lookalikes
                    .iter()
                    .map(|l| LookalikeView {
                        name: l.display_name.clone(),
                        reasons: l.reasons.clone(),
                    })
                    .collect(),
                additions: person
                    .additions
                    .iter()
                    .map(|a| AdditionItem {
                        kind: addition_word(a.kind),
                        label: a.label.clone(),
                        value: a.value.clone(),
                    })
                    .collect(),
                conflicts: person
                    .conflicts
                    .iter()
                    .map(|c| ConflictItem {
                        id: c.id,
                        kind: conflict_word(c.kind),
                        label: c.label.clone(),
                        mine: c.mine.clone(),
                        theirs: c.theirs.clone(),
                        allows_both: c.allows_both,
                    })
                    .collect(),
            })
            .collect(),
    }
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct TotalsView {
    pub people_new: u32,
    pub people_changed: u32,
    pub person_fields: u32,
    pub aliases: u32,
    pub fields: u32,
    pub tags: u32,
    pub notes: u32,
    pub relationships: u32,
    pub attachments: u32,
    pub replaced: u32,
}

#[derive(Debug, Serialize)]
pub struct PlannedPersonView {
    pub uuid: String,
    pub name: String,
    pub created: bool,
    pub lines: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct PlanLookalikeView {
    pub person: String,
    pub looks_like: String,
    pub reasons: Vec<String>,
}

/// The plan exactly as it will be written. The page shows it and, on "Merge", sends `sha256`
/// back; `confirm.rs` applies the plan only if that hash still matches.
#[derive(Debug, Serialize)]
pub struct PlanView {
    pub sha256: String,
    pub totals: TotalsView,
    pub people: Vec<PlannedPersonView>,
    pub lookalikes: Vec<PlanLookalikeView>,
}

pub fn plan_view(plan: &MergePlan) -> PlanView {
    let t = plan.totals();
    let name_of = |u: &Uuid| {
        plan.people()
            .iter()
            .find(|p| p.uuid == *u)
            .map(|p| p.display_name.clone())
            .unwrap_or_default()
    };
    PlanView {
        sha256: plan.sha256().to_string(),
        totals: TotalsView {
            people_new: t.people_new,
            people_changed: t.people_changed,
            person_fields: t.person_fields,
            aliases: t.aliases,
            fields: t.fields,
            tags: t.tags,
            notes: t.notes,
            relationships: t.relationships,
            attachments: t.attachments,
            replaced: t.replaced,
        },
        people: plan
            .people()
            .iter()
            .map(|p| PlannedPersonView {
                uuid: p.uuid.hyphenated().to_string(),
                name: p.display_name.clone(),
                created: p.created,
                lines: p.lines.clone(),
            })
            .collect(),
        lookalikes: plan
            .lookalikes()
            .iter()
            .flat_map(|(u, found)| {
                let person = name_of(u);
                found.iter().map(move |l| PlanLookalikeView {
                    person: person.clone(),
                    looks_like: l.display_name.clone(),
                    reasons: l.reasons.clone(),
                })
            })
            .collect(),
    }
}

// ---------------------------------------------------------------------------------- selection

#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PickIn {
    Mine,
    Theirs,
    Both,
}

#[derive(Debug, Deserialize)]
pub struct PickItem {
    pub person: String,
    pub conflict: usize,
    pub pick: PickIn,
}

/// The person's choices, as the page sends them. Every value is checked when the plan is built.
#[derive(Debug, Deserialize)]
pub struct SelectionIn {
    pub accepted: Vec<String>,
    pub picks: Vec<PickItem>,
}

fn parse_uuid(s: &str) -> UiResult<Uuid> {
    Uuid::parse_str(s).map_err(|_| UiError::new("refused", "a selected person is not in the file"))
}

/// Turn the page's choices into a core selection. Picks for people who were not accepted are
/// ignored; core refuses a plan with an unanswered conflict or a "both" where it is not allowed.
pub fn to_selection(sel: &SelectionIn) -> UiResult<MergeSelection> {
    let accepted: BTreeSet<Uuid> = sel
        .accepted
        .iter()
        .map(|s| parse_uuid(s))
        .collect::<UiResult<_>>()?;
    let mut out = MergeSelection::new();
    for u in &accepted {
        out.accept(*u);
    }
    for p in &sel.picks {
        let person = parse_uuid(&p.person)?;
        if !accepted.contains(&person) {
            continue;
        }
        let pick = match p.pick {
            PickIn::Mine => Pick::Mine,
            PickIn::Theirs => Pick::Theirs,
            PickIn::Both => Pick::Both,
        };
        out.pick(person, p.conflict, pick);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------- commands

/// Ask for the received `.pdvault` file. Returns its file name; the path stays here.
#[tauri::command]
pub async fn merge_choose_file(
    app: AppHandle,
    window: WebviewWindow,
    state: State<'_, AppState>,
) -> UiResult<Option<String>> {
    state.lock()?.vault()?;
    let picked = app
        .dialog()
        .file()
        .set_parent(&window)
        .set_title("Choose the vault copy you were sent (.pdvault)")
        .add_filter("ProxyDossier vault copy", &["pdvault"])
        .blocking_pick_file();
    let Some(picked) = picked else {
        return Ok(None);
    };
    let file = picked
        .into_path()
        .map_err(|_| UiError::new("refused", "that location cannot be used"))?;
    let file_name = file
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    state.lock()?.merge = Some(MergeSession {
        file,
        file_name: file_name.clone(),
        proposal: None,
        plan: None,
    });
    Ok(Some(file_name))
}

#[tauri::command]
pub async fn merge_choose_bundle(
    app: AppHandle,
    window: WebviewWindow,
    state: State<'_, AppState>,
) -> UiResult<Option<ProposalView>> {
    let vault_id = state.lock()?.vault()?.vault.uuid();
    let Some(picked) = app
        .dialog()
        .file()
        .set_parent(&window)
        .set_title("Choose a structured export")
        .add_filter("ProxyDossier plaintext exports", &["toml", "json"])
        .blocking_pick_file()
    else {
        return Ok(None);
    };
    let file = picked
        .into_path()
        .map_err(|_| UiError::new("refused", "that location cannot be used"))?;
    let file_name = file
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut s = state.lock()?;
    let v = &s.vault()?.vault;
    if v.uuid() != vault_id {
        return Err(UiError::state("the open vault changed"));
    }
    let proposal = v.prepare_bundle_import(&file)?;
    let view = proposal_view(&file_name, &proposal);
    s.merge = Some(MergeSession {
        file,
        file_name,
        proposal: Some(proposal),
        plan: None,
    });
    Ok(Some(view))
}

/// Open the chosen file with its transfer passphrase and compare it with the open vault.
#[tauri::command]
pub async fn merge_open(state: State<'_, AppState>, transfer: String) -> UiResult<ProposalView> {
    let transfer = SecretString::from(transfer);
    let file = {
        let s = state.lock()?;
        s.vault()?;
        s.merge
            .as_ref()
            .map(|m| m.file.clone())
            .ok_or_else(|| UiError::state("choose a vault copy first"))?
    };
    // Key derivation and the streamed copy take a few seconds; the app state is not held.
    let handoff = open_handoff(&file, &transfer)?;
    drop(transfer);
    let mut s = state.lock()?;
    let proposal = s.vault()?.vault.prepare_merge(&handoff)?;
    drop(handoff);
    let m = s
        .merge
        .as_mut()
        .ok_or_else(|| UiError::state("choose a vault copy first"))?;
    let view = proposal_view(&m.file_name, &proposal);
    m.proposal = Some(proposal);
    m.plan = None;
    Ok(view)
}

/// Build the plan for the person's choices. Nothing is written.
#[tauri::command]
pub async fn merge_review(
    state: State<'_, AppState>,
    selection: SelectionIn,
) -> UiResult<PlanView> {
    let sel = to_selection(&selection)?;
    if sel.is_empty() {
        return Err(UiError::new("refused", "no person was selected"));
    }
    let mut s = state.lock()?;
    let m = s
        .merge
        .as_mut()
        .ok_or_else(|| UiError::state("open a vault copy first"))?;
    let proposal = m
        .proposal
        .as_ref()
        .ok_or_else(|| UiError::state("open a vault copy first"))?;
    let plan = proposal.plan(&sel)?;
    let view = plan_view(&plan);
    m.plan = Some(plan);
    Ok(view)
}

/// Close the merge without writing anything.
#[tauri::command]
pub async fn merge_cancel(state: State<'_, AppState>) -> UiResult<()> {
    state.lock()?.merge = None;
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    #[test]
    fn picks_for_people_not_accepted_are_ignored() {
        let a = Uuid::now_v7();
        let b = Uuid::now_v7();
        let sel = SelectionIn {
            accepted: vec![a.to_string()],
            picks: vec![
                PickItem {
                    person: a.to_string(),
                    conflict: 0,
                    pick: PickIn::Theirs,
                },
                PickItem {
                    person: b.to_string(),
                    conflict: 0,
                    pick: PickIn::Mine,
                },
            ],
        };
        let out = to_selection(&sel).unwrap();
        assert!(!out.is_empty());
    }

    #[test]
    fn a_bad_person_id_is_refused() {
        let sel = SelectionIn {
            accepted: vec!["not-a-uuid".into()],
            picks: vec![],
        };
        assert_eq!(to_selection(&sel).unwrap_err().kind, "refused");
    }

    #[test]
    fn pick_names_are_the_three_choices_only() {
        assert_eq!(
            serde_json::from_str::<PickIn>("\"theirs\"").unwrap(),
            PickIn::Theirs
        );
        assert!(serde_json::from_str::<PickIn>("\"default\"").is_err());
    }

    /// Guard: this file only builds selections and plans. It never confirms or applies one.
    #[test]
    fn this_file_never_confirms_or_applies() {
        let body = include_str!("merge.rs")
            .split("#[cfg(test)]")
            .next()
            .unwrap();
        for bad in [
            concat!("from_human_", "confirmation"),
            concat!("Confirm", "Token"),
            ".confirm(",
            concat!("apply_", "merge"),
        ] {
            assert!(!body.contains(bad), "merge.rs must not use {bad}");
        }
    }
}

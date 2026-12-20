//! `pd vault merge FILE`: bring people from a received `.pdvault` copy into this vault.
//!
//! No business logic here. Matching, comparing, validating and writing are `proxydossier-core`.
//! This layer shows the differences, asks which people to merge and how to settle each conflict,
//! then hands the finished plan to `confirm.rs`, the only place a confirmation is made. Nothing
//! typed here writes anything: answering these questions only builds a plan.

use std::path::PathBuf;

use anyhow::Result;
use clap::Args;
use proxydossier_core::{
    AdditionView, ConflictView, MergeProposal, MergeSelection, PersonOutcome, PersonProposal, Pick,
    open_handoff,
};

use crate::exit::Declined;
use crate::search_cmd::clean_for_terminal;
use crate::session::open_vault;
use crate::{confirm, prompt};

#[derive(Args)]
pub struct MergeArgs {
    /// The `.pdvault` file you were sent.
    #[arg(value_name = "FILE")]
    file: PathBuf,

    /// Show what the file would add and where it conflicts, then stop. Nothing is written.
    #[arg(long)]
    dry_run: bool,
}

#[derive(Args)]
pub struct BundleArgs {
    /// A ProxyDossier structured export (.pdx.toml or .pdx.json).
    #[arg(value_name = "FILE")]
    file: PathBuf,
    /// Read and show the proposal without writing anything.
    #[arg(long)]
    dry_run: bool,
}

/// The most addition lines shown for one person before "and N more".
const SHOWN_ADDITIONS: usize = 12;

fn outcome_word(o: PersonOutcome) -> &'static str {
    match o {
        PersonOutcome::New => "new",
        PersonOutcome::Changed => "changed",
        PersonOutcome::Same => "same",
        PersonOutcome::PurgedHere => "purged here",
        PersonOutcome::HiddenHere => "hidden here",
    }
}

fn outcome_note(o: PersonOutcome) -> &'static str {
    match o {
        PersonOutcome::New => "",
        PersonOutcome::Changed => "",
        PersonOutcome::Same => "nothing to add",
        PersonOutcome::PurgedHere => "erased from this vault earlier; never brought back",
        PersonOutcome::HiddenHere => "hidden in this vault; left alone",
    }
}

fn shown(s: &str) -> String {
    let c = clean_for_terminal(s);
    if c.chars().count() > 100 {
        let cut: String = c.chars().take(99).collect();
        format!("{cut}…")
    } else {
        c
    }
}

fn addition_line(a: &AdditionView) -> String {
    format!("    + {:<14} {}", shown(&a.label), shown(&a.value))
}

fn print_person(index: usize, p: &PersonProposal) {
    eprintln!();
    eprintln!(
        "[{index}] {}  ({})",
        shown(&p.display_name),
        outcome_word(p.outcome)
    );
    let note = outcome_note(p.outcome);
    if !note.is_empty() {
        eprintln!("    {note}");
    }
    for l in &p.lookalikes {
        eprintln!(
            "    ! looks like {} already in this vault ({}); merging adds a second person",
            shown(&l.display_name),
            l.reasons
                .iter()
                .map(|r| shown(r))
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    for a in p.additions.iter().take(SHOWN_ADDITIONS) {
        eprintln!("{}", addition_line(a));
    }
    if p.additions.len() > SHOWN_ADDITIONS {
        eprintln!(
            "    ... and {} more additions",
            p.additions.len() - SHOWN_ADDITIONS
        );
    }
    for c in &p.conflicts {
        eprintln!(
            "    ? {} differs: yours {} | theirs {}",
            shown(&c.label),
            shown(&c.mine),
            shown(&c.theirs)
        );
    }
}

fn print_overview(proposal: &MergeProposal) {
    let c = proposal.counts();
    let s = proposal.skipped();
    eprintln!();
    eprintln!(
        "This file holds the vault \"{}\" (database hash {}).",
        shown(proposal.source_vault_name()),
        &proposal.file_hash_hex()[..12.min(proposal.file_hash_hex().len())]
    );
    eprintln!(
        "  {} new, {} changed, {} same, {} purged here, {} hidden here.",
        c.new, c.changed, c.same, c.purged_here, c.hidden_here
    );
    if s.other_records + s.invalid + s.relationships + s.notes + s.attachments > 0 {
        eprintln!(
            "  Left out: {} other records, {} relationships, {} notes, {} attachments, {} items that failed the checks.",
            s.other_records, s.relationships, s.notes, s.attachments, s.invalid
        );
    }
    eprintln!(
        "  People are matched by their ID, never by name. Nothing is written until you confirm."
    );
}

fn json_person(p: &PersonProposal) -> serde_json::Value {
    serde_json::json!({
        "uuid": p.uuid.hyphenated().to_string(),
        "name": p.display_name,
        "outcome": outcome_word(p.outcome),
        "lookalikes": p.lookalikes.iter().map(|l| serde_json::json!({
            "uuid": l.uuid.hyphenated().to_string(), "name": l.display_name, "reasons": l.reasons,
        })).collect::<Vec<_>>(),
        "additions": p.additions.iter().map(|a| serde_json::json!({
            "label": a.label, "value": a.value,
        })).collect::<Vec<_>>(),
        "conflicts": p.conflicts.iter().map(|c| serde_json::json!({
            "id": c.id, "label": c.label, "mine": c.mine, "theirs": c.theirs,
            "allows_both": c.allows_both,
        })).collect::<Vec<_>>(),
    })
}

enum Take {
    Yes,
    No,
    /// Merge this person and every one after, still asking about each conflict.
    AllRemaining,
    Quit,
}

fn ask_person() -> Result<Take> {
    let Some(line) = prompt::console_line("Merge this person? [y/N/a(ll remaining)/q(uit)] ")?
    else {
        return Ok(Take::Quit);
    };
    Ok(match line.trim().to_ascii_lowercase().as_str() {
        "y" | "yes" => Take::Yes,
        "a" | "all" => Take::AllRemaining,
        "q" | "quit" => Take::Quit,
        _ => Take::No,
    })
}

/// Ask how to settle one conflict. There is no default: an answer that is not one of the offered
/// letters is asked again, and three of them in a row end the command with nothing written.
fn ask_conflict(c: &ConflictView) -> Result<Pick> {
    eprintln!();
    eprintln!("  {} differs", shown(&c.label));
    eprintln!("    yours : {}", shown(&c.mine));
    eprintln!("    theirs: {}", shown(&c.theirs));
    let prompt_text = if c.allows_both {
        "  Keep m(ine), t(heirs) or b(oth)? "
    } else {
        "  Keep m(ine) or t(heirs)? "
    };
    for _ in 0..3 {
        let Some(line) = prompt::console_line(prompt_text)? else {
            break;
        };
        match line.trim().to_ascii_lowercase().as_str() {
            "m" | "mine" => return Ok(Pick::Mine),
            "t" | "theirs" => return Ok(Pick::Theirs),
            "b" | "both" if c.allows_both => return Ok(Pick::Both),
            _ => {}
        }
    }
    Err(Declined("no choice made for a conflict; nothing was written").into())
}

/// Walk the people, ask which to merge and how to settle their conflicts.
fn choose(proposal: &MergeProposal) -> Result<MergeSelection> {
    let mut sel = MergeSelection::new();
    let mut all = false;
    for (i, p) in proposal.people().iter().enumerate() {
        if !p.outcome.can_merge() {
            continue;
        }
        print_person(i + 1, p);
        let take = if all { Take::Yes } else { ask_person()? };
        match take {
            Take::Quit => break,
            Take::No => continue,
            Take::AllRemaining => all = true,
            Take::Yes => {}
        }
        sel.accept(p.uuid);
        for c in &p.conflicts {
            let pick = ask_conflict(c)?;
            sel.pick(p.uuid, c.id, pick);
        }
    }
    Ok(sel)
}

pub fn run(cli_vault: Option<PathBuf>, json: bool, args: &MergeArgs) -> Result<()> {
    prompt::require_tty()?;
    let vault = open_vault(cli_vault, false)?;
    let transfer = prompt::secret("Transfer passphrase: ")?;
    eprintln!("Opening the hand-off file (takes a few seconds)...");
    let handoff = open_handoff(&args.file, &transfer)?;
    drop(transfer);
    let proposal = vault.prepare_merge(&handoff)?;
    review_proposal(&vault, proposal, json, args.dry_run)
}

pub fn run_bundle(cli_vault: Option<PathBuf>, json: bool, args: &BundleArgs) -> Result<()> {
    prompt::require_tty()?;
    let vault = open_vault(cli_vault, false)?;
    let proposal = vault.prepare_bundle_import(&args.file)?;
    review_proposal(&vault, proposal, json, args.dry_run)
}

fn review_proposal(
    vault: &proxydossier_core::Vault,
    proposal: MergeProposal,
    json: bool,
    dry_run: bool,
) -> Result<()> {
    let mergeable = proposal
        .people()
        .iter()
        .filter(|p| p.outcome.can_merge())
        .count();

    if dry_run {
        if json {
            println!(
                "{}",
                serde_json::json!({
                    "ok": true,
                    "dry_run": true,
                    "vault_name": proposal.source_vault_name(),
                    "file_hash": proposal.file_hash_hex(),
                    "people": proposal.people().iter().map(json_person).collect::<Vec<_>>(),
                })
            );
        } else {
            print_overview(&proposal);
            for (i, p) in proposal.people().iter().enumerate() {
                print_person(i + 1, p);
            }
            println!("Dry run: nothing was written.");
        }
        return Ok(());
    }

    print_overview(&proposal);
    if mergeable == 0 {
        if json {
            println!("{}", serde_json::json!({ "ok": true, "changed": false }));
        } else {
            println!("Nothing to merge: the file adds nothing this vault can take.");
        }
        return Ok(());
    }

    let selection = choose(&proposal)?;
    if selection.is_empty() {
        return Err(Declined("no person was selected; nothing was written").into());
    }
    let plan = proposal.plan(&selection)?;
    confirm::commit_merge(vault, plan, json)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    /// Guard: this file only builds a selection and a plan. It never confirms or applies one.
    #[test]
    fn this_file_never_confirms_or_applies() {
        let body = include_str!("merge_cmd.rs")
            .split("#[cfg(test)]")
            .next()
            .unwrap();
        // spelled in pieces so this list does not trip the guards in confirm.rs that scan every
        // file in this folder for those words
        for bad in [
            concat!("from_human_", "confirmation"),
            concat!("Confirm", "Token"),
            ".confirm(",
            concat!("apply_", "merge"),
            concat!(".app", "ly("),
        ] {
            assert!(!body.contains(bad), "merge_cmd.rs must not use {bad}");
        }
    }

    /// Guard: a conflict has no default winner. The question only returns on m, t or b, and any
    /// other answer is asked again.
    #[test]
    fn a_conflict_has_no_default_answer() {
        let body = include_str!("merge_cmd.rs")
            .split("#[cfg(test)]")
            .next()
            .unwrap();
        let f = body.split("fn ask_conflict").nth(1).unwrap();
        let f = f.split("\n/// Walk the people").next().unwrap();
        assert_eq!(f.matches("return Ok(Pick::").count(), 3);
        assert!(f.contains("_ => {}"));
        assert!(f.contains("Declined("));
    }
}

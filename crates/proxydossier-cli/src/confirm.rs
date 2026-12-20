//! Showing a plan and getting the human's answer. Every command that writes to the vault ends
//! here: `pd import` and every `pd person` change.
//!
//! This is the only place a `ConfirmToken` is made, and only straight after an interactive `y`.
//! There is deliberately no `--yes`, `--force` or `--apply-plan`: agents may draft, validate and
//! `--dry-run`, but never confirm. A guard test in this file enforces it.

use std::path::Path;

use anyhow::Result;
use proxydossier_core::plan::render::Preview;
use proxydossier_core::plan::{ApplyOutcome, ConfirmToken, Plan};
use proxydossier_core::{CoreError, ExportSummary, MergePlan, Vault};

use crate::exit::Declined;
use crate::search_cmd::clean_for_terminal;
use crate::{prompt, template_cmd};

/// Turn a plan-building result into a plan, or print the problems (by place, never by value) and
/// pass the error on so the exit code is 5.
pub fn plan_or_report(json: bool, built: Result<Plan, CoreError>, what: &str) -> Result<Plan> {
    match built {
        Ok(p) => Ok(p),
        Err(CoreError::Validation(issues)) => {
            if json {
                println!("{}", serde_json::json!({ "ok": false, "issues": issues }));
            } else {
                eprintln!("{what} has problems; nothing was changed:");
                template_cmd::print_issues(&issues);
            }
            Err(CoreError::Validation(issues).into())
        }
        Err(e) => Err(e.into()),
    }
}

/// Human view of a plan. Everything printed is cleaned of terminal control and bidi characters.
fn render(p: &Preview) -> String {
    let c = clean_for_terminal;
    let mut out = String::new();
    out.push_str(&format!("\n{}\n", c(&p.headline)));
    if !p.duplicates.is_empty() {
        out.push_str("\nPossible duplicates already in the vault:\n");
        for d in &p.duplicates {
            out.push_str(&format!("  ! {}\n", c(d)));
        }
        out.push_str(
            "  If this is the same person, answer n and re-run with --merge-into <uuid>.\n",
        );
    }
    if !p.warnings.is_empty() {
        out.push('\n');
        for w in &p.warnings {
            out.push_str(&format!("  warning: {}\n", c(w)));
        }
    }
    out.push('\n');
    for l in &p.lines {
        out.push_str(&format!("  {} {:<14} {}", l.marker, c(&l.kind), c(&l.text)));
        if let Some(n) = &l.note {
            out.push_str(&format!("   [{}]", c(n)));
        }
        out.push('\n');
    }
    out.push_str(&format!(
        "\n{}\nplan {}   (+ new, ~ changed, - removed, = already there)\n",
        c(&p.totals),
        &p.plan_sha256[..p.plan_sha256.len().min(12)]
    ));
    out
}

fn preview_json(p: &Preview) -> serde_json::Value {
    serde_json::json!({
        "headline": p.headline,
        "totals": p.totals,
        "plan_sha256": p.plan_sha256,
        "duplicates": p.duplicates,
        "warnings": p.warnings,
        "lines": p.lines.iter().map(|l| serde_json::json!({
            "marker": l.marker.to_string(), "kind": l.kind, "text": l.text, "note": l.note,
        })).collect::<Vec<_>>(),
    })
}

enum Answer {
    Yes,
    No,
    /// The person wants to change the plan in their editor (only offered when it can be done).
    Edit,
}

/// Builds a fresh plan after the person has changed it in their editor.
pub type Reopen<'a> = &'a mut dyn FnMut() -> Result<Plan>;

/// The extra step for a purge: the person types the name of the person being erased. Anything
/// else, including just pressing Enter, is a no.
fn ask_purge(name: &str) -> Result<Answer> {
    let shown = clean_for_terminal(name);
    if shown.is_empty() {
        eprintln!(
            "This person's name cannot be typed here, so it cannot be confirmed; nothing was changed."
        );
        return Ok(Answer::No);
    }
    eprintln!("This erases \"{shown}\" and everything stored about them. It cannot be undone.");
    let Some(line) =
        prompt::console_line("Type the name exactly to purge them, or press Enter to cancel: ")?
    else {
        return Ok(Answer::No);
    };
    let typed = clean_for_terminal(line.trim());
    Ok(if typed == shown {
        Answer::Yes
    } else {
        Answer::No
    })
}

/// The confirmation before the vault's encryption key is replaced. Writes nothing to the vault's
/// records, so it mints no confirmation token. Anything but `y` is a no.
pub fn ask_rotate_key() -> Result<bool> {
    eprintln!();
    eprintln!("Replace this vault's encryption key?");
    eprintln!(
        "  - Every page of the vault is re-encrypted with a brand-new key. This can take a while."
    );
    eprintln!(
        "  - Your passphrase stays the same. If the vault has a recovery key, a NEW one is made"
    );
    eprintln!("    and the old recovery key (and any old recovery file) stops working.");
    eprintln!(
        "  - Old backups and copies stay readable with the OLD key. Delete them, then make a"
    );
    eprintln!("    fresh backup.");
    eprintln!(
        "  - Close ProxyDossier everywhere else first. If anything fails, nothing is changed."
    );
    let Some(line) = prompt::console_line("Replace the key now? [y/N] ")? else {
        return Ok(false);
    };
    Ok(matches!(
        line.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

fn count(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// The confirmation before a plaintext export is written. This writes nothing to the vault, so
/// it mints no confirmation token. Anything but `y` is a no.
pub fn ask_plaintext_export(summary: &ExportSummary, path: &Path) -> Result<bool> {
    let s = summary;
    eprintln!();
    eprintln!("Export to a PLAINTEXT file:");
    eprintln!(
        "  {}, {}, {}, {}, {}, {}, {}",
        count(s.people, "person", "people"),
        count(s.aliases, "alias", "aliases"),
        count(s.fields, "field", "fields"),
        count(s.notes, "note", "notes"),
        count(s.relationships, "relationship", "relationships"),
        count(s.sources, "source", "sources"),
        count(s.citations, "citation", "citations"),
    );
    eprintln!(
        "  File: {}",
        clean_for_terminal(&path.display().to_string())
    );
    eprintln!();
    eprintln!("This file is NOT encrypted. Anyone who can open it can read all of it.");
    eprintln!(
        "Keep it somewhere private, never in a cloud-synced folder, and delete it when done."
    );
    eprintln!("Deleting it later does not guarantee the data is unrecoverable from the disk.");
    #[cfg(windows)]
    eprintln!(
        "On Windows the file takes the folder's permissions: use a folder only you can open."
    );
    let Some(line) = prompt::console_line("Write this unencrypted file? [y/N] ")? else {
        return Ok(false);
    };
    Ok(matches!(
        line.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

/// The question at the confirm prompt. `e(dit)` is offered only where editing works
/// (`pd person edit --editor`); everywhere else it is not shown.
fn prompt_text(can_edit: bool) -> &'static str {
    if can_edit {
        "Commit to vault? [y/N/d(etails)/e(dit)] "
    } else {
        "Commit to vault? [y/N/d(etails)] "
    }
}

/// What one typed answer means.
#[derive(Debug, PartialEq, Eq)]
enum Reply {
    Yes,
    No,
    Details,
    Edit,
}

/// Read one answer. Only `y`/`yes` writes. `e`/`edit` means edit only when `can_edit`; where
/// editing is not offered it is a no, like any other answer that is not `y`.
fn classify(line: &str, can_edit: bool) -> Reply {
    match line.trim().to_ascii_lowercase().as_str() {
        "y" | "yes" => Reply::Yes,
        "d" | "details" => Reply::Details,
        "e" | "edit" if can_edit => Reply::Edit,
        _ => Reply::No,
    }
}

/// Ask at the console. Default is No. `d` shows the untruncated plan.
fn ask(plan: &Plan, can_edit: bool) -> Result<Answer> {
    if let Some(name) = plan.purge_name() {
        return ask_purge(name);
    }
    for _ in 0..20 {
        let Some(line) = prompt::console_line(prompt_text(can_edit))? else {
            return Ok(Answer::No);
        };
        match classify(&line, can_edit) {
            Reply::Yes => return Ok(Answer::Yes),
            Reply::Details => eprint!("{}", render(&plan.preview(true))),
            Reply::Edit => return Ok(Answer::Edit),
            Reply::No => return Ok(Answer::No),
        }
    }
    Ok(Answer::No)
}

fn counts_json(o: &ApplyOutcome) -> serde_json::Value {
    let c = &o.counts;
    serde_json::json!({
        "people_created": c.people_created, "people_updated": c.people_updated,
        "people_deleted": c.people_deleted, "people_restored": c.people_restored,
        "aliases": c.aliases, "fields": c.fields, "tags": c.tags, "notes": c.notes,
        "relationships": c.relationships, "sources": c.sources, "citations": c.citations,
        "aliases_removed": c.aliases_removed, "fields_removed": c.fields_removed,
        "tags_removed": c.tags_removed, "notes_removed": c.notes_removed,
        "citations_removed": c.citations_removed, "fields_cleared": c.fields_cleared,
        "relationships_removed": c.links_removed, "status_changes": c.status_changes,
        "people_purged": c.people_purged, "sources_erased": c.sources_erased,
        "tags_erased": c.tags_erased, "history_redacted": c.history_redacted,
        "attachments_removed":c.attachments_removed,
    })
}

/// Show `plan`, and write it only if a person types `y` at the console.
/// `after` is an extra line printed after a successful commit (human output only).
pub fn review(
    vault: &Vault,
    plan: Plan,
    dry_run: bool,
    json: bool,
    after: Option<&str>,
) -> Result<()> {
    run_review(vault, plan, dry_run, json, after, None)
}

/// Like [`review`], and the `e` answer at the prompt calls `reopen` for a new plan (the person
/// changed it in their editor), which is then shown and asked about from the start.
pub fn review_editable(
    vault: &Vault,
    plan: Plan,
    dry_run: bool,
    json: bool,
    after: Option<&str>,
    reopen: Reopen<'_>,
) -> Result<()> {
    run_review(vault, plan, dry_run, json, after, Some(reopen))
}

fn run_review(
    vault: &Vault,
    mut plan: Plan,
    dry_run: bool,
    json: bool,
    after: Option<&str>,
    mut reopen: Option<Reopen<'_>>,
) -> Result<()> {
    loop {
        let preview = plan.preview(false);

        // dry run: show and stop
        if dry_run {
            if json {
                println!("{}", preview_json(&preview));
            } else {
                print!("{}", render(&preview));
                println!("Dry run: nothing was written.");
            }
            return Ok(());
        }

        // nothing to do
        if plan.is_empty() {
            if json {
                println!("{}", serde_json::json!({ "ok": true, "changed": false }));
            } else {
                eprint!("{}", render(&preview));
                println!("Nothing to change: the vault already holds all of this.");
            }
            return Ok(());
        }

        // the human sees the plan on the console (not stdout, which may be redirected) and decides
        eprint!("{}", render(&preview));
        match ask(&plan, reopen.is_some())? {
            Answer::No => return Err(Declined("not committed; nothing was written").into()),
            Answer::Edit => {
                if let Some(again) = reopen.as_mut() {
                    plan = again()?;
                    continue;
                }
                return Err(Declined("not committed; nothing was written").into());
            }
            Answer::Yes => break,
        }
    }

    // right after an interactive "y"
    let token = mint(plan.sha256());
    let confirmed = plan.confirm(token)?;
    let outcome = vault.apply(confirmed)?;

    if json {
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "changed": outcome.change_set.is_some(),
                "change_set": outcome.change_set.map(|u| u.hyphenated().to_string()),
                "person": outcome.person.hyphenated().to_string(),
                "counts": counts_json(&outcome),
                "scrubbed": outcome.scrubbed,
            })
        );
    } else if outcome.counts.people_purged > 0 {
        println!(
            "Purged. Person {} and everything stored about them were erased.",
            outcome.person.hyphenated()
        );
        if let Some(cs) = outcome.change_set {
            println!("Change set {} recorded (counts only).", cs.hyphenated());
        }
        println!("Backups and exported files were not touched; delete those copies yourself.");
        if outcome.scrubbed == Some(false) {
            println!(
                "Note: the vault file could not be fully compacted because another window may have it open. Close every other window using this vault; the leftover log is cleared when the last one closes."
            );
        }
    } else {
        println!("Committed. Person {}.", outcome.person.hyphenated());
        if let Some(cs) = outcome.change_set {
            println!("Change set {} recorded in the audit log.", cs.hyphenated());
        }
        if let Some(a) = after {
            println!("{a}");
        }
    }
    Ok(())
}

/// The one place a confirmation exists. Both review steps call it, each only straight after an
/// interactive `y` (guard tests below).
fn mint(plan_sha256: &str) -> ConfirmToken {
    ConfirmToken::from_human_confirmation(plan_sha256)
}

/// "person" for exactly one, "people" for any other count.
fn noun(n: impl Into<u64>) -> &'static str {
    if n.into() == 1 { "person" } else { "people" }
}

/// Human view of a merge plan. Everything printed is cleaned of terminal control characters.
fn render_merge(plan: &MergePlan) -> String {
    let c = clean_for_terminal;
    let t = plan.totals();
    let mut out = String::new();
    out.push_str(&format!(
        "\nMerge {} new {} and {} existing {} into this vault\n",
        t.people_new,
        noun(t.people_new),
        t.people_changed,
        noun(t.people_changed)
    ));
    for (uuid, found) in plan.lookalikes() {
        for l in found {
            let name = plan
                .people()
                .iter()
                .find(|p| p.uuid == *uuid)
                .map_or("a new person", |p| p.display_name.as_str());
            out.push_str(&format!(
                "  warning: {} looks like {} already here ({}); they stay two people\n",
                c(name),
                c(&l.display_name),
                l.reasons
                    .iter()
                    .map(|r| c(r))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    }
    for p in plan.people() {
        out.push_str(&format!(
            "\n  {} {}\n",
            if p.created { "+ person" } else { "~ person" },
            c(&p.display_name)
        ));
        for l in &p.lines {
            out.push_str(&format!("      {}\n", c(l)));
        }
    }
    out.push_str(&format!(
        "\n{} aliases, {} fields, {} tags, {} notes, {} relationships, {} attachments, {} person fields; {} replaced by your choice\n",
        t.aliases, t.fields, t.tags, t.notes, t.relationships, t.attachments, t.person_fields, t.replaced
    ));
    out.push_str(&format!(
        "plan {}   (+ added, ~ replaced)\n",
        &plan.sha256()[..plan.sha256().len().min(12)]
    ));
    out.push_str("Every added fact is cited to a new source that names the received file.\n");
    out.push_str(
        "There is no undo for a merge yet: run `pd vault backup <folder>` first if unsure.\n",
    );
    out
}

/// Show a merge plan and write it only if a person types `y` at the console.
pub fn commit_merge(vault: &Vault, plan: MergePlan, json: bool) -> Result<()> {
    if plan.is_empty() {
        if json {
            println!("{}", serde_json::json!({ "ok": true, "changed": false }));
        } else {
            println!("Nothing to merge.");
        }
        return Ok(());
    }
    eprint!("{}", render_merge(&plan));
    for _ in 0..20 {
        let Some(line) = prompt::console_line("Merge into this vault? [y/N/d(etails)] ")? else {
            return Err(Declined("not merged; nothing was written").into());
        };
        match classify(&line, false) {
            Reply::Yes => break,
            Reply::Details => eprint!("{}", render_merge(&plan)),
            Reply::Edit | Reply::No => {
                return Err(Declined("not merged; nothing was written").into());
            }
        }
    }
    let token = mint(plan.sha256());
    let confirmed = plan.confirm(token)?;
    let outcome = vault.apply_merge(confirmed)?;
    let c = &outcome.counts;
    if json {
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "changed": outcome.change_set.is_some(),
                "change_set": outcome.change_set.map(|u| u.hyphenated().to_string()),
                "counts": {
                    "people_created": c.people_created, "people_updated": c.people_updated,
                    "aliases": c.aliases, "fields": c.fields, "tags": c.tags, "notes": c.notes,
                    "relationships": c.relationships, "sources": c.sources,
                    "citations": c.citations, "fields_removed": c.fields_removed,
                    "notes_removed": c.notes_removed, "citations_removed": c.citations_removed,
                    "attachments":c.attachments,
                },
            })
        );
    } else {
        println!(
            "Merged: {} {} added, {} {} updated.",
            c.people_created,
            noun(c.people_created),
            c.people_updated,
            noun(c.people_updated)
        );
        if let Some(cs) = outcome.change_set {
            println!("Change set {} recorded in the audit log.", cs.hyphenated());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn people_counts_use_the_right_noun() {
        assert_eq!(super::noun(0u32), "people");
        assert_eq!(super::noun(1u32), "person");
        assert_eq!(super::noun(2u32), "people");
    }

    use std::path::Path;

    /// Guard: a confirmation token may be created in this file only. Anything else that could mint
    /// one (a helper, a flag handler, a test shortcut) would let a write skip the human.
    #[test]
    fn only_the_review_step_can_mint_a_confirmation() {
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        for entry in std::fs::read_dir(src).unwrap() {
            let path = entry.unwrap().path();
            if path.file_name().unwrap() == "confirm.rs" {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            assert!(
                !text.contains("from_human_confirmation") && !text.contains("ConfirmToken"),
                "{} must not touch ConfirmToken",
                path.display()
            );
        }
    }

    #[test]
    fn there_is_one_confirmation_site_and_it_follows_the_prompt() {
        let text = include_str!("confirm.rs");
        let body = text.split("#[cfg(test)]").next().unwrap();
        assert_eq!(body.matches("from_human_confirmation(").count(), 1);
        let ask = body.find("ask(&plan,").unwrap();
        let mint = body.find("from_human_confirmation(").unwrap();
        assert!(ask < mint);
        // a declined answer must leave before the mint
        let declined = body.find("Declined(").unwrap();
        assert!(declined < mint);
    }

    /// Guard: the two review steps are the only callers of `mint(`, and each calls it only after
    /// its own prompt and its own way out for a no.
    #[test]
    fn each_review_step_mints_only_after_its_prompt() {
        let text = include_str!("confirm.rs");
        let body = text.split("#[cfg(test)]").next().unwrap();
        // the definition plus exactly two calls
        assert_eq!(body.matches("mint(").count(), 3);

        let run = body.split("fn run_review(").nth(1).unwrap();
        let run = run
            .split("\n/// The one place a confirmation exists")
            .next()
            .unwrap();
        assert_eq!(run.matches("mint(").count(), 1);
        assert!(run.find("ask(&plan,").unwrap() < run.find("mint(").unwrap());
        assert!(run.find("Declined(").unwrap() < run.find("mint(").unwrap());

        let merge = body.split("pub fn commit_merge(").nth(1).unwrap();
        assert_eq!(merge.matches("mint(").count(), 1);
        let prompt_at = merge
            .find("Merge into this vault? [y/N/d(etails)]")
            .unwrap();
        let mint_at = merge.find("mint(").unwrap();
        assert!(prompt_at < mint_at);
        // only a yes leaves the loop; every other answer returns a decline before the mint
        assert_eq!(merge.matches("Reply::Yes => break").count(), 1);
        assert!(merge.find("Reply::Edit | Reply::No").unwrap() < mint_at);
        assert!(merge.find("apply_merge(").unwrap() > mint_at);
    }

    /// Guard: nothing outside this file may apply a merge.
    #[test]
    fn only_the_review_step_applies_merges() {
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        for entry in std::fs::read_dir(src).unwrap() {
            let path = entry.unwrap().path();
            if path.file_name().unwrap() == "confirm.rs" {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            let body = text.split("#[cfg(test)]").next().unwrap();
            assert!(
                !body.contains("apply_merge"),
                "{} must not apply merges itself",
                path.display()
            );
        }
    }

    /// Guard: nothing may apply a plan except the review step, so there is no side door around
    /// the prompt. (`apply(` is the only way to write a `ConfirmedPlan`.)
    #[test]
    fn only_the_review_step_applies_plans() {
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        for entry in std::fs::read_dir(src).unwrap() {
            let path = entry.unwrap().path();
            if path.file_name().unwrap() == "confirm.rs" {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            assert!(
                !text.contains(".apply("),
                "{} must not apply plans itself",
                path.display()
            );
        }
    }

    /// `e(dit)` is shown only where editing works, and `e` elsewhere is a no (never a write,
    /// never an edit).
    #[test]
    fn edit_is_offered_only_where_it_works() {
        use super::{Reply, classify, prompt_text};
        assert!(prompt_text(true).contains("e(dit)"));
        assert!(!prompt_text(false).contains("e(dit)"));
        assert!(!prompt_text(false).contains("edit"));
        assert_eq!(prompt_text(false), "Commit to vault? [y/N/d(etails)] ");

        for e in ["e", "E", " edit ", "EDIT"] {
            assert_eq!(classify(e, true), Reply::Edit, "{e:?} with editing");
            assert_eq!(classify(e, false), Reply::No, "{e:?} without editing");
        }
        for can_edit in [true, false] {
            assert_eq!(classify("y", can_edit), Reply::Yes);
            assert_eq!(classify(" YES ", can_edit), Reply::Yes);
            assert_eq!(classify("d", can_edit), Reply::Details);
            assert_eq!(classify("details", can_edit), Reply::Details);
            assert_eq!(classify("", can_edit), Reply::No);
            assert_eq!(classify("n", can_edit), Reply::No);
            assert_eq!(classify("yy", can_edit), Reply::No);
            assert_eq!(classify("ed", can_edit), Reply::No);
        }
    }

    /// Guard: the prompt goes through `classify`, and only `Reply::Yes` becomes a yes.
    #[test]
    fn ask_uses_classify_and_only_yes_confirms() {
        let text = include_str!("confirm.rs");
        let body = text.split("#[cfg(test)]").next().unwrap();
        let ask_fn = body.split("fn ask(plan: &Plan").nth(1).unwrap();
        let ask_fn = ask_fn.split("\nfn ").next().unwrap();
        assert!(ask_fn.contains("prompt_text(can_edit)"));
        assert!(ask_fn.contains("classify(&line, can_edit)"));
        assert_eq!(ask_fn.matches("Answer::Yes").count(), 1);
        assert!(ask_fn.contains("Reply::Yes => return Ok(Answer::Yes)"));
    }

    #[test]
    fn rendering_strips_terminal_tricks() {
        use proxydossier_core::plan::render::{Preview, PreviewLine};
        let p = Preview {
            headline: "create person \"A\u{202E}B\u{1b}[31m\"".into(),
            duplicates: vec![],
            warnings: vec![],
            lines: vec![PreviewLine {
                marker: '+',
                kind: "alias".into(),
                text: "x\u{1b}[2Jy".into(),
                note: None,
            }],
            totals: "1 person".into(),
            plan_sha256: "0123456789abcdef".into(),
        };
        let out = super::render(&p);
        assert!(!out.contains('\u{1b}') && !out.contains('\u{202E}'));
        assert!(out.contains("plan 0123456789ab"));
    }
}

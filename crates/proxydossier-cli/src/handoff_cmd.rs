//! `pd vault export` and `pd vault import`: hand a copy of a vault to someone else as one
//! encrypted `.pdvault` file.
//!
//! No business logic here. The clean copy, the file format, every passphrase rule and the new
//! vault are `proxydossier-core`. This layer asks the questions: which passphrase, which place,
//! and a plain yes/no before anything is written. Passphrases are typed at a hidden prompt (or
//! generated and shown once on the terminal); they never come from arguments, a pipe or the
//! environment, and the generated phrase is never printed on standard output.

use std::path::PathBuf;

use anyhow::Result;
use clap::Args;
use proxydossier_core::vault::passphrase::generate_transfer_phrase;
use proxydossier_core::{
    HandoffSelection, HandoffSummary, VaultName, VaultPaths, check_handoff_destination,
    open_handoff,
};
use secrecy::{ExposeSecret, SecretString};

use crate::exit::Declined;
use crate::session::{open_vault, resolve_new_paths};
use crate::vault_cmd::{choose_recovery_dir, confirm_last4, save_recovery_file, show_key};
use crate::{clipboard, display, prompt};

#[derive(Args)]
pub struct ExportArgs {
    /// New file to create (must end in `.pdvault`). Not the vault folder or a git repository.
    #[arg(value_name = "FILE")]
    file: PathBuf,
    /// Include only these people (repeat for multiple people). Relationships to others are omitted.
    #[arg(long, value_name = "PERSON", conflicts_with = "tag")]
    person: Vec<String>,
    /// Include only live entities carrying this tag.
    #[arg(long, value_name = "TAG", conflicts_with = "person")]
    tag: Option<String>,
}

#[derive(Args)]
pub struct ImportArgs {
    /// The `.pdvault` file you were sent.
    #[arg(value_name = "FILE")]
    file: PathBuf,

    /// Folder for the new vault (`main.pdv` and `main.pdk` are created in it). Default: a folder
    /// named after the vault inside the per-user ProxyDossier folder.
    #[arg(long, value_name = "DIR")]
    path: Option<PathBuf>,

    /// Do not create a recovery key for the new vault.
    #[arg(long)]
    no_recovery: bool,

    /// Folder to save the recovery file in (otherwise you are asked).
    #[arg(long, value_name = "DIR", conflicts_with = "no_recovery")]
    recovery_dir: Option<PathBuf>,
}

fn count(n: u64, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

fn describe(s: &HandoffSummary) -> String {
    format!(
        "{}, {}, {}, {}, {}, {}, {}, {}, {}, {}",
        count(s.people, "person", "people"),
        count(s.other_entities, "other record", "other records"),
        count(s.aliases, "alias", "aliases"),
        count(s.fields, "field", "fields"),
        count(s.notes, "note", "notes"),
        count(s.relationships, "relationship", "relationships"),
        count(s.sources, "source", "sources"),
        count(s.citations, "citation", "citations"),
        count(s.tags, "tag", "tags"),
        count(s.attachments, "attachment", "attachments"),
    )
}

/// A plain yes/no at the console. Anything but `y` or `yes` is a no. Nothing is written to a
/// vault by this answer, so it is an ordinary prompt.
fn yes_no(question: &str) -> Result<bool> {
    let Some(line) = prompt::console_line(question)? else {
        return Ok(false);
    };
    Ok(matches!(
        line.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

// ---------------------------------------------------------------------------------- export

/// How the transfer passphrase was chosen, and whether it was put on the clipboard.
struct Chosen {
    phrase: SecretString,
    copied: Option<clipboard::Copied>,
}

fn choose_transfer(export: &proxydossier_core::HandoffExport) -> Result<Chosen> {
    eprintln!();
    eprintln!("The file is locked with a one-time TRANSFER passphrase. It is not your vault's");
    eprintln!("passphrase. Send it to the person by a DIFFERENT route than the file (a call, a");
    eprintln!("message in another app), never in the same email or folder.");
    for _ in 0..3 {
        let Some(answer) =
            prompt::console_line("Generate a passphrase (recommended) or type your own? [g/t] ")?
        else {
            break;
        };
        match answer.trim().to_ascii_lowercase().as_str() {
            "" | "g" | "generate" | "generated" => {
                let phrase = generate_transfer_phrase()?;
                export.check_transfer_passphrase(&phrase)?;
                return show_generated(phrase);
            }
            "t" | "type" => {
                if let Some(phrase) = type_own(export)? {
                    return Ok(Chosen {
                        phrase,
                        copied: None,
                    });
                }
            }
            _ => eprintln!("  Type g or t."),
        }
    }
    Err(Declined("no transfer passphrase chosen; nothing was written").into())
}

fn type_own(export: &proxydossier_core::HandoffExport) -> Result<Option<SecretString>> {
    eprintln!("Type a long passphrase you can also tell the person (it must be strong).");
    for _ in 0..3 {
        let first = prompt::secret("Transfer passphrase: ")?;
        if let Err(e) = export.check_transfer_passphrase(&first) {
            eprintln!("  {e}");
            continue;
        }
        let again = prompt::secret("Repeat transfer passphrase: ")?;
        if first.expose_secret() != again.expose_secret() {
            eprintln!("  The two entries did not match.");
            continue;
        }
        return Ok(Some(first));
    }
    Ok(None)
}

/// Show the generated phrase once, on the terminal only, and offer to copy it.
fn show_generated(phrase: SecretString) -> Result<Chosen> {
    eprintln!();
    eprintln!("TRANSFER PASSPHRASE (shown only this once; write it down or copy it):");
    eprintln!();
    eprintln!("    {}", phrase.expose_secret());
    eprintln!();
    let mut copied = None;
    let ask = "Press c then Enter to copy it (cleared after 30 seconds), or just Enter: ";
    if let Some(answer) = prompt::console_line(ask)?
        && answer.trim().eq_ignore_ascii_case("c")
    {
        match clipboard::copy(&phrase) {
            Ok(c) => {
                eprintln!("Copied. It will be cleared from the clipboard in 30 seconds.");
                copied = Some(c);
            }
            Err(e) => eprintln!("Not copied ({e}). Write the passphrase down instead."),
        }
    }
    Ok(Chosen { phrase, copied })
}

pub fn export(cli_vault: Option<PathBuf>, json: bool, args: &ExportArgs) -> Result<()> {
    prompt::require_tty()?;
    let vault = open_vault(cli_vault, false)?;
    // Say so now if the place is not usable, before any work is done.
    let dest = check_handoff_destination(&args.file, vault.paths().dir())?;
    eprintln!("Preparing a clean copy (only what is live in the vault right now)...");
    let selection = if let Some(tag) = &args.tag {
        HandoffSelection::Tag(tag.clone())
    } else if args.person.is_empty() {
        HandoffSelection::All
    } else {
        HandoffSelection::Entities(
            args.person
                .iter()
                .map(|p| vault.resolve_person(p))
                .collect::<proxydossier_core::Result<Vec<_>>>()?,
        )
    };
    let export = vault.prepare_handoff_selection(&args.file, &selection)?;

    let s = export.summary();
    let left = export.left_out();
    eprintln!();
    eprintln!("Hand-off of vault \"{}\":", s.vault_name);
    eprintln!("  The file will hold: {}.", describe(s));
    eprintln!(
        "  Left out: {}, {}, all change history, and any source or tag nothing uses.",
        count(left.hidden_entities, "hidden record", "hidden records"),
        count(left.deleted_notes, "deleted note", "deleted notes"),
    );
    if left.unselected_entities > 0 {
        eprintln!(
            "  {} unselected live entities omitted.",
            left.unselected_entities
        );
    }
    eprintln!("  The person gets their own new vault: new key, new ID, their own passphrase.");
    if left.person_fields != 0 || left.reset_scopes != 0 {
        eprintln!(
            "  {} person field links omitted; {} field scopes reset to all people.",
            left.person_fields, left.reset_scopes
        );
    }
    eprintln!("  File: {}", display::shown_path(export.destination()));
    if dest.synced_folder_warning {
        eprintln!(
            "  Note: that folder looks cloud-synced. The file is encrypted, but the passphrase \
             protects it, so keep the passphrase out of that account."
        );
    }

    let chosen = choose_transfer(&export)?;
    if !yes_no("\nWrite the hand-off file now? [y/N] ")? {
        return Err(Declined("no file was written").into());
    }
    eprintln!("Locking the file (takes a few seconds)...");
    let written = export.seal(&chosen.phrase)?;

    if json {
        println!(
            "{}",
            serde_json::json!({
                "status": "exported",
                "file": written.path,
                "bytes": written.bytes,
                "vault_name": written.summary.vault_name,
                "counts": {
                    "people": written.summary.people,
                    "other_entities": written.summary.other_entities,
                    "aliases": written.summary.aliases,
                    "fields": written.summary.fields,
                    "notes": written.summary.notes,
                    "relationships": written.summary.relationships,
                    "sources": written.summary.sources,
                    "attachments": written.summary.attachments,
                    "citations": written.summary.citations,
                    "tags": written.summary.tags,
                },
                "synced_folder_warning": written.synced_folder_warning,
            })
        );
    } else {
        println!("Hand-off file written ({} bytes):", written.bytes);
        println!("  {}", display::shown_path(&written.path));
        println!("Send the passphrase by a different route than the file.");
        println!("The person opens it with: pd vault import <file>");
    }
    if let Some(copied) = chosen.copied {
        eprintln!("Waiting to clear the clipboard...");
        if copied.wait_and_clear(&chosen.phrase) {
            eprintln!("Clipboard cleared.");
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------- import

pub fn import(cli_vault: Option<PathBuf>, json: bool, args: &ImportArgs) -> Result<()> {
    prompt::require_tty()?;
    let transfer = prompt::secret("Transfer passphrase: ")?;
    eprintln!("Opening the hand-off file (takes a few seconds)...");
    let handoff = open_handoff(&args.file, &transfer)?;

    let paths = match (&args.path, cli_vault) {
        (Some(dir), _) => VaultPaths::in_dir(dir.clone()),
        (None, Some(p)) => resolve_new_paths(Some(p))?,
        (None, None) => handoff.default_paths().ok_or_else(|| {
            anyhow::anyhow!("cannot work out the default vault folder; pass --path <folder>")
        })?,
    };
    // Say so now if the place is not usable, before asking for a new passphrase.
    handoff.check_destination(&paths)?;

    let s = handoff.summary().clone();
    eprintln!();
    eprintln!("This file holds the vault \"{}\":", s.vault_name);
    eprintln!("  {}.", describe(&s));
    eprintln!("A NEW vault will be created from it. It will not be linked to the sender's vault.");
    eprintln!("  Database : {}", display::shown_path(paths.db()));
    eprintln!("  Key file : {}", display::shown_path(paths.keyfile()));
    if !yes_no("Create this vault? [y/N] ")? {
        return Err(Declined("no vault was created").into());
    }

    let with_recovery = !args.no_recovery;
    let recovery_dir = if with_recovery {
        choose_recovery_dir(
            args.recovery_dir.as_deref(),
            paths.dir(),
            "no usable recovery-file folder chosen; nothing was created",
        )?
    } else {
        None
    };
    let new_pass = choose_new_passphrase(&handoff)?;

    eprintln!("Setting up encryption for the new vault (this takes a second or two)...");
    let out = handoff.commit(paths.clone(), &new_pass, with_recovery)?;
    drop(new_pass);
    let info = out.vault.info()?;
    let name = VaultName::new(&info.name)?;

    let mut saved = None;
    if let Some(key) = &out.recovery_key {
        show_key(key)?;
        saved = save_recovery_file(key, recovery_dir.as_deref(), paths.dir(), &name, &info.uuid);
        confirm_last4(
            key,
            "recovery key not confirmed (the vault was created and opens with your passphrase)",
        )?;
    }

    // The hand-off file still opens with the transfer passphrase; offer to remove it.
    let removed = if yes_no(&format!(
        "\nDelete the hand-off file {} now? [y/N] ",
        display::shown_path(&args.file)
    ))? {
        match std::fs::remove_file(&args.file) {
            Ok(()) => true,
            Err(e) => {
                eprintln!("Could not delete it ({e}). Delete it by hand.");
                false
            }
        }
    } else {
        false
    };

    if json {
        println!(
            "{}",
            serde_json::json!({
                "status": "imported",
                "vault_path": paths.db(),
                "keyfile_path": paths.keyfile(),
                "vault_uuid": info.uuid.hyphenated().to_string(),
                "vault_name": info.name,
                "recovery_key": with_recovery,
                "recovery_file": saved,
                "handoff_file_deleted": removed,
            })
        );
    } else {
        println!("Vault \"{}\" created from the hand-off.", info.name);
        println!("  Database : {}", display::shown_path(paths.db()));
        println!("  Key file : {}", display::shown_path(paths.keyfile()));
        println!("Back up both files together; the database is unreadable without the key file.");
        if !removed {
            println!("The hand-off file still opens with the transfer passphrase: delete it soon.");
        }
    }
    Ok(())
}

/// The new owner's own passphrase: the vault rules, and not the transfer passphrase.
fn choose_new_passphrase(handoff: &proxydossier_core::HandoffImport) -> Result<SecretString> {
    eprintln!(
        "Choose your own passphrase for the new vault (at least 4 characters). It must differ \
         from the transfer passphrase."
    );
    for _ in 0..3 {
        let first = prompt::secret("New passphrase: ")?;
        if let Err(e) = handoff.check_new_passphrase(&first) {
            eprintln!("  {e}");
            continue;
        }
        let again = prompt::secret("Repeat passphrase: ")?;
        if first.expose_secret() != again.expose_secret() {
            eprintln!("  The two entries did not match.");
            continue;
        }
        return Ok(first);
    }
    Err(Declined("no acceptable passphrase entered; nothing was created").into())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use std::path::Path;

    fn body() -> &'static str {
        include_str!("handoff_cmd.rs")
            .split("#[cfg(test)]")
            .next()
            .unwrap()
    }

    /// Guard: nothing secret goes to standard output. Every `println!` call in this file is
    /// checked for the passphrase accessors and the word "phrase".
    #[test]
    fn no_passphrase_is_ever_printed_to_stdout() {
        let text = body();
        let mut rest = text;
        let mut checked = 0;
        while let Some(i) = rest.find("println!(") {
            let before = &rest[..i];
            let after = &rest[i + "println!(".len()..];
            let end = after.find(");").unwrap();
            // `eprintln!` ends in `println!(` too: skip it
            if !before.ends_with('e') {
                let call = &after[..end];
                for bad in ["expose_secret", "new_pass", "chosen", "transfer,"] {
                    assert!(!call.contains(bad), "println! mentions {bad}: {call}");
                }
                // the variable `phrase` (but not the word "passphrase" in a message)
                for (at, _) in call.match_indices("phrase") {
                    assert!(
                        call[..at].ends_with("ss"),
                        "println! uses the phrase variable: {call}"
                    );
                }
                checked += 1;
            }
            rest = &after[end..];
        }
        assert!(checked >= 4, "the guard must see the real println! calls");
    }

    /// Guard: the clipboard crate is used in `clipboard.rs` only.
    #[test]
    fn only_the_clipboard_module_touches_the_clipboard_crate() {
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        for entry in std::fs::read_dir(src).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            let text = std::fs::read_to_string(&path).unwrap();
            let uses = text
                .split("#[cfg(test)]")
                .next()
                .unwrap()
                .contains("arboard");
            assert_eq!(uses, name == "clipboard.rs", "{name}");
        }
    }

    /// Guard: the hand-off prompts are plain yes/no questions that only ever write to the
    /// terminal; the only things deleted are the person's own hand-off file, after a no-default
    /// question.
    #[test]
    fn the_only_deletion_is_the_handoff_file_after_a_question() {
        let text = body();
        assert_eq!(text.matches("remove_file(").count(), 1);
        let ask = text.find("Delete the hand-off file").unwrap();
        let del = text.find("remove_file(").unwrap();
        assert!(ask < del);
        assert!(text.contains("Delete the hand-off file {} now? [y/N] "));
    }
}

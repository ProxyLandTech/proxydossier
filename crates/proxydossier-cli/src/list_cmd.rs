//! `pd vault list | add | forget | default | rename`: the list of known vaults.
//!
//! The list holds a label and a path per vault, in plain text, and nothing else. No passphrase is
//! needed or asked for here, and no vault is opened. All the rules live in `proxydossier-core`.

use std::path::PathBuf;

use anyhow::{Result, anyhow};
use clap::Args;
use proxydossier_core::VaultList;

use crate::display::shown_path;
use crate::session::list_file;

#[derive(Args)]
pub struct AddArgs {
    /// The vault's database file (`.pdv`) or its folder. Both the database and the key file must
    /// be there. The vault is not opened.
    #[arg(value_name = "PATH")]
    path: PathBuf,

    /// A name you choose for it. Stored in plain text, so pick one you would not mind showing.
    #[arg(long)]
    label: String,

    /// Also make it the vault used when you name none.
    #[arg(long)]
    default: bool,
}

#[derive(Args)]
pub struct ForgetArgs {
    /// The label to take off the list. The vault's files are never touched.
    label: String,
}

#[derive(Args)]
pub struct DefaultArgs {
    /// The label to use when no vault is named. Leave out to show the current default.
    label: Option<String>,

    /// Stop using any vault as the default.
    #[arg(long, conflicts_with = "label")]
    clear: bool,
}

#[derive(Args)]
pub struct RenameArgs {
    /// The label now.
    old: String,
    /// The label to use from now on.
    new: String,
}

fn load() -> Result<(PathBuf, VaultList)> {
    let file = list_file().ok_or_else(|| {
        anyhow!(
            "cannot work out the folder for the vault list; set PD_VAULT_LIST to a file path to use"
        )
    })?;
    let list = VaultList::load(&file)?;
    Ok((file, list))
}

pub fn list(json: bool) -> Result<()> {
    let (file, list) = load()?;
    let rows = list.status();
    if json {
        let vaults: Vec<_> = rows
            .iter()
            .map(|r| {
                serde_json::json!({
                    "label": r.label,
                    "path": shown_path(&r.db),
                    "default": r.is_default,
                    "files_present": r.files_present,
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::json!({
                "list_file": shown_path(&file),
                "default": list.default_label(),
                "vaults": vaults,
            })
        );
        return Ok(());
    }
    if rows.is_empty() {
        println!("No vaults are listed.");
        println!("Add one with: pd vault add <path> --label <name>");
        return Ok(());
    }
    println!("Known vaults (list file: {})", shown_path(&file));
    let width = rows.iter().map(|r| r.label.len()).max().unwrap_or(5).max(5);
    println!("  {:<width$}  DEFAULT  FILES    PATH", "LABEL");
    for r in &rows {
        println!(
            "  {:<width$}  {:<7}  {:<7}  {}",
            r.label,
            if r.is_default { "yes" } else { "" },
            if r.files_present { "ok" } else { "MISSING" },
            shown_path(&r.db),
        );
    }
    if list.default_label().is_none() && rows.len() > 1 {
        println!(
            "No default is set, so name a vault with --vault <label> or run: pd vault default <label>"
        );
    }
    Ok(())
}

pub fn add(json: bool, args: &AddArgs) -> Result<()> {
    let (file, mut list) = load()?;
    list.add(&args.path, &args.label)?;
    if args.default {
        list.set_default(&args.label)?;
    }
    list.save()?;
    let label = list
        .find(&args.label)
        .map(|v| v.label.clone())
        .unwrap_or_default();
    if json {
        println!(
            "{}",
            serde_json::json!({
                "status": "added",
                "label": label,
                "default": list.default_label() == Some(label.as_str()),
            })
        );
        return Ok(());
    }
    println!("Listed \"{label}\". The vault was not opened.");
    if args.default {
        println!("It is now the default vault.");
    } else if list.entries().len() == 1 {
        println!("It is the only vault listed, so it is used when you name none.");
    }
    println!(
        "The label and path are saved in plain text in {}; anyone who can read that folder can read them.",
        shown_path(&file)
    );
    Ok(())
}

pub fn forget(json: bool, args: &ForgetArgs) -> Result<()> {
    let (_file, mut list) = load()?;
    let was_default = list
        .default_label()
        .is_some_and(|d| d.eq_ignore_ascii_case(&args.label));
    list.forget(&args.label)?;
    list.save()?;
    if json {
        println!(
            "{}",
            serde_json::json!({ "status": "forgotten", "was_default": was_default })
        );
        return Ok(());
    }
    println!("Removed from the list. The vault's files were not touched.");
    if was_default {
        println!("It was the default vault; no default is set now.");
    }
    Ok(())
}

pub fn default(json: bool, args: &DefaultArgs) -> Result<()> {
    let (_file, mut list) = load()?;
    if args.clear {
        list.clear_default();
        list.save()?;
        if json {
            println!("{}", serde_json::json!({ "status": "default_cleared" }));
        } else {
            println!("No default is set now.");
        }
        return Ok(());
    }
    match &args.label {
        Some(label) => {
            list.set_default(label)?;
            list.save()?;
            let shown = list.default_label().unwrap_or_default().to_string();
            if json {
                println!(
                    "{}",
                    serde_json::json!({ "status": "default_set", "default": shown })
                );
            } else {
                println!("The default vault is now \"{shown}\".");
            }
        }
        None => {
            if json {
                println!("{}", serde_json::json!({ "default": list.default_label() }));
            } else if let Some(d) = list.default_label() {
                println!("The default vault is \"{d}\".");
            } else {
                println!("No default is set.");
            }
        }
    }
    Ok(())
}

pub fn rename(json: bool, args: &RenameArgs) -> Result<()> {
    let (_file, mut list) = load()?;
    list.rename(&args.old, &args.new)?;
    list.save()?;
    if json {
        println!("{}", serde_json::json!({ "status": "renamed" }));
    } else {
        println!("Renamed.");
    }
    Ok(())
}

//! `pd import`: build a plan from a template and hand it to the review step (`confirm.rs`), which
//! shows it and commits only after a human types `y` at the console. There is deliberately no
//! `--yes`, `--force` or `--apply-plan`: agents may draft a template, validate it and run
//! `--dry-run`, but never confirm.

use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::Args;
use proxydossier_core::Vault;
use proxydossier_core::plan::BuildOptions;
use proxydossier_core::plan::template::MAX_INPUT_BYTES;

use crate::{confirm, session, template_cmd};

#[derive(Args)]
pub struct ImportArgs {
    /// The template file, or `-` to read it from stdin.
    file: String,

    /// Show the plan and stop. Nothing is written. (Still asks for the passphrase.)
    #[arg(long)]
    dry_run: bool,

    /// Add to this existing person instead of creating a new one. Give their UUID, or 8 or
    /// more characters from its start or end (the short id `pd search` prints).
    #[arg(long, value_name = "ID")]
    merge_into: Option<String>,
}

fn read_stdin_limited() -> Result<String> {
    use std::io::IsTerminal;
    if std::io::stdin().is_terminal() {
        bail!(
            "stdin is a terminal; give a file name, or pipe the template in (`type file.toml | pd import -`)"
        );
    }
    let mut text = String::new();
    std::io::stdin()
        .take(MAX_INPUT_BYTES as u64 + 1)
        .read_to_string(&mut text)
        .context("cannot read stdin as UTF-8 text")?;
    if text.len() > MAX_INPUT_BYTES {
        bail!("input is larger than {MAX_INPUT_BYTES} bytes");
    }
    Ok(text)
}

fn base_dir_of(file: &Path) -> Option<PathBuf> {
    file.parent()
        .map(|p| {
            if p.as_os_str().is_empty() {
                Path::new(".")
            } else {
                p
            }
        })
        .and_then(|p| p.canonicalize().ok())
}

pub fn run(cli_vault: Option<PathBuf>, json: bool, args: &ImportArgs) -> Result<()> {
    // 1. read the template (nothing secret, nothing written)
    let (text, base_dir) = if args.file == "-" {
        (read_stdin_limited()?, None)
    } else {
        let p = PathBuf::from(&args.file);
        (template_cmd::read_limited(&p)?, base_dir_of(&p))
    };

    // 2. a person must be at a terminal (the passphrase and the confirmation both need one)
    let vault: Vault = session::open_vault_via_console(cli_vault)?;

    // 3. build the plan. This reads the vault and writes nothing.
    let merge_into = match &args.merge_into {
        Some(text) => Some(vault.resolve_person(text)?),
        None => None,
    };
    let opts = BuildOptions {
        merge_into,
        base_dir,
    };
    let plan =
        confirm::plan_or_report(json, vault.plan_person_import(&text, &opts), "The template")?;
    confirm::review(
        &vault,
        plan,
        args.dry_run,
        json,
        Some("Delete the template file if it holds anything you don't want lying around."),
    )?;
    Ok(())
}

//! `pd export`: write people out as a plaintext TOML or JSON file.
//!
//! The file is not encrypted, so it is only written after the person at the terminal answers `y`
//! to a plain warning. Reading the vault and the file rules live in `proxydossier-core`.

use std::path::PathBuf;

use anyhow::Result;
use clap::{Args, ValueEnum};
use proxydossier_core::vault::export::write_export_file;
use proxydossier_core::{ExportFormat, ExportSelection, check_export_destination};

use crate::exit::Declined;
use crate::{confirm, session};

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Toml,
    Json,
}

#[derive(Args)]
#[command(group(clap::ArgGroup::new("who").required(true).args(["people", "tag", "all"])))]
pub struct ExportArgs {
    /// People to export (id, id start, or id end of 8+ characters).
    #[arg(value_name = "PERSON")]
    people: Vec<String>,

    /// Export everyone carrying this tag.
    #[arg(long, value_name = "TAG")]
    tag: Option<String>,

    /// Export every person (hidden people are never exported).
    #[arg(long)]
    all: bool,

    /// File format.
    #[arg(long, value_enum, default_value = "toml")]
    format: Format,

    /// New file to write. Must end in .pdx.toml or .pdx.json. Never overwrites.
    #[arg(long, value_name = "FILE")]
    out: PathBuf,
}

pub fn run(cli_vault: Option<PathBuf>, json: bool, args: &ExportArgs) -> Result<()> {
    let format = match args.format {
        Format::Toml => ExportFormat::Toml,
        Format::Json => ExportFormat::Json,
    };
    let vault = session::open_vault_via_console(cli_vault)?;

    // Say no to a bad destination now, before anything is read out.
    check_export_destination(&args.out, vault.paths().dir(), format)?;

    let selection = if args.all {
        ExportSelection::All
    } else if let Some(tag) = &args.tag {
        ExportSelection::Tag(tag.clone())
    } else {
        let mut ids = Vec::with_capacity(args.people.len());
        for text in &args.people {
            ids.push(vault.resolve_person(text)?);
        }
        ExportSelection::People(ids)
    };
    let export = vault.build_export(&selection, format)?;

    if !confirm::ask_plaintext_export(&export.summary, &args.out)? {
        return Err(Declined("nothing was written").into());
    }
    let written = write_export_file(&args.out, vault.paths().dir(), &export)?;

    let s = &export.summary;
    if json {
        println!(
            "{}",
            serde_json::json!({
                "file": crate::display::shown_path(&written.path),
                "people": s.people,
                "aliases": s.aliases,
                "fields": s.fields,
                "notes": s.notes,
                "relationships": s.relationships,
                "sources": s.sources,
                "citations": s.citations,
                "encrypted": false,
                "owner_only_enforced": written.owner_only_enforced,
            })
        );
    } else {
        println!(
            "Wrote {} to {} (NOT encrypted).",
            if s.people == 1 {
                "1 person".to_string()
            } else {
                format!("{} people", s.people)
            },
            crate::display::shown_path(&written.path)
        );
    }
    Ok(())
}

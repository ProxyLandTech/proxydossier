//! `pd template new | list | validate`. Offline: no vault, no passphrase.

use std::io::Write;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use clap::{Args, Subcommand, ValueEnum};
use proxydossier_core::CoreError;
use proxydossier_core::plan::template::{self, MAX_INPUT_BYTES, PersonTemplate};
use proxydossier_core::plan::{Issue, Severity};

#[derive(Clone, Copy, ValueEnum)]
pub enum Kind {
    Person,
}

#[derive(Subcommand)]
pub enum TemplateAction {
    /// Write a commented example template.
    New(NewArgs),
    /// List the available templates.
    List,
    /// Check a template file without opening any vault.
    Validate(ValidateArgs),
}

#[derive(Args)]
pub struct NewArgs {
    /// Which template.
    #[arg(value_enum, default_value = "person")]
    kind: Kind,
    /// Write to this file instead of the screen. An existing file is never overwritten.
    #[arg(long, value_name = "FILE")]
    out: Option<PathBuf>,
}

#[derive(Args)]
pub struct ValidateArgs {
    /// The template file (.toml).
    file: PathBuf,
}

pub fn run(json: bool, action: TemplateAction) -> Result<()> {
    match action {
        TemplateAction::New(a) => new(&a),
        TemplateAction::List => {
            if json {
                println!(
                    "{}",
                    serde_json::json!({ "templates": [{ "name": "person", "schema": template::SCHEMA }] })
                );
            } else {
                println!(
                    "person  ({})  a person with aliases, fields, notes, relationships and cited sources",
                    template::SCHEMA
                );
            }
            Ok(())
        }
        TemplateAction::Validate(a) => validate(json, &a),
    }
}

fn new(a: &NewArgs) -> Result<()> {
    let Kind::Person = a.kind;
    match &a.out {
        None => {
            print!("{}", template::EXAMPLE);
            Ok(())
        }
        Some(path) => {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)
                .with_context(|| {
                    format!(
                        "cannot create {} (an existing file is never overwritten)",
                        path.display()
                    )
                })?;
            f.write_all(template::EXAMPLE.as_bytes())?;
            eprintln!("Wrote {}.", path.display());
            eprintln!(
                "Fill it in, check it with `pd template validate`, import it, then delete it:"
            );
            eprintln!(
                "it holds personal details as plain text. Keep it out of git and cloud folders."
            );
            Ok(())
        }
    }
}

/// Read a template file, refusing anything over the size limit.
pub fn read_limited(path: &std::path::Path) -> Result<String> {
    use std::io::Read;
    let f = std::fs::File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
    let mut text = String::new();
    f.take(MAX_INPUT_BYTES as u64 + 1)
        .read_to_string(&mut text)
        .with_context(|| format!("cannot read {} as UTF-8 text", path.display()))?;
    if text.len() > MAX_INPUT_BYTES {
        bail!(
            "{} is larger than {} bytes",
            path.display(),
            MAX_INPUT_BYTES
        );
    }
    Ok(text)
}

pub fn print_issues(issues: &[Issue]) {
    for i in issues {
        let tag = match i.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
        };
        eprintln!("  {tag}: {}: {}", i.path, i.message);
    }
}

fn validate(json: bool, a: &ValidateArgs) -> Result<()> {
    let text = read_limited(&a.file)?;
    let issues = match PersonTemplate::parse(&text) {
        Ok(t) => t.validate_static(),
        Err(i) => i,
    };
    let errors = issues
        .iter()
        .filter(|i| i.severity == Severity::Error)
        .count();
    if json {
        println!(
            "{}",
            serde_json::json!({ "ok": errors == 0, "issues": issues })
        );
    } else {
        print_issues(&issues);
        if errors == 0 {
            println!(
                "OK: the template is valid ({} warning(s)). Checks against the vault (duplicates, relationship targets) happen at import.",
                issues.len()
            );
        }
    }
    if errors > 0 {
        return Err(CoreError::Validation(issues).into());
    }
    Ok(())
}

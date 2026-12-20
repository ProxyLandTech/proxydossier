//! pd — ProxyDossier CLI.
//!
//! No business logic and no SQL here: this layer parses arguments, prompts on the terminal and
//! calls `proxydossier-core`. Secrets are only ever typed at a hidden prompt, never passed as
//! arguments or environment variables.

mod clipboard;
mod confirm;
mod display;
mod editor;
mod exit;
mod export_cmd;
mod handoff_cmd;
mod import_cmd;
mod list_cmd;
mod maintain_cmd;
mod merge_cmd;
mod person_cmd;
mod prompt;
mod search_cmd;
mod session;
mod sheet_edit;
mod template_cmd;
mod vault_cmd;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "pd",
    version,
    about = "ProxyDossier: local-first dossiers, encrypted at rest"
)]
struct Cli {
    /// Vault database file (`.pdv`), its folder, or the label of a listed vault. With none, the
    /// default listed vault, or the per-user ProxyDossier folder. Holds a path or label, never a
    /// secret.
    #[arg(long, global = true, env = "PD_VAULT", value_name = "PATH")]
    vault: Option<PathBuf>,

    /// Print machine-readable output on stdout (never includes secrets).
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Create or open the encrypted vault.
    Vault {
        #[command(subcommand)]
        action: VaultAction,
    },
    /// Search people, aliases, fields and notes.
    Search(search_cmd::SearchArgs),
    /// List, show and change people already in the vault (every change is previewed and confirmed).
    Person {
        #[command(subcommand)]
        action: person_cmd::PersonAction,
    },
    /// Write people to an UNENCRYPTED TOML or JSON file (asks you to confirm first).
    Export(export_cmd::ExportArgs),
    /// Import a person from a TOML template: preview, then confirm at the terminal.
    Import(import_cmd::ImportArgs),
    /// Import a structured plaintext export with the same per-person merge review.
    ImportBundle(merge_cmd::BundleArgs),
    /// Create and check import templates (works offline, no vault needed).
    Template {
        #[command(subcommand)]
        action: template_cmd::TemplateAction,
    },
}

#[derive(Subcommand)]
enum VaultAction {
    /// Create a new vault, key file and (by default) a recovery key.
    Init(vault_cmd::InitArgs),
    /// Check a passphrase or recovery key against the vault and show its details.
    Unlock(vault_cmd::UnlockArgs),
    /// Show what the vault holds (counts only, never values).
    Status,
    /// Check the vault for damage (page authentication, structure, search index).
    Check,
    /// Change the passphrase. The recovery key keeps working.
    Passwd,
    /// Write an encrypted copy (database + key file) into a folder.
    Backup(maintain_cmd::BackupArgs),
    /// Replace the vault's encryption key (re-encrypts everything; makes a new recovery key).
    RotateKey(maintain_cmd::RotateKeyArgs),
    /// Hand a clean copy of this vault to someone else as one encrypted .pdvault file.
    Export(handoff_cmd::ExportArgs),
    /// Create your own new vault from a .pdvault file you were sent.
    Import(handoff_cmd::ImportArgs),
    /// Bring people from a received .pdvault file into this vault (you pick people and settle differences).
    Merge(merge_cmd::MergeArgs),
    /// Show the list of known vaults (labels and paths; no passphrase, nothing is opened).
    List,
    /// Put a vault on the list under a label you choose.
    Add(list_cmd::AddArgs),
    /// Take a vault off the list (its files are never touched).
    Forget(list_cmd::ForgetArgs),
    /// Show or set which listed vault is used when you name none.
    #[command(name = "default")]
    SetDefault(list_cmd::DefaultArgs),
    /// Change a vault's label on the list.
    Rename(list_cmd::RenameArgs),
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("pd: {e}");
            exit::code(&e)
        }
    }
}

fn run(cli: Cli) -> anyhow::Result<()> {
    match cli.command {
        None => {
            println!(
                "pd {} (schema v{}). Run `pd --help` for commands.",
                env!("CARGO_PKG_VERSION"),
                proxydossier_core::db::migrate::SCHEMA_VERSION
            );
            Ok(())
        }
        Some(Command::Search(args)) => search_cmd::run(cli.vault, cli.json, args),
        Some(Command::Person { action }) => person_cmd::run(cli.vault, cli.json, action),
        Some(Command::Export(args)) => export_cmd::run(cli.vault, cli.json, &args),
        Some(Command::Import(args)) => import_cmd::run(cli.vault, cli.json, &args),
        Some(Command::ImportBundle(args)) => merge_cmd::run_bundle(cli.vault, cli.json, &args),
        Some(Command::Template { action }) => template_cmd::run(cli.json, action),
        Some(Command::Vault { action }) => match action {
            VaultAction::Init(args) => vault_cmd::init(cli.vault, cli.json, args),
            VaultAction::Unlock(args) => vault_cmd::unlock(cli.vault, cli.json, &args),
            VaultAction::Status => maintain_cmd::status(cli.vault, cli.json),
            VaultAction::Check => maintain_cmd::check(cli.vault, cli.json),
            VaultAction::Passwd => maintain_cmd::passwd(cli.vault, cli.json),
            VaultAction::Backup(args) => maintain_cmd::backup(cli.vault, cli.json, &args),
            VaultAction::RotateKey(args) => maintain_cmd::rotate_key(cli.vault, cli.json, &args),
            VaultAction::Export(args) => handoff_cmd::export(cli.vault, cli.json, &args),
            VaultAction::Import(args) => handoff_cmd::import(cli.vault, cli.json, &args),
            VaultAction::Merge(args) => merge_cmd::run(cli.vault, cli.json, &args),
            VaultAction::List => list_cmd::list(cli.json),
            VaultAction::Add(args) => list_cmd::add(cli.json, &args),
            VaultAction::Forget(args) => list_cmd::forget(cli.json, &args),
            VaultAction::SetDefault(args) => list_cmd::default(cli.json, &args),
            VaultAction::Rename(args) => list_cmd::rename(cli.json, &args),
        },
    }
}

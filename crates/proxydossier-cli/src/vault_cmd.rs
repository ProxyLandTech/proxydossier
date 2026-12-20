//! `pd vault init` and `pd vault unlock`.

use std::path::{Path, PathBuf};

use anyhow::Result;
use clap::Args;
use proxydossier_core::vault::passphrase::check_vault_passphrase;
use proxydossier_core::vault::recovery::{
    RecoveryKey, check_recovery_dir, today_ymd, write_recovery_file,
};
use proxydossier_core::{InitOptions, Vault, VaultInfo, VaultName};
use secrecy::{ExposeSecret, SecretString};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;

use crate::exit::Declined;
use crate::prompt;
use crate::session::resolve_new_paths;

#[derive(Args)]
pub struct InitArgs {
    /// Vault database file to create (`.pdv`; the key file `.pdk` is created beside it).
    #[arg(long, value_name = "PATH")]
    path: Option<PathBuf>,

    /// Vault name (letters, digits, space, '.', '_', '-').
    #[arg(long)]
    name: Option<String>,

    /// Do not create a recovery key. Forgetting the passphrase then loses the vault for good.
    #[arg(long)]
    no_recovery: bool,

    /// Folder to save the recovery file in (otherwise you are asked).
    #[arg(long, value_name = "DIR", conflicts_with = "no_recovery")]
    recovery_dir: Option<PathBuf>,
}

#[derive(Args)]
pub struct UnlockArgs {
    /// Unlock with the recovery key instead of the passphrase.
    #[arg(long)]
    recovery: bool,
}

pub fn init(cli_vault: Option<PathBuf>, json: bool, args: InitArgs) -> Result<()> {
    prompt::require_tty()?;
    let paths = resolve_new_paths(args.path.or(cli_vault))?;
    let name = match args.name {
        Some(n) => n,
        None => prompt::line("Vault name", Some("Main"))?,
    };
    let name = VaultName::new(&name)?;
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
    let pass = new_passphrase("no acceptable passphrase entered; nothing was created")?;

    eprintln!("Setting up encryption (this takes a second or two)...");
    let out = Vault::init(
        paths.clone(),
        &pass,
        InitOptions {
            name: name.clone(),
            with_recovery,
            kdf: None,
        },
    )?;
    drop(pass);
    let info = out.vault.info()?;

    let saved = match &out.recovery_key {
        Some(key) => {
            show_recovery_key(key, recovery_dir.as_deref(), paths.dir(), &name, &info.uuid)?
        }
        None => None,
    };

    if json {
        let doc = serde_json::json!({
            "status": "created",
            "vault_path": paths.db(),
            "keyfile_path": paths.keyfile(),
            "vault_uuid": info.uuid.hyphenated().to_string(),
            "vault_name": info.name,
            "schema_version": info.schema_version,
            "recovery_key": with_recovery,
            "recovery_file": saved,
        });
        println!("{doc}");
    } else {
        println!("Vault created.");
        println!("  Database : {}", paths.db().display());
        println!("  Key file : {}", paths.keyfile().display());
        println!("Back up both files together; the database is unreadable without the key file.");
    }
    Ok(())
}

pub(crate) fn choose_recovery_dir(
    flag: Option<&Path>,
    vault_dir: &Path,
    declined: &'static str,
) -> Result<Option<PathBuf>> {
    if let Some(d) = flag {
        check_recovery_dir(d, vault_dir)?;
        return Ok(Some(d.to_path_buf()));
    }
    eprintln!(
        "A recovery file lets you unlock the vault if you forget the passphrase. Choose a private \
         folder for it that is NOT the vault folder, a git repository or a cloud-synced folder."
    );
    for _ in 0..3 {
        let typed = prompt::line("Folder for the recovery file (blank to skip)", None)?;
        let typed = typed.trim().trim_matches('"');
        if typed.is_empty() {
            eprintln!("No file will be saved. You will be shown the key once; write it down.");
            return Ok(None);
        }
        match check_recovery_dir(Path::new(typed), vault_dir) {
            Ok(_) => return Ok(Some(PathBuf::from(typed))),
            Err(e) => eprintln!("  Can't use that folder: {e}"),
        }
    }
    Err(Declined(declined).into())
}

pub(crate) fn new_passphrase(declined: &'static str) -> Result<SecretString> {
    eprintln!(
        "Choose a passphrase of at least 4 characters. It is never stored or sent anywhere, and \
         without it (or the recovery key) the vault cannot be opened. Anyone who copies the vault \
         files can try guesses without limit, so a longer passphrase is harder to break."
    );
    for _ in 0..3 {
        let first = prompt::secret("New passphrase: ")?;
        if let Err(e) = check_vault_passphrase(&first) {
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
    Err(Declined(declined).into())
}

/// Print the recovery key. It is shown only this once.
pub(crate) fn show_key(key: &RecoveryKey) -> Result<()> {
    let shown = key.to_display()?;
    eprintln!(
        "\nRECOVERY KEY (shown only this once):\n\n    {}\n",
        shown.as_str()
    );
    Ok(())
}

/// Save the recovery file into `dir`, if a folder was chosen. Returns the saved path.
pub(crate) fn save_recovery_file(
    key: &RecoveryKey,
    dir: Option<&Path>,
    vault_dir: &Path,
    name: &VaultName,
    uuid: &Uuid,
) -> Option<PathBuf> {
    let dir = dir?;
    match write_recovery_file(dir, vault_dir, key, name, uuid, &today_ymd()) {
        Ok(w) => {
            eprintln!(
                "Saved recovery file: {}",
                crate::display::shown_path(&w.path)
            );
            if w.synced_folder_warning {
                eprintln!(
                    "  WARNING: that folder looks cloud-synced. Anyone with access to that \
                     account can read the key. Move the file somewhere private soon."
                );
            }
            Some(w.path)
        }
        Err(e) => {
            eprintln!("Could not save the recovery file ({e}). Write the key down instead.");
            None
        }
    }
}

/// Make the user type back the last four characters. Three tries, then `declined`.
pub(crate) fn confirm_last4(key: &RecoveryKey, declined: &'static str) -> Result<()> {
    let last4 = key.last4()?;
    for _ in 0..3 {
        let typed = prompt::line(
            "To confirm you have the key, type its last 4 characters",
            None,
        )?;
        if prompt::typeback_matches(last4.as_str(), &typed) {
            eprintln!("Confirmed. Clear this terminal (`cls`) so the key is no longer on screen.");
            return Ok(());
        }
        eprintln!("  Those don't match.");
    }
    eprintln!("WARNING: the recovery key was not confirmed.");
    Err(Declined(declined).into())
}

/// Show the key once, save the file if a folder was chosen, then make the user type back the
/// last four characters. Returns the saved file's path, if any.
fn show_recovery_key(
    key: &RecoveryKey,
    dir: Option<&Path>,
    vault_dir: &Path,
    name: &VaultName,
    uuid: &Uuid,
) -> Result<Option<PathBuf>> {
    show_key(key)?;
    let saved = save_recovery_file(key, dir, vault_dir, name, uuid);
    confirm_last4(
        key,
        "recovery key not confirmed (the vault was created and opens with your passphrase)",
    )?;
    Ok(saved)
}

pub fn unlock(cli_vault: Option<PathBuf>, json: bool, args: &UnlockArgs) -> Result<()> {
    let vault = crate::session::open_vault(cli_vault, args.recovery)?;
    let info = vault.info()?;
    if json {
        let doc = serde_json::json!({
            "status": "unlocked",
            "vault_uuid": info.uuid.hyphenated().to_string(),
            "vault_name": info.name,
            "schema_version": info.schema_version,
            "created_at": created_text(&info),
            "pd_version": info.pd_version,
        });
        println!("{doc}");
    } else {
        println!("Unlocked.");
        println!("  Name    : {}", info.name);
        println!("  ID      : {}", info.uuid.hyphenated());
        println!("  Schema  : v{}", info.schema_version);
        println!("  Created : {}", created_text(&info));
        println!("pd keeps no session: each command asks for the passphrase again.");
    }
    Ok(())
}

pub(crate) fn created_text(info: &VaultInfo) -> String {
    let nanos = i128::from(info.created_at_ms) * 1_000_000;
    OffsetDateTime::from_unix_timestamp_nanos(nanos)
        .ok()
        .and_then(|t| t.format(&Rfc3339).ok())
        .unwrap_or_else(|| "unknown".to_string())
}

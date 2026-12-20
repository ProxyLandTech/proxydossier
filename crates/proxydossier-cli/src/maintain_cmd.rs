//! `pd vault status | check | passwd | backup`.

use std::path::PathBuf;

use anyhow::{Result, anyhow};
use clap::Args;
use proxydossier_core::{UnlockSecret, Vault, VaultName};

use crate::exit::Declined;
use crate::session::{open_vault, resolve_paths};
use crate::vault_cmd::{
    choose_recovery_dir, confirm_last4, created_text, new_passphrase, save_recovery_file, show_key,
};
use crate::{confirm, prompt};

#[derive(Args)]
pub struct BackupArgs {
    /// Existing folder to put the backup in. Not the vault folder, a git repository, or (ideally)
    /// the same disk as the vault.
    #[arg(value_name = "DIR")]
    dest: PathBuf,
}

#[derive(Args)]
pub struct RotateKeyArgs {
    /// Folder to save the NEW recovery file in (otherwise you are asked). Not needed for a vault
    /// that has no recovery key.
    #[arg(long, value_name = "DIR")]
    recovery_dir: Option<PathBuf>,
}

pub fn status(cli_vault: Option<PathBuf>, json: bool) -> Result<()> {
    let vault = open_vault(cli_vault, false)?;
    let s = vault.status()?;
    if json {
        println!(
            "{}",
            serde_json::json!({
                "vault_uuid": s.info.uuid.hyphenated().to_string(),
                "vault_name": s.info.name,
                "schema_version": s.info.schema_version,
                "created_at": created_text(&s.info),
                "pd_version": s.info.pd_version,
                "database": vault.paths().db(),
                "keyfile": vault.paths().keyfile(),
                "database_bytes": s.db_bytes,
                "recovery_slot": s.has_recovery_slot,
                "kdf": { "memory_kib": s.kdf.m_kib, "iterations": s.kdf.t, "lanes": s.kdf.p },
                "counts": {
                    "people": s.counts.people,
                    "other_entities": s.counts.other_entities,
                    "deleted_entities": s.counts.deleted_entities,
                    "aliases": s.counts.aliases,
                    "fields": s.counts.fields,
                    "notes": s.counts.notes,
                    "sources": s.counts.sources,
                    "change_sets": s.counts.change_sets,
                },
            })
        );
    } else {
        let c = &s.counts;
        println!("Vault \"{}\"", s.info.name);
        println!("  ID        : {}", s.info.uuid.hyphenated());
        println!(
            "  Database  : {} ({} bytes)",
            vault.paths().db().display(),
            s.db_bytes
        );
        println!("  Key file  : {}", vault.paths().keyfile().display());
        println!(
            "  Schema    : v{}   Created: {}",
            s.info.schema_version,
            created_text(&s.info)
        );
        println!(
            "  Recovery  : {}",
            if s.has_recovery_slot {
                "recovery key set up"
            } else {
                "none (passphrase only)"
            }
        );
        println!(
            "  Key cost  : {} MiB, {} passes, {} lane(s)",
            s.kdf.m_kib / 1024,
            s.kdf.t,
            s.kdf.p
        );
        println!(
            "  Records   : {} people, {} other, {} deleted, {} aliases, {} fields, {} notes, {} sources",
            c.people, c.other_entities, c.deleted_entities, c.aliases, c.fields, c.notes, c.sources
        );
        println!("  Imports   : {} confirmed change set(s)", c.change_sets);
    }
    Ok(())
}

pub fn check(cli_vault: Option<PathBuf>, json: bool) -> Result<()> {
    let vault = open_vault(cli_vault, false)?;
    let r = vault.check()?;
    if json {
        println!(
            "{}",
            serde_json::json!({
                "ok": r.is_ok(),
                "cipher_bad_pages": r.cipher_bad_pages,
                "integrity_problems": r.integrity_problems,
                "foreign_key_violations": r.foreign_key_violations,
                "search_index_ok": r.search_index_ok,
                "attachment_problems": r.attachment_problems,
            })
        );
    } else {
        let mark = |ok: bool| if ok { "ok" } else { "PROBLEM" };
        println!(
            "  Page authentication : {} ({} bad)",
            mark(r.cipher_bad_pages == 0),
            r.cipher_bad_pages
        );
        println!(
            "  Database structure  : {} ({} problem(s))",
            mark(r.integrity_problems == 0),
            r.integrity_problems
        );
        println!(
            "  Links between rows  : {} ({} problem(s))",
            mark(r.foreign_key_violations == 0),
            r.foreign_key_violations
        );
        println!("  Search index        : {}", mark(r.search_index_ok));
        println!(
            "  Attachments         : {} ({})",
            mark(r.attachment_problems == 0),
            r.attachment_problems
        );
    }
    if r.is_ok() {
        if !json {
            println!("Vault is healthy.");
        }
        Ok(())
    } else {
        Err(anyhow!(
            "the check found problems; restore from a backup if the vault will not open"
        ))
    }
}

pub fn passwd(cli_vault: Option<PathBuf>, json: bool) -> Result<()> {
    prompt::require_tty()?;
    let paths = resolve_paths(cli_vault)?;
    let current = prompt::secret("Current passphrase: ")?;
    // Say so now if the current passphrase is wrong, before asking for a new one.
    drop(Vault::unlock(
        paths.clone(),
        UnlockSecret::Passphrase(&current),
    )?);
    let new = new_passphrase("no acceptable passphrase entered; nothing was changed")?;
    eprintln!("Re-wrapping the vault key (takes a few seconds)...");
    Vault::change_passphrase(&paths, &current, &new)?;
    if json {
        println!("{}", serde_json::json!({ "status": "passphrase_changed" }));
    } else {
        println!("Passphrase changed. The old one no longer works.");
        println!("Your recovery key (if you made one) is unchanged and still works.");
        println!("Older backups still open with the OLD passphrase; make a fresh backup.");
    }
    Ok(())
}

pub fn rotate_key(cli_vault: Option<PathBuf>, json: bool, args: &RotateKeyArgs) -> Result<()> {
    prompt::require_tty()?;
    let paths = resolve_paths(cli_vault)?;
    let current = prompt::secret("Passphrase: ")?;
    if !confirm::ask_rotate_key()? {
        return Err(Declined("the key was not replaced").into());
    }
    eprintln!("Re-encrypting a copy of the vault and checking it (this can take a while)...");
    let rotation = Vault::prepare_key_rotation(&paths, &current)?;

    // The new recovery key is shown and confirmed BEFORE anything is replaced, so a lost key
    // cancels the whole change rather than leaving a vault with a key nobody has.
    let mut file_target = None;
    if let Some(key) = rotation.recovery_key() {
        file_target = choose_recovery_dir(
            args.recovery_dir.as_deref(),
            paths.dir(),
            "no usable recovery-file folder chosen; nothing was changed",
        )?;
        show_key(key)?;
        confirm_last4(key, "recovery key not confirmed; nothing was changed")?;
    }
    let name = VaultName::new(rotation.vault_name())?;
    let uuid = rotation.vault_uuid();
    eprintln!("Replacing the vault files...");
    let outcome = rotation.commit()?;
    let saved = match &outcome.recovery_key {
        Some(k) => save_recovery_file(k, file_target.as_deref(), paths.dir(), &name, &uuid),
        None => None,
    };

    if json {
        println!(
            "{}",
            serde_json::json!({
                "status": "key_rotated",
                "new_recovery_key": outcome.recovery_key.is_some(),
                "recovery_file": saved,
                "old_files_erased": outcome.old_files_erased,
            })
        );
    } else {
        println!("The vault's encryption key was replaced. Your passphrase is unchanged.");
        if outcome.recovery_key.is_some() {
            println!("The OLD recovery key and any old recovery file no longer work; delete them.");
        }
        println!("Old backups still open with the old key: delete them and make a fresh backup.");
        if !outcome.old_files_erased {
            eprintln!(
                "Note: the old database could not be fully erased; delete the files ending .rotate-old by hand."
            );
        }
    }
    Ok(())
}

pub fn backup(cli_vault: Option<PathBuf>, json: bool, args: &BackupArgs) -> Result<()> {
    let vault = open_vault(cli_vault, false)?;
    let out = vault.backup(&args.dest)?;
    if json {
        println!(
            "{}",
            serde_json::json!({
                "status": "backed_up",
                "database": out.database,
                "keyfile": out.keyfile,
                "synced_folder_warning": out.synced_folder_warning,
            })
        );
    } else {
        println!("Backup written (encrypted):");
        println!("  Database : {}", out.database.display());
        println!("  Key file : {}", out.keyfile.display());
        println!("Keep the two files together. Opens with the same passphrase or recovery key.");
        if out.synced_folder_warning {
            eprintln!(
                "Note: that folder looks cloud-synced. The copy is encrypted, but you may prefer a private disk."
            );
        }
    }
    Ok(())
}

//! Create a new vault: name, folder, passphrase, and an optional recovery
//! key that is shown once, saved as a text file, and confirmed by typing its last four characters.
//!
//! No business logic here: the name rules are `VaultName`, the passphrase rules are
//! `check_vault_passphrase`, the encryption is `Vault::init`, the recovery file is core's
//! `write_recovery_file`. Creating a vault never opens it and never touches the vault that is open.

use std::path::Path;

use proxydossier_core::vault::passphrase::check_vault_passphrase;
use proxydossier_core::vault::recovery::{check_recovery_dir, today_ymd, write_recovery_file};
use proxydossier_core::{InitOptions, Vault, VaultName, VaultPaths};
use secrecy::{ExposeSecret, SecretString};
use serde::Serialize;
use tauri::{AppHandle, Manager, State, WebviewWindow};
use tauri_plugin_dialog::DialogExt;

use crate::error::{UiError, UiResult};
use crate::share::file_stem;
use crate::state::{AppState, CreateSession, load_list};

#[derive(Debug, Serialize)]
pub struct CreateDefaults {
    /// Where the vault files will go, for display.
    pub location: String,
    /// Where the recovery file will go, for display.
    pub recovery_folder: String,
}

#[derive(Debug, Serialize)]
pub struct CreatedView {
    pub label: String,
    /// The recovery key, shown once. `None` when no recovery key was asked for.
    pub key: Option<String>,
    /// Name of the saved recovery file and the folder it is in.
    pub saved_file: Option<String>,
    pub saved_folder: Option<String>,
    pub synced_folder_warning: bool,
    /// A key was made but the file could not be written: the person must write the key down.
    pub save_failed: bool,
}

fn shown(path: &Path) -> String {
    path.display().to_string()
}

/// Start a new-vault dialog: reset the folders to their defaults and say what they are.
#[tauri::command]
pub async fn create_defaults(
    app: AppHandle,
    state: State<'_, AppState>,
) -> UiResult<CreateDefaults> {
    let location = VaultPaths::default_dir()
        .ok_or_else(|| UiError::new("error", "cannot work out the per-user ProxyDossier folder"))?;
    let recovery = app.path().document_dir().ok();
    let view = CreateDefaults {
        location: shown(&location),
        recovery_folder: recovery
            .as_deref()
            .map_or_else(|| "not chosen".to_string(), shown),
    };
    state.lock()?.create = Some(CreateSession {
        location: Some(location),
        recovery_dir: recovery,
        key: None,
    });
    Ok(view)
}

/// Ask for a folder. `which` is `vault` (where the vault files go) or `recovery`.
#[tauri::command]
pub async fn create_choose_folder(
    app: AppHandle,
    window: WebviewWindow,
    state: State<'_, AppState>,
    which: String,
) -> UiResult<Option<String>> {
    let recovery = match which.as_str() {
        "vault" => false,
        "recovery" => true,
        _ => return Err(UiError::new("refused", "unknown folder choice")),
    };
    let picked = app
        .dialog()
        .file()
        .set_parent(&window)
        .set_title(if recovery {
            "Folder for the recovery file"
        } else {
            "Folder for the vault"
        })
        .blocking_pick_folder();
    let Some(picked) = picked else {
        return Ok(None);
    };
    let dir = picked
        .into_path()
        .map_err(|_| UiError::new("refused", "that location cannot be used"))?;
    let text = shown(&dir);
    let mut s = state.lock()?;
    let c = s.create.get_or_insert_with(CreateSession::default);
    if recovery {
        c.recovery_dir = Some(dir);
    } else {
        c.location = Some(dir);
    }
    Ok(Some(text))
}

/// Make the vault. It is added to the list straight away (the first one becomes the default), so
/// it is never lost if the window closes before the key is confirmed. It is not opened.
#[tauri::command]
pub async fn create_vault(
    state: State<'_, AppState>,
    name: String,
    passphrase: String,
    repeat: String,
    with_recovery: bool,
) -> UiResult<CreatedView> {
    let pass = SecretString::from(passphrase);
    let again = SecretString::from(repeat);
    let vault_name = VaultName::new(name.trim())?;
    check_vault_passphrase(&pass)?;
    if pass.expose_secret() != again.expose_secret() {
        return Err(UiError::new("refused", "the two passphrases do not match"));
    }
    drop(again);

    let (location, recovery_dir) = {
        let s = state.lock()?;
        let c = s
            .create
            .as_ref()
            .ok_or_else(|| UiError::state("start creating a vault first"))?;
        (c.location.clone(), c.recovery_dir.clone())
    };
    let location =
        location.ok_or_else(|| UiError::new("refused", "choose a folder for the vault"))?;
    let label = vault_name.as_str().to_string();
    let mut list = load_list()?;
    if list.find(&label).is_some() {
        return Err(UiError::new(
            "refused",
            "a vault with that name is already on the list",
        ));
    }
    let stem = file_stem(&label);
    let paths = VaultPaths::from_db_path(location.join(format!("{stem}.pdv")));

    // Check the recovery folder before anything is made, so a bad choice leaves nothing behind.
    if with_recovery {
        let dir = recovery_dir
            .as_deref()
            .ok_or_else(|| UiError::new("refused", "choose a folder for the recovery file"))?;
        check_recovery_dir(dir, paths.dir())?;
    }

    let mut opts = InitOptions::new(vault_name.clone());
    opts.with_recovery = with_recovery;
    // The slow part (key derivation) runs without holding the app state.
    let out = Vault::init(paths.clone(), &pass, opts)?;
    drop(pass);
    let uuid = out.vault.info()?.uuid;
    let key_text = match &out.recovery_key {
        Some(k) => Some(k.to_display()?.to_string()),
        None => None,
    };

    let was_empty = list.is_empty();
    let listed = list
        .add(paths.db(), &label)
        .and_then(|()| {
            if was_empty {
                list.set_default(&label)
            } else {
                Ok(())
            }
        })
        .and_then(|()| list.save());
    drop(out.vault);
    if listed.is_err() {
        return Err(UiError::new(
            "error",
            "the vault was created but could not be added to the list; use Add an existing vault",
        ));
    }

    let mut view = CreatedView {
        label,
        key: key_text,
        saved_file: None,
        saved_folder: None,
        synced_folder_warning: false,
        save_failed: false,
    };
    if let (Some(key), Some(dir)) = (&out.recovery_key, recovery_dir.as_deref()) {
        match write_recovery_file(dir, paths.dir(), key, &vault_name, &uuid, &today_ymd()) {
            Ok(w) => {
                view.saved_file = w.path.file_name().map(|n| n.to_string_lossy().into_owned());
                view.saved_folder = w.path.parent().map(shown);
                view.synced_folder_warning = w.synced_folder_warning;
            }
            Err(_) => view.save_failed = true,
        }
    }
    state
        .lock()?
        .create
        .get_or_insert_with(CreateSession::default)
        .key = out.recovery_key;
    Ok(view)
}

/// The person types the last four characters of the key back. Case and spaces do not matter.
#[tauri::command]
pub async fn create_confirm_key(state: State<'_, AppState>, typed: String) -> UiResult<()> {
    let mut s = state.lock()?;
    let c = s
        .create
        .as_mut()
        .ok_or_else(|| UiError::state("there is no recovery key to confirm"))?;
    let key = c
        .key
        .as_ref()
        .ok_or_else(|| UiError::state("there is no recovery key to confirm"))?;
    let last4 = key.last4()?;
    let want = last4.trim();
    if want.is_empty() || !want.eq_ignore_ascii_case(typed.trim()) {
        return Err(UiError::new(
            "refused",
            "those characters do not match the key",
        ));
    }
    c.key = None;
    Ok(())
}

/// Done (or cancelled): forget the folders and wipe any key still held.
#[tauri::command]
pub async fn create_finish(state: State<'_, AppState>) -> UiResult<()> {
    state.lock()?.create = None;
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    #[test]
    fn this_file_never_confirms_or_applies_a_plan() {
        let src = include_str!("create.rs");
        let code = src.split("#[cfg(test)]").next().unwrap();
        assert!(!code.contains("from_human_confirmation"));
        assert!(!code.contains("apply_merge"));
    }

    #[test]
    fn the_key_is_only_returned_by_create_vault() {
        let src = include_str!("create.rs");
        let code = src.split("#[cfg(test)]").next().unwrap();
        assert_eq!(code.matches("to_display").count(), 1);
    }
}

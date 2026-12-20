//! The vault picker and switcher: list known vaults, add an existing one, open one
//! with its passphrase, lock it, mark a default. Only one vault is open at a time; opening another
//! locks the one that was open (only after the new one has opened, so a wrong passphrase never
//! leaves you with nothing open).
//!
//! No business logic here: the list rules are `VaultList`, unlocking is `Vault::unlock`.

use proxydossier_core::{UnlockSecret, Vault, VaultPaths, VaultStatus};
use secrecy::SecretString;
use serde::Serialize;
use tauri::{AppHandle, State, WebviewWindow};
use tauri_plugin_dialog::DialogExt;

use crate::error::{UiError, UiResult};
use crate::state::{AppState, OpenVault, load_list};

#[derive(Debug, Serialize)]
pub struct VaultEntry {
    pub label: String,
    /// Shown so the person can tell vaults apart. Paths are local and never leave the app.
    pub path: String,
    pub is_default: bool,
    pub files_present: bool,
    pub is_open: bool,
}

#[derive(Debug, Serialize)]
pub struct VaultsView {
    pub entries: Vec<VaultEntry>,
    /// Label of the open vault, if any.
    pub open: Option<String>,
}

/// Counts and names only: what the sidebar and the main area show about the open vault.
#[derive(Debug, Serialize)]
pub struct OpenView {
    pub label: String,
    pub name: String,
    pub people: u64,
    pub notes: u64,
    pub sources: u64,
    pub change_sets: u64,
    pub has_recovery_slot: bool,
}

fn open_view(label: &str, s: &VaultStatus) -> OpenView {
    OpenView {
        label: label.to_string(),
        name: s.info.name.clone(),
        people: s.counts.people,
        notes: s.counts.notes,
        sources: s.counts.sources,
        change_sets: s.counts.change_sets,
        has_recovery_slot: s.has_recovery_slot,
    }
}

fn vaults_view(open: Option<&str>) -> UiResult<VaultsView> {
    let list = load_list()?;
    let entries = list
        .status()
        .into_iter()
        .map(|s| VaultEntry {
            is_open: open.is_some_and(|o| o.eq_ignore_ascii_case(&s.label)),
            label: s.label,
            path: s.db.display().to_string(),
            is_default: s.is_default,
            files_present: s.files_present,
        })
        .collect();
    Ok(VaultsView {
        entries,
        open: open.map(str::to_string),
    })
}

#[tauri::command]
pub async fn vault_list(state: State<'_, AppState>) -> UiResult<VaultsView> {
    let open = state.lock()?.open.as_ref().map(|o| o.label.clone());
    vaults_view(open.as_deref())
}

/// A file picked with "Add an existing vault", before it has a label.
#[derive(Debug, Serialize)]
pub struct PickedVault {
    pub file_name: String,
    pub folder_name: String,
}

/// Ask for an existing vault file (`main.pdv`). The path stays here; the page gets names to show.
#[tauri::command]
pub async fn vault_choose_existing(
    app: AppHandle,
    window: WebviewWindow,
    state: State<'_, AppState>,
) -> UiResult<Option<PickedVault>> {
    let picked = app
        .dialog()
        .file()
        .set_parent(&window)
        .set_title("Choose a vault file (main.pdv)")
        .add_filter("ProxyDossier vault", &["pdv"])
        .blocking_pick_file();
    let Some(picked) = picked else {
        return Ok(None);
    };
    let path = picked
        .into_path()
        .map_err(|_| UiError::new("refused", "that location cannot be used"))?;
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let folder_name = path
        .parent()
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    state.lock()?.pending_add = Some(path);
    Ok(Some(PickedVault {
        file_name,
        folder_name,
    }))
}

/// List the picked vault under `label`. The first vault listed becomes the default.
#[tauri::command]
pub async fn vault_add(
    state: State<'_, AppState>,
    label: String,
    make_default: bool,
) -> UiResult<VaultsView> {
    let mut s = state.lock()?;
    let path = s
        .pending_add
        .clone()
        .ok_or_else(|| UiError::state("choose a vault file first"))?;
    let mut list = load_list()?;
    let was_empty = list.is_empty();
    list.add(&path, &label)?;
    if make_default || was_empty {
        list.set_default(&label)?;
    }
    list.save()?;
    s.pending_add = None;
    let open = s.open.as_ref().map(|o| o.label.clone());
    drop(s);
    vaults_view(open.as_deref())
}

#[tauri::command]
pub async fn vault_set_default(state: State<'_, AppState>, label: String) -> UiResult<VaultsView> {
    let mut list = load_list()?;
    list.set_default(&label)?;
    list.save()?;
    let open = state.lock()?.open.as_ref().map(|o| o.label.clone());
    vaults_view(open.as_deref())
}

/// Open the listed vault `label` with its passphrase. If another vault was open, it is locked
/// once this one has opened.
#[tauri::command]
pub async fn vault_open(
    state: State<'_, AppState>,
    label: String,
    passphrase: String,
) -> UiResult<OpenView> {
    let passphrase = SecretString::from(passphrase);
    let list = load_list()?;
    let listed = list
        .find(&label)
        .ok_or_else(|| UiError::new("refused", "that vault is not on the list"))?
        .clone();
    let paths = VaultPaths::from_db_path(&listed.db);
    if !paths.exists() {
        return Err(UiError::new(
            "vault_missing",
            "the vault files are not at the listed location",
        ));
    }
    // The slow part (key derivation) runs without holding the app state.
    let vault = Vault::unlock(paths, UnlockSecret::Passphrase(&passphrase))?;
    drop(passphrase);
    let status = vault.status()?;
    let view = open_view(&listed.label, &status);
    let mut s = state.lock()?;
    s.close_vault();
    s.open = Some(OpenVault {
        vault,
        label: listed.label,
    });
    Ok(view)
}

#[tauri::command]
pub async fn vault_lock(state: State<'_, AppState>) -> UiResult<()> {
    state.lock()?.close_vault();
    Ok(())
}

/// The open vault's counts, or nothing when every vault is locked.
#[tauri::command]
pub async fn vault_status(state: State<'_, AppState>) -> UiResult<Option<OpenView>> {
    let s = state.lock()?;
    match &s.open {
        Some(o) => Ok(Some(open_view(&o.label, &o.vault.status()?))),
        None => Ok(None),
    }
}

#[derive(Debug, Serialize)]
pub struct BackedUp {
    pub folder: String,
    pub synced_folder_warning: bool,
}

/// "Back up …" before a merge: copy the open vault's database and key file into a folder the
/// person picks (core `backup`, which checkpoints first and refuses unsafe places).
#[tauri::command]
pub async fn vault_backup(
    app: AppHandle,
    window: WebviewWindow,
    state: State<'_, AppState>,
) -> UiResult<Option<BackedUp>> {
    state.lock()?.vault()?;
    let picked = app
        .dialog()
        .file()
        .set_parent(&window)
        .set_title("Choose a folder for the backup")
        .blocking_pick_folder();
    let Some(picked) = picked else {
        return Ok(None);
    };
    let dir = picked
        .into_path()
        .map_err(|_| UiError::new("refused", "that location cannot be used"))?;
    let s = state.lock()?;
    let out = s.vault()?.vault.backup(&dir)?;
    Ok(Some(BackedUp {
        folder: dir.display().to_string(),
        synced_folder_warning: out.synced_folder_warning,
    }))
}

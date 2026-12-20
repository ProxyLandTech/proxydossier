//! Share a copy of the open vault as one encrypted `.pdvault` file, and the copy
//! button for the transfer passphrase.
//!
//! The steps are core's: `prepare_handoff_export` builds the clean copy (only what is live; no
//! history), `seal` locks it under a generated six-word transfer passphrase. The desktop app
//! offers the generated phrase only (the recommended path in the CLI). The phrase is shown once;
//! it is kept in memory only until the person presses Done, so the copy button can reach it.

use proxydossier_core::vault::passphrase::generate_transfer_phrase;
use secrecy::ExposeSecret;
use serde::Serialize;
use tauri::{AppHandle, Manager, State, WebviewWindow};
use tauri_plugin_dialog::DialogExt;

use crate::clipboard;
use crate::error::{UiError, UiResult};
use crate::state::{AppState, ShareSession};

#[derive(Debug, Serialize)]
pub struct ShareView {
    pub vault_name: String,
    pub file_name: String,
    pub path: String,
    pub people: u64,
    pub notes: u64,
    pub sources: u64,
    pub attachments: u64,
    pub hidden_left_out: u64,
    pub deleted_notes_left_out: u64,
    pub person_fields_left_out: u64,
    pub reset_scopes: u64,
    pub unselected_left_out: u64,
    pub synced_folder_warning: bool,
}

#[derive(Debug, Serialize)]
pub struct SharedView {
    /// The transfer passphrase, as its words. Shown once.
    pub words: Vec<String>,
    pub file_name: String,
    pub path: String,
    pub synced_folder_warning: bool,
}

#[derive(Debug, Serialize)]
pub struct Copied {
    pub clear_after_seconds: u64,
}

/// A vault label made safe to use as a file name: letters, digits, spaces, dots, dashes and
/// underscores only, so the suggestion never contains a path separator or odd symbol.
pub(crate) fn file_stem(label: &str) -> String {
    let kept: String = label
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || matches!(c, ' ' | '.' | '-' | '_') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = kept.trim_matches(|c: char| c == ' ' || c == '.' || c == '-');
    if trimmed.is_empty() {
        "Vault copy".to_string()
    } else {
        trimmed.chars().take(60).collect()
    }
}

/// Ask where to save the file, then prepare the clean copy. Nothing is written to that place yet.
#[tauri::command]
pub async fn share_choose_file(
    app: AppHandle,
    window: WebviewWindow,
    state: State<'_, AppState>,
    person: Option<uuid::Uuid>,
) -> UiResult<Option<ShareView>> {
    let (suggested, vault_id) = {
        let s = state.lock()?;
        let open = s.vault()?;
        let name = if person.is_some() {
            "Shared selection"
        } else {
            &open.label
        };
        (format!("{}.pdvault", file_stem(name)), open.vault.uuid())
    };
    let mut dialog = app
        .dialog()
        .file()
        .set_parent(&window)
        .set_title("Save the vault copy as")
        .set_file_name(&suggested)
        .add_filter("ProxyDossier vault copy", &["pdvault"]);
    if let Ok(docs) = app.path().document_dir() {
        dialog = dialog.set_directory(docs);
    }
    let Some(picked) = dialog.blocking_save_file() else {
        return Ok(None);
    };
    let dest = picked
        .into_path()
        .map_err(|_| UiError::new("refused", "that location cannot be used"))?;

    let mut s = state.lock()?;
    s.share = None;
    let open = s.vault()?;
    if open.vault.uuid() != vault_id {
        return Err(UiError::state("the open vault changed"));
    }
    let selection = person
        .map(|p| proxydossier_core::HandoffSelection::Entities(vec![p]))
        .unwrap_or(proxydossier_core::HandoffSelection::All);
    let export = open.vault.prepare_handoff_selection(&dest, &selection)?;
    let sum = export.summary();
    let left = export.left_out();
    let view = ShareView {
        vault_name: sum.vault_name.clone(),
        file_name: export
            .destination()
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default(),
        path: export.destination().display().to_string(),
        people: sum.people,
        notes: sum.notes,
        sources: sum.sources,
        attachments: sum.attachments,
        hidden_left_out: left.hidden_entities,
        deleted_notes_left_out: left.deleted_notes,
        person_fields_left_out: left.person_fields,
        reset_scopes: left.reset_scopes,
        unselected_left_out: left.unselected_entities,
        synced_folder_warning: export.synced_folder_warning(),
    };
    s.share = Some(ShareSession {
        export: Some(export),
        phrase: None,
    });
    Ok(Some(view))
}

/// Generate the transfer passphrase and write the file.
#[tauri::command]
pub async fn share_create(state: State<'_, AppState>) -> UiResult<SharedView> {
    let mut s = state.lock()?;
    let share = s
        .share
        .as_mut()
        .ok_or_else(|| UiError::state("choose where to save the copy first"))?;
    let export = share
        .export
        .take()
        .ok_or_else(|| UiError::state("choose where to save the copy first"))?;
    let phrase = generate_transfer_phrase()?;
    export.check_transfer_passphrase(&phrase)?;
    let written = export.seal(&phrase)?;
    let words = phrase
        .expose_secret()
        .split(' ')
        .map(str::to_string)
        .collect();
    share.phrase = Some(phrase);
    Ok(SharedView {
        words,
        file_name: written
            .path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default(),
        path: written.path.display().to_string(),
        synced_folder_warning: written.synced_folder_warning,
    })
}

/// Copy the transfer passphrase; it is cleared from the clipboard after 30 seconds.
#[tauri::command]
pub async fn share_copy_phrase(state: State<'_, AppState>) -> UiResult<Copied> {
    let s = state.lock()?;
    let phrase = s
        .share
        .as_ref()
        .and_then(|sh| sh.phrase.as_ref())
        .ok_or_else(|| UiError::state("there is no passphrase to copy"))?;
    clipboard::copy_then_clear(phrase)?;
    Ok(Copied {
        clear_after_seconds: clipboard::CLEAR_AFTER.as_secs(),
    })
}

/// Done (or Cancel): forget the passphrase and any prepared copy that was not written.
#[tauri::command]
pub async fn share_finish(state: State<'_, AppState>) -> UiResult<()> {
    state.lock()?.share = None;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::file_stem;

    #[test]
    fn suggested_name_uses_the_label() {
        assert_eq!(file_stem("Work"), "Work");
        assert_eq!(file_stem("Field team"), "Field team");
    }

    #[test]
    fn suggested_name_has_no_separators_or_symbols() {
        assert_eq!(file_stem("a/b\\c:d"), "a-b-c-d");
        assert_eq!(file_stem("..."), "Vault copy");
        assert_eq!(file_stem("  "), "Vault copy");
    }
}

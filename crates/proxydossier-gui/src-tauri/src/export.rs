//! Prepare a structured plaintext export, then write only the prepared export after review.
use crate::{
    error::{UiError, UiResult},
    state::{AppState, ExportSession},
};
use proxydossier_core::{
    ExportFormat, ExportSelection, check_export_destination, vault::export::write_export_file,
};
use serde::Serialize;
use tauri::{AppHandle, State, WebviewWindow};
use tauri_plugin_dialog::DialogExt;
use uuid::Uuid;

#[derive(Serialize)]
pub struct ExportPreview {
    file: String,
    path: String,
    people: usize,
    aliases: usize,
    fields: usize,
    notes: usize,
    relationships: usize,
    sources: usize,
    citations: usize,
}

#[tauri::command]
pub async fn export_review(
    app: AppHandle,
    window: WebviewWindow,
    state: State<'_, AppState>,
    person: Uuid,
    format: String,
) -> UiResult<Option<ExportPreview>> {
    let format = match format.as_str() {
        "toml" => ExportFormat::Toml,
        "json" => ExportFormat::Json,
        _ => return Err(UiError::new("refused", "unknown export format")),
    };
    let (vault_id, name) = {
        let s = state.lock()?;
        let v = &s.vault()?.vault;
        (v.uuid(), v.person_detail(person, false)?.display_name)
    };
    let suggested = format!("{}{}", crate::share::file_stem(&name), format.suffix());
    let Some(picked) = app
        .dialog()
        .file()
        .set_parent(&window)
        .set_title("Save a plaintext export")
        .set_file_name(&suggested)
        .blocking_save_file()
    else {
        return Ok(None);
    };
    let path = picked
        .into_path()
        .map_err(|_| UiError::new("refused", "that location cannot be used"))?;
    let mut s = state.lock()?;
    s.export = None;
    let v = &s.vault()?.vault;
    if v.uuid() != vault_id {
        return Err(UiError::state("the open vault changed"));
    }
    let path = check_export_destination(&path, v.paths().dir(), format)?;
    let export = v.build_export(&ExportSelection::People(vec![person]), format)?;
    let sum = &export.summary;
    let review = ExportPreview {
        file: path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default(),
        path: path.display().to_string(),
        people: sum.people,
        aliases: sum.aliases,
        fields: sum.fields,
        notes: sum.notes,
        relationships: sum.relationships,
        sources: sum.sources,
        citations: sum.citations,
    };
    s.export = Some(ExportSession {
        vault: vault_id,
        path,
        export,
    });
    Ok(Some(review))
}

#[tauri::command]
pub async fn export_confirm(state: State<'_, AppState>) -> UiResult<()> {
    let mut s = state.lock()?;
    let held = s
        .export
        .take()
        .ok_or_else(|| UiError::state("review the export first"))?;
    let v = &s.vault()?.vault;
    if held.vault != v.uuid() {
        return Err(UiError::state("the open vault changed"));
    }
    write_export_file(&held.path, v.paths().dir(), &held.export)?;
    Ok(())
}

#[tauri::command]
pub async fn export_cancel(state: State<'_, AppState>) -> UiResult<()> {
    state.lock()?.export = None;
    Ok(())
}

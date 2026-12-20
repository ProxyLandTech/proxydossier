//! Native dialogs, drop target and read commands for attachments. The file paths stay in Rust.
use crate::{
    error::{UiError, UiResult},
    state::AppState,
};
use proxydossier_core::vault::attachments::{AttachmentPreview, AttachmentReview, AttachmentView};
use tauri::{AppHandle, DragDropEvent, Manager, State, WebviewWindow, Window, WindowEvent};
use tauri_plugin_dialog::DialogExt;
use uuid::Uuid;

fn id(value: &str) -> UiResult<Uuid> {
    Uuid::parse_str(value).map_err(|_| UiError::new("refused", "invalid attachment or person id"))
}

#[tauri::command]
pub async fn attachment_list(
    state: State<'_, AppState>,
    person: String,
) -> UiResult<Vec<AttachmentView>> {
    Ok(state
        .lock()?
        .vault()?
        .vault
        .list_attachments(id(&person)?)?)
}

#[tauri::command]
pub async fn attachment_choose(
    app: AppHandle,
    window: WebviewWindow,
    state: State<'_, AppState>,
    person: String,
    title: Option<String>,
) -> UiResult<Option<AttachmentReview>> {
    let who = id(&person)?;
    let vault_id = state.lock()?.vault()?.vault.uuid();
    let Some(picked) = app
        .dialog()
        .file()
        .set_parent(&window)
        .set_title("Choose a file to attach")
        .blocking_pick_file()
    else {
        return Ok(None);
    };
    let path = picked
        .into_path()
        .map_err(|_| UiError::new("refused", "that location cannot be used"))?;
    let mut s = state.lock()?;
    if s.vault()?.vault.uuid() != vault_id {
        return Err(UiError::state("the open vault changed"));
    }
    let plan = s
        .vault()?
        .vault
        .plan_attachment_add(who, &path, title.as_deref())?;
    let review = plan.review();
    s.attachment = Some(plan);
    Ok(Some(review))
}

/// The native drop event never exposes a filesystem capability to the page. A target is armed
/// only while its visible Sources card polls, and expires before a later unrelated drop.
pub fn window_event(window: &Window, event: &WindowEvent) {
    if let WindowEvent::DragDrop(DragDropEvent::Drop { paths, .. }) = event
        && let Some(path) = paths.first()
        && paths.len() == 1
        && let Ok(mut s) = window.state::<AppState>().lock()
        && let Some((who, at)) = s.attachment_drop_target
        && at.elapsed() < std::time::Duration::from_secs(2)
    {
        s.attachment_drop = Some((who, path.clone()));
    }
}

#[tauri::command]
pub async fn attachment_poll_drop(
    state: State<'_, AppState>,
    person: String,
) -> UiResult<Option<AttachmentReview>> {
    let who = id(&person)?;
    let mut s = state.lock()?;
    s.vault()?;
    s.attachment_drop_target = Some((who, std::time::Instant::now()));
    let Some((target, path)) = s.attachment_drop.take() else {
        return Ok(None);
    };
    if who != target || s.attachment.is_some() {
        return Ok(None);
    }
    let plan = s.vault()?.vault.plan_attachment_add(who, &path, None)?;
    let review = plan.review();
    s.attachment = Some(plan);
    Ok(Some(review))
}

#[tauri::command]
pub async fn attachment_remove_review(
    state: State<'_, AppState>,
    person: String,
    file: String,
) -> UiResult<AttachmentReview> {
    let mut s = state.lock()?;
    let plan = s
        .vault()?
        .vault
        .plan_attachment_remove(id(&person)?, id(&file)?)?;
    let review = plan.review();
    s.attachment = Some(plan);
    Ok(review)
}

#[tauri::command]
pub async fn attachment_cancel(state: State<'_, AppState>) -> UiResult<()> {
    state.lock()?.attachment = None;
    Ok(())
}

#[tauri::command]
pub async fn attachment_preview(
    state: State<'_, AppState>,
    person: String,
    file: String,
) -> UiResult<AttachmentPreview> {
    Ok(state
        .lock()?
        .vault()?
        .vault
        .preview_attachment(id(&person)?, id(&file)?)?)
}

#[tauri::command]
pub async fn attachment_save_copy(
    app: AppHandle,
    window: WebviewWindow,
    state: State<'_, AppState>,
    person: String,
    file: String,
    keep_metadata: bool,
) -> UiResult<bool> {
    let who = id(&person)?;
    let file = id(&file)?;
    let (vault_id, filename) = {
        let s = state.lock()?;
        let vault = &s.vault()?.vault;
        let view = vault
            .list_attachments(who)?
            .into_iter()
            .find(|a| a.uuid == file)
            .ok_or_else(|| UiError::state("attachment not found"))?;
        (vault.uuid(), view.original_name)
    };
    let Some(picked) = app
        .dialog()
        .file()
        .set_parent(&window)
        .set_title("Save a plaintext copy")
        .set_file_name(&filename)
        .blocking_save_file()
    else {
        return Ok(false);
    };
    let path = picked
        .into_path()
        .map_err(|_| UiError::new("refused", "that location cannot be used"))?;
    let s = state.lock()?;
    let vault = &s.vault()?.vault;
    if vault.uuid() != vault_id {
        return Err(UiError::state("the open vault changed"));
    }
    vault.save_attachment_copy(who, file, &path, keep_metadata)?;
    Ok(true)
}

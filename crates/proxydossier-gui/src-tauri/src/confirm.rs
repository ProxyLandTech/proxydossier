//! The one place in the desktop app where a confirmation exists.
//!
//! The merge confirm dialog shows the plan the person reviewed and, when they press "Merge",
//! sends back that plan's hash. The plan applied is the one held here, never one sent by the page,
//! and only if its hash is the one the person saw. A confirmation token is made in `mint`, and
//! only here (guard tests below and in every other file of this crate).

use proxydossier_core::plan::ConfirmToken;
use serde::Serialize;
use tauri::State;

use crate::error::{UiError, UiResult};
use crate::state::AppState;

#[derive(Debug, Serialize)]
pub struct MergeDone {
    pub people_created: u32,
    pub people_updated: u32,
    pub changed: bool,
}

/// Make a confirmation for one plan hash. Called only straight after a person confirmed it.
fn mint(plan_sha256: &str) -> ConfirmToken {
    ConfirmToken::from_human_confirmation(plan_sha256)
}

/// Apply the reviewed merge plan, which the person has just confirmed in the dialog.
#[tauri::command]
pub async fn merge_confirm(state: State<'_, AppState>, plan_sha256: String) -> UiResult<MergeDone> {
    let mut s = state.lock()?;
    let plan = s
        .merge
        .as_mut()
        .and_then(|m| m.plan.take())
        .ok_or_else(|| UiError::state("review the merge first"))?;
    if plan.sha256() != plan_sha256 {
        // The page confirmed something other than the plan held here. Nothing is written.
        return Err(proxydossier_core::CoreError::PlanMismatch.into());
    }
    if plan.is_empty() {
        s.merge = None;
        return Ok(MergeDone {
            people_created: 0,
            people_updated: 0,
            changed: false,
        });
    }
    let token = mint(plan.sha256());
    let confirmed = plan.confirm(token)?;
    let outcome = s.vault()?.vault.apply_merge(confirmed)?;
    s.merge = None;
    Ok(MergeDone {
        people_created: outcome.counts.people_created,
        people_updated: outcome.counts.people_updated,
        changed: outcome.change_set.is_some(),
    })
}

#[derive(Debug, Serialize)]
pub struct EditDone {
    /// The person the edit was about (the new person's id for an add).
    pub person: String,
    pub changed: bool,
}

/// Save the reviewed add or edit of one person, which the person has just confirmed in the
/// review dialog. Same rule as a merge: the plan saved is the one held here, and only
/// if its hash is the one the person saw.
#[tauri::command]
pub async fn edit_confirm(state: State<'_, AppState>, plan_sha256: String) -> UiResult<EditDone> {
    let mut s = state.lock()?;
    let held = s
        .edit
        .take()
        .ok_or_else(|| UiError::state("review the change first"))?;
    let plan = held.plan;
    if plan.sha256() != plan_sha256 {
        // The page confirmed something other than the plan held here. Nothing is written.
        return Err(proxydossier_core::CoreError::PlanMismatch.into());
    }
    let token = mint(plan.sha256());
    let confirmed = plan.confirm(token)?;
    let outcome = s.vault()?.vault.apply(confirmed)?;
    Ok(EditDone {
        person: outcome.person.hyphenated().to_string(),
        changed: outcome.change_set.is_some(),
    })
}

#[tauri::command]
pub async fn attachment_confirm(state: State<'_, AppState>, plan_sha256: String) -> UiResult<bool> {
    let mut s = state.lock()?;
    let plan = s
        .attachment
        .take()
        .ok_or_else(|| UiError::state("review the attachment first"))?;
    if plan.sha256() != plan_sha256 {
        return Err(proxydossier_core::CoreError::PlanMismatch.into());
    }
    let token = mint(plan.sha256());
    let confirmed = plan.confirm(token)?;
    Ok(s.vault()?.vault.apply_attachment(confirmed)?)
}

#[tauri::command]
pub async fn graph_confirm(state: State<'_, AppState>, plan_sha256: String) -> UiResult<()> {
    let mut s = state.lock()?;
    let plan = s
        .graph
        .take()
        .ok_or_else(|| UiError::state("review the relationship first"))?;
    if plan.sha256() != plan_sha256 {
        return Err(proxydossier_core::CoreError::PlanMismatch.into());
    }
    let token = mint(plan.sha256());
    let confirmed = plan.confirm(token)?;
    s.vault()?.vault.apply_graph(confirmed)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    fn body_of(text: &str) -> &str {
        text.split("#[cfg(test)]").next().unwrap()
    }

    /// Guard: exactly one mint, and nothing else in this crate can make or use a confirmation.
    #[test]
    fn only_this_file_mints_a_confirmation() {
        let body = body_of(include_str!("confirm.rs"));
        assert_eq!(
            body.matches(concat!("from_human_", "confirmation("))
                .count(),
            1
        );
        // Every confirm command goes through `mint`, and there are exactly two of them.
        assert_eq!(body.matches("mint(plan.sha256())").count(), 4);
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        for entry in std::fs::read_dir(src).unwrap() {
            let path = entry.unwrap().path();
            if path.file_name().unwrap() == "confirm.rs" {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            let body = body_of(&text);
            for bad in [
                concat!("from_human_", "confirmation"),
                concat!("Confirm", "Token"),
                concat!("apply_", "merge"),
                concat!(".app", "ly("),
            ] {
                assert!(!body.contains(bad), "{} must not use {bad}", path.display());
            }
        }
    }

    /// Guard: the plan's hash is checked against the one the person saw before the mint, and the
    /// merge is applied only after the mint.
    #[test]
    fn hash_is_checked_before_minting_and_applying() {
        let body = body_of(include_str!("confirm.rs"));
        let f = body.split("pub async fn merge_confirm(").nth(1).unwrap();
        let check = f.find("plan.sha256() != plan_sha256").unwrap();
        let mint_at = f.find("mint(plan.sha256())").unwrap();
        let apply_at = f.find(concat!("apply_", "merge(")).unwrap();
        assert!(check < mint_at && mint_at < apply_at);

        let f = body.split("pub async fn edit_confirm(").nth(1).unwrap();
        let f = f.split("#[tauri::command]").next().unwrap();
        let check = f.find("plan.sha256() != plan_sha256").unwrap();
        let mint_at = f.find("mint(plan.sha256())").unwrap();
        let apply_at = f.find(concat!(".app", "ly(confirmed)")).unwrap();
        assert!(check < mint_at && mint_at < apply_at);
    }
}

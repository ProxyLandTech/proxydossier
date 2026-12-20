//! ProxyDossier desktop app (Tauri v2). A thin layer over `proxydossier-core`: it shows
//! things and asks questions; every rule and every write is core's.
//!
//! * [`vaults`]: the vault picker at launch and the in-app switcher.
//! * [`merge`]: the Diff/Merge window: open a received copy, review, build a plan.
//! * [`confirm`]: the only place a confirmation is made and a merge or an edit is saved.
//! * [`people`]: the people list, sidebar counts, search, profile and history.
//! * [`edit`]: build and hold the plan for adding or changing a person;
//!   it is saved only by `confirm::edit_confirm`.
//! * [`share`]: share a copy of the vault, with the transfer-passphrase copy button.
//!
//! The web page can call only the commands listed in `build.rs` and allowed in
//! `capabilities/main-window.json`; it has no file, dialog, clipboard, shell or network access of
//! its own. Paths picked in native dialogs stay on this side.

mod attachments;
mod clipboard;
mod confirm;
mod create;
mod edit;
pub mod error;
mod export;
pub mod merge;
mod people;
mod share;
mod state;
mod vaults;

/// Start the app. Returns when the window is closed; the open vault is locked as the app state
/// is dropped.
pub fn run() -> Result<(), tauri::Error> {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(state::AppState::default())
        .on_window_event(attachments::window_event)
        .invoke_handler(tauri::generate_handler![
            vaults::vault_list,
            vaults::vault_choose_existing,
            vaults::vault_add,
            vaults::vault_set_default,
            vaults::vault_open,
            vaults::vault_lock,
            vaults::vault_status,
            vaults::vault_backup,
            merge::merge_choose_file,
            merge::merge_choose_bundle,
            merge::merge_open,
            merge::merge_review,
            merge::merge_cancel,
            confirm::merge_confirm,
            share::share_choose_file,
            share::share_create,
            share::share_copy_phrase,
            share::share_finish,
            create::create_defaults,
            create::create_choose_folder,
            create::create_vault,
            create::create_confirm_key,
            create::create_finish,
            people::people_list,
            people::person_get,
            people::people_counts,
            people::person_history,
            people::relationship_graph,
            people::graph_find,
            people::graph_link_review,
            people::graph_unlink_review,
            people::graph_cancel,
            confirm::graph_confirm,
            export::export_review,
            export::export_confirm,
            export::export_cancel,
            edit::field_types,
            edit::edit_review,
            edit::edit_cancel,
            confirm::edit_confirm,
            attachments::attachment_list,
            attachments::attachment_choose,
            attachments::attachment_poll_drop,
            attachments::attachment_remove_review,
            attachments::attachment_cancel,
            attachments::attachment_preview,
            attachments::attachment_save_copy,
            confirm::attachment_confirm,
        ])
        .run(tauri::generate_context!())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    /// Every command registered in `run` is in the allow list in `build.rs`, and the other way
    /// round, so the page can never reach a command that was not meant for it.
    #[test]
    fn registered_commands_match_the_allow_list() {
        let lib = include_str!("lib.rs").split("#[cfg(test)]").next().unwrap();
        let handler = lib.split("generate_handler![").nth(1).unwrap();
        let handler = handler.split(']').next().unwrap();
        let mut registered: Vec<&str> = handler
            .split(',')
            .filter_map(|s| s.trim().rsplit("::").next())
            .filter(|s| !s.is_empty())
            .collect();
        registered.sort_unstable();
        let build = include_str!("../build.rs");
        let list = build.split("const COMMANDS").nth(1).unwrap();
        let list = list
            .split("= &[")
            .nth(1)
            .unwrap()
            .split(']')
            .next()
            .unwrap();
        let mut allowed: Vec<&str> = list
            .split(',')
            .map(|s| s.trim().trim_matches('"'))
            .filter(|s| !s.is_empty())
            .collect();
        allowed.sort_unstable();
        assert_eq!(registered, allowed);
    }

    /// The page's capability grants the app's own commands and nothing else (no plugin or core
    /// permissions: no file system, dialog, shell, clipboard, opener or HTTP access).
    #[test]
    fn capability_grants_only_app_commands() {
        let cap: serde_json::Value =
            serde_json::from_str(include_str!("../capabilities/main-window.json")).unwrap();
        let perms = cap["permissions"].as_array().unwrap();
        assert!(!perms.is_empty());
        for p in perms {
            let p = p.as_str().unwrap();
            assert!(p.starts_with("allow-"), "unexpected permission {p}");
            assert!(!p.contains(':'), "plugin or core permission {p}");
        }
        assert_eq!(cap["windows"], serde_json::json!(["main"]));
    }

    /// The web front end never turns text into markup, so nothing read from a vault or a received
    /// file can run as code in the page.
    #[test]
    fn front_end_never_parses_markup() {
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../src");
        let mut seen = 0;
        let mut stack = vec![src];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    stack.push(path);
                    continue;
                }
                let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
                if !matches!(ext, "ts" | "js") {
                    continue;
                }
                seen += 1;
                let text = std::fs::read_to_string(&path).unwrap();
                for bad in [
                    "innerHTML",
                    "outerHTML",
                    "insertAdjacentHTML",
                    "document.write",
                    "eval(",
                    "new Function",
                    "DOMParser",
                    "createContextualFragment",
                ] {
                    assert!(!text.contains(bad), "{} uses {bad}", path.display());
                }
            }
        }
        assert!(seen > 0);
    }
}

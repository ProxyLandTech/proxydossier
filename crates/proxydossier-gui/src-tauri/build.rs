//! Only the commands named here can be called by the web page (Tauri app manifest). Keep this list
//! and `generate_handler!` in `src/lib.rs` the same (a test checks it), and grant each one in
//! `capabilities/main-window.json`.

const COMMANDS: &[&str] = &[
    "vault_list",
    "vault_choose_existing",
    "vault_add",
    "vault_set_default",
    "vault_open",
    "vault_lock",
    "vault_status",
    "vault_backup",
    "merge_choose_file",
    "merge_choose_bundle",
    "merge_open",
    "merge_review",
    "merge_cancel",
    "merge_confirm",
    "share_choose_file",
    "share_create",
    "share_copy_phrase",
    "share_finish",
    "create_defaults",
    "create_choose_folder",
    "create_vault",
    "create_confirm_key",
    "create_finish",
    "people_list",
    "person_get",
    "people_counts",
    "person_history",
    "relationship_graph",
    "graph_find",
    "graph_link_review",
    "graph_unlink_review",
    "graph_cancel",
    "graph_confirm",
    "export_review",
    "export_confirm",
    "export_cancel",
    "field_types",
    "edit_review",
    "edit_cancel",
    "edit_confirm",
    "attachment_list",
    "attachment_choose",
    "attachment_poll_drop",
    "attachment_remove_review",
    "attachment_cancel",
    "attachment_preview",
    "attachment_save_copy",
    "attachment_confirm",
];

fn main() {
    let attrs = tauri_build::Attributes::new()
        .app_manifest(tauri_build::AppManifest::new().commands(COMMANDS));
    if let Err(e) = tauri_build::try_build(attrs) {
        eprintln!("tauri build step failed: {e:#}");
        std::process::exit(1);
    }
}

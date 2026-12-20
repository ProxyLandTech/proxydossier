//! What the app holds between commands. One vault is open at a time; the merge and share
//! steps in progress belong to that vault and are dropped when it is locked or switched.
//!
//! Paths chosen in a native file dialog are kept here, on the Rust side. The web page only ever
//! names a vault by its listed label, so it cannot point the app at an arbitrary file.

use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard};

use proxydossier_core::vault::recovery::RecoveryKey;
use proxydossier_core::{HandoffExport, MergePlan, MergeProposal, Vault, VaultList};
use secrecy::SecretString;

use crate::error::{UiError, UiResult};

/// Where the list of known vaults is kept: the file named by `PD_VAULT_LIST` (a path, never a
/// secret; the same variable the CLI reads), otherwise `vaults.json` in the per-user folder.
pub fn list_file() -> UiResult<PathBuf> {
    std::env::var_os("PD_VAULT_LIST")
        .map(PathBuf::from)
        .or_else(VaultList::default_location)
        .ok_or_else(|| UiError::new("error", "cannot work out the per-user ProxyDossier folder"))
}

pub fn load_list() -> UiResult<VaultList> {
    Ok(VaultList::load(&list_file()?)?)
}

pub struct OpenVault {
    pub vault: Vault,
    pub label: String,
}

/// A merge in progress: the received file, then its proposal, then the reviewed plan.
pub struct MergeSession {
    pub file: PathBuf,
    pub file_name: String,
    pub proposal: Option<MergeProposal>,
    pub plan: Option<MergePlan>,
}

/// A hand-off export in progress. The phrase is kept only until the person presses Done, so the
/// copy button can reach it; it is wiped when this is dropped.
#[derive(Default)]
pub struct ShareSession {
    pub export: Option<HandoffExport>,
    pub phrase: Option<SecretString>,
}

/// A new vault being set up. The folders come from native folder dialogs and stay here. The
/// recovery key is kept only until the person has typed its last four characters back.
#[derive(Default)]
pub struct CreateSession {
    pub location: Option<PathBuf>,
    pub recovery_dir: Option<PathBuf>,
    pub key: Option<RecoveryKey>,
}

/// An add or edit of one person that has been reviewed and waits for Save. `person` is `None`
/// for a new person.
pub struct EditSession {
    pub person: Option<uuid::Uuid>,
    pub plan: proxydossier_core::plan::Plan,
}

pub struct ExportSession {
    pub vault: uuid::Uuid,
    pub path: PathBuf,
    pub export: proxydossier_core::PlaintextExport,
}

#[derive(Default)]
pub struct Session {
    pub open: Option<OpenVault>,
    /// The reviewed edit, if one is waiting for Save. Belongs to the open vault.
    pub edit: Option<EditSession>,
    pub attachment: Option<proxydossier_core::vault::attachments::AttachmentPlan>,
    pub graph: Option<proxydossier_core::vault::graph::GraphPlan>,
    pub export: Option<ExportSession>,
    pub attachment_drop_target: Option<(uuid::Uuid, std::time::Instant)>,
    pub attachment_drop: Option<(uuid::Uuid, PathBuf)>,
    /// A vault file picked with "Add an existing vault", waiting for its label.
    pub pending_add: Option<PathBuf>,
    pub merge: Option<MergeSession>,
    pub share: Option<ShareSession>,
    /// Creating a vault does not touch the open vault, so this is not dropped by `close_vault`.
    pub create: Option<CreateSession>,
}

impl Session {
    /// Lock the open vault and drop everything that belonged to it.
    pub fn close_vault(&mut self) {
        self.edit = None;
        self.attachment = None;
        self.graph = None;
        self.export = None;
        self.attachment_drop_target = None;
        self.attachment_drop = None;
        self.merge = None;
        self.share = None;
        self.open = None;
    }

    pub fn vault(&self) -> UiResult<&OpenVault> {
        self.open
            .as_ref()
            .ok_or_else(|| UiError::state("no vault is open"))
    }
}

#[derive(Default)]
pub struct AppState {
    inner: Mutex<Session>,
}

impl AppState {
    pub fn lock(&self) -> UiResult<MutexGuard<'_, Session>> {
        self.inner
            .lock()
            .map_err(|_| UiError::new("error", "the app hit an internal error; restart it"))
    }
}

//! Locating and unlocking the vault for a command. There is no session cache:
//! every command that needs the vault asks for the passphrase (or recovery key) itself.

use std::path::PathBuf;

use anyhow::{Result, anyhow};
use proxydossier_core::vault::recovery::RecoveryKey;
use proxydossier_core::{
    CoreError, Resolved, UnlockSecret, Vault, VaultList, VaultPaths, resolve_vault,
};

use crate::prompt;

/// Where the list of known vaults is kept: the file named by `PD_VAULT_LIST` (a path, never a
/// secret; for scripts and tests), otherwise `vaults.json` in the per-user ProxyDossier folder.
pub fn list_file() -> Option<PathBuf> {
    std::env::var_os("PD_VAULT_LIST")
        .map(PathBuf::from)
        .or_else(VaultList::default_location)
}

/// The vault files for a command that works on an EXISTING vault. `--vault` may be a database
/// file, a folder, or the label of a listed vault; with no `--vault`, the default listed vault is
/// used (or the per-user location when nothing is listed).
pub fn resolve_paths(path: Option<PathBuf>) -> Result<VaultPaths> {
    let base = std::env::current_dir()?;
    let list = list_file();
    let chosen = resolve_vault(
        list.as_deref(),
        path.as_deref().map(|p| p.as_os_str()),
        &base,
    )?;
    match chosen {
        Resolved::Listed(v) => Ok(VaultPaths::from_db_path(v.db)),
        Resolved::Path(p) => Ok(paths_from_path(p)),
        Resolved::Fallback => default_paths(),
    }
}

/// The vault files for a command that CREATES a vault (`init`, `vault import`). The value is
/// always a path or folder, never a label: a new vault has no label yet, and the listed default
/// must not decide where a new vault goes.
pub fn resolve_new_paths(path: Option<PathBuf>) -> Result<VaultPaths> {
    match path {
        Some(p) => Ok(paths_from_path(p)),
        None => default_paths(),
    }
}

fn paths_from_path(p: PathBuf) -> VaultPaths {
    if p.is_dir() {
        VaultPaths::in_dir(p)
    } else {
        VaultPaths::from_db_path(p)
    }
}

fn default_paths() -> Result<VaultPaths> {
    let dir = VaultPaths::default_dir()
        .ok_or_else(|| anyhow!("cannot work out the default vault folder; pass --vault <path>"))?;
    Ok(VaultPaths::in_dir(dir))
}

/// Find the vault, check it exists, then unlock it from a hidden terminal prompt.
pub fn open_vault(cli_vault: Option<PathBuf>, recovery: bool) -> Result<Vault> {
    prompt::require_tty()?;
    unlock_prompted(cli_vault, recovery)
}

/// Like [`open_vault`] for commands whose stdin carries data (`pd import -`): only a console
/// (terminal) is required, and the passphrase is still read from the console, never from stdin.
pub fn open_vault_via_console(cli_vault: Option<PathBuf>) -> Result<Vault> {
    prompt::require_console()?;
    unlock_prompted(cli_vault, false)
}

fn unlock_prompted(cli_vault: Option<PathBuf>, recovery: bool) -> Result<Vault> {
    let paths = resolve_paths(cli_vault)?;
    if !paths.exists() {
        return Err(CoreError::VaultMissing.into());
    }
    if recovery {
        let text = prompt::secret_text("Recovery key: ")?;
        let key = RecoveryKey::parse(&text)?;
        Ok(Vault::unlock(paths, UnlockSecret::Recovery(&key))?)
    } else {
        let pass = prompt::secret("Passphrase: ")?;
        Ok(Vault::unlock(paths, UnlockSecret::Passphrase(&pass))?)
    }
}

//! Vault-location guard.
//!
//! A vault must never live where SQLite's locking and WAL shared memory are unreliable, or where
//! a sync client could copy the database and its WAL separately:
//!
//! * the WSL boundary (`\\wsl$\…`, `\\wsl.localhost\…` from Windows; drvfs / 9p from Linux),
//! * network storage (UNC paths and mapped network drives, NFS / SMB / CIFS),
//! * cloud-synced folders (OneDrive, Dropbox, Google Drive, iCloud Drive, …).
//!
//! Detection is path- and mount-table based, with no `unsafe` and no extra dependencies. It is a
//! safety net with known limits (documented per platform below), not a security boundary.

use std::fmt;
use std::path::{Path, PathBuf};

use crate::error::{CoreError, Result};

/// Why a location was refused. Fixed strings only — no paths in messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathRefusal {
    WslBoundary,
    NetworkStorage,
    CloudSynced,
}

impl fmt::Display for PathRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            PathRefusal::WslBoundary => {
                "it is across the WSL boundary; keep the vault on the same side that runs pd"
            }
            PathRefusal::NetworkStorage => {
                "it is on network storage, where database locking is unreliable"
            }
            PathRefusal::CloudSynced => {
                "it is inside a cloud-synced folder, which can corrupt a live database; \
                 use export / import to move a vault between machines"
            }
        })
    }
}

/// Refuse a vault database path in a forbidden location. `db_path` need not exist yet: the
/// nearest existing ancestor directory is checked.
///
/// Platform notes: Windows mapped drives are caught because `canonicalize` resolves them to UNC
/// paths. macOS network file systems are not detected (no mount-table access without `unsafe`);
/// the cloud-folder name check still applies there.
pub fn check_vault_location(db_path: &Path) -> Result<()> {
    let roots = sync_roots_from_env();
    if let Some(r) = classify_path(&db_path.to_string_lossy(), &roots) {
        return Err(CoreError::PathRefused(r));
    }
    let probe = nearest_existing_dir(db_path)?;
    if let Some(r) = classify_path(&probe.to_string_lossy(), &roots) {
        return Err(CoreError::PathRefused(r));
    }
    #[cfg(target_os = "linux")]
    if let Some(r) = linux_mount_refusal(&probe) {
        return Err(CoreError::PathRefused(r));
    }
    Ok(())
}

/// True if `path` (file or directory, need not exist) sits in a cloud-synced folder. Used to warn
/// — not refuse — when placing the recovery file.
pub fn is_cloud_synced(path: &Path) -> bool {
    let roots = sync_roots_from_env();
    let raw = classify_path(&path.to_string_lossy(), &roots);
    let canon = nearest_existing_dir(path)
        .ok()
        .and_then(|p| classify_path(&p.to_string_lossy(), &roots));
    matches!(raw, Some(PathRefusal::CloudSynced)) || matches!(canon, Some(PathRefusal::CloudSynced))
}

fn nearest_existing_dir(path: &Path) -> Result<PathBuf> {
    let mut cur: Option<&Path> = Some(
        path.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new(".")),
    );
    if path.is_dir() {
        cur = Some(path);
    }
    while let Some(p) = cur {
        if p.is_dir() {
            return Ok(std::fs::canonicalize(p)?);
        }
        cur = p.parent();
    }
    Err(CoreError::Io(std::io::ErrorKind::NotFound))
}

fn sync_roots_from_env() -> Vec<String> {
    ["OneDrive", "OneDriveConsumer", "OneDriveCommercial"]
        .iter()
        .filter_map(|k| std::env::var(k).ok())
        .filter(|v| !v.trim().is_empty())
        .collect()
}

fn norm(s: &str) -> String {
    s.replace('\\', "/").to_lowercase()
}

/// Pure path classifier (unit-tested with synthetic Windows and Unix strings).
pub(crate) fn classify_path(path: &str, sync_roots: &[String]) -> Option<PathRefusal> {
    let lower = norm(path);
    let stripped = lower.strip_prefix("//?/").unwrap_or(&lower);

    // UNC: `//host/share/…`, verbatim `//?/unc/host/share/…`.
    let unc_host = if let Some(rest) = stripped.strip_prefix("unc/") {
        rest.split('/').next()
    } else if lower.starts_with("//") && !lower.starts_with("//?/") && !lower.starts_with("//./") {
        lower[2..].split('/').next()
    } else {
        None
    };
    if let Some(host) = unc_host {
        return Some(if host == "wsl$" || host.starts_with("wsl.localhost") {
            PathRefusal::WslBoundary
        } else {
            PathRefusal::NetworkStorage
        });
    }

    for root in sync_roots {
        let r = norm(root);
        let r = r.strip_prefix("//?/").unwrap_or(&r).trim_end_matches('/');
        if !r.is_empty() && (stripped == r || stripped.starts_with(&format!("{r}/"))) {
            return Some(PathRefusal::CloudSynced);
        }
    }
    if stripped.split('/').any(is_cloud_component) {
        return Some(PathRefusal::CloudSynced);
    }
    None
}

/// Folder names used by the common sync clients (already lower-cased).
fn is_cloud_component(c: &str) -> bool {
    c == "onedrive"
        || c.starts_with("onedrive - ")
        || c.starts_with("onedrive-")
        || c == "dropbox"
        || c.starts_with("dropbox (")
        || c.starts_with("google drive")
        || c.starts_with("googledrive")
        || c == "my drive"
        || c == "icloud drive"
        || c == "iclouddrive"
        || c == "mobile documents"
        || c == "cloudstorage"
        || c.starts_with("pcloud")
        || c == "nextcloud"
        || c == "owncloud"
}

#[cfg(target_os = "linux")]
fn linux_mount_refusal(canon: &Path) -> Option<PathRefusal> {
    let info = std::fs::read_to_string("/proc/self/mountinfo").ok()?;
    let fstype = mount_fstype_for(canon, &info)?;
    refusal_for_fstype(&fstype)
}

/// Map a Linux file-system type to a refusal. 9p / drvfs are the WSL (and some VM) boundary.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn refusal_for_fstype(fstype: &str) -> Option<PathRefusal> {
    match fstype {
        "9p" | "drvfs" => Some(PathRefusal::WslBoundary),
        "nfs" | "nfs4" | "cifs" | "smb3" | "smbfs" | "ncpfs" | "afs" | "davfs" | "fuse.sshfs" => {
            Some(PathRefusal::NetworkStorage)
        }
        _ => None,
    }
}

/// Find the file-system type of the longest mount point containing `path` in a
/// `/proc/self/mountinfo` listing.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn mount_fstype_for(path: &Path, mountinfo: &str) -> Option<String> {
    let mut best: Option<(usize, String)> = None;
    for line in mountinfo.lines() {
        let fields: Vec<&str> = line.split(' ').collect();
        let sep = fields.iter().position(|f| *f == "-")?;
        let mount_point = unescape_mountinfo(fields.get(4)?);
        let fstype = (*fields.get(sep + 1)?).to_string();
        let mp = Path::new(&mount_point);
        if path.starts_with(mp) {
            let depth = mp.components().count();
            if best.as_ref().is_none_or(|(d, _)| depth >= *d) {
                best = Some((depth, fstype));
            }
        }
    }
    best.map(|(_, t)| t)
}

#[cfg(any(target_os = "linux", test))]
fn unescape_mountinfo(s: &str) -> String {
    s.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(p: &str) -> Option<PathRefusal> {
        classify_path(p, &[])
    }

    #[test]
    fn wsl_and_network_paths_are_refused() {
        assert_eq!(
            c(r"\\wsl$\Ubuntu-24.04\home\example\v"),
            Some(PathRefusal::WslBoundary)
        );
        assert_eq!(
            c(r"\\wsl.localhost\Ubuntu\home\x"),
            Some(PathRefusal::WslBoundary)
        );
        assert_eq!(
            c(r"\\?\UNC\wsl$\Ubuntu\home\x"),
            Some(PathRefusal::WslBoundary)
        );
        assert_eq!(c(r"\\nas\share\vault"), Some(PathRefusal::NetworkStorage));
        assert_eq!(
            c(r"\\?\UNC\nas\share\vault"),
            Some(PathRefusal::NetworkStorage)
        );
    }

    #[test]
    fn local_paths_are_allowed() {
        assert_eq!(c(r"C:\Users\Alice\AppData\Local\ProxyDossier"), None);
        assert_eq!(
            c(r"\\?\C:\Users\Alice\Documents\ProxyLand Dev Projects"),
            None
        );
        assert_eq!(c("/home/alice/.local/share/proxydossier"), None);
        assert_eq!(
            c("/Users/alice/Library/Application Support/ProxyDossier"),
            None
        );
        assert_eq!(c(r"\\.\PhysicalDrive0"), None);
    }

    #[test]
    fn cloud_synced_folders_are_refused() {
        for p in [
            r"C:\Users\Alice\OneDrive\Documents\v",
            r"C:\Users\Alice\OneDrive - Contoso\v",
            r"C:\Users\Alice\Dropbox\v",
            "/Users/alice/Library/CloudStorage/Dropbox/v",
            "/Users/alice/Library/Mobile Documents/com~apple~CloudDocs/v",
            r"G:\My Drive\v",
            "/home/alice/Google Drive/v",
            "/home/alice/Nextcloud/v",
        ] {
            assert_eq!(c(p), Some(PathRefusal::CloudSynced), "{p}");
        }
    }

    #[test]
    fn onedrive_env_root_is_refused_even_if_redirected() {
        let roots = vec![r"D:\Cloud\Sync".to_string()];
        assert_eq!(
            classify_path(r"\\?\D:\Cloud\Sync\Documents\v", &roots),
            Some(PathRefusal::CloudSynced)
        );
        assert_eq!(classify_path(r"D:\Cloud\SyncOther\v", &roots), None);
    }

    #[test]
    fn similar_names_are_not_false_positives() {
        assert_eq!(c("/home/alice/onedrivefan/v"), None);
        assert_eq!(c("/home/alice/dropbox-notes/v"), None);
    }

    #[test]
    fn mountinfo_longest_mount_wins() {
        let info = "\
22 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw
40 22 0:35 / /mnt/c rw,noatime - 9p C:\\134 rw,aname=drvfs
41 40 8:2 / /mnt/c/local rw - ext4 /dev/sdb1 rw
42 22 0:36 / /mnt/with\\040space rw - cifs //nas/x rw";
        assert_eq!(
            mount_fstype_for(Path::new("/home/a/v"), info).as_deref(),
            Some("ext4")
        );
        assert_eq!(
            mount_fstype_for(Path::new("/mnt/c/Users/a"), info).as_deref(),
            Some("9p")
        );
        assert_eq!(
            mount_fstype_for(Path::new("/mnt/c/local/v"), info).as_deref(),
            Some("ext4")
        );
        assert_eq!(
            mount_fstype_for(Path::new("/mnt/with space/v"), info).as_deref(),
            Some("cifs")
        );
        assert_eq!(refusal_for_fstype("9p"), Some(PathRefusal::WslBoundary));
        assert_eq!(
            refusal_for_fstype("cifs"),
            Some(PathRefusal::NetworkStorage)
        );
        assert_eq!(refusal_for_fstype("ext4"), None);
    }
}

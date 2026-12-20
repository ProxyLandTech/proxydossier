//! Recovery key and recovery file.
//!
//! * Key: 32 random bytes shown as `PDRK1-` + 52 Crockford base32 characters. It is a full-entropy
//!   secret, so it wraps the DEK directly (no password stretching).
//! * File: `ProxyDossier-Recovery-<vault name>-<date>.pdrk.txt`, plain text. It
//!   is never written inside the vault folder or a git repository, never overwrites a file, and is
//!   created owner-only (mode 0600 on Unix; on Windows it inherits the user-profile ACL).

use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use data_encoding::{Encoding, Specification};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::db::fsguard;
use crate::error::{CoreError, Result};
use crate::vault::VaultName;

pub const PREFIX: &str = "PDRK1-";
pub const KEY_BYTES: usize = 32;
/// 32 bytes = 256 bits → ceil(256 / 5) base32 characters.
const BODY_CHARS: usize = 52;

/// A recovery key. Wiped on drop; `Debug` never prints it.
pub struct RecoveryKey(Zeroizing<[u8; KEY_BYTES]>);

impl std::fmt::Debug for RecoveryKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RecoveryKey(<redacted>)")
    }
}

fn crockford() -> Result<Encoding> {
    let mut spec = Specification::new();
    spec.symbols.push_str("0123456789ABCDEFGHJKMNPQRSTVWXYZ");
    // Crockford: O → 0, I and L → 1 (input is upper-cased first).
    spec.translate.from.push_str("OIL");
    spec.translate.to.push_str("011");
    spec.check_trailing_bits = true; // canonical: one text per key
    spec.encoding().map_err(|_| CoreError::Crypto)
}

impl RecoveryKey {
    pub fn generate() -> Result<Self> {
        let mut k = Zeroizing::new([0u8; KEY_BYTES]);
        getrandom::fill(&mut k[..]).map_err(|_| CoreError::Crypto)?;
        Ok(Self(k))
    }

    pub(crate) fn from_bytes(bytes: [u8; KEY_BYTES]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub(crate) fn bytes(&self) -> &[u8; KEY_BYTES] {
        &self.0
    }

    /// `PDRK1-…`, exactly as the user must keep it. The caller decides where it is shown.
    pub fn to_display(&self) -> Result<Zeroizing<String>> {
        let enc = crockford()?;
        let mut body = Zeroizing::new(vec![0u8; enc.encode_len(KEY_BYTES)]);
        enc.encode_mut(&self.0[..], &mut body[..]);
        let mut out = String::with_capacity(PREFIX.len() + body.len());
        out.push_str(PREFIX);
        out.push_str(std::str::from_utf8(&body).map_err(|_| CoreError::Crypto)?);
        Ok(Zeroizing::new(out))
    }

    /// The last four characters, for the "type them back" confirmation at init.
    pub fn last4(&self) -> Result<Zeroizing<String>> {
        let full = self.to_display()?;
        Ok(Zeroizing::new(full[full.len() - 4..].to_string()))
    }

    /// Parse user input. Case-insensitive; Crockford look-alikes (O, I, L) are accepted; the
    /// length, prefix and trailing bits must be exact.
    pub fn parse(input: &str) -> Result<Self> {
        let upper = Zeroizing::new(input.trim().to_ascii_uppercase());
        let body = upper
            .strip_prefix(PREFIX)
            .ok_or(CoreError::InvalidRecoveryKey)?;
        if body.len() != BODY_CHARS || !body.is_ascii() {
            return Err(CoreError::InvalidRecoveryKey);
        }
        let enc = crockford()?;
        let mut decoded = Zeroizing::new(
            enc.decode(body.as_bytes())
                .map_err(|_| CoreError::InvalidRecoveryKey)?,
        );
        if decoded.len() != KEY_BYTES {
            return Err(CoreError::InvalidRecoveryKey);
        }
        let mut bytes = [0u8; KEY_BYTES];
        bytes.copy_from_slice(&decoded);
        decoded.zeroize();
        let key = Self::from_bytes(bytes);
        bytes.zeroize();
        Ok(key)
    }
}

/// `ProxyDossier-Recovery-<vault name>-<YYYY-MM-DD>.pdrk.txt`
pub fn recovery_file_name(name: &VaultName, date: &str) -> String {
    format!(
        "ProxyDossier-Recovery-{}-{}.pdrk.txt",
        name.file_component(),
        date
    )
}

/// Plain-English contents: key, vault name, vault UUID and handling instructions.
pub fn render_recovery_file(
    key: &RecoveryKey,
    name: &VaultName,
    vault_uuid: &Uuid,
    date: &str,
) -> Result<Zeroizing<String>> {
    let shown = key.to_display()?;
    let text = format!(
        "PROXYDOSSIER VAULT RECOVERY KEY\n\
         ===============================\n\
         \n\
         Recovery key : {key}\n\
         Vault name   : {name}\n\
         Vault ID     : {id}\n\
         Created      : {date}\n\
         \n\
         WHAT THIS IS\n\
         This key can unlock the vault above if you forget its passphrase. Anyone who has both\n\
         this key and the vault files can read everything in the vault.\n\
         \n\
         HOW TO KEEP IT SAFE\n\
         - Store this file somewhere private and separate from the vault and its backups\n\
           (for example an encrypted drive, or printed and locked away).\n\
         - Do not email it, upload it, put it in a synced or shared folder, or commit it to git.\n\
         - Once it is stored safely, delete any other copy.\n\
         - If this key may have been seen by someone else, run `pd vault rotate-key`.\n\
         \n\
         ProxyDossier cannot recover a vault without the passphrase or this key.\n",
        key = &**shown,
        name = name.as_str(),
        id = vault_uuid.hyphenated(),
    );
    Ok(Zeroizing::new(text))
}

#[derive(Debug)]
pub struct RecoveryFileWritten {
    pub path: PathBuf,
    /// The chosen folder looks cloud-synced: warn the user (not an error).
    pub synced_folder_warning: bool,
}

/// Today's UTC date as `YYYY-MM-DD` (used in the recovery file name and body).
pub fn today_ymd() -> String {
    let d = time::OffsetDateTime::now_utc().date();
    format!("{:04}-{:02}-{:02}", d.year(), u8::from(d.month()), d.day())
}

/// Check that `dir` is an acceptable place for the recovery file and return its canonical form.
/// Refuses anything inside the vault folder or inside a git repository.
pub fn check_recovery_dir(dir: &Path, vault_dir: &Path) -> Result<PathBuf> {
    let dir = std::fs::canonicalize(dir)?;
    if !dir.is_dir() {
        return Err(CoreError::RecoveryFileRefused("it is not a folder"));
    }
    if let Ok(vd) = std::fs::canonicalize(vault_dir)
        && dir.starts_with(&vd)
    {
        return Err(CoreError::RecoveryFileRefused(
            "it is inside the vault folder; keep it apart from the vault",
        ));
    }
    if dir.ancestors().any(|a| a.join(".git").exists()) {
        return Err(CoreError::RecoveryFileRefused(
            "it is inside a git repository",
        ));
    }
    Ok(dir)
}

/// Write the recovery file into `dir` (checked with [`check_recovery_dir`]). Never overwrites,
/// and creates the file owner-only on Unix.
pub fn write_recovery_file(
    dir: &Path,
    vault_dir: &Path,
    key: &RecoveryKey,
    name: &VaultName,
    vault_uuid: &Uuid,
    date: &str,
) -> Result<RecoveryFileWritten> {
    let dir = check_recovery_dir(dir, vault_dir)?;
    let path = dir.join(recovery_file_name(name, date));
    let text = render_recovery_file(key, name, vault_uuid, date)?;

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true); // never overwrite
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&path)?;
    f.write_all(text.as_bytes())?;
    f.sync_all()?;

    Ok(RecoveryFileWritten {
        synced_folder_warning: fsguard::is_cloud_synced(&dir),
        path,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_parse_roundtrip_and_shape() {
        let k = RecoveryKey::generate().unwrap();
        let s = k.to_display().unwrap();
        assert!(s.starts_with("PDRK1-"));
        assert_eq!(s.len(), PREFIX.len() + BODY_CHARS);
        assert!(s[PREFIX.len()..].bytes().all(|b| b.is_ascii_digit()
            || (b.is_ascii_uppercase() && !matches!(b, b'I' | b'L' | b'O' | b'U'))));
        let back = RecoveryKey::parse(&s).unwrap();
        assert_eq!(back.bytes(), k.bytes());
        assert_eq!(k.last4().unwrap().as_str(), &s[s.len() - 4..]);
    }

    #[test]
    fn parse_is_lenient_on_case_and_lookalikes_but_strict_on_shape() {
        let k = RecoveryKey::from_bytes([0u8; KEY_BYTES]);
        let s = k.to_display().unwrap();
        assert_eq!(&s[PREFIX.len()..], "0".repeat(BODY_CHARS));
        // lower case, and the look-alike letter O for 0
        let sloppy = format!("pdrk1-{}", "o".repeat(BODY_CHARS));
        assert_eq!(RecoveryKey::parse(&sloppy).unwrap().bytes(), k.bytes());
        for bad in [
            "",
            "PDRK1-",
            &format!("PDRK2-{}", "0".repeat(BODY_CHARS)),
            &format!("PDRK1-{}", "0".repeat(BODY_CHARS - 1)),
            &format!("PDRK1-{}", "0".repeat(BODY_CHARS + 1)),
            &format!("PDRK1-{}U", "0".repeat(BODY_CHARS - 1)), // U is not in the alphabet
            // non-zero trailing bits: not the canonical text of any key
            &format!("PDRK1-{}Z", "0".repeat(BODY_CHARS - 1)),
        ] {
            assert!(
                matches!(RecoveryKey::parse(bad), Err(CoreError::InvalidRecoveryKey)),
                "{bad}"
            );
        }
    }

    #[test]
    fn debug_never_prints_the_key() {
        let k = RecoveryKey::generate().unwrap();
        assert_eq!(format!("{k:?}"), "RecoveryKey(<redacted>)");
    }

    #[test]
    fn recovery_file_rules() {
        let name = VaultName::new("Case Files").unwrap();
        let id = Uuid::now_v7();
        let key = RecoveryKey::generate().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let vault_dir = tmp.path().join("vault");
        let out_dir = tmp.path().join("keep");
        std::fs::create_dir_all(vault_dir.join("nested")).unwrap();
        std::fs::create_dir_all(&out_dir).unwrap();

        // written, with the key, vault id and the expected name; owner-only on Unix
        let w = write_recovery_file(&out_dir, &vault_dir, &key, &name, &id, "2026-12-16").unwrap();
        assert_eq!(
            w.path.file_name().unwrap().to_str().unwrap(),
            "ProxyDossier-Recovery-Case-Files-2026-12-16.pdrk.txt"
        );
        let body = std::fs::read_to_string(&w.path).unwrap();
        assert!(body.contains(key.to_display().unwrap().as_str()));
        assert!(body.contains(&id.hyphenated().to_string()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&w.path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        // never overwrites
        assert!(matches!(
            write_recovery_file(&out_dir, &vault_dir, &key, &name, &id, "2026-12-16"),
            Err(CoreError::Io(std::io::ErrorKind::AlreadyExists))
        ));
        // not inside the vault folder
        assert!(matches!(
            write_recovery_file(
                &vault_dir.join("nested"),
                &vault_dir,
                &key,
                &name,
                &id,
                "2026-12-17"
            ),
            Err(CoreError::RecoveryFileRefused(_))
        ));
        // not inside a git repository
        let repo = tmp.path().join("repo");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::create_dir_all(repo.join("docs")).unwrap();
        assert!(matches!(
            write_recovery_file(
                &repo.join("docs"),
                &vault_dir,
                &key,
                &name,
                &id,
                "2026-12-17"
            ),
            Err(CoreError::RecoveryFileRefused(_))
        ));
    }
}

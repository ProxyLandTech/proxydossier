//! What the web page is told when a command fails: a short kind it can act on and a fixed
//! message. Core errors never carry field values, paths or secrets, and
//! nothing in this file adds any.

use proxydossier_core::CoreError;
use serde::Serialize;

#[derive(Debug, Serialize, thiserror::Error)]
#[error("{message}")]
pub struct UiError {
    /// One of: `unlock`, `handoff_open`, `vault_missing`, `conflict`, `refused`, `state`, `error`.
    pub kind: &'static str,
    pub message: String,
}

pub type UiResult<T> = Result<T, UiError>;

impl UiError {
    pub fn new(kind: &'static str, message: &'static str) -> Self {
        Self {
            kind,
            message: message.to_string(),
        }
    }

    /// The page asked for something the current screen should not allow (for example a merge
    /// step with no vault open). Fixed text only.
    pub fn state(message: &'static str) -> Self {
        Self::new("state", message)
    }
}

impl From<CoreError> for UiError {
    fn from(e: CoreError) -> Self {
        let kind = match &e {
            CoreError::Unlock => "unlock",
            CoreError::HandoffOpen => "handoff_open",
            CoreError::VaultMissing => "vault_missing",
            CoreError::Conflict(_) | CoreError::PlanMismatch => "conflict",
            CoreError::Validation(_)
            | CoreError::ListRefused(_)
            | CoreError::MergeRefused(_)
            | CoreError::HandoffRefused(_)
            | CoreError::HandoffPassphrase(_)
            | CoreError::InvalidName
            | CoreError::PathRefused(_)
            | CoreError::BackupRefused(_)
            | CoreError::ExportRefused(_)
            | CoreError::RecoveryFileRefused(_)
            | CoreError::VaultExists
            | CoreError::PassphraseTooShort { .. } => "refused",
            _ => "error",
        };
        // Core reports a file problem as a bare kind. Say it in plain English, with no path.
        let message = match &e {
            CoreError::Io(std::io::ErrorKind::NotFound) => {
                "That file or folder could not be found. It may have been moved or deleted."
                    .to_string()
            }
            CoreError::Io(std::io::ErrorKind::PermissionDenied) => {
                "ProxyDossier is not allowed to use that location. Pick another folder.".to_string()
            }
            CoreError::Io(_) => "That file or folder could not be read or written.".to_string(),
            other => other.to_string(),
        };
        Self { kind, message }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn wrong_passphrase_is_generic() {
        let e = UiError::from(CoreError::Unlock);
        assert_eq!(e.kind, "unlock");
        assert!(e.message.contains("wrong passphrase"));
    }

    #[test]
    fn missing_file_is_plain_english() {
        let e = UiError::from(CoreError::Io(std::io::ErrorKind::NotFound));
        assert!(e.message.contains("could not be found"));
        assert!(!e.message.contains("i/o"));
        let e = UiError::from(CoreError::Io(std::io::ErrorKind::PermissionDenied));
        assert!(e.message.contains("not allowed"));
        let e = UiError::from(CoreError::Io(std::io::ErrorKind::Other));
        assert!(e.message.contains("could not be read"));
    }

    #[test]
    fn serializes_kind_and_message_only() {
        let v = serde_json::to_value(UiError::state("no vault is open")).unwrap();
        assert_eq!(v["kind"], "state");
        assert_eq!(v.as_object().unwrap().len(), 2);
    }
}

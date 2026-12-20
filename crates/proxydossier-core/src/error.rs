use thiserror::Error;

use crate::db::fsguard::PathRefusal;

/// Core error type. Carries ids and kinds only — never field values.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("database error ({0})")]
    Db(#[from] rusqlite::Error),

    #[error(
        "vault schema version {found} is newer than this pd supports ({supported}); upgrade pd"
    )]
    SchemaTooNew { found: u32, supported: u32 },

    #[error("bundled SQLite {found} is older than the required {required}")]
    SqliteTooOld {
        found: String,
        required: &'static str,
    },

    #[error("SQLCipher is not active on this connection")]
    CipherMissing,

    #[error("file is not a ProxyDossier vault or the key is wrong")]
    NotAVault,

    /// Deliberately generic: a wrong passphrase, a wrong recovery key and a damaged or
    /// tampered key file are indistinguishable to the caller.
    #[error("could not unlock the vault: wrong passphrase or recovery key, or damaged key file")]
    Unlock,

    #[error("a vault already exists at this location")]
    VaultExists,

    #[error("no vault found at this location")]
    VaultMissing,

    #[error("this location cannot hold a vault: {0}")]
    PathRefused(PathRefusal),

    #[error("passphrase is too weak (strength {score} of 4; at least {required} is required)")]
    WeakPassphrase { score: u8, required: u8 },

    #[error("passphrase is too short (at least {min} characters)")]
    PassphraseTooShort { min: usize },

    #[error("invalid vault name (1-64 characters: letters, digits, space, '.', '_' or '-')")]
    InvalidName,

    #[error("invalid recovery key")]
    InvalidRecoveryKey,

    #[error("key-derivation settings are below the minimum (64 MiB, 3 passes, 1 lane)")]
    WeakKdfParams,

    #[error("cannot write the recovery file there: {0}")]
    RecoveryFileRefused(&'static str),

    #[error("cannot replace the vault key: {0}")]
    RotationRefused(&'static str),

    #[error("cannot write the export there: {0}")]
    ExportRefused(&'static str),

    #[error("cannot write the backup there: {0}")]
    BackupRefused(&'static str),

    #[error("the new passphrase is the same as the current one")]
    PassphraseUnchanged,

    /// A hand-off (`.pdvault`) cannot go ahead. Fixed text only: no paths, no values.
    #[error("the hand-off cannot go ahead: {0}")]
    HandoffRefused(&'static str),

    /// Deliberately generic: a wrong transfer passphrase, a damaged file and a tampered file
    /// are indistinguishable to the caller.
    #[error("the file could not be opened with this transfer passphrase, or it is damaged")]
    HandoffOpen,

    /// The list of known vaults cannot be read or changed as asked. Fixed text only: no labels,
    /// no paths.
    #[error("vault list: {0}")]
    ListRefused(&'static str),

    /// A merge cannot go ahead as asked. Fixed text only: no values.
    #[error("the merge cannot go ahead: {0}")]
    MergeRefused(&'static str),

    /// A transfer passphrase or the new owner's passphrase breaks a hand-off rule.
    #[error("{0}")]
    HandoffPassphrase(&'static str),

    /// The input has problems. Each issue names a place and a fixed message, never a value.
    #[error("validation failed ({} problem(s))", .0.iter().filter(|i| i.severity == crate::plan::template::Severity::Error).count())]
    Validation(Vec<crate::plan::template::Issue>),

    /// The vault changed since the plan was made (or a concurrent writer won).
    #[error("the vault changed since this plan was made; run the command again: {0}")]
    Conflict(&'static str),

    #[error("the confirmation does not match this plan")]
    PlanMismatch,

    #[error("{0}")]
    InvalidQuery(&'static str),

    #[error("cryptographic operation failed")]
    Crypto,

    /// Carries the error kind only (never a path or message).
    #[error("i/o error ({0})")]
    Io(std::io::ErrorKind),
}

impl From<std::io::Error> for CoreError {
    fn from(e: std::io::Error) -> Self {
        CoreError::Io(e.kind())
    }
}

pub type Result<T> = std::result::Result<T, CoreError>;

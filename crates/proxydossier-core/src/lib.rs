//! ProxyDossier core: everything that touches the vault. The CLI and the desktop app only call this.
//!
//! * [`db`]: the encrypted SQLite file: connection settings, migrations, location guard.
//! * [`vault`]: opening, creating and maintaining a vault: keys, recovery key, search, reading
//!   people, backup and health checks.
//! * [`plan`]: every change to a vault. A change is built as a plan, shown to a person, confirmed
//!   by a person, and only then applied, so nothing is written silently.

pub mod db;
pub mod error;
pub mod plan;
pub mod vault;

pub use error::{CoreError, Result};
pub use vault::{
    InitOptions, InitOutcome, UnlockSecret, Vault, VaultInfo, VaultName, VaultPaths,
    editsheet::MAX_SHEET_BYTES,
    export::{
        ExportFormat, ExportSelection, ExportSummary, ExportWritten, PlaintextExport,
        check_export_destination,
    },
    handoff::{
        HandoffDestination, HandoffExport, HandoffImport, HandoffLeftOut, HandoffSelection,
        HandoffSummary, HandoffWritten, check_handoff_destination, open_handoff,
    },
    maintain::{BackupOutcome, CheckReport, Counts, VaultStatus},
    merge::{
        AdditionKind, AdditionView, ConfirmedMerge, ConflictKind, ConflictView, Lookalike,
        MergeOutcome, MergePlan, MergeProposal, MergeSelection, MergeTotals, PersonOutcome,
        PersonProposal, Pick, PlannedPerson, ProposalCounts, SkippedCounts,
    },
    people::{ListOptions, ListSort, PersonDetail, PersonSummary, short_id},
    recovery::RecoveryKey,
    rotate::{KeyRotation, RotationOutcome},
    search::{HitKind, SearchHit, SearchOptions},
    vault_list::{LIST_FILE_NAME, ListedStatus, ListedVault, Resolved, VaultList, resolve_vault},
};

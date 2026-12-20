//! The plan: what an import *would* do, fully resolved and validated, before anyone confirms.
//!
//! Type-state: a [`Plan`] cannot be applied. Only a [`ConfirmedPlan`] can, and one is
//! produced only by [`Plan::confirm`] with a [`ConfirmToken`] bound to that plan's hash.

use serde::Serialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::template::Issue;
use crate::error::{CoreError, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PersonField {
    DisplayName,
    Summary,
    GivenName,
    MiddleName,
    FamilyName,
    NameSuffix,
    BirthDate,
    DeathDate,
}

impl PersonField {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DisplayName => "display_name",
            Self::Summary => "summary",
            Self::GivenName => "given_name",
            Self::MiddleName => "middle_name",
            Self::FamilyName => "family_name",
            Self::NameSuffix => "name_suffix",
            Self::BirthDate => "birth_date",
            Self::DeathDate => "death_date",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "display_name" => Self::DisplayName,
            "summary" => Self::Summary,
            "given_name" => Self::GivenName,
            "middle_name" => Self::MiddleName,
            "family_name" => Self::FamilyName,
            "name_suffix" => Self::NameSuffix,
            "birth_date" => Self::BirthDate,
            "death_date" => Self::DeathDate,
            _ => return None,
        })
    }
}

/// Whether a person is in everyday use or set aside. Archived people stay searchable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum PersonStatus {
    Active,
    Archived,
}

impl PersonStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Archived => "archived",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "active" => Some(Self::Active),
            "archived" => Some(Self::Archived),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CiteSpec {
    /// The template's local source key.
    pub source: String,
    pub credibility: String,
    pub locator: Option<String>,
    pub excerpt: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum Target {
    Create {
        uuid: Uuid,
    },
    Merge {
        uuid: Uuid,
        entity_id: i64,
        expected_rev: i64,
        display_name: String,
        /// The person is expected to be soft-deleted right now (only for a restore).
        deleted: bool,
    },
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Op {
    Source {
        key: String,
        /// Reuse this stored source instead of creating one.
        existing: Option<Uuid>,
        kind: String,
        title: String,
        uri: Option<String>,
        content_sha256: Option<String>,
        author: Option<String>,
        published_on: Option<String>,
        retrieved_at_ms: Option<i64>,
        reliability: String,
        notes: Option<String>,
    },
    PersonCreate {
        display_name: String,
        given_name: Option<String>,
        middle_name: Option<String>,
        family_name: Option<String>,
        name_suffix: Option<String>,
        birth_date: Option<String>,
        death_date: Option<String>,
        summary: Option<String>,
    },
    PersonSet {
        field: PersonField,
        old: Option<String>,
        new: String,
    },
    Alias {
        kind: String,
        value: String,
        norm: String,
        platform: Option<String>,
        valid_from: Option<String>,
        valid_to: Option<String>,
        existing: Option<i64>,
        cites: Vec<CiteSpec>,
    },
    Field {
        key: String,
        label: Option<String>,
        value: String,
        norm: String,
        ref_person: Option<Uuid>,
        valid_from: Option<String>,
        valid_to: Option<String>,
        existing: Option<i64>,
        cites: Vec<CiteSpec>,
    },
    SectionCreate {
        name: String,
    },
    FieldDefine {
        key: String,
        label: String,
        value_type: String,
        section: Option<String>,
        options: Vec<String>,
        scope: String,
        scope_tag: Option<String>,
        scope_person: Option<Uuid>,
    },
    Tag {
        name: String,
        existing: Option<i64>,
        linked: bool,
    },
    Note {
        title: Option<String>,
        body: String,
        pinned: bool,
        existing: Option<i64>,
        cites: Vec<CiteSpec>,
    },
    Edge {
        edge_type: String,
        other_uuid: Uuid,
        other_id: i64,
        other_name: String,
        description: Option<String>,
        valid_from: Option<String>,
        valid_to: Option<String>,
        weight: Option<f64>,
        existing: Option<i64>,
        cites: Vec<CiteSpec>,
    },
    PersonCite {
        field: PersonField,
        cite: CiteSpec,
    },
    /// Empty an optional person field (never the display name). Citations about that field go too.
    PersonClear {
        field: PersonField,
        old: String,
        citations: u32,
    },
    AliasRemove {
        id: i64,
        kind: String,
        value: String,
        platform: Option<String>,
        citations: u32,
    },
    FieldRemove {
        id: i64,
        key: String,
        label: Option<String>,
        value: String,
        ref_person: Option<Uuid>,
        citations: u32,
    },
    TagUnlink {
        tag_id: i64,
        name: String,
    },
    /// Soft delete: the note is hidden, not erased.
    NoteRemove {
        id: i64,
        uuid: Uuid,
        title: Option<String>,
        chars: u32,
    },
    /// Soft delete: the person is hidden from lists and search, not erased.
    PersonDelete {
        aliases: u32,
        fields: u32,
        notes: u32,
        relationships: u32,
    },
    PersonRestore,
    /// Erase the person and everything stored about them for good. The counts are what
    /// the preview shows; apply counts again at write time.
    PersonPurge {
        attachments: u32,
        aliases: u32,
        fields: u32,
        person_refs: u32,
        notes: u32,
        relationships: u32,
        citations: u32,
        sources: u32,
        tags: u32,
        history: u32,
    },
    /// Set a person aside (or bring them back) without hiding them.
    StatusSet {
        old: String,
        new: String,
    },
    /// Remove one relationship (and the sources cited for it).
    LinkRemove {
        id: i64,
        edge_type: String,
        /// How the relationship reads from this person's side, e.g. "Parent of".
        label: String,
        other_uuid: Uuid,
        other_name: String,
        citations: u32,
    },
}

#[derive(Debug, Clone)]
pub struct Duplicate {
    pub uuid: Uuid,
    pub display_name: String,
    pub birth_date: Option<String>,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PlanBody {
    pub target: Target,
    pub ops: Vec<Op>,
    pub input_sha256: Option<String>,
    /// Where the plan came from; stored in the audit trail (`import` or `cli`).
    pub origin: &'static str,
}

/// A validated, resolved, *unconfirmed* plan.
#[derive(Debug, Clone)]
pub struct Plan {
    pub(crate) body: PlanBody,
    pub(crate) sha256: String,
    /// Warnings only: a plan with errors is never built.
    pub warnings: Vec<Issue>,
    pub duplicates: Vec<Duplicate>,
}

impl Plan {
    pub(crate) fn new(
        body: PlanBody,
        warnings: Vec<Issue>,
        duplicates: Vec<Duplicate>,
    ) -> Result<Self> {
        let bytes = serde_json::to_vec(&body).map_err(|_| CoreError::Crypto)?;
        let sha256 = hex::encode(Sha256::digest(&bytes));
        Ok(Self {
            body,
            sha256,
            warnings,
            duplicates,
        })
    }

    /// Record that this plan was made in the desktop app (the audit trail stores `gui` as its
    /// origin). The hash covers the origin, so it is worked out again: call this before the plan
    /// is shown to anyone.
    pub fn from_gui(self) -> Result<Self> {
        let mut body = self.body;
        body.origin = "gui";
        Plan::new(body, self.warnings, self.duplicates)
    }

    /// Hash of exactly what will be written (shown to the user, stored in the audit trail).
    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    pub fn target(&self) -> &Target {
        &self.body.target
    }

    pub fn ops(&self) -> &[Op] {
        &self.body.ops
    }

    /// Does the plan change anything at all?
    pub fn is_empty(&self) -> bool {
        !self.body.ops.iter().any(Op::writes)
    }

    /// For a purge: the name the person must type to confirm it. `None` for every other plan.
    pub fn purge_name(&self) -> Option<&str> {
        if !self
            .body
            .ops
            .iter()
            .any(|o| matches!(o, Op::PersonPurge { .. }))
        {
            return None;
        }
        match &self.body.target {
            Target::Merge { display_name, .. } => Some(display_name.as_str()),
            Target::Create { .. } => None,
        }
    }

    /// Turn the plan into something that can be applied. The token must have been made for this
    /// exact plan (same hash) after a human said yes.
    pub fn confirm(self, token: ConfirmToken) -> Result<ConfirmedPlan> {
        if token.plan_sha256 != self.sha256 {
            return Err(CoreError::PlanMismatch);
        }
        Ok(ConfirmedPlan { plan: self })
    }
}

/// Proof that a person confirmed a specific plan. Create it **only** from an interactive
/// confirmation (a terminal prompt or GUI dialog); there is deliberately no flag, environment
/// variable or file that can produce one.
#[derive(Debug)]
pub struct ConfirmToken {
    plan_sha256: String,
}

impl ConfirmToken {
    pub fn from_human_confirmation(plan_sha256: &str) -> Self {
        Self {
            plan_sha256: plan_sha256.to_string(),
        }
    }

    /// The hash of the plan this confirmation was made for (checked by `confirm`).
    pub(crate) fn plan_sha256(&self) -> &str {
        &self.plan_sha256
    }
}

#[derive(Debug)]
pub struct ConfirmedPlan {
    pub(crate) plan: Plan,
}

impl ConfirmedPlan {
    pub fn sha256(&self) -> &str {
        self.plan.sha256()
    }
}

impl Op {
    /// Does this op write a row (as opposed to only reusing an existing one)?
    pub fn writes(&self) -> bool {
        match self {
            Op::Source { existing, .. } => existing.is_none(),
            Op::PersonCreate { .. }
            | Op::PersonSet { .. }
            | Op::PersonCite { .. }
            | Op::PersonClear { .. }
            | Op::AliasRemove { .. }
            | Op::FieldRemove { .. }
            | Op::FieldDefine { .. }
            | Op::SectionCreate { .. }
            | Op::TagUnlink { .. }
            | Op::NoteRemove { .. }
            | Op::PersonDelete { .. }
            | Op::PersonRestore
            | Op::PersonPurge { .. }
            | Op::StatusSet { .. }
            | Op::LinkRemove { .. } => true,
            Op::Alias {
                existing, cites, ..
            }
            | Op::Field {
                existing, cites, ..
            }
            | Op::Note {
                existing, cites, ..
            }
            | Op::Edge {
                existing, cites, ..
            } => existing.is_none() || !cites.is_empty(),
            Op::Tag {
                existing, linked, ..
            } => existing.is_none() || !linked,
        }
    }
}

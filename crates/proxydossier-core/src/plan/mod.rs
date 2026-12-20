//! The plan → confirm → apply pipeline. No write reaches the vault any other way.

pub mod apply;
pub mod build;
pub mod edit;
mod fields;
pub mod model;
pub mod norm;
mod purge;
pub mod render;
pub mod template;

pub use apply::ApplyOutcome;
pub use build::BuildOptions;
pub use edit::{
    AliasRef, CiteInput, FieldRef, LinkRef, NewAlias, NewField, NewLink, NewNote, PersonEdit,
};
pub use fields::NewFieldDef;
pub use model::{
    ConfirmToken, ConfirmedPlan, Duplicate, Op, PersonField, PersonStatus, Plan, Target,
};
pub use template::{Issue, PersonTemplate, Severity};

#[cfg(test)]
mod tests;

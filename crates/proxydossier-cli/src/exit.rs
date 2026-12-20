//! Exit codes: 0 ok · 1 error · 2 usage (clap) · 3 locked/auth failed ·
//! 4 declined or no terminal · 5 validation failed · 6 conflict.

use std::fmt;
use std::process::ExitCode;

use proxydossier_core::CoreError;

/// A prompt was needed but there is no interactive terminal.
#[derive(Debug)]
pub struct NoTty;

impl fmt::Display for NoTty {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(
            "this command needs an interactive terminal (secrets are never read from arguments, pipes or environment variables)",
        )
    }
}

impl std::error::Error for NoTty {}

/// The user did not complete a confirmation step.
#[derive(Debug)]
pub struct Declined(pub &'static str);

impl fmt::Display for Declined {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for Declined {}

pub fn code(e: &anyhow::Error) -> ExitCode {
    if e.is::<NoTty>() || e.is::<Declined>() {
        return ExitCode::from(4);
    }
    match e.downcast_ref::<CoreError>() {
        Some(CoreError::Unlock | CoreError::HandoffOpen) => ExitCode::from(3),
        Some(
            CoreError::WeakPassphrase { .. }
            | CoreError::PassphraseTooShort { .. }
            | CoreError::InvalidName
            | CoreError::InvalidRecoveryKey
            | CoreError::WeakKdfParams
            | CoreError::PassphraseUnchanged
            | CoreError::HandoffPassphrase(_)
            | CoreError::MergeRefused(_)
            | CoreError::ListRefused(_)
            | CoreError::InvalidQuery(_)
            | CoreError::Validation(_),
        ) => ExitCode::from(5),
        Some(CoreError::Conflict(_) | CoreError::PlanMismatch) => ExitCode::from(6),
        _ => ExitCode::from(1),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn is(e: anyhow::Error, n: u8) -> bool {
        format!("{:?}", code(&e)) == format!("{:?}", ExitCode::from(n))
    }

    #[test]
    fn codes_follow_the_spec() {
        assert!(is(NoTty.into(), 4));
        assert!(is(Declined("x").into(), 4));
        assert!(is(CoreError::Unlock.into(), 3));
        assert!(is(CoreError::HandoffOpen.into(), 3));
        assert!(is(CoreError::HandoffPassphrase("x").into(), 5));
        assert!(is(CoreError::HandoffRefused("x").into(), 1));
        assert!(is(CoreError::MergeRefused("x").into(), 5));
        assert!(is(CoreError::ListRefused("x").into(), 5));
        assert!(is(CoreError::InvalidName.into(), 5));
        assert!(is(CoreError::Validation(Vec::new()).into(), 5));
        assert!(is(CoreError::Conflict("x").into(), 6));
        assert!(is(CoreError::PlanMismatch.into(), 6));
        assert!(is(CoreError::VaultMissing.into(), 1));
        assert!(is(anyhow::anyhow!("other"), 1));
    }
}

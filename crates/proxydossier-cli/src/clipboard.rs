//! Clipboard copy of the generated transfer phrase. This is the only place the
//! clipboard is touched, and it lives in the CLI on purpose: `proxydossier-core` never links a
//! clipboard crate (a test there checks it).
//!
//! On Windows the copy asks to be left out of the clipboard history and the cloud clipboard
//! (`exclude_from_monitoring`). The clipboard is cleared 30 seconds later, but only if it still
//! holds the phrase, so something else the person copied meanwhile is never wiped.

use std::time::{Duration, Instant};

use anyhow::{Result, anyhow};
use arboard::Clipboard;
use secrecy::{ExposeSecret, SecretString};

/// How long the phrase may stay on the clipboard.
pub const CLEAR_AFTER: Duration = Duration::from_secs(30);

/// A phrase that was put on the clipboard.
pub struct Copied {
    clipboard: Clipboard,
    at: Instant,
}

/// Put `phrase` on the clipboard.
pub fn copy(phrase: &SecretString) -> Result<Copied> {
    let mut clipboard = Clipboard::new().map_err(|e| anyhow!("no clipboard available: {e}"))?;
    set_text(&mut clipboard, phrase.expose_secret())?;
    Ok(Copied {
        clipboard,
        at: Instant::now(),
    })
}

#[cfg(windows)]
fn set_text(clipboard: &mut Clipboard, text: &str) -> Result<()> {
    use arboard::SetExtWindows;
    clipboard
        .set()
        .exclude_from_monitoring()
        .text(text.to_owned())
        .map_err(|e| anyhow!("could not copy: {e}"))
}

#[cfg(not(windows))]
fn set_text(clipboard: &mut Clipboard, text: &str) -> Result<()> {
    clipboard
        .set_text(text.to_owned())
        .map_err(|e| anyhow!("could not copy: {e}"))
}

impl Copied {
    /// Time left before the clipboard is due to be cleared.
    pub fn remaining(&self) -> Duration {
        CLEAR_AFTER.saturating_sub(self.at.elapsed())
    }

    /// Wait out the rest of the 30 seconds, then clear the clipboard if it still holds `phrase`.
    /// Returns whether it was cleared. (On Linux the copy only lives while this process runs,
    /// which is why the wait is here and not in the background.)
    pub fn wait_and_clear(mut self, phrase: &SecretString) -> bool {
        std::thread::sleep(self.remaining());
        let still_ours = self
            .clipboard
            .get_text()
            .map(|t| t == phrase.expose_secret())
            .unwrap_or(false);
        still_ours && self.clipboard.clear().is_ok()
    }
}

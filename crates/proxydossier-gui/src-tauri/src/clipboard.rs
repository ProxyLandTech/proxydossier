//! Copy of the generated transfer phrase to the clipboard, the desktop-app twin of
//! the CLI's `clipboard.rs`. Core never links a clipboard crate, and the web page gets no
//! clipboard permission: the phrase is copied from here.
//!
//! On Windows the copy asks to be left out of the clipboard history and the cloud clipboard
//! (`exclude_from_monitoring`). 30 seconds later the clipboard is cleared, but only if it still
//! holds the phrase, so something the person copied meanwhile is never wiped.

use std::time::Duration;

use arboard::Clipboard;
use secrecy::{ExposeSecret, SecretString};

use crate::error::{UiError, UiResult};

/// How long the phrase may stay on the clipboard.
pub const CLEAR_AFTER: Duration = Duration::from_secs(30);

/// Put `phrase` on the clipboard and clear it after [`CLEAR_AFTER`] if it is still there.
pub fn copy_then_clear(phrase: &SecretString) -> UiResult<()> {
    let mut clipboard =
        Clipboard::new().map_err(|_| UiError::new("error", "no clipboard is available"))?;
    set_text(&mut clipboard, phrase.expose_secret())?;
    let ours = SecretString::from(phrase.expose_secret().to_owned());
    // The clipboard object lives in this thread until the clear, which also keeps the copy
    // available on Linux, where it is served by this process.
    std::thread::spawn(move || {
        std::thread::sleep(CLEAR_AFTER);
        let still_ours = clipboard
            .get_text()
            .map(|t| t == ours.expose_secret())
            .unwrap_or(false);
        if still_ours {
            let _ = clipboard.clear();
        }
    });
    Ok(())
}

#[cfg(windows)]
fn set_text(clipboard: &mut Clipboard, text: &str) -> UiResult<()> {
    use arboard::SetExtWindows;
    clipboard
        .set()
        .exclude_from_monitoring()
        .text(text.to_owned())
        .map_err(|_| UiError::new("error", "could not copy to the clipboard"))
}

#[cfg(not(windows))]
fn set_text(clipboard: &mut Clipboard, text: &str) -> UiResult<()> {
    clipboard
        .set_text(text.to_owned())
        .map_err(|_| UiError::new("error", "could not copy to the clipboard"))
}

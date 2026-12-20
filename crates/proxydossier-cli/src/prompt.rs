//! Terminal prompts. Secrets come only from a hidden TTY prompt (`rpassword` reads the terminal,
//! not stdin, so piped input can never supply or intercept a passphrase).

use std::io::IsTerminal;

use anyhow::Result;
use secrecy::SecretString;
use zeroize::Zeroizing;

use crate::exit::NoTty;

/// Refuse to continue without an interactive terminal.
pub fn require_tty() -> Result<()> {
    if std::io::stdin().is_terminal() && std::io::stderr().is_terminal() {
        Ok(())
    } else {
        Err(NoTty.into())
    }
}

/// Is there a real person at a terminal, even when stdin is a pipe? Needs stderr to be a terminal
/// (that is where prompts and previews are shown) and the console device itself to be readable
/// (`/dev/tty` on Unix, `CONIN$` on Windows).
pub fn require_console() -> Result<()> {
    if std::io::stderr().is_terminal() && open_console_input().is_ok() {
        Ok(())
    } else {
        Err(NoTty.into())
    }
}

#[cfg(unix)]
fn open_console_input() -> std::io::Result<std::fs::File> {
    std::fs::File::open("/dev/tty")
}

#[cfg(windows)]
fn open_console_input() -> std::io::Result<std::fs::File> {
    std::fs::File::open("CONIN$")
}

#[cfg(not(any(unix, windows)))]
fn open_console_input() -> std::io::Result<std::fs::File> {
    Err(std::io::Error::other("no console device"))
}

/// Show `prompt` on stderr and read one line typed on the console itself, never from stdin, so
/// piped input can never answer for the person. `None` means the console closed (end of input).
pub fn console_line(prompt: &str) -> Result<Option<String>> {
    use std::io::{BufRead, Read, Write};
    require_console()?;
    let mut err = std::io::stderr();
    err.write_all(prompt.as_bytes())?;
    err.flush()?;
    let mut reader = std::io::BufReader::new(open_console_input()?);
    let mut buf = String::new();
    // an answer is a letter or two; cap it so a stuck key cannot grow memory
    let n = reader.by_ref().take(256).read_line(&mut buf)?;
    Ok(if n == 0 { None } else { Some(buf) })
}

/// Hidden prompt for a passphrase.
pub fn secret(prompt: &str) -> Result<SecretString> {
    Ok(SecretString::from(rpassword::prompt_password(prompt)?))
}

/// Hidden prompt for other secret text (a recovery key); wiped on drop.
pub fn secret_text(prompt: &str) -> Result<Zeroizing<String>> {
    Ok(Zeroizing::new(rpassword::prompt_password(prompt)?))
}

/// Visible one-line prompt (blank input allowed).
pub fn line(prompt: &str, default: Option<&str>) -> Result<String> {
    let mut input = dialoguer::Input::<String>::new()
        .with_prompt(prompt)
        .allow_empty(true);
    if let Some(d) = default {
        input = input.default(d.to_string());
    }
    Ok(input.interact_text()?)
}

/// Does what the user typed match the expected characters (case-insensitive, trimmed)?
pub fn typeback_matches(expected: &str, typed: &str) -> bool {
    !expected.trim().is_empty() && expected.trim().eq_ignore_ascii_case(typed.trim())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typeback_rules() {
        assert!(typeback_matches("K7QM", "k7qm"));
        assert!(typeback_matches("K7QM", "  K7QM \n"));
        assert!(!typeback_matches("K7QM", "K7QN"));
        assert!(!typeback_matches("K7QM", ""));
        assert!(!typeback_matches("", ""));
    }
}

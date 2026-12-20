//! Opening the person's text editor on a plaintext copy of what they are editing.
//!
//! The copy is the one deliberate hole in encryption at rest, so the rules here are strict:
//! * nothing is written until the person has read the warning and typed `y` (a [`PlaintextAck`]
//!   can only come from [`ask_plaintext_ack`], and every write needs one);
//! * the copy lives in a brand-new private folder (owner-only on Unix), made fresh each time;
//! * when the editor closes, the folder's files are overwritten with zeros and deleted, on
//!   success, on error and on a panic;
//! * errors and messages carry kinds and counts, never the text being edited.
//!
//! Editors can still leave their own copies elsewhere (swap, backup, recent-file lists, cloud
//! sync of the temp folder). The warning says so.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Result, anyhow, bail};
use proxydossier_core::MAX_SHEET_BYTES;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::exit::Declined;
use crate::prompt;

/// The file name inside the private folder. The `.toml` ending makes editors colour it.
const SHEET_FILE: &str = "edit-sheet.toml";

/// Proof that the person has been told about the plaintext copy and agreed. Not constructible
/// outside this file.
pub struct PlaintextAck(());

/// Explain what is about to be written to disk and ask for a `y`. Anything else is a no.
pub fn ask_plaintext_ack() -> Result<PlaintextAck> {
    prompt::require_console()?;
    let folder = std::env::temp_dir();
    eprintln!();
    eprintln!("To edit in your text editor, a PLAINTEXT copy of this person is written to disk:");
    eprintln!(
        "  Folder: {} (a new folder starting with pd-edit-)",
        crate::search_cmd::clean_for_terminal(&folder.display().to_string())
    );
    eprintln!("  - The copy is NOT encrypted while the editor is open.");
    eprintln!("  - When the editor closes it is overwritten with zeros and deleted.");
    eprintln!("  - Your editor may keep its own copies (swap, backup or recent-file lists) that");
    eprintln!("    ProxyDossier cannot delete. Disable those, or use a plain editor.");
    eprintln!("  - If this window is killed, the folder stays; delete it yourself.");
    eprintln!("  - Nothing is saved to the vault until you have seen the plan and typed y.");
    let Some(line) = prompt::console_line("Write the plaintext copy and open your editor? [y/N] ")?
    else {
        return Err(Declined("no editor was opened; nothing was written").into());
    };
    if matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
        Ok(PlaintextAck(()))
    } else {
        Err(Declined("no editor was opened; nothing was written").into())
    }
}

// ---------------------------------------------------------------------------- the editor command

/// Split an editor command into program and arguments. Spaces separate words; double quotes group
/// (so `"C:\Program Files\Notepad++\notepad++.exe" -multiInst` works). Backslashes are kept as
/// they are, because they are path separators on Windows. Single quotes group only off Windows.
/// Returns `None` for an empty command or an unclosed quote.
pub fn split_command(s: &str) -> Option<Vec<String>> {
    let mut words: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut in_word = false;
    let mut quote: Option<char> = None;
    for c in s.chars() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => cur.push(c),
            None => match c {
                '"' => {
                    quote = Some('"');
                    in_word = true;
                }
                '\'' if !cfg!(windows) => {
                    quote = Some('\'');
                    in_word = true;
                }
                c if c.is_whitespace() => {
                    if in_word {
                        words.push(std::mem::take(&mut cur));
                        in_word = false;
                    }
                }
                c => {
                    cur.push(c);
                    in_word = true;
                }
            },
        }
    }
    if quote.is_some() {
        return None;
    }
    if in_word {
        words.push(cur);
    }
    (!words.is_empty()).then_some(words)
}

/// `VISUAL`, then `EDITOR`, then the system's plain editor. Reading these two settings is the one
/// place the environment is consulted; they hold a command, never a secret.
fn editor_command() -> Result<Vec<String>> {
    for var in ["VISUAL", "EDITOR"] {
        if let Ok(v) = std::env::var(var) {
            if v.trim().is_empty() {
                continue;
            }
            return split_command(&v)
                .ok_or_else(|| anyhow!("{var} is not a valid command (check its quotes)"));
        }
    }
    Ok(vec![default_editor().to_string()])
}

fn default_editor() -> &'static str {
    if cfg!(windows) { "notepad" } else { "vi" }
}

// ---------------------------------------------------------------------------- the private folder

/// A new folder that holds the plaintext copy and wipes it when dropped.
struct PrivateFolder {
    path: PathBuf,
}

fn make_private_dir(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(path)
    }
    #[cfg(not(unix))]
    {
        fs::create_dir(path)
    }
}

fn create_private_file(path: &Path) -> std::io::Result<File> {
    let mut o = OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path)
}

/// Overwrite a file with zeros, flush it, then delete it. Best effort: returns whether the file
/// is gone.
fn wipe_file(path: &Path) -> bool {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.is_file()
        && let Ok(mut f) = OpenOptions::new().write(true).open(path)
    {
        let zeros = [0u8; 8192];
        let mut left = meta.len();
        while left > 0 {
            let n = usize::try_from(left.min(8192)).unwrap_or(8192);
            if f.write_all(&zeros[..n]).is_err() {
                break;
            }
            left -= n as u64;
        }
        let _ = f.sync_all();
    }
    fs::remove_file(path).is_ok() || !path.exists()
}

impl PrivateFolder {
    fn create(_ack: &PlaintextAck) -> Result<Self> {
        let name = format!("pd-edit-{}", Uuid::now_v7().simple());
        let path = std::env::temp_dir().join(name);
        make_private_dir(&path)
            .map_err(|e| anyhow!("could not create a private folder ({:?})", e.kind()))?;
        Ok(Self { path })
    }

    fn sheet_path(&self) -> PathBuf {
        self.path.join(SHEET_FILE)
    }

    fn clean(&self) -> bool {
        let mut ok = true;
        if let Ok(entries) = fs::read_dir(&self.path) {
            for e in entries.flatten() {
                let p = e.path();
                match e.file_type() {
                    Ok(t) if t.is_dir() => ok &= fs::remove_dir_all(&p).is_ok(),
                    _ => ok &= wipe_file(&p),
                }
            }
        }
        ok &= fs::remove_dir(&self.path).is_ok() || !self.path.exists();
        ok
    }
}

impl Drop for PrivateFolder {
    fn drop(&mut self) {
        if !self.clean() {
            eprintln!(
                "warning: could not delete the folder {}; delete it yourself.",
                crate::search_cmd::clean_for_terminal(&self.path.display().to_string())
            );
        }
    }
}

// ---------------------------------------------------------------------------- editing

/// Read the edited file back: capped, UTF-8 only, a leading byte-order mark dropped.
fn read_back(path: &Path) -> Result<Zeroizing<String>> {
    let f = File::open(path)
        .map_err(|e| anyhow!("could not read the edited file back ({:?})", e.kind()))?;
    let mut bytes: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
    f.take(MAX_SHEET_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| anyhow!("could not read the edited file back ({:?})", e.kind()))?;
    if bytes.len() > MAX_SHEET_BYTES {
        bail!("the edited file is larger than 4 MiB; nothing was changed");
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| {
        anyhow!("the edited file is not UTF-8 text; save it as UTF-8. Nothing was changed")
    })?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    Ok(Zeroizing::new(text.to_string()))
}

/// Put `initial` in a private file, open the person's editor on it, wait for it to close, and
/// return what the file holds. The file and its folder are wiped on every path out of here.
pub fn edit_text(ack: &PlaintextAck, initial: &str) -> Result<Zeroizing<String>> {
    let folder = PrivateFolder::create(ack)?;
    let path = folder.sheet_path();
    {
        let mut f = create_private_file(&path)
            .map_err(|e| anyhow!("could not create the edit file ({:?})", e.kind()))?;
        f.write_all(initial.as_bytes())
            .and_then(|()| f.sync_all())
            .map_err(|e| anyhow!("could not write the edit file ({:?})", e.kind()))?;
    }

    let cmd = editor_command()?;
    let (program, args) = cmd
        .split_first()
        .ok_or_else(|| anyhow!("no editor command"))?;
    eprintln!("Opening your editor. Save the file and close the editor to continue.");
    let status = Command::new(program)
        .args(args)
        .arg(&path)
        .status()
        .map_err(|e| {
            anyhow!(
                "could not start the editor \"{}\" ({:?}). Set the VISUAL or EDITOR setting to a command that works; \
                 a graphical editor usually needs a wait option, for example: code --wait",
                crate::search_cmd::clean_for_terminal(program),
                e.kind()
            )
        })?;
    if !status.success() {
        bail!("the editor reported a failure; nothing was changed");
    }
    read_back(&path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(s: &str) -> Vec<String> {
        split_command(s).unwrap()
    }

    #[test]
    fn plain_words_are_split() {
        assert_eq!(words("code --wait"), ["code", "--wait"]);
        assert_eq!(words("  vim   -n  "), ["vim", "-n"]);
    }

    #[test]
    fn double_quotes_group_and_backslashes_stay() {
        assert_eq!(
            words(r#""C:\Program Files\Notepad++\notepad++.exe" -multiInst"#),
            [r"C:\Program Files\Notepad++\notepad++.exe", "-multiInst"]
        );
        assert_eq!(words(r#"a "" b"#), ["a", "", "b"]);
    }

    #[test]
    fn bad_commands_are_refused() {
        assert!(split_command("").is_none());
        assert!(split_command("   ").is_none());
        assert!(split_command("\"unclosed").is_none());
    }

    #[test]
    fn the_folder_and_its_files_are_wiped_on_drop() {
        let ack = PlaintextAck(());
        let folder = PrivateFolder::create(&ack).unwrap();
        let dir = folder.path.clone();
        let sheet = folder.sheet_path();
        fs::write(&sheet, b"secret text").unwrap();
        // a file an editor might add next to it (a swap or backup copy)
        fs::write(dir.join(".edit-sheet.toml.swp"), b"more secret text").unwrap();
        fs::create_dir(dir.join("sub")).unwrap();
        fs::write(dir.join("sub").join("x"), b"x").unwrap();
        assert!(dir.exists());
        drop(folder);
        assert!(!dir.exists());
    }

    #[test]
    fn wiping_zeroes_before_deleting() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("f");
        fs::write(&p, vec![b'A'; 20_000]).unwrap();
        // keep a second handle so the zeroed bytes can be checked after the unlink on Unix
        #[cfg(unix)]
        {
            let mut keep = File::open(&p).unwrap();
            assert!(wipe_file(&p));
            let mut rest = Vec::new();
            keep.read_to_end(&mut rest).unwrap();
            assert_eq!(rest.len(), 20_000);
            assert!(rest.iter().all(|b| *b == 0));
        }
        #[cfg(not(unix))]
        {
            assert!(wipe_file(&p));
        }
        assert!(!p.exists());
    }

    #[cfg(unix)]
    #[test]
    fn the_folder_and_file_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let ack = PlaintextAck(());
        let folder = PrivateFolder::create(&ack).unwrap();
        let mode = fs::metadata(&folder.path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        let f = create_private_file(&folder.sheet_path()).unwrap();
        drop(f);
        let mode = fs::metadata(folder.sheet_path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn a_file_is_never_overwritten_by_creation() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("exists");
        fs::write(&p, b"keep").unwrap();
        assert!(create_private_file(&p).is_err());
        assert_eq!(fs::read(&p).unwrap(), b"keep");
    }

    #[test]
    fn reading_back_rejects_bad_text_without_echoing_it() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("f");
        fs::write(&p, [0x66u8, 0xff, 0xfe, 0x41]).unwrap();
        let e = read_back(&p).unwrap_err().to_string();
        assert!(e.contains("UTF-8"));
        fs::write(&p, b"\xef\xbb\xbfhello").unwrap();
        assert_eq!(read_back(&p).unwrap().as_str(), "hello");
        fs::write(&p, vec![b'a'; MAX_SHEET_BYTES + 1]).unwrap();
        assert!(read_back(&p).unwrap_err().to_string().contains("4 MiB"));
    }

    /// Runs a real child process as the "editor" (a shell one-liner), so the whole path
    /// (private file, spawn, read back, wipe) is exercised without a human.
    #[cfg(unix)]
    #[test]
    fn a_scripted_editor_changes_the_file_and_the_folder_is_gone_afterwards() {
        let ack = PlaintextAck(());
        // `sh -c 'printf changed > "$1"' sh FILE`: the file path arrives as the last argument
        let folder = PrivateFolder::create(&ack).unwrap();
        let path = folder.sheet_path();
        fs::write(&path, b"original").unwrap();
        let status = Command::new("sh")
            .args(["-c", "printf changed > \"$1\"", "sh"])
            .arg(&path)
            .status()
            .unwrap();
        assert!(status.success());
        assert_eq!(read_back(&path).unwrap().as_str(), "changed");
        let dir = folder.path.clone();
        drop(folder);
        assert!(!dir.exists());
    }
}

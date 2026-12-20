//! The list of known vaults.
//!
//! One small file, `vaults.json`, in the per-user ProxyDossier folder. It holds, for each vault
//! you chose to list, a **label** you picked and the **path** of the database file. It holds no
//! secret and nothing about what is inside a vault, but it is NOT encrypted: anyone who can read
//! that folder can read the labels and paths. Pick labels you would not mind showing.
//!
//! Nothing is added silently: a vault is listed only when a person asks for it. Opening any
//! listed vault still needs its passphrase. Forgetting a vault removes the line, never files.
//!
//! The file is replaced atomically (written beside it, then renamed), so a crash leaves the old
//! list or the new one. Two programs changing the list at the same moment: the last one wins.
//! A damaged list is refused, never guessed at and never silently overwritten.

use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::{VaultName, VaultPaths};
use crate::db::fsguard::check_vault_location;
use crate::error::{CoreError, Result};

/// File name of the list inside the per-user folder.
pub const LIST_FILE_NAME: &str = "vaults.json";

const FORMAT: u32 = 1;
const MAX_LIST_BYTES: u64 = 1 << 20;
const MAX_ENTRIES: usize = 256;

const DAMAGED: &str = "the vault list file is damaged or not a vault list; fix it or move it away";
const NEWER: &str = "the vault list was written by a newer pd; upgrade pd";
const NOT_LISTED: &str = "no vault with this label is listed";
const LABEL_TAKEN: &str = "a vault with this label is already listed";
const ALREADY_LISTED: &str = "this vault is already listed";
const LIST_FULL: &str = "the vault list is full";
const NOT_TEXT: &str = "the vault path is not plain text, so it cannot be listed";
const AMBIGUOUS: &str = "this label is also the name of a file or folder here; \
                         write the path (for example ./name) to mean the file";
const NO_DEFAULT: &str = "several vaults are listed and none is the default; \
                          choose one by label or mark one as the default";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DiskList {
    format: u32,
    default: Option<String>,
    vaults: Vec<DiskEntry>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DiskEntry {
    label: String,
    path: String,
}

/// One listed vault: a label and the database path. Nothing else, never a secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedVault {
    pub label: String,
    pub db: PathBuf,
}

/// A listed vault with what can be known without opening it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedStatus {
    pub label: String,
    pub db: PathBuf,
    pub is_default: bool,
    /// Both the database and the key file are there. The vault is not opened.
    pub files_present: bool,
}

/// What a `--vault` value (or no value) points at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resolved {
    /// A vault from the list (picked by its label, or the default).
    Listed(ListedVault),
    /// Not a listed label: use it as a path, exactly as before the list existed.
    Path(PathBuf),
    /// Nothing was asked for and nothing is listed: use the per-user default location.
    Fallback,
}

/// The list of known vaults, in memory.
#[derive(Debug, Clone)]
pub struct VaultList {
    file: PathBuf,
    entries: Vec<ListedVault>,
    default: Option<String>,
}

fn refuse(msg: &'static str) -> CoreError {
    CoreError::ListRefused(msg)
}

fn same_label(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

fn same_path(a: &Path, b: &Path) -> bool {
    if cfg!(windows) {
        a.to_string_lossy()
            .eq_ignore_ascii_case(&b.to_string_lossy())
    } else {
        a == b
    }
}

/// A label as typed: valid name, no stray spaces at the ends.
fn clean_label(raw: &str) -> Result<String> {
    Ok(VaultName::new(raw)?.as_str().to_string())
}

/// True when `value` could be a label rather than a path: a valid name (so no separators or
/// drive colon), and not ending in `.pdv`.
fn label_shaped(value: &OsStr) -> bool {
    let Some(s) = value.to_str() else {
        return false;
    };
    s == s.trim() && !s.to_ascii_lowercase().ends_with(".pdv") && VaultName::new(s).is_ok()
}

impl VaultList {
    /// `<per-user ProxyDossier folder>/vaults.json`, or None if that folder cannot be worked out.
    pub fn default_location() -> Option<PathBuf> {
        VaultPaths::default_dir().map(|d| d.join(LIST_FILE_NAME))
    }

    fn empty(file: &Path) -> Self {
        Self {
            file: file.to_path_buf(),
            entries: Vec::new(),
            default: None,
        }
    }

    /// Read the list. A missing file is an empty list. A damaged one is refused.
    pub fn load(file: &Path) -> Result<Self> {
        let meta = match fs::metadata(file) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::empty(file)),
            Err(e) => return Err(e.into()),
        };
        if !meta.is_file() || meta.len() > MAX_LIST_BYTES {
            return Err(refuse(DAMAGED));
        }
        let bytes = fs::read(file)?;
        let disk: DiskList = serde_json::from_slice(&bytes).map_err(|_| refuse(DAMAGED))?;
        if disk.format > FORMAT {
            return Err(refuse(NEWER));
        }
        if disk.format != FORMAT || disk.vaults.len() > MAX_ENTRIES {
            return Err(refuse(DAMAGED));
        }
        let mut entries: Vec<ListedVault> = Vec::with_capacity(disk.vaults.len());
        for e in disk.vaults {
            let label = clean_label(&e.label).map_err(|_| refuse(DAMAGED))?;
            let db = PathBuf::from(&e.path);
            if label != e.label
                || !db.is_absolute()
                || entries.iter().any(|x| same_label(&x.label, &label))
                || entries.iter().any(|x| same_path(&x.db, &db))
            {
                return Err(refuse(DAMAGED));
            }
            entries.push(ListedVault { label, db });
        }
        if let Some(d) = &disk.default
            && !entries.iter().any(|x| &x.label == d)
        {
            return Err(refuse(DAMAGED));
        }
        Ok(Self {
            file: file.to_path_buf(),
            entries,
            default: disk.default,
        })
    }

    /// Write the list (atomically). Creates the folder if needed.
    pub fn save(&self) -> Result<()> {
        let disk = DiskList {
            format: FORMAT,
            default: self.default.clone(),
            vaults: self
                .entries
                .iter()
                .map(|e| {
                    e.db.to_str().map(|p| DiskEntry {
                        label: e.label.clone(),
                        path: p.to_string(),
                    })
                })
                .collect::<Option<Vec<_>>>()
                .ok_or_else(|| refuse(NOT_TEXT))?,
        };
        let text = serde_json::to_vec_pretty(&disk).map_err(|_| refuse(DAMAGED))?;
        if let Some(dir) = self.file.parent().filter(|d| !d.as_os_str().is_empty()) {
            fs::create_dir_all(dir)?;
        }
        let mut tmp = self.file.clone().into_os_string();
        tmp.push(".tmp");
        let tmp = PathBuf::from(tmp);
        let mut options = fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        {
            let mut f = options.open(&tmp)?;
            f.write_all(&text)?;
            f.sync_all()?;
        }
        if let Err(e) = fs::rename(&tmp, &self.file) {
            let _ = fs::remove_file(&tmp);
            return Err(e.into());
        }
        Ok(())
    }

    pub fn file(&self) -> &Path {
        &self.file
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn entries(&self) -> &[ListedVault] {
        &self.entries
    }

    pub fn default_label(&self) -> Option<&str> {
        self.default.as_deref()
    }

    /// Look a label up (letters compared without regard to case).
    pub fn find(&self, label: &str) -> Option<&ListedVault> {
        self.entries.iter().find(|e| same_label(&e.label, label))
    }

    /// Every listed vault with what can be known without opening it.
    pub fn status(&self) -> Vec<ListedStatus> {
        self.entries
            .iter()
            .map(|e| ListedStatus {
                label: e.label.clone(),
                db: e.db.clone(),
                is_default: self.default.as_deref() == Some(e.label.as_str()),
                files_present: VaultPaths::from_db_path(&e.db).exists(),
            })
            .collect()
    }

    /// List a vault that exists (database and key file both there) in an allowed place. The vault
    /// is not opened, so this cannot tell whether the files are a good vault. Call
    /// [`save`](Self::save) afterwards.
    pub fn add(&mut self, db: &Path, label: &str) -> Result<()> {
        let label = clean_label(label)?;
        if self.find(&label).is_some() {
            return Err(refuse(LABEL_TAKEN));
        }
        if self.entries.len() >= MAX_ENTRIES {
            return Err(refuse(LIST_FULL));
        }
        let abs = std::path::absolute(db)?;
        let paths = if abs.is_dir() {
            VaultPaths::in_dir(&abs)
        } else {
            VaultPaths::from_db_path(&abs)
        };
        if !paths.exists() {
            return Err(CoreError::VaultMissing);
        }
        check_vault_location(paths.db())?;
        if paths.db().to_str().is_none() {
            return Err(refuse(NOT_TEXT));
        }
        if self.entries.iter().any(|e| same_path(&e.db, paths.db())) {
            return Err(refuse(ALREADY_LISTED));
        }
        self.entries.push(ListedVault {
            label,
            db: paths.db().to_path_buf(),
        });
        Ok(())
    }

    /// Take a vault off the list. Never touches any file. If it was the default, there is no
    /// default afterwards.
    pub fn forget(&mut self, label: &str) -> Result<()> {
        let at = self
            .entries
            .iter()
            .position(|e| same_label(&e.label, label))
            .ok_or_else(|| refuse(NOT_LISTED))?;
        let gone = self.entries.remove(at);
        if self.default.as_deref() == Some(gone.label.as_str()) {
            self.default = None;
        }
        Ok(())
    }

    /// Change a label. Only the label changes; the default follows it.
    pub fn rename(&mut self, old: &str, new: &str) -> Result<()> {
        let new = clean_label(new)?;
        let at = self
            .entries
            .iter()
            .position(|e| same_label(&e.label, old))
            .ok_or_else(|| refuse(NOT_LISTED))?;
        if self
            .entries
            .iter()
            .enumerate()
            .any(|(i, e)| i != at && same_label(&e.label, &new))
        {
            return Err(refuse(LABEL_TAKEN));
        }
        let was_default = self.default.as_deref() == Some(self.entries[at].label.as_str());
        self.entries[at].label = new.clone();
        if was_default {
            self.default = Some(new);
        }
        Ok(())
    }

    /// Mark a listed vault as the one used when no vault is named.
    pub fn set_default(&mut self, label: &str) -> Result<()> {
        let found = self
            .find(label)
            .map(|e| e.label.clone())
            .ok_or_else(|| refuse(NOT_LISTED))?;
        self.default = Some(found);
        Ok(())
    }

    pub fn clear_default(&mut self) {
        self.default = None;
    }

    /// Decide which vault a `--vault` value means. `base` is the folder a relative path is
    /// relative to (the current folder), used only to catch a label that is also a file name.
    ///
    /// * A value that cannot be a label (it has a separator, ends in `.pdv`, ...) is a path.
    /// * A listed label means that vault, unless a file or folder of the same name is there.
    /// * A value that is not a listed label is a path, as before the list existed.
    /// * No value: the default vault; the only listed vault; the per-user location if nothing is
    ///   listed; and a refusal when several are listed and none is the default.
    pub fn resolve(&self, selector: Option<&OsStr>, base: &Path) -> Result<Resolved> {
        match selector {
            Some(sel) => {
                if label_shaped(sel)
                    && let Some(s) = sel.to_str()
                    && let Some(found) = self.find(s)
                {
                    if base.join(sel).exists() {
                        return Err(refuse(AMBIGUOUS));
                    }
                    return Ok(Resolved::Listed(found.clone()));
                }
                Ok(Resolved::Path(PathBuf::from(sel)))
            }
            None => {
                if let Some(d) = &self.default
                    && let Some(found) = self.find(d)
                {
                    return Ok(Resolved::Listed(found.clone()));
                }
                match self.entries.as_slice() {
                    [] => Ok(Resolved::Fallback),
                    [only] => Ok(Resolved::Listed(only.clone())),
                    _ => Err(refuse(NO_DEFAULT)),
                }
            }
        }
    }
}

/// Resolve a `--vault` value, reading the list file only when the answer can depend on it: a
/// value that is clearly a path never reads it, so a damaged list cannot block `--vault <path>`.
pub fn resolve_vault(
    list_file: Option<&Path>,
    selector: Option<&OsStr>,
    base: &Path,
) -> Result<Resolved> {
    let Some(file) = list_file else {
        return Ok(match selector {
            Some(s) => Resolved::Path(PathBuf::from(s)),
            None => Resolved::Fallback,
        });
    };
    if let Some(sel) = selector
        && !label_shaped(sel)
    {
        return Ok(Resolved::Path(PathBuf::from(sel)));
    }
    VaultList::load(file)?.resolve(selector, base)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fake vault: both files exist (contents do not matter, a list never opens a vault).
    fn fake_vault(dir: &Path, stem: &str) -> PathBuf {
        fs::create_dir_all(dir).unwrap();
        let db = dir.join(format!("{stem}.pdv"));
        fs::write(&db, b"x").unwrap();
        fs::write(dir.join(format!("{stem}.pdk")), b"x").unwrap();
        db
    }

    fn list_in(dir: &Path) -> VaultList {
        VaultList::load(&dir.join("vaults.json")).unwrap()
    }

    #[test]
    fn a_missing_file_is_an_empty_list() {
        let t = tempfile::tempdir().unwrap();
        let l = list_in(t.path());
        assert!(l.is_empty());
        assert_eq!(l.default_label(), None);
    }

    #[test]
    fn add_save_and_load_round_trip_with_the_default() {
        let t = tempfile::tempdir().unwrap();
        let a = fake_vault(&t.path().join("a"), "main");
        let b = fake_vault(&t.path().join("b"), "main");
        let mut l = list_in(t.path());
        l.add(&a, "Work").unwrap();
        l.add(&b, "Home").unwrap();
        l.set_default("home").unwrap();
        l.save().unwrap();
        let back = list_in(t.path());
        assert_eq!(back.entries().len(), 2);
        assert_eq!(back.default_label(), Some("Home"));
        let s = back.status();
        assert!(s.iter().all(|x| x.files_present));
        assert!(s.iter().any(|x| x.label == "Home" && x.is_default));
        assert!(s.iter().any(|x| x.label == "Work" && !x.is_default));
    }

    #[test]
    fn add_refuses_bad_labels_duplicates_and_missing_files() {
        let t = tempfile::tempdir().unwrap();
        let a = fake_vault(&t.path().join("a"), "main");
        let b = fake_vault(&t.path().join("b"), "main");
        let mut l = list_in(t.path());
        assert!(matches!(l.add(&a, ""), Err(CoreError::InvalidName)));
        assert!(matches!(
            l.add(&a, "bad/label"),
            Err(CoreError::InvalidName)
        ));
        assert!(matches!(l.add(&a, ".hidden"), Err(CoreError::InvalidName)));
        l.add(&a, "Work").unwrap();
        assert!(matches!(l.add(&b, "WORK"), Err(CoreError::ListRefused(_))));
        assert!(matches!(l.add(&a, "Other"), Err(CoreError::ListRefused(_))));
        let none = t.path().join("nothing").join("main.pdv");
        assert!(matches!(
            l.add(&none, "Ghost"),
            Err(CoreError::VaultMissing)
        ));
        // only the database, no key file
        let half = t.path().join("half");
        fs::create_dir_all(&half).unwrap();
        fs::write(half.join("main.pdv"), b"x").unwrap();
        assert!(matches!(
            l.add(&half.join("main.pdv"), "Half"),
            Err(CoreError::VaultMissing)
        ));
        assert_eq!(l.entries().len(), 1);
    }

    #[test]
    fn a_folder_can_be_listed_and_means_its_main_vault() {
        let t = tempfile::tempdir().unwrap();
        let a = fake_vault(&t.path().join("a"), "main");
        let mut l = list_in(t.path());
        l.add(a.parent().unwrap(), "Folder").unwrap();
        assert_eq!(l.entries()[0].db.file_name().unwrap(), "main.pdv");
    }

    #[test]
    fn forget_rename_and_default_keep_each_other_straight() {
        let t = tempfile::tempdir().unwrap();
        let a = fake_vault(&t.path().join("a"), "main");
        let b = fake_vault(&t.path().join("b"), "main");
        let mut l = list_in(t.path());
        l.add(&a, "Work").unwrap();
        l.add(&b, "Home").unwrap();
        l.set_default("Work").unwrap();
        l.rename("work", "Office").unwrap();
        assert_eq!(l.default_label(), Some("Office"));
        assert!(matches!(
            l.rename("Office", "home"),
            Err(CoreError::ListRefused(_))
        ));
        // changing only the letter case of a label is allowed
        l.rename("Home", "HOME").unwrap();
        assert!(matches!(
            l.rename("Nobody", "X"),
            Err(CoreError::ListRefused(_))
        ));
        assert!(matches!(
            l.set_default("Nobody"),
            Err(CoreError::ListRefused(_))
        ));
        l.forget("office").unwrap();
        assert_eq!(l.default_label(), None, "forgetting the default clears it");
        assert_eq!(l.entries().len(), 1);
        assert!(matches!(l.forget("office"), Err(CoreError::ListRefused(_))));
        // forgetting never touches files
        assert!(a.is_file() && a.with_extension("pdk").is_file());
    }

    #[test]
    fn resolve_without_a_value() {
        let t = tempfile::tempdir().unwrap();
        let a = fake_vault(&t.path().join("a"), "main");
        let b = fake_vault(&t.path().join("b"), "main");
        let mut l = list_in(t.path());
        assert_eq!(l.resolve(None, t.path()).unwrap(), Resolved::Fallback);
        l.add(&a, "Work").unwrap();
        assert!(matches!(
            l.resolve(None, t.path()).unwrap(),
            Resolved::Listed(v) if v.label == "Work"
        ));
        l.add(&b, "Home").unwrap();
        assert!(matches!(
            l.resolve(None, t.path()),
            Err(CoreError::ListRefused(_))
        ));
        l.set_default("Home").unwrap();
        assert!(matches!(
            l.resolve(None, t.path()).unwrap(),
            Resolved::Listed(v) if v.label == "Home"
        ));
    }

    #[test]
    fn resolve_with_a_value() {
        let t = tempfile::tempdir().unwrap();
        let a = fake_vault(&t.path().join("a"), "main");
        let mut l = list_in(t.path());
        l.add(&a, "Work").unwrap();
        let by = |s: &str| l.resolve(Some(OsStr::new(s)), t.path()).unwrap();
        assert!(matches!(by("work"), Resolved::Listed(v) if v.label == "Work"));
        // not a listed label: a path, as before
        assert_eq!(by("other"), Resolved::Path(PathBuf::from("other")));
        // clearly a path: never a label
        assert_eq!(by("Work.pdv"), Resolved::Path(PathBuf::from("Work.pdv")));
        assert_eq!(by("./Work"), Resolved::Path(PathBuf::from("./Work")));
        assert_eq!(by("a/Work"), Resolved::Path(PathBuf::from("a/Work")));
    }

    #[test]
    fn a_label_that_is_also_a_file_name_is_refused_not_guessed() {
        let t = tempfile::tempdir().unwrap();
        let a = fake_vault(&t.path().join("a"), "main");
        let mut l = list_in(t.path());
        l.add(&a, "Work").unwrap();
        fs::write(t.path().join("Work"), b"x").unwrap();
        assert!(matches!(
            l.resolve(Some(OsStr::new("Work")), t.path()),
            Err(CoreError::ListRefused(_))
        ));
        // the explicit path form still works
        assert_eq!(
            l.resolve(Some(OsStr::new("./Work")), t.path()).unwrap(),
            Resolved::Path(PathBuf::from("./Work"))
        );
    }

    #[test]
    fn a_damaged_list_is_refused_and_a_clear_path_never_reads_it() {
        let t = tempfile::tempdir().unwrap();
        let file = t.path().join("vaults.json");
        let abs = t.path().join("a").join("main.pdv");
        let abs = abs.to_str().unwrap().replace('\\', "\\\\");
        let bad: Vec<String> = vec![
            "not json".to_string(),
            r#"{"format":1,"default":null,"vaults":[],"extra":1}"#.to_string(),
            r#"{"format":0,"default":null,"vaults":[]}"#.to_string(),
            format!(r#"{{"format":1,"default":"Nope","vaults":[{{"label":"A","path":"{abs}"}}]}}"#),
            format!(
                r#"{{"format":1,"default":null,"vaults":[{{"label":"A","path":"{abs}"}},{{"label":"a","path":"{abs}2"}}]}}"#
            ),
            r#"{"format":1,"default":null,"vaults":[{"label":"A","path":"relative/main.pdv"}]}"#
                .to_string(),
            r#"{"format":1,"default":null,"vaults":[{"label":"bad/label","path":"/x/main.pdv"}]}"#
                .to_string(),
        ];
        for text in bad {
            fs::write(&file, &text).unwrap();
            assert!(
                matches!(VaultList::load(&file), Err(CoreError::ListRefused(_))),
                "should refuse: {text}"
            );
            // a bare word needs the list, so it is refused
            assert!(resolve_vault(Some(&file), None, t.path()).is_err());
            assert!(resolve_vault(Some(&file), Some(OsStr::new("Work")), t.path()).is_err());
            // a clear path or folder never reads the list
            assert_eq!(
                resolve_vault(Some(&file), Some(OsStr::new("x/main.pdv")), t.path()).unwrap(),
                Resolved::Path(PathBuf::from("x/main.pdv"))
            );
        }
        fs::write(&file, r#"{"format":2,"default":null,"vaults":[]}"#).unwrap();
        assert!(matches!(
            VaultList::load(&file),
            Err(CoreError::ListRefused(m)) if m.contains("newer")
        ));
    }

    #[test]
    fn an_oversized_or_non_file_list_is_refused() {
        let t = tempfile::tempdir().unwrap();
        let file = t.path().join("vaults.json");
        fs::write(&file, vec![b' '; (MAX_LIST_BYTES + 1) as usize]).unwrap();
        assert!(matches!(
            VaultList::load(&file),
            Err(CoreError::ListRefused(_))
        ));
        fs::remove_file(&file).unwrap();
        fs::create_dir(&file).unwrap();
        assert!(matches!(
            VaultList::load(&file),
            Err(CoreError::ListRefused(_))
        ));
    }

    #[test]
    fn without_a_list_file_location_values_work_as_before() {
        let t = tempfile::tempdir().unwrap();
        assert_eq!(
            resolve_vault(None, None, t.path()).unwrap(),
            Resolved::Fallback
        );
        assert_eq!(
            resolve_vault(None, Some(OsStr::new("Work")), t.path()).unwrap(),
            Resolved::Path(PathBuf::from("Work"))
        );
    }

    #[test]
    fn the_file_holds_only_labels_and_paths() {
        let t = tempfile::tempdir().unwrap();
        let a = fake_vault(&t.path().join("a"), "main");
        let mut l = list_in(t.path());
        l.add(&a, "Work").unwrap();
        l.set_default("Work").unwrap();
        l.save().unwrap();
        let text = fs::read_to_string(t.path().join("vaults.json")).unwrap();
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        let obj = v.as_object().unwrap();
        let mut keys: Vec<_> = obj.keys().cloned().collect();
        keys.sort();
        assert_eq!(keys, ["default", "format", "vaults"]);
        let e = v["vaults"][0].as_object().unwrap();
        let mut ek: Vec<_> = e.keys().cloned().collect();
        ek.sort();
        assert_eq!(ek, ["label", "path"]);
        // no leftover temporary file
        assert!(!t.path().join("vaults.json.tmp").exists());
    }

    #[cfg(unix)]
    #[test]
    fn the_list_file_is_private_to_the_user() {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        let a = fake_vault(&t.path().join("a"), "main");
        let mut l = list_in(t.path());
        l.add(&a, "Work").unwrap();
        l.save().unwrap();
        let mode = fs::metadata(t.path().join("vaults.json"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0);
    }

    #[test]
    fn errors_carry_no_labels_or_paths() {
        let t = tempfile::tempdir().unwrap();
        let a = fake_vault(&t.path().join("a"), "main");
        let mut l = list_in(t.path());
        l.add(&a, "SecretCaseName").unwrap();
        let e = l.add(&a, "SecretCaseName").unwrap_err().to_string();
        assert!(!e.contains("SecretCaseName") && !e.contains("main.pdv"));
        let e = l.forget("AnotherSecret").unwrap_err().to_string();
        assert!(!e.contains("AnotherSecret"));
    }
}

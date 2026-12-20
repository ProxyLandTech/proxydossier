//! Individually sealed attachment files. Plans contain no path chosen by the web page and
//! never write without a human confirmation bound to the exact content digest.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, Key, KeyInit, Payload},
};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::Serialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::{Vault, VaultPaths, now_ms};
use crate::{CoreError, Result, plan::ConfirmToken};

pub const MAX_ATTACHMENT_BYTES: usize = 32 * 1024 * 1024;
const DOMAIN: &[u8] = b"proxydossier-attachment/1\0";

#[derive(Clone, Debug, Serialize)]
pub struct AttachmentView {
    pub uuid: Uuid,
    pub title: String,
    pub original_name: String,
    pub size: u32,
    pub created_at: i64,
}

#[derive(Serialize)]
pub struct AttachmentReview {
    pub file: AttachmentView,
    pub removing: bool,
    pub photo_metadata: bool,
    pub photo_location: bool,
    pub plan_sha256: String,
}

#[derive(Serialize)]
pub struct AttachmentPreview {
    pub kind: &'static str,
    pub value: String,
    pub photo_metadata: bool,
    pub photo_location: bool,
}

enum Action {
    Add(Zeroizing<Vec<u8>>),
    Remove,
}

pub struct AttachmentPlan {
    vault: Uuid,
    person: Uuid,
    rev: i64,
    view: AttachmentView,
    action: Action,
    photo_metadata: bool,
    photo_location: bool,
    hash: String,
}

pub struct ConfirmedAttachment(AttachmentPlan);

impl AttachmentPlan {
    pub fn sha256(&self) -> &str {
        &self.hash
    }

    pub fn review(&self) -> AttachmentReview {
        AttachmentReview {
            file: self.view.clone(),
            removing: matches!(self.action, Action::Remove),
            photo_metadata: self.photo_metadata,
            photo_location: self.photo_location,
            plan_sha256: self.hash.clone(),
        }
    }

    pub fn confirm(self, token: ConfirmToken) -> Result<ConfirmedAttachment> {
        if token.plan_sha256() != self.hash {
            return Err(CoreError::PlanMismatch);
        }
        Ok(ConfirmedAttachment(self))
    }
}

fn invalid() -> CoreError {
    CoreError::InvalidQuery("attachment is missing, damaged or unsupported")
}

fn safe_name(name: &str) -> bool {
    name.len() == 39
        && name.ends_with(".pdblob")
        && name.as_bytes()[..32]
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
}

fn is_link(m: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        m.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    {
        m.file_type().is_symlink()
    }
}

fn check_dir(dir: &Path, create: bool) -> Result<()> {
    if create && !dir.exists() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(0o700).create(dir)?;
        }
        #[cfg(not(unix))]
        fs::create_dir(dir)?;
    }
    let m = fs::symlink_metadata(dir)?;
    if !m.is_dir() || is_link(&m) {
        return Err(invalid());
    }
    Ok(())
}

fn read_bounded(path: &Path, max: usize) -> Result<Zeroizing<Vec<u8>>> {
    let m = fs::symlink_metadata(path)?;
    if !m.is_file() || is_link(&m) || m.len() > max as u64 {
        return Err(invalid());
    }
    let mut bytes = Zeroizing::new(Vec::new());
    File::open(path)?
        .take(max as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > max {
        return Err(invalid());
    }
    Ok(bytes)
}

fn aad(id: Uuid) -> Vec<u8> {
    let mut data = DOMAIN.to_vec();
    data.extend_from_slice(id.as_bytes());
    data
}

struct Sealed {
    name: String,
    key: Zeroizing<Vec<u8>>,
    nonce: Vec<u8>,
    bytes: Vec<u8>,
}

fn seal(id: Uuid, plain: &[u8]) -> Result<Sealed> {
    let mut key = Zeroizing::new(vec![0; 32]);
    let mut nonce = vec![0; 24];
    let mut name = [0; 16];
    for b in [&mut key[..], &mut nonce[..], &mut name[..]] {
        getrandom::fill(b).map_err(|_| CoreError::Crypto)?;
    }
    let cipher = XChaCha20Poly1305::new(
        &Key::<XChaCha20Poly1305>::try_from(&key[..]).map_err(|_| CoreError::Crypto)?,
    );
    let n = XNonce::try_from(&nonce[..]).map_err(|_| CoreError::Crypto)?;
    let bytes = cipher
        .encrypt(
            &n,
            Payload {
                msg: plain,
                aad: &aad(id),
            },
        )
        .map_err(|_| CoreError::Crypto)?;
    Ok(Sealed {
        name: format!("{}.pdblob", hex::encode(name)),
        key,
        nonce,
        bytes,
    })
}

pub(crate) struct Stored {
    pub uuid: Uuid,
    pub name: String,
    key: Zeroizing<Vec<u8>>,
    nonce: Vec<u8>,
    size: u32,
    sha: Vec<u8>,
    pub transport: Option<Vec<u8>>,
}

impl Stored {
    fn decode(&self, bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if self.size as usize > MAX_ATTACHMENT_BYTES
            || bytes.len() as u64 != u64::from(self.size) + 16
        {
            return Err(invalid());
        }
        let key = Key::<XChaCha20Poly1305>::try_from(&self.key[..]).map_err(|_| invalid())?;
        let nonce = XNonce::try_from(&self.nonce[..]).map_err(|_| invalid())?;
        let plain = Zeroizing::new(
            XChaCha20Poly1305::new(&key)
                .decrypt(
                    &nonce,
                    Payload {
                        msg: bytes,
                        aad: &aad(self.uuid),
                    },
                )
                .map_err(|_| invalid())?,
        );
        if Sha256::digest(&plain[..]).as_slice() != self.sha {
            return Err(invalid());
        }
        Ok(plain)
    }

    fn disk_bytes(&self, dir: &Path) -> Result<Zeroizing<Vec<u8>>> {
        if !safe_name(&self.name) || self.transport.is_some() {
            return Err(invalid());
        }
        check_dir(dir, false)?;
        read_bounded(&dir.join(&self.name), MAX_ATTACHMENT_BYTES + 16)
    }

    fn read(&self, dir: &Path) -> Result<Zeroizing<Vec<u8>>> {
        self.decode(&self.disk_bytes(dir)?)
    }
}

/// Schema and WHERE clause are chosen only by core callers. Read one row at a time so a
/// vault containing many large attachments never loads all file payloads at once.
fn stored_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Stored> {
    let raw: String = row.get(0)?;
    let uuid = Uuid::parse_str(&raw).map_err(|_| rusqlite::Error::InvalidQuery)?;
    Ok(Stored {
        uuid,
        name: row.get(1)?,
        key: Zeroizing::new(row.get(2)?),
        nonce: row.get(3)?,
        size: row.get(4)?,
        sha: row.get(5)?,
        transport: row.get(6)?,
    })
}
const STORED: &str = "uuid,file_name,file_key,nonce,size,sha256,transport";
pub(crate) const COPY_ATTACHMENT_SQL: &str = "INSERT INTO exp.attachments(uuid,entity_id,source_id,original_name,size,sha256,file_name,file_key,nonce,transport,created_at) SELECT ?1,e.new,s.new,?2,?3,?4,?5,?6,?7,?8,?9 FROM temp.m_entity e,temp.m_source s WHERE e.old=?10 AND s.old=?11";

fn make_file(dir: &Path, name: &str, bytes: &[u8]) -> Result<PathBuf> {
    if !safe_name(name) {
        return Err(invalid());
    }
    check_dir(dir, true)?;
    let path = dir.join(name);
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&path)?;
    let result = (|| -> Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        #[cfg(unix)]
        File::open(dir)?.sync_all()?;
        Ok(())
    })();
    drop(file);
    if let Err(e) = result {
        let _ = fs::remove_file(&path);
        return Err(e);
    }
    Ok(path)
}

pub(crate) fn remove_file(dir: &Path, name: &str) -> bool {
    if !safe_name(name) || check_dir(dir, false).is_err() {
        return false;
    }
    let path = dir.join(name);
    match fs::symlink_metadata(&path) {
        Ok(m) if m.is_file() && !is_link(&m) => fs::remove_file(path).is_ok(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        _ => false,
    }
}

fn person_row(conn: &Connection, who: Uuid) -> Result<(i64, i64)> {
    conn.query_row(
        "SELECT id,rev FROM entities WHERE uuid=?1 AND kind='person' AND deleted_at IS NULL",
        [who.to_string()],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .optional()?
    .ok_or(CoreError::InvalidQuery("no live person has that id"))
}

impl Vault {
    pub fn list_attachments(&self, who: Uuid) -> Result<Vec<AttachmentView>> {
        let (id, _) = person_row(self.conn(), who)?;
        let mut stmt = self.conn().prepare("SELECT a.uuid,s.title,a.original_name,a.size,a.created_at FROM attachments a JOIN sources s ON s.id=a.source_id WHERE a.entity_id=?1 ORDER BY a.created_at DESC,a.id DESC")?;
        Ok(stmt
            .query_map([id], |r| {
                Ok(AttachmentView {
                    uuid: Uuid::parse_str(&r.get::<_, String>(0)?)
                        .map_err(|_| rusqlite::Error::InvalidQuery)?,
                    title: r.get(1)?,
                    original_name: r.get(2)?,
                    size: r.get(3)?,
                    created_at: r.get(4)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn plan_attachment_add(
        &self,
        person: Uuid,
        path: &Path,
        title: Option<&str>,
    ) -> Result<AttachmentPlan> {
        let (_, rev) = person_row(self.conn(), person)?;
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| safe_original_name(n))
            .ok_or(CoreError::InvalidQuery("file name is not usable"))?;
        let lower = name.to_ascii_lowercase();
        if [".pdv", ".pdk", ".pdvault", ".pdblob", ".pdrk.txt"]
            .iter()
            .any(|extension| lower.ends_with(extension))
        {
            return Err(CoreError::InvalidQuery(
                "vault and recovery files cannot be attached",
            ));
        }
        let title = title
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(name);
        if title.chars().count() > 255 || title.chars().any(char::is_control) {
            return Err(CoreError::InvalidQuery(
                "file title must be 1–255 characters",
            ));
        }
        let bytes = read_bounded(path, MAX_ATTACHMENT_BYTES)?;
        let view = AttachmentView {
            uuid: Uuid::now_v7(),
            title: title.into(),
            original_name: name.into(),
            size: bytes.len() as u32,
            created_at: now_ms(),
        };
        let photo_metadata = super::photo_metadata::contains_photo_metadata(&bytes);
        let photo_location = super::photo_metadata::contains_location(&bytes);
        let hash = plan_hash(self.uuid(), person, rev, &view, Some(&bytes))?;
        Ok(AttachmentPlan {
            vault: self.uuid(),
            person,
            rev,
            view,
            action: Action::Add(bytes),
            photo_metadata,
            photo_location,
            hash,
        })
    }

    pub fn plan_attachment_remove(&self, person: Uuid, file: Uuid) -> Result<AttachmentPlan> {
        let (_, rev) = person_row(self.conn(), person)?;
        let view = self
            .list_attachments(person)?
            .into_iter()
            .find(|a| a.uuid == file)
            .ok_or_else(invalid)?;
        let hash = plan_hash(self.uuid(), person, rev, &view, None)?;
        Ok(AttachmentPlan {
            vault: self.uuid(),
            person,
            rev,
            view,
            action: Action::Remove,
            photo_metadata: false,
            photo_location: false,
            hash,
        })
    }

    pub fn apply_attachment(&self, confirmed: ConfirmedAttachment) -> Result<bool> {
        let p = confirmed.0;
        if p.vault != self.uuid() {
            return Err(CoreError::PlanMismatch);
        }
        let tx = Transaction::new_unchecked(self.conn(), TransactionBehavior::Immediate)?;
        let (person, rev) = person_row(&tx, p.person)?;
        if rev != p.rev {
            return Err(CoreError::Conflict("the person has changed"));
        }
        let dir = self.paths().attachments();
        let mut added = None;
        let mut removed = None;
        let result = (|| -> Result<()> {
            let op = match p.action {
                Action::Add(bytes) => {
                    let sealed = seal(p.view.uuid, &bytes)?;
                    added = Some(make_file(&dir, &sealed.name, &sealed.bytes)?);
                    let source = Uuid::now_v7();
                    tx.execute("INSERT INTO sources(uuid,kind,title,content_sha256,created_at) VALUES (?1,'document',?2,?3,?4)",params![source.to_string(),p.view.title,hex::encode(Sha256::digest(&bytes[..])),now_ms()])?;
                    let sid = tx.last_insert_rowid();
                    tx.execute("INSERT INTO attachments(uuid,entity_id,source_id,original_name,size,sha256,file_name,file_key,nonce,created_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",params![p.view.uuid.to_string(),person,sid,p.view.original_name,p.view.size,Sha256::digest(&bytes[..]).as_slice(),sealed.name,&sealed.key[..],sealed.nonce,p.view.created_at])?;
                    "insert"
                }
                Action::Remove => {
                    let (file,sid): (String,i64) = tx.query_row("SELECT file_name,source_id FROM attachments WHERE uuid=?1 AND entity_id=?2",params![p.view.uuid.to_string(),person],|r| Ok((r.get(0)?,r.get(1)?))).optional()?.ok_or_else(invalid)?;
                    tx.execute(
                        "DELETE FROM attachments WHERE uuid=?1",
                        [p.view.uuid.to_string()],
                    )?;
                    tx.execute("DELETE FROM sources WHERE id=?1 AND NOT EXISTS (SELECT 1 FROM citations WHERE source_id=?1) AND NOT EXISTS (SELECT 1 FROM attachments WHERE source_id=?1)",[sid])?;
                    removed = Some(file);
                    "delete"
                }
            };
            let now = now_ms();
            tx.execute(
                "UPDATE entities SET rev=rev+1,updated_at=?1 WHERE id=?2",
                params![now, person],
            )?;
            tx.execute("INSERT INTO change_sets(uuid,origin,plan_sha256,summary,confirmed_at) VALUES (?1,'gui',?2,?3,?4)", params![Uuid::now_v7().to_string(),p.hash,if op=="insert" {"added 1 attachment"} else {"removed 1 attachment"},now])?;
            let cs = tx.last_insert_rowid();
            let audit = serde_json::json!({"person":p.person}).to_string();
            let (before, after) = if op == "insert" {
                (None, Some(audit))
            } else {
                (Some(audit), None)
            };
            tx.execute("INSERT INTO change_log(change_set_id,op,entity,entity_ref,before_json,after_json) VALUES (?1,?2,'attachments',?3,?4,?5)",params![cs,op,p.view.uuid.to_string(),before,after])?;
            tx.commit()?;
            Ok(())
        })();
        if let Err(e) = result {
            if let Some(path) = added {
                let _ = fs::remove_file(path);
            }
            return Err(e);
        }
        Ok(removed.is_none_or(|name| remove_file(&dir, &name)))
    }

    pub fn read_attachment(&self, person: Uuid, id: Uuid) -> Result<Zeroizing<Vec<u8>>> {
        let (person, _) = person_row(self.conn(), person)?;
        let stored = self
            .conn()
            .query_row(
                &format!("SELECT {STORED} FROM attachments WHERE uuid=?1 AND entity_id=?2"),
                params![id.to_string(), person],
                stored_row,
            )
            .optional()?
            .ok_or_else(invalid)?;
        stored.read(&self.paths().attachments())
    }

    pub fn preview_attachment(&self, person: Uuid, id: Uuid) -> Result<AttachmentPreview> {
        let view = self
            .list_attachments(person)?
            .into_iter()
            .find(|f| f.uuid == id)
            .ok_or_else(invalid)?;
        let plain = self.read_attachment(person, id)?;
        let photo_metadata = super::photo_metadata::contains_photo_metadata(&plain);
        let photo_location = super::photo_metadata::contains_location(&plain);
        let mime = if plain.starts_with(b"\xff\xd8") {
            Some("image/jpeg")
        } else if plain.starts_with(b"\x89PNG\r\n\x1a\n") {
            Some("image/png")
        } else if plain.starts_with(b"RIFF") && plain.get(8..12) == Some(b"WEBP") {
            Some("image/webp")
        } else {
            None
        };
        if let Some(mime) = mime
            && plain.len() <= 4 * 1024 * 1024
        {
            return Ok(AttachmentPreview {
                kind: "image",
                value: format!(
                    "data:{mime};base64,{}",
                    data_encoding::BASE64.encode(&plain)
                ),
                photo_metadata,
                photo_location,
            });
        }
        let ext = Path::new(&view.original_name)
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if matches!(ext.as_str(), "txt" | "md" | "csv" | "json" | "toml" | "log")
            && let Ok(text) = std::str::from_utf8(&plain)
        {
            return Ok(AttachmentPreview {
                kind: "text",
                value: text.chars().take(40_000).collect(),
                photo_metadata,
                photo_location,
            });
        }
        Ok(AttachmentPreview {
            kind: "none",
            value: String::new(),
            photo_metadata,
            photo_location,
        })
    }

    /// Called only after an explicit Save a copy confirmation. Never overwrites an existing file.
    pub fn save_attachment_copy(
        &self,
        person: Uuid,
        id: Uuid,
        dest: &Path,
        keep_metadata: bool,
    ) -> Result<()> {
        let view = self
            .list_attachments(person)?
            .into_iter()
            .find(|f| f.uuid == id)
            .ok_or_else(invalid)?;
        let data = self.read_attachment(person, id)?;
        let output = if keep_metadata {
            data
        } else {
            Zeroizing::new(super::photo_metadata::strip_photo_metadata(
                &view.original_name,
                &data,
            )?)
        };
        let parent = dest
            .parent()
            .ok_or(CoreError::ExportRefused("choose a destination folder"))?;
        let dir = super::recovery::check_recovery_dir(parent, self.paths().dir())?;
        if super::fsguard::is_cloud_synced(&dir) {
            return Err(CoreError::ExportRefused(
                "plaintext copies cannot be saved into a synced folder",
            ));
        }
        let target = dir.join(
            dest.file_name()
                .ok_or(CoreError::ExportRefused("choose a file name"))?,
        );
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&target)?;
        let written = f.write_all(&output).and_then(|_| f.sync_all());
        drop(f);
        if let Err(e) = written {
            let _ = fs::remove_file(&target);
            return Err(e.into());
        }
        Ok(())
    }
}

fn plan_hash(
    vault: Uuid,
    person: Uuid,
    rev: i64,
    view: &AttachmentView,
    bytes: Option<&[u8]>,
) -> Result<String> {
    let description = serde_json::to_vec(&(
        vault,
        person,
        rev,
        view,
        bytes.map(|b| hex::encode(Sha256::digest(b))),
    ))
    .map_err(|_| CoreError::Crypto)?;
    Ok(hex::encode(Sha256::digest(description)))
}

/// Read-only integrity check of every registered sidecar; counts, never names, are returned.
pub(crate) fn check_files(conn: &Connection, paths: &VaultPaths) -> Result<u64> {
    let mut stmt = conn.prepare(&format!("SELECT {STORED} FROM attachments"))?;
    let mut rows = stmt.query([])?;
    let mut problems = 0;
    let mut registered = std::collections::BTreeSet::new();
    while let Some(row) = rows.next()? {
        let stored = stored_row(row)?;
        registered.insert(stored.name.clone());
        if stored.read(&paths.attachments()).is_err() {
            problems += 1;
        }
    }
    let dir = paths.attachments();
    if dir.exists() {
        if check_dir(&dir, false).is_err() {
            return Ok(problems + 1);
        }
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            if let Some(name) = entry.file_name().to_str()
                && safe_name(name)
                && !registered.contains(name)
            {
                problems += 1;
            }
        }
    }
    Ok(problems)
}

/// Copy the sidecars referenced by a snapshot already attached as `snap`.
pub(crate) fn backup_files(
    conn: &Connection,
    from: &VaultPaths,
    to: &VaultPaths,
) -> Result<Vec<PathBuf>> {
    let mut stmt = conn.prepare(&format!("SELECT {STORED} FROM snap.attachments"))?;
    let mut rows = stmt.query([])?;
    let mut made = Vec::new();
    let result = (|| -> Result<()> {
        while let Some(row) = rows.next()? {
            let record = stored_row(row)?;
            let bytes = record.disk_bytes(&from.attachments())?;
            record.decode(&bytes)?;
            made.push(make_file(&to.attachments(), &record.name, &bytes)?);
        }
        Ok(())
    })();
    if let Err(e) = result {
        cleanup_paths(&made);
        return Err(e);
    }
    Ok(made)
}

pub(crate) fn cleanup_paths(paths: &[PathBuf]) {
    for path in paths {
        let _ = fs::remove_file(path);
    }
}

/// Export only attachments on copied entities. Generate fresh keys and names, and place the
/// encrypted payload into the transport database (the original file is never copied as-is).
pub(crate) fn export_files(conn: &Connection, paths: &VaultPaths, now: i64) -> Result<()> {
    let sql = format!(
        "SELECT {},a.entity_id,a.source_id,a.original_name FROM main.attachments a JOIN temp.m_entity m ON m.old=a.entity_id",
        STORED
            .split(',')
            .map(|c| format!("a.{c}"))
            .collect::<Vec<_>>()
            .join(",")
    );
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let stored = stored_row(row)?;
        let bytes = stored.read(&paths.attachments())?;
        let sealed = seal(stored.uuid, &bytes)?;
        let entity: i64 = row.get(7)?;
        let source: i64 = row.get(8)?;
        let name: String = row.get(9)?;
        if conn.execute(
            COPY_ATTACHMENT_SQL,
            params![
                stored.uuid.to_string(),
                name,
                stored.size,
                stored.sha,
                sealed.name,
                &sealed.key[..],
                sealed.nonce,
                sealed.bytes,
                now,
                entity,
                source
            ],
        )? != 1
        {
            return Err(CoreError::HandoffRefused("an attachment source is missing"));
        }
    }
    Ok(())
}

pub(crate) fn verify_transport(conn: &Connection) -> Result<()> {
    let columns = STORED
        .split(',')
        .map(|c| format!("a.{c}"))
        .collect::<Vec<_>>()
        .join(",");
    let mut stmt = conn.prepare(&format!("SELECT {columns},a.original_name,s.title FROM attachments a JOIN sources s ON s.id=a.source_id"))?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let stored = stored_row(row)?;
        let name: String = row.get(7)?;
        let title: String = row.get(8)?;
        if !safe_original_name(&name)
            || title.trim().is_empty()
            || title.chars().count() > 255
            || title.chars().any(char::is_control)
        {
            return Err(invalid());
        }
        stored.decode(stored.transport.as_deref().ok_or_else(invalid)?)?;
    }
    Ok(())
}

/// Convert transfer rows or rekeyed live rows to fresh sidecars. The caller owns the database
/// copy and the returned paths, removing them if the swap or import fails.
pub(crate) fn reencrypt_files(
    conn: &Connection,
    from: Option<&VaultPaths>,
    to: &VaultPaths,
) -> Result<Vec<PathBuf>> {
    if !has_attachment_table(conn)? {
        return Ok(Vec::new());
    }
    let mut made = Vec::new();
    let result = (|| -> Result<()> {
        let ids: Vec<String> = {
            let mut s = conn.prepare("SELECT uuid FROM attachments ORDER BY id")?;
            s.query_map([], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?
        };
        let tx = conn.unchecked_transaction()?;
        for id in ids {
            let stored = tx.query_row(
                &format!("SELECT {STORED} FROM attachments WHERE uuid=?1"),
                [&id],
                stored_row,
            )?;
            let plain = match from {
                Some(paths) => stored.read(&paths.attachments())?,
                None => stored.decode(stored.transport.as_deref().ok_or_else(invalid)?)?,
            };
            let sealed = seal(stored.uuid, &plain)?;
            made.push(make_file(&to.attachments(), &sealed.name, &sealed.bytes)?);
            tx.execute("UPDATE attachments SET file_name=?1,file_key=?2,nonce=?3,transport=NULL WHERE uuid=?4",params![sealed.name,&sealed.key[..],sealed.nonce,id])?;
        }
        tx.commit()?;
        Ok(())
    })();
    if let Err(e) = result {
        cleanup_paths(&made);
        return Err(e);
    }
    Ok(made)
}

pub(crate) fn disk_names(conn: &Connection, person: Option<i64>) -> Result<Vec<String>> {
    if !has_attachment_table(conn)? {
        return Ok(Vec::new());
    }
    let mut stmt =
        conn.prepare("SELECT file_name FROM attachments WHERE (?1 IS NULL OR entity_id=?1)")?;
    Ok(stmt
        .query_map([person], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?)
}

// Key rotation can operate on a database before it has been migrated on unlock.
fn has_attachment_table(conn: &Connection) -> Result<bool> {
    Ok(conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='attachments')",
        [],
        |r| r.get(0),
    )?)
}

/// A received attachment in an immutable merge proposal. The plan hash covers its metadata
/// and plaintext digest; the authenticated bytes are held in zeroizing memory and never logged.
#[derive(Clone, Serialize)]
pub(crate) struct MergeFile {
    pub uuid: Uuid,
    pub title: String,
    original_name: String,
    size: u32,
    sha: Vec<u8>,
    source: Uuid,
    #[serde(skip)]
    plain: std::sync::Arc<Zeroizing<Vec<u8>>>,
}

impl std::fmt::Debug for MergeFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MergeFile")
            .field("uuid", &self.uuid)
            .finish_non_exhaustive()
    }
}

pub(crate) fn merge_files(
    received: &Connection,
    local: &Connection,
    person: Uuid,
    budget: &mut usize,
) -> Result<(Vec<MergeFile>, u32)> {
    let columns = STORED
        .split(',')
        .map(|c| format!("a.{c}"))
        .collect::<Vec<_>>()
        .join(",");
    let mut stmt=received.prepare(&format!("SELECT {columns},s.title,a.original_name FROM attachments a JOIN sources s ON s.id=a.source_id JOIN entities e ON e.id=a.entity_id WHERE e.uuid=?1 ORDER BY a.id"))?;
    let mut rows = stmt.query([person.to_string()])?;
    let mut files = Vec::new();
    let mut skipped = 0;
    while let Some(row) = rows.next()? {
        let stored = stored_row(row)?;
        if let Some((owner, digest)) = local
            .query_row(
                "SELECT e.uuid,a.sha256 FROM attachments a JOIN entities e ON e.id=a.entity_id WHERE a.uuid=?1",
                [stored.uuid.to_string()],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?)),
            )
            .optional()?
        {
            if owner != person.to_string() || digest != stored.sha {
                skipped += 1;
            }
            continue;
        }
        let title: String = row.get(7)?;
        let original_name: String = row.get(8)?;
        if stored.size as usize > *budget
            || !safe_original_name(&original_name)
            || title.trim().is_empty()
            || title.chars().count() > 255
            || title.chars().any(char::is_control)
        {
            skipped += 1;
            continue;
        }
        let plain = stored.decode(stored.transport.as_deref().ok_or_else(invalid)?)?;
        *budget -= plain.len();
        files.push(MergeFile {
            uuid: stored.uuid,
            title,
            original_name,
            size: stored.size,
            sha: stored.sha,
            source: Uuid::now_v7(),
            plain: std::sync::Arc::new(plain),
        });
    }
    Ok((files, skipped))
}

fn safe_original_name(name: &str) -> bool {
    !name.is_empty()
        && name.chars().count() <= 255
        && !matches!(name, "." | "..")
        && !name
            .chars()
            .any(|c| c.is_control() || matches!(c, '/' | '\\' | ':'))
}

/// Owns ciphertext staged during the merge. Any failure before the SQL commit removes it.
#[derive(Default)]
pub(crate) struct StagedFiles {
    paths: Vec<PathBuf>,
    committed: bool,
}
impl StagedFiles {
    pub fn commit(&mut self) {
        self.committed = true;
    }
    pub fn add(
        &mut self,
        tx: &Connection,
        paths: &VaultPaths,
        person: i64,
        file: &MergeFile,
        now: i64,
    ) -> Result<()> {
        if Sha256::digest(&file.plain[..]).as_slice() != file.sha {
            return Err(CoreError::Crypto);
        }
        let sealed = seal(file.uuid, &file.plain)?;
        self.paths.push(make_file(
            &paths.attachments(),
            &sealed.name,
            &sealed.bytes,
        )?);
        tx.execute("INSERT INTO sources(uuid,kind,title,content_sha256,created_at) VALUES (?1,'document',?2,?3,?4)",params![file.source.to_string(),file.title,hex::encode(&file.sha),now])?;
        let source = tx.last_insert_rowid();
        tx.execute("INSERT INTO attachments(uuid,entity_id,source_id,original_name,size,sha256,file_name,file_key,nonce,created_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",params![file.uuid.to_string(),person,source,file.original_name,file.size,file.sha,sealed.name,&sealed.key[..],sealed.nonce,now])?;
        Ok(())
    }
}
impl Drop for StagedFiles {
    fn drop(&mut self) {
        if !self.committed {
            cleanup_paths(&self.paths);
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::{
        InitOptions, UnlockSecret, VaultName,
        plan::{PersonEdit, PersonField},
    };
    use secrecy::SecretString;

    fn new_vault(paths: VaultPaths, pass: &SecretString) -> Vault {
        Vault::init(
            paths,
            pass,
            InitOptions {
                kdf: Some(super::super::kdf::KdfParams::FLOOR),
                with_recovery: false,
                ..InitOptions::new(VaultName::new("Fixture").unwrap())
            },
        )
        .unwrap()
        .vault
    }
    #[test]
    fn attachment_lifecycle_and_handoff_merge() {
        let temp = tempfile::tempdir().unwrap();
        let pass = SecretString::from("fixture vault passphrase".to_string());
        let paths = VaultPaths::in_dir(temp.path().join("sender"));
        let v = new_vault(paths.clone(), &pass);
        let person_plan = v
            .plan_person_add(&PersonEdit {
                set: vec![(PersonField::DisplayName, "Fixture Person".into())],
                ..Default::default()
            })
            .unwrap();
        let token = ConfirmToken::from_human_confirmation(person_plan.sha256());
        let person = v.apply(person_plan.confirm(token).unwrap()).unwrap().person;
        let original = temp.path().join("original.txt");
        let content = b"fixture file content that must never be stored as plaintext in the vault";
        fs::write(&original, content).unwrap();
        let plan = v
            .plan_attachment_add(person, &original, Some("Test file"))
            .unwrap();
        let file = plan.review().file.uuid;
        assert!(v.list_attachments(person).unwrap().is_empty());
        let token = ConfirmToken::from_human_confirmation(plan.sha256());
        assert!(v.apply_attachment(plan.confirm(token).unwrap()).unwrap());
        assert_eq!(&v.read_attachment(person, file).unwrap()[..], content);
        let names = disk_names(v.conn(), None).unwrap();
        let cipher = fs::read(paths.attachments().join(&names[0])).unwrap();
        assert!(!cipher.windows(content.len()).any(|w| w == content));
        assert_eq!(fs::read(&original).unwrap(), content);
        let mut damaged = cipher.clone();
        damaged[0] ^= 1;
        fs::write(paths.attachments().join(&names[0]), &damaged).unwrap();
        assert!(v.read_attachment(person, file).is_err());
        assert_eq!(v.check().unwrap().attachment_problems, 1);
        fs::write(paths.attachments().join(&names[0]), cipher).unwrap();
        let backup = temp.path().join("backup");
        fs::create_dir(&backup).unwrap();
        let backup = v.backup(&backup).unwrap();
        let b = Vault::unlock(
            VaultPaths::from_db_path(backup.database),
            UnlockSecret::Passphrase(&pass),
        )
        .unwrap();
        assert_eq!(&b.read_attachment(person, file).unwrap()[..], content);
        drop(b);
        let transfer =
            SecretString::from("cobalt foxes trail obscure alpine moonlight".to_string());
        let output = temp.path().join("copy.pdvault");
        v.prepare_handoff_export(&output)
            .unwrap()
            .seal(&transfer)
            .unwrap();
        let received =
            super::super::handoff::open_handoff_in(&output, &transfer, temp.path()).unwrap();
        assert_eq!(received.summary().attachments, 1);
        let merge_v = new_vault(VaultPaths::in_dir(temp.path().join("merge")), &pass);
        let proposal = merge_v.prepare_merge(&received).unwrap();
        let mut sel = crate::MergeSelection::new();
        sel.accept(person);
        let plan = proposal.plan(&sel).unwrap();
        assert_eq!(plan.totals().attachments, 1);
        let token = ConfirmToken::from_human_confirmation(plan.sha256());
        merge_v.apply_merge(plan.confirm(token).unwrap()).unwrap();
        assert_eq!(&merge_v.read_attachment(person, file).unwrap()[..], content);
        let received_v = received
            .commit(
                VaultPaths::in_dir(temp.path().join("recipient")),
                &pass,
                false,
            )
            .unwrap()
            .vault;
        assert_eq!(
            &received_v.read_attachment(person, file).unwrap()[..],
            content
        );
        drop(v);
        let r = Vault::prepare_key_rotation(&paths, &pass).unwrap();
        r.commit().unwrap();
        let v = Vault::unlock(paths.clone(), UnlockSecret::Passphrase(&pass)).unwrap();
        assert_eq!(&v.read_attachment(person, file).unwrap()[..], content);
        assert!(!paths.attachments().join(&names[0]).exists());
        let purge = v.plan_person_purge(person).unwrap();
        let token = ConfirmToken::from_human_confirmation(purge.sha256());
        let outcome = v.apply(purge.confirm(token).unwrap()).unwrap();
        assert_eq!(outcome.counts.attachments_removed, 1);
        assert_eq!(fs::read_dir(paths.attachments()).unwrap().count(), 0);
    }

    #[test]
    fn saved_photo_copy_strips_gps_and_preserves_original() {
        let temp = tempfile::tempdir().unwrap();
        let pass = SecretString::from("fixture vault passphrase".to_string());
        let paths = VaultPaths::in_dir(temp.path().join("vault"));
        let v = new_vault(paths.clone(), &pass);
        let plan = v
            .plan_person_add(&PersonEdit {
                set: vec![(PersonField::DisplayName, "Photo Fixture".into())],
                ..Default::default()
            })
            .unwrap();
        let token = ConfirmToken::from_human_confirmation(plan.sha256());
        let who = v.apply(plan.confirm(token).unwrap()).unwrap().person;
        let exif = b"Exif\0\0II*\0\x08\0\0\0\x01\0\x25\x88\x04\0\x01\0\0\0\x1a\0\0\0\0\0\0\0";
        let mut photo = vec![0xff, 0xd8, 0xff, 0xe1];
        photo.extend_from_slice(&((exif.len() + 2) as u16).to_be_bytes());
        photo.extend_from_slice(exif);
        photo.extend_from_slice(&[0xff, 0xd9]);
        let original = temp.path().join("original.jpg");
        fs::write(&original, &photo).unwrap();
        let plan = v.plan_attachment_add(who, &original, None).unwrap();
        let review = plan.review();
        assert!(review.photo_location);
        let token = ConfirmToken::from_human_confirmation(plan.sha256());
        v.apply_attachment(plan.confirm(token).unwrap()).unwrap();
        let file = review.file.uuid;
        let stripped = temp.path().join("stripped.jpg");
        v.save_attachment_copy(who, file, &stripped, false).unwrap();
        assert!(!super::super::photo_metadata::contains_location(
            &fs::read(stripped).unwrap()
        ));
        let kept = temp.path().join("kept.jpg");
        v.save_attachment_copy(who, file, &kept, true).unwrap();
        assert_eq!(fs::read(kept).unwrap(), photo);
        assert_eq!(fs::read(original).unwrap(), photo);
        assert_eq!(&v.read_attachment(who, file).unwrap()[..], photo);
        let plan = v.plan_attachment_remove(who, file).unwrap();
        let token = ConfirmToken::from_human_confirmation(plan.sha256());
        assert!(v.apply_attachment(plan.confirm(token).unwrap()).unwrap());
        assert!(v.list_attachments(who).unwrap().is_empty());
        assert_eq!(fs::read_dir(paths.attachments()).unwrap().count(), 0);
    }
}

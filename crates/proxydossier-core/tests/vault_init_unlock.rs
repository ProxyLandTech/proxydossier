#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test-only helpers
//! Vault init / unlock end to end. Tempdir vaults and throwaway passphrases
//! only — never a real vault, keyfile or recovery file.

use std::fs;
use std::path::Path;

use proxydossier_core::vault::kdf::KdfParams;
use proxydossier_core::{
    CoreError, InitOptions, RecoveryKey, UnlockSecret, Vault, VaultName, VaultPaths, db::migrate,
};
use secrecy::SecretString;

const PASS: &str = "Vq7!mR2#xLp9$wTz-ocean-lantern";

fn pw(s: &str) -> SecretString {
    SecretString::from(s.to_string())
}

fn opts(recovery: bool) -> InitOptions {
    InitOptions {
        name: VaultName::new("Test Vault").unwrap(),
        with_recovery: recovery,
        // The real floor (64 MiB, 3 passes): tests exercise the production minimum, not a shortcut.
        kdf: Some(KdfParams::FLOOR),
    }
}

fn new_vault(dir: &Path, recovery: bool) -> (VaultPaths, Option<RecoveryKey>) {
    let paths = VaultPaths::in_dir(dir);
    let out = Vault::init(paths.clone(), &pw(PASS), opts(recovery)).unwrap();
    (paths, out.recovery_key)
}

fn unlock_pass(paths: &VaultPaths, p: &str) -> Result<Vault, CoreError> {
    Vault::unlock(paths.clone(), UnlockSecret::Passphrase(&pw(p)))
}

fn no_files(dir: &Path) -> bool {
    !dir.exists() || fs::read_dir(dir).unwrap().next().is_none()
}

#[test]
fn init_then_unlock_roundtrip() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = VaultPaths::in_dir(tmp.path().join("v"));
    let out = Vault::init(paths.clone(), &pw(PASS), opts(true)).unwrap();
    let info = out.vault.info().unwrap();
    assert_eq!(info.name, "Test Vault");
    assert_eq!(info.schema_version, migrate::SCHEMA_VERSION);
    assert_eq!(info.uuid, out.vault.uuid());
    assert_eq!(info.pd_version, env!("CARGO_PKG_VERSION"));
    drop(out);

    let again = unlock_pass(&paths, PASS).unwrap();
    assert_eq!(again.info().unwrap(), info);
}

#[test]
fn files_on_disk_are_encrypted_and_hold_no_secret() {
    let tmp = tempfile::tempdir().unwrap();
    let (paths, rk) = new_vault(tmp.path(), true);
    let rk_text = rk.unwrap().to_display().unwrap();

    let db = fs::read(paths.db()).unwrap();
    assert!(
        !db.starts_with(b"SQLite format 3"),
        "database is not encrypted"
    );
    let key = fs::read(paths.keyfile()).unwrap();
    assert_eq!(&key[..4], b"PDK1");
    assert_eq!(
        key.len(),
        50 + 2 * 72,
        "header + passphrase slot + recovery slot"
    );

    let all: Vec<&[u8]> = vec![&db, &key];
    for bytes in all {
        for canary in [PASS.as_bytes(), rk_text.as_bytes()] {
            assert!(
                !bytes.windows(canary.len()).any(|w| w == canary),
                "secret leaked to disk"
            );
        }
    }
    for entry in fs::read_dir(tmp.path()).unwrap() {
        let name = entry.unwrap().file_name().into_string().unwrap();
        assert!(!name.ends_with(".tmp"), "temp file left behind: {name}");
    }
}

#[test]
fn wrong_passphrase_is_a_generic_unlock_failure() {
    let tmp = tempfile::tempdir().unwrap();
    let (paths, _) = new_vault(tmp.path(), true);
    for bad in ["", "wrong", &format!("{PASS} "), &PASS.to_uppercase()] {
        assert!(
            matches!(unlock_pass(&paths, bad), Err(CoreError::Unlock)),
            "{bad:?}"
        );
    }
}

#[test]
fn recovery_key_unlocks_and_wrong_key_does_not() {
    let tmp = tempfile::tempdir().unwrap();
    let (paths, rk) = new_vault(tmp.path(), true);
    let rk = rk.unwrap();

    // typed back from the displayed text, sloppy case included
    let typed = RecoveryKey::parse(&rk.to_display().unwrap().to_lowercase()).unwrap();
    let v = Vault::unlock(paths.clone(), UnlockSecret::Recovery(&typed)).unwrap();
    assert_eq!(v.info().unwrap().name, "Test Vault");

    let other = RecoveryKey::generate().unwrap();
    assert!(matches!(
        Vault::unlock(paths, UnlockSecret::Recovery(&other)),
        Err(CoreError::Unlock)
    ));
}

#[test]
fn no_recovery_option_creates_no_recovery_slot() {
    let tmp = tempfile::tempdir().unwrap();
    let (paths, rk) = new_vault(tmp.path(), false);
    assert!(rk.is_none());
    assert_eq!(fs::read(paths.keyfile()).unwrap().len(), 50 + 72);
    let any = RecoveryKey::generate().unwrap();
    assert!(matches!(
        Vault::unlock(paths.clone(), UnlockSecret::Recovery(&any)),
        Err(CoreError::Unlock)
    ));
    assert!(unlock_pass(&paths, PASS).is_ok());
}

#[test]
fn init_never_overwrites_an_existing_vault() {
    let tmp = tempfile::tempdir().unwrap();
    let (paths, _) = new_vault(tmp.path(), true);
    let before = (
        fs::read(paths.db()).unwrap(),
        fs::read(paths.keyfile()).unwrap(),
    );
    let again = Vault::init(
        paths.clone(),
        &pw("Another-Strong!Passphrase-4471"),
        opts(true),
    );
    assert!(matches!(again, Err(CoreError::VaultExists)));
    assert_eq!(before.0, fs::read(paths.db()).unwrap());
    assert_eq!(before.1, fs::read(paths.keyfile()).unwrap());
    assert!(unlock_pass(&paths, PASS).is_ok());

    // an orphaned keyfile or database also blocks init
    fs::remove_file(paths.db()).unwrap();
    assert!(matches!(
        Vault::init(paths, &pw(PASS), opts(true)),
        Err(CoreError::VaultExists)
    ));
}

#[test]
fn refused_inits_leave_nothing_behind() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("fresh");

    // passphrase shorter than 4 characters
    let short = Vault::init(VaultPaths::in_dir(&dir), &pw("abc"), opts(true));
    assert!(matches!(short, Err(CoreError::PassphraseTooShort { .. })));
    assert!(no_files(&dir));

    // KDF cost below the floor
    let cheap = InitOptions {
        kdf: Some(KdfParams {
            m_kib: 1024,
            t: 1,
            p: 1,
        }),
        ..opts(true)
    };
    let r = Vault::init(VaultPaths::in_dir(&dir), &pw(PASS), cheap);
    assert!(matches!(r, Err(CoreError::WeakKdfParams)));
    assert!(no_files(&dir));

    // cloud-synced folder: refused before any directory is created
    let synced = tmp.path().join("Dropbox").join("vaults");
    let r = Vault::init(VaultPaths::in_dir(&synced), &pw(PASS), opts(true));
    assert!(matches!(r, Err(CoreError::PathRefused(_))), "{r:?}");
    assert!(!tmp.path().join("Dropbox").exists());
}

#[test]
fn tampered_or_damaged_keyfile_is_a_generic_unlock_failure() {
    let tmp = tempfile::tempdir().unwrap();
    let (paths, _) = new_vault(tmp.path(), true);
    let good = fs::read(paths.keyfile()).unwrap();

    for (label, bad) in [
        ("flipped KDF cost", {
            let mut b = good.clone();
            b[22] ^= 0x01;
            b
        }),
        ("flipped salt", {
            let mut b = good.clone();
            b[40] ^= 0x01;
            b
        }),
        ("flipped wrapped key", {
            let mut b = good.clone();
            b[70] ^= 0x01;
            b
        }),
        ("truncated", good[..good.len() - 5].to_vec()),
        ("empty", vec![]),
    ] {
        fs::write(paths.keyfile(), &bad).unwrap();
        assert!(
            matches!(unlock_pass(&paths, PASS), Err(CoreError::Unlock)),
            "{label}"
        );
    }
    fs::write(paths.keyfile(), &good).unwrap();
    assert!(unlock_pass(&paths, PASS).is_ok());
}

#[test]
fn a_keyfile_from_another_vault_does_not_open_this_one() {
    let tmp = tempfile::tempdir().unwrap();
    let (a, _) = new_vault(&tmp.path().join("a"), false);
    let (b, _) = new_vault(&tmp.path().join("b"), false);
    fs::copy(b.keyfile(), a.keyfile()).unwrap();
    // Same passphrase unwraps B's key, but it cannot key A's database.
    assert!(matches!(
        unlock_pass(&a, PASS),
        Err(CoreError::NotAVault | CoreError::Unlock)
    ));
}

#[test]
fn unlock_of_a_missing_vault_creates_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("nothing-here");
    let r = unlock_pass(&VaultPaths::in_dir(&dir), PASS);
    assert!(matches!(r, Err(CoreError::VaultMissing)));
    assert!(!dir.exists());

    // database present but keyfile missing
    let (paths, _) = new_vault(tmp.path(), true);
    fs::remove_file(paths.keyfile()).unwrap();
    assert!(matches!(
        unlock_pass(&paths, PASS),
        Err(CoreError::VaultMissing)
    ));
}

#[test]
fn second_unlock_works_while_the_first_is_open() {
    // WAL: the GUI and the CLI are open on the same vault at the same time.
    let tmp = tempfile::tempdir().unwrap();
    let paths = VaultPaths::in_dir(tmp.path());
    let first = Vault::init(paths.clone(), &pw(PASS), opts(true))
        .unwrap()
        .vault;
    let second = unlock_pass(&paths, PASS).unwrap();
    assert_eq!(first.info().unwrap(), second.info().unwrap());
}

#[test]
fn passphrase_is_normalized_across_unicode_forms() {
    // e-acute typed precomposed (Windows/Linux) vs decomposed (macOS) must open the same vault.
    let nfc = "Vq7!mR2#xLp9$wTz-caf\u{e9}-lantern";
    let nfd = "Vq7!mR2#xLp9$wTz-cafe\u{301}-lantern";
    let tmp = tempfile::tempdir().unwrap();
    let paths = VaultPaths::in_dir(tmp.path());
    Vault::init(paths.clone(), &pw(nfc), opts(false)).unwrap();
    assert!(unlock_pass(&paths, nfd).is_ok());
    assert!(unlock_pass(&paths, nfc).is_ok());
}

/// a vault passphrase needs only 4 characters; no strength score is required.
#[test]
fn a_four_character_passphrase_makes_a_vault_that_unlocks() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = VaultPaths::in_dir(tmp.path().join("short"));
    let out = Vault::init(paths.clone(), &pw("1234"), opts(false)).unwrap();
    drop(out.vault);
    assert!(Vault::unlock(paths.clone(), UnlockSecret::Passphrase(&pw("1234"))).is_ok());
    assert!(matches!(
        Vault::unlock(paths, UnlockSecret::Passphrase(&pw("1235"))),
        Err(CoreError::Unlock)
    ));
}

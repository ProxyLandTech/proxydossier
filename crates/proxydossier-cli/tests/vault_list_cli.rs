#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test-only helpers
//! `pd vault list | add | forget | default | rename`. None of these needs a terminal, asks for a
//! passphrase or opens a vault, so they can run here. A vault is faked with two empty files: the
//! list only checks that the database and the key file are there.

use assert_cmd::Command;
use predicates::prelude::*;
use std::path::{Path, PathBuf};

fn pd(list: &Path) -> Command {
    let mut cmd = Command::cargo_bin("pd").expect("pd binary builds");
    cmd.env_remove("PD_VAULT").env("PD_VAULT_LIST", list);
    cmd
}

fn fake_vault(dir: &Path) -> PathBuf {
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(dir.join("main.pdv"), b"x").unwrap();
    std::fs::write(dir.join("main.pdk"), b"x").unwrap();
    dir.join("main.pdv")
}

#[test]
fn an_empty_list_says_so_and_how_to_add() {
    let t = tempfile::tempdir().unwrap();
    pd(&t.path().join("vaults.json"))
        .args(["vault", "list"])
        .assert()
        .success()
        .stdout(predicate::str::contains("No vaults are listed"))
        .stdout(predicate::str::contains("pd vault add"));
    assert!(
        !t.path().join("vaults.json").exists(),
        "listing writes nothing"
    );
}

#[test]
fn add_needs_a_label() {
    let t = tempfile::tempdir().unwrap();
    let v = fake_vault(&t.path().join("a"));
    pd(&t.path().join("vaults.json"))
        .args(["vault", "add"])
        .arg(&v)
        .assert()
        .code(2);
}

#[test]
fn add_refuses_a_missing_vault_and_writes_no_list() {
    let t = tempfile::tempdir().unwrap();
    let list = t.path().join("vaults.json");
    pd(&list)
        .args(["vault", "add"])
        .arg(t.path().join("nothing").join("main.pdv"))
        .args(["--label", "Ghost"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("no vault found"));
    assert!(!list.exists());
}

#[test]
fn add_list_default_rename_and_forget_work_together() {
    let t = tempfile::tempdir().unwrap();
    let list = t.path().join("vaults.json");
    let a = fake_vault(&t.path().join("a"));
    let b = fake_vault(&t.path().join("b"));

    pd(&list)
        .args(["vault", "add"])
        .arg(&a)
        .args(["--label", "Work"])
        .assert()
        .success()
        .stdout(predicate::str::contains("not opened"))
        .stdout(predicate::str::contains("only vault listed"))
        .stdout(predicate::str::contains("plain text"));
    pd(&list)
        .args(["vault", "add"])
        .arg(&b)
        .args(["--label", "Home", "--default"])
        .assert()
        .success()
        .stdout(predicate::str::contains("now the default"));

    let out = pd(&list)
        .args(["--json", "vault", "list"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(v["default"], "Home");
    assert_eq!(v["vaults"].as_array().unwrap().len(), 2);
    assert!(v["vaults"][0]["files_present"].as_bool().unwrap());

    pd(&list)
        .args(["vault", "default"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"Home\""));
    pd(&list)
        .args(["vault", "default", "work"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"Work\""));
    pd(&list)
        .args(["vault", "rename", "Work", "Office"])
        .assert()
        .success();
    pd(&list)
        .args(["vault", "default"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"Office\""));
    pd(&list)
        .args(["vault", "default", "--clear"])
        .assert()
        .success();
    pd(&list)
        .args(["vault", "list"])
        .assert()
        .success()
        .stdout(predicate::str::contains("No default is set"));

    pd(&list)
        .args(["vault", "forget", "office"])
        .assert()
        .success()
        .stdout(predicate::str::contains("files were not touched"));
    assert!(
        a.is_file() && a.with_extension("pdk").is_file(),
        "forget never deletes files"
    );
    pd(&list)
        .args(["vault", "forget", "office"])
        .assert()
        .code(5);
}

#[test]
fn duplicate_labels_and_paths_are_refused() {
    let t = tempfile::tempdir().unwrap();
    let list = t.path().join("vaults.json");
    let a = fake_vault(&t.path().join("a"));
    let b = fake_vault(&t.path().join("b"));
    pd(&list)
        .args(["vault", "add"])
        .arg(&a)
        .args(["--label", "Work"])
        .assert()
        .success();
    pd(&list)
        .args(["vault", "add"])
        .arg(&b)
        .args(["--label", "work"])
        .assert()
        .code(5);
    pd(&list)
        .args(["vault", "add"])
        .arg(&a)
        .args(["--label", "Other"])
        .assert()
        .code(5);
    pd(&list)
        .args(["vault", "add"])
        .arg(&b)
        .args(["--label", "bad/label"])
        .assert()
        .code(5);
}

#[test]
fn a_damaged_list_is_refused_and_left_alone() {
    let t = tempfile::tempdir().unwrap();
    let list = t.path().join("vaults.json");
    std::fs::write(&list, b"this is not a vault list").unwrap();
    pd(&list)
        .args(["vault", "list"])
        .assert()
        .code(5)
        .stderr(predicate::str::contains("damaged"));
    let a = fake_vault(&t.path().join("a"));
    pd(&list)
        .args(["vault", "add"])
        .arg(&a)
        .args(["--label", "Work"])
        .assert()
        .code(5);
    assert_eq!(std::fs::read(&list).unwrap(), b"this is not a vault list");
}

#[test]
fn a_damaged_list_does_not_block_an_explicit_path() {
    // A clear path never reads the list. The command then stops for lack of a terminal (exit 4),
    // not because of the list.
    let t = tempfile::tempdir().unwrap();
    let list = t.path().join("vaults.json");
    std::fs::write(&list, b"garbage").unwrap();
    pd(&list)
        .arg("--vault")
        .arg(t.path().join("main.pdv"))
        .args(["vault", "status"])
        .assert()
        .code(4);
}

/// Guard: the list commands never ask for or use a passphrase and never open a vault.
#[test]
fn list_commands_never_touch_a_passphrase_or_open_a_vault() {
    let text = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("src")
            .join("list_cmd.rs"),
    )
    .unwrap();
    for word in [
        "prompt::",
        "Vault::unlock",
        "UnlockSecret",
        "open_vault",
        "SecretString",
    ] {
        assert!(!text.contains(word), "list_cmd.rs must not use {word}");
    }
}

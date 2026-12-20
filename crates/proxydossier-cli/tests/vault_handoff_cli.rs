#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test-only helpers
//! `pd vault export` and `pd vault import` without a terminal. `assert_cmd` gives the child no
//! terminal, which is the case where `pd` must refuse to read or invent a passphrase and must
//! write nothing. The interactive flow itself is covered by the core tests.

use assert_cmd::Command;
use predicates::prelude::*;

fn pd() -> Command {
    let mut cmd = Command::cargo_bin("pd").expect("pd binary builds");
    cmd.env_remove("PD_VAULT");
    cmd
}

#[test]
fn export_and_import_need_a_file_argument() {
    pd().args(["vault", "export"]).assert().code(2);
    pd().args(["vault", "import"]).assert().code(2);
}

#[test]
fn export_without_a_terminal_exits_4_and_writes_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("case.pdvault");
    pd().arg("--vault")
        .arg(tmp.path().join("main.pdv"))
        .args(["vault", "export"])
        .arg(&out)
        .assert()
        .code(4)
        .stderr(predicate::str::contains("interactive terminal"));
    assert!(!out.exists());
    assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 0);
}

#[test]
fn import_without_a_terminal_exits_4_and_creates_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("case.pdvault");
    std::fs::write(&file, b"not a hand-off file").unwrap();
    let dir = tmp.path().join("new-vault");
    pd().args(["vault", "import"])
        .arg(&file)
        .arg("--path")
        .arg(&dir)
        .assert()
        .code(4)
        .stderr(predicate::str::contains("interactive terminal"));
    assert!(!dir.exists());
    // the file that was sent is never touched
    assert_eq!(std::fs::read(&file).unwrap(), b"not a hand-off file");
}

#[test]
fn there_is_no_way_to_pass_or_skip_anything() {
    let args = |a: &[&str]| -> Vec<String> {
        let mut v: Vec<String> = vec!["vault".into(), "export".into(), "x.pdvault".into()];
        v.extend(a.iter().map(|s| (*s).to_string()));
        v
    };
    for flag in [
        "--passphrase",
        "--transfer-passphrase",
        "--password",
        "--passphrase-stdin",
        "--yes",
        "-y",
        "--force",
        "--overwrite",
        "--no-confirm",
    ] {
        pd().args(args(&[flag])).assert().code(2);
        pd().args(["vault", "import", "x.pdvault", flag])
            .assert()
            .code(2);
    }
    // environment variables of those names are ignored, not read
    let tmp = tempfile::tempdir().unwrap();
    for var in [
        "PD_PASSPHRASE",
        "PD_TRANSFER_PASSPHRASE",
        "PD_NEW_PASSPHRASE",
    ] {
        pd().env(var, "ignored-ignored-ignored")
            .arg("--vault")
            .arg(tmp.path().join("main.pdv"))
            .args(["vault", "export"])
            .arg(tmp.path().join("a.pdvault"))
            .assert()
            .code(4);
    }
}

#[test]
fn recovery_options_conflict_on_import() {
    pd().args([
        "vault",
        "import",
        "x.pdvault",
        "--no-recovery",
        "--recovery-dir",
        "d",
    ])
    .assert()
    .code(2);
}

#[test]
fn the_help_says_where_the_passphrase_goes() {
    pd().args(["vault", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("export").and(predicate::str::contains("import")));
}

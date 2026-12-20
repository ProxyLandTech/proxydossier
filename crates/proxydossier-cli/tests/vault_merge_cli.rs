#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test-only helpers
//! `pd vault merge` without a terminal. `assert_cmd` gives the child no terminal, so `pd` must
//! refuse to read a passphrase or an answer, and write nothing. The interactive flow and every
//! merge rule are covered by the core tests.

use assert_cmd::Command;
use predicates::prelude::*;

fn pd() -> Command {
    let mut cmd = Command::cargo_bin("pd").expect("pd binary builds");
    cmd.env_remove("PD_VAULT");
    cmd
}

#[test]
fn merge_needs_a_file_argument() {
    pd().args(["vault", "merge"]).assert().code(2);
}

#[test]
fn merge_without_a_terminal_exits_4_and_touches_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("case.pdvault");
    std::fs::write(&file, b"not a hand-off file").unwrap();
    let before = std::fs::read_dir(tmp.path()).unwrap().count();
    pd().arg("--vault")
        .arg(tmp.path().join("main.pdv"))
        .args(["vault", "merge"])
        .arg(&file)
        .assert()
        .code(4)
        .stderr(predicate::str::contains("interactive terminal"));
    assert_eq!(std::fs::read(&file).unwrap(), b"not a hand-off file");
    assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), before);
}

#[test]
fn dry_run_also_needs_a_terminal() {
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("case.pdvault");
    std::fs::write(&file, b"x").unwrap();
    pd().args(["vault", "merge", "--dry-run"])
        .arg(&file)
        .assert()
        .code(4);
}

#[test]
fn there_is_no_way_to_pass_or_skip_anything() {
    for flag in [
        "--passphrase",
        "--transfer-passphrase",
        "--password",
        "--passphrase-stdin",
        "--yes",
        "-y",
        "--force",
        "--accept-all",
        "--theirs",
        "--mine",
        "--no-confirm",
    ] {
        pd().args(["vault", "merge", "x.pdvault", flag])
            .assert()
            .code(2);
    }
}

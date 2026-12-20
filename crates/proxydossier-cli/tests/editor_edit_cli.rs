#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test-only helpers
//! `pd person edit --editor` without a terminal. `assert_cmd` gives the child no terminal, so
//! these checks all end before any vault is opened or any file is written.

use assert_cmd::Command;
use predicates::prelude::*;

const SOME_ID: &str = "00000000-0000-7000-8000-000000000000";

fn pd() -> Command {
    let mut cmd = Command::cargo_bin("pd").expect("pd binary builds");
    cmd.env_remove("PD_VAULT");
    cmd
}

#[test]
fn the_editor_flag_cannot_be_mixed_with_field_flags() {
    for extra in [
        ["--summary", "x"],
        ["--display-name", "x"],
        ["--status", "archived"],
        ["--clear", "summary"],
    ] {
        pd().args(["person", "edit", SOME_ID, "--editor"])
            .args(extra)
            .assert()
            .code(2);
    }
}

#[test]
fn the_editor_flag_needs_a_terminal_and_touches_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let db = tmp.path().join("v").join("main.pdv");
    pd().args(["person", "edit", SOME_ID, "--editor", "--vault"])
        .arg(&db)
        .env("VISUAL", "this-editor-must-never-run")
        .assert()
        .code(4)
        .stderr(predicate::str::contains("interactive terminal"));
    assert!(!tmp.path().join("v").exists());
}

#[test]
fn the_editor_flag_refuses_json_output() {
    pd().args(["--json", "person", "edit", SOME_ID, "--editor"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("--json"));
}

#[test]
fn a_person_edit_with_nothing_to_change_still_says_so() {
    pd().args(["person", "edit", SOME_ID])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("nothing to change"));
}

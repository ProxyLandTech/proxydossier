#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test-only helpers
//! Non-interactive behaviour of the `pd` binary. `assert_cmd` gives the child no terminal, which
//! is exactly the case where `pd` must refuse to read or invent secrets.

use assert_cmd::Command;
use predicates::prelude::*;

fn pd() -> Command {
    let mut cmd = Command::cargo_bin("pd").expect("pd binary builds");
    cmd.env_remove("PD_VAULT");
    cmd
}

#[test]
fn bare_pd_prints_version_and_succeeds() {
    pd().assert()
        .success()
        .stdout(predicate::str::contains("pd "));
}

#[test]
fn init_without_a_terminal_exits_4_and_creates_nothing() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let db = tmp.path().join("v").join("main.pdv");
    pd().args(["vault", "init", "--name", "T", "--vault"])
        .arg(&db)
        .assert()
        .code(4)
        .stderr(predicate::str::contains("interactive terminal"));
    assert!(!tmp.path().join("v").exists());
}

#[test]
fn unlock_without_a_terminal_exits_4() {
    let tmp = tempfile::tempdir().expect("tempdir");
    pd().args(["vault", "unlock", "--vault"])
        .arg(tmp.path().join("main.pdv"))
        .assert()
        .code(4);
}

#[test]
fn there_is_no_passphrase_argument_or_variable() {
    for flag in ["--passphrase", "--password", "--passphrase-stdin"] {
        pd().args(["vault", "unlock", flag, "x"]).assert().code(2);
    }
    // an environment variable of that name is ignored, not read
    pd().env("PD_PASSPHRASE", "ignored")
        .args(["vault", "unlock"])
        .assert()
        .code(4);
}

#[test]
fn recovery_dir_conflicts_with_no_recovery() {
    pd().args(["vault", "init", "--no-recovery", "--recovery-dir", "x"])
        .assert()
        .code(2);
}

#[test]
fn maintenance_and_search_commands_refuse_without_a_terminal() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let db = tmp.path().join("main.pdv");
    let dest = tmp.path().join("dest");
    std::fs::create_dir(&dest).expect("mkdir");
    for args in [
        vec!["vault", "status"],
        vec!["vault", "check"],
        vec!["vault", "passwd"],
        vec!["search", "jane"],
    ] {
        pd().arg("--vault")
            .arg(&db)
            .args(&args)
            .assert()
            .code(4)
            .stderr(predicate::str::contains("interactive terminal"));
    }
    pd().arg("--vault")
        .arg(&db)
        .args(["vault", "backup"])
        .arg(&dest)
        .assert()
        .code(4);
    assert_eq!(std::fs::read_dir(&dest).expect("ls").count(), 0);
    assert!(!db.exists());
}

#[test]
fn backup_needs_a_destination_and_search_takes_no_secret_flags() {
    pd().args(["vault", "backup"]).assert().code(2);
    pd().args(["search", "--passphrase", "x"]).assert().code(2);
    pd().args(["vault", "passwd", "--new-passphrase", "x"])
        .assert()
        .code(2);
}

#[test]
fn import_has_no_way_to_skip_the_confirmation() {
    for flag in [
        "--yes",
        "-y",
        "--force",
        "--apply-plan",
        "--confirm",
        "--no-confirm",
        "--passphrase",
    ] {
        pd().args(["import", "x.toml", flag]).assert().code(2);
    }
}

#[test]
fn import_without_a_terminal_exits_4_and_writes_nothing() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let file = tmp.path().join("p.toml");
    let tpl = pd()
        .args(["template", "new", "person"])
        .output()
        .expect("run");
    std::fs::write(&file, tpl.stdout).expect("write template");
    let vault = tmp.path().join("v").join("main.pdv");
    for args in [vec!["import"], vec!["import", "--dry-run"]] {
        pd().args(&args)
            .arg(&file)
            .arg("--vault")
            .arg(&vault)
            .assert()
            .code(4)
            .stderr(predicate::str::contains("interactive terminal"));
    }
    // piping the template in does not help either
    pd().args(["import", "-", "--vault"])
        .arg(&vault)
        .write_stdin(std::fs::read(&file).expect("read"))
        .assert()
        .code(4);
    assert!(!tmp.path().join("v").exists());
}

#[test]
fn template_validate_works_offline_and_reports_by_path() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let good = tmp.path().join("good.toml");
    pd().args(["template", "new", "person", "--out"])
        .arg(&good)
        .assert()
        .success();
    pd().args(["template", "validate"])
        .arg(&good)
        .assert()
        .success()
        .stdout(predicate::str::contains("OK"));
    // never overwrites
    pd().args(["template", "new", "person", "--out"])
        .arg(&good)
        .assert()
        .failure();

    let bad = tmp.path().join("bad.toml");
    std::fs::write(
        &bad,
        "schema = \"proxydossier.person/1\"\n[person]\ndisplay_name = \"Z\"\nbirth_date = \"CANARY-77\"\n",
    )
    .expect("write");
    pd().args(["template", "validate"])
        .arg(&bad)
        .assert()
        .code(5)
        .stderr(predicate::str::contains("person.birth_date"))
        .stderr(predicate::str::contains("CANARY-77").not());
    pd().args(["--json", "template", "validate"])
        .arg(&bad)
        .assert()
        .code(5)
        .stdout(predicate::str::contains("\"ok\":false"));
    pd().args(["template", "validate"])
        .arg(tmp.path().join("missing.toml"))
        .assert()
        .code(1);
    pd().args(["template", "list"])
        .assert()
        .success()
        .stdout(predicate::str::contains("person"));
}

const ID: &str = "0192f3c2-0000-7000-8000-000000000000";

#[test]
fn person_changes_have_no_way_to_skip_the_confirmation() {
    let cmds: [&[&str]; 13] = [
        &["person", "add", "Zoe Example"],
        &["person", "add", "--interactive"],
        &["person", "link", "add", ID, "--type", "friend", "--to", ID],
        &["person", "link", "rm", ID, "--type", "friend", "--to", ID],
        &["person", "edit", ID, "--summary", "x"],
        &["person", "rm", ID],
        &["person", "rm", ID, "--purge"],
        &["person", "restore", ID],
        &["person", "alias", "add", ID, "x"],
        &["person", "field", "add", ID, "city", "x"],
        &["person", "tag", "add", ID, "x"],
        &["person", "note", "add", ID, "--body", "x"],
        &["person", "note", "rm", ID, "ffffffff"],
    ];
    for base in cmds {
        for flag in [
            "--yes",
            "-y",
            "--force",
            "--apply-plan",
            "--confirm",
            "--no-confirm",
            "--passphrase",
        ] {
            pd().args(base).arg(flag).assert().code(2);
        }
    }
    // `--purge` exists on `rm` only; it is not a way to skip anything and it is refused elsewhere
    for base in [
        &["person", "edit", ID, "--summary", "x"][..],
        &["person", "restore", ID],
        &["person", "add", "Zoe Example"],
        &["person", "alias", "rm", ID, "x"],
    ] {
        pd().args(base).arg("--purge").assert().code(2);
    }
}

#[test]
fn person_commands_refuse_without_a_terminal_and_write_nothing() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let vault = tmp.path().join("v").join("main.pdv");
    let cmds: [&[&str]; 21] = [
        &["person", "add", "Zoe Example"],
        &["person", "add", "--interactive"],
        &["person", "link", "add", ID, "--type", "friend", "--to", ID],
        &["person", "link", "rm", ID, "--type", "friend", "--to", ID],
        &["person", "edit", ID, "--status", "archived"],
        &["person", "list", "--status", "archived"],
        &[
            "person",
            "note",
            "add",
            ID,
            "--body",
            "x",
            "--source-title",
            "T",
        ],
        &["person", "list"],
        &["person", "show", ID],
        &["person", "edit", ID, "--summary", "x"],
        &["person", "edit", ID, "--clear", "birth-date", "--dry-run"],
        &["person", "rm", ID],
        &["person", "rm", ID, "--purge"],
        &["person", "restore", ID],
        &["person", "alias", "add", ID, "x"],
        &["person", "alias", "rm", ID, "x"],
        &["person", "field", "add", ID, "city", "x"],
        &["person", "field", "rm", ID, "city", "x"],
        &["person", "tag", "add", ID, "x"],
        &["person", "tag", "rm", ID, "x"],
        &["person", "note", "add", ID, "--body", "x"],
    ];
    for args in cmds {
        pd().args(args)
            .arg("--vault")
            .arg(&vault)
            .write_stdin("y\ny\ny\n")
            .assert()
            .code(4)
            .stderr(predicate::str::contains("interactive terminal"));
    }
    // piping an answer in does not help; nothing was created
    assert!(!tmp.path().join("v").exists());
}

#[test]
fn person_arguments_are_checked_before_anything_else() {
    // a missing id, a bad alias kind, an unknown sort and an unclearable field are usage errors
    pd().args(["person", "show"]).assert().code(2);
    pd().args(["person", "alias", "add", ID, "x", "--kind", "bogus"])
        .assert()
        .code(2);
    pd().args(["person", "list", "--sort", "bogus"])
        .assert()
        .code(2);
    pd().args(["person", "edit", ID, "--clear", "display-name"])
        .assert()
        .code(2);
    pd().args(["person", "tag", "add", ID]).assert().code(2);
    pd().args(["person", "list", "--limit", "0"])
        .assert()
        .code(2);
    pd().args(["person", "list", "--limit", "501"])
        .assert()
        .code(2);
    // new in this batch
    pd().args(["person", "list", "--status", "bogus"])
        .assert()
        .code(2);
    pd().args(["person", "edit", ID, "--status", "deleted"])
        .assert()
        .code(2);
    pd().args(["person", "link", "add", ID, "--to", ID])
        .assert()
        .code(2); // --type is required
    pd().args(["person", "link", "add", ID, "--type", "friend"])
        .assert()
        .code(2); // --to is required
    pd().args(["person", "tag", "add", ID, "x", "--reliability", "Z"])
        .assert()
        .code(2);
    pd().args([
        "person",
        "note",
        "add",
        ID,
        "--body",
        "x",
        "--credibility",
        "maybe",
    ])
    .assert()
    .code(2);
}

#[test]
fn a_source_detail_without_a_source_name_is_refused_before_the_vault_is_opened() {
    pd().args([
        "person",
        "note",
        "add",
        ID,
        "--body",
        "x",
        "--locator",
        "p.4",
    ])
    .assert()
    .code(1)
    .stderr(predicate::str::contains("--source-title"));
}

#[test]
fn adding_a_person_needs_a_name_or_interactive_and_checks_field_syntax_first() {
    pd().args(["person", "add"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("--interactive"));
    pd().args(["person", "add", "Zoe", "--field", "nokeyvalue"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("key=value"));
}

#[test]
fn an_edit_with_nothing_to_change_is_refused_before_the_vault_is_opened() {
    pd().args(["person", "edit", ID])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("nothing to change"));
}

#[test]
fn export_needs_a_selection_and_an_output_file_and_has_no_way_to_skip_the_warning() {
    // nothing chosen, or no output file: refused by the argument parser before anything else
    pd().args(["export", "--out", "x.pdx.toml"])
        .assert()
        .code(2);
    pd().args(["export", "--all"]).assert().code(2);
    // a person, --tag and --all are alternatives, not a mix
    pd().args(["export", ID, "--all", "--out", "x.pdx.toml"])
        .assert()
        .code(2);
    pd().args(["export", "--all", "--tag", "t", "--out", "x.pdx.toml"])
        .assert()
        .code(2);
    pd().args(["export", "--all", "--format", "xml", "--out", "x.pdx.toml"])
        .assert()
        .code(2);
    for flag in [
        "--yes",
        "-y",
        "--force",
        "--no-confirm",
        "--overwrite",
        "--passphrase",
    ] {
        pd().args(["export", "--all", "--out", "x.pdx.toml"])
            .arg(flag)
            .assert()
            .code(2);
    }
}

#[test]
fn export_without_a_terminal_exits_4_and_writes_nothing() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let vault = tmp.path().join("v").join("main.pdv");
    let out = tmp.path().join("people.pdx.toml");
    pd().args(["export", "--all", "--out"])
        .arg(&out)
        .arg("--vault")
        .arg(&vault)
        .write_stdin("y\ny\ny\n")
        .assert()
        .code(4)
        .stderr(predicate::str::contains("interactive terminal"));
    assert!(!out.exists());
    assert!(!tmp.path().join("v").exists());
}

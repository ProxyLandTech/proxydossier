#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use secrecy::SecretString;
use uuid::Uuid;

use super::*;
use crate::error::CoreError;
use crate::vault::kdf::KdfParams;
use crate::vault::{InitOptions, Vault, VaultName, VaultPaths};
use crate::{HitKind, ListOptions, ListSort, SearchOptions};

fn vault() -> (tempfile::TempDir, Vault) {
    let tmp = tempfile::tempdir().unwrap();
    let pass = SecretString::from("Vq7!mR2#xLp9$wTz-ocean-lantern".to_string());
    let opts = InitOptions {
        with_recovery: false,
        kdf: Some(KdfParams::FLOOR),
        ..InitOptions::new(VaultName::new("T").unwrap())
    };
    let v = Vault::init(VaultPaths::in_dir(tmp.path().join("v")), &pass, opts)
        .unwrap()
        .vault;
    (tmp, v)
}

fn plan(v: &Vault, text: &str) -> crate::Result<Plan> {
    v.plan_person_import(text, &BuildOptions::default())
}

/// What the CLI does after a human types "y".
fn commit(v: &Vault, p: Plan) -> crate::Result<ApplyOutcome> {
    let token = ConfirmToken::from_human_confirmation(p.sha256());
    v.apply(p.confirm(token)?)
}

fn import(v: &Vault, text: &str) -> ApplyOutcome {
    commit(v, plan(v, text).unwrap()).unwrap()
}

fn issues(r: crate::Result<Plan>) -> Vec<Issue> {
    match r {
        Err(CoreError::Validation(i)) => i,
        other => panic!("expected validation errors, got {other:?}"),
    }
}

fn has(i: &[Issue], path: &str) -> bool {
    i.iter()
        .any(|x| x.severity == Severity::Error && x.path == path)
}

const JANE: &str = r#"
schema = "proxydossier.person/1"
[person]
display_name = "Jane Q. Example"
given_name = "Jane"
family_name = "Example"
birth_date = "1984-06"
summary = "Vendor contact."
tags = ["vendor", "case-2026-014"]
cite = [{ field = "birth_date", source = "s1", credibility = "probable" }]

[[aliases]]
kind = "nickname"
value = "JQE"
cite = [{ source = "s2", credibility = "confirmed" }]

[[aliases]]
kind = "handle"
platform = "github"
value = "jqexample"

[[fields]]
key = "email"
label = "work"
value = "jane@example.org"
cite = [{ source = "s1", credibility = "possible", locator = "p.2" }]

[[fields]]
key = "city"
value = "Springfield"

[[notes]]
title = "Intake"
body = "Prefers email."

[sources.s1]
kind = "document"
title = "Intake form"
content_sha256 = "9f2c000000000000000000000000000000000000000000000000000000000041"
reliability = "B"

[sources.s2]
kind = "url"
title = "Team page"
uri = "https://example.org/about"
retrieved_at = 2026-12-10T15:04:00Z
reliability = "C"
"#;

fn count(v: &Vault, sql: &str) -> i64 {
    v.conn().query_row(sql, [], |r| r.get(0)).unwrap()
}

#[test]
fn custom_fields_are_planned_scoped_validated_and_purged() {
    let (_tmp, v) = vault();
    let jane = import(&v, JANE).person;
    let other = import(
        &v,
        "schema = \"proxydossier.person/1\"\n[person]\ndisplay_name = \"Reference Person\"",
    )
    .person;
    let definition =
        |label: &str, value_type: &str, scope: &str, value: Option<String>| NewFieldDef {
            label: label.into(),
            value_type: value_type.into(),
            section: Some("Follow-up".into()),
            options: Vec::new(),
            scope: scope.into(),
            scope_tag: None,
            value,
        };
    let choice = NewFieldDef {
        options: vec!["Open".into(), "Closed".into()],
        scope_tag: Some("vendor".into()),
        ..definition("Next step", "choice", "tag", Some("Open".into()))
    };
    let link = definition(
        "Contact person",
        "person",
        "person",
        Some(other.to_string()),
    );
    let long = definition("Details", "long_text", "all", Some("x".repeat(5000)));
    let edit = PersonEdit {
        define_fields: vec![choice, link, long],
        ..PersonEdit::default()
    };
    let p = v.plan_person_edit(jane, &edit).unwrap();
    assert_eq!(count(&v, "SELECT count(*) FROM field_sections"), 0);
    assert_eq!(
        p.ops()
            .iter()
            .filter(|op| matches!(op, Op::FieldDefine { .. }))
            .count(),
        3
    );
    commit(&v, p).unwrap();
    let d = v.person_detail(jane, false).unwrap();
    assert_eq!(
        d.fields
            .iter()
            .find(|f| f.key == "contact_person")
            .unwrap()
            .ref_person,
        Some((other, "Reference Person".into()))
    );
    assert!(
        v.fields_for(jane)
            .unwrap()
            .iter()
            .any(|d| d.key == "next_step")
    );
    assert!(
        !v.fields_for(other)
            .unwrap()
            .iter()
            .any(|d| d.key == "next_step" || d.key == "contact_person")
    );
    assert!(
        v.fields_for(other)
            .unwrap()
            .iter()
            .any(|d| d.key == "details")
    );
    let add = |key: &str, value: String| PersonEdit {
        add_fields: vec![NewField {
            key: key.into(),
            value,
            label: None,
            valid_from: None,
            valid_to: None,
        }],
        ..PersonEdit::default()
    };
    assert!(
        v.plan_person_edit(jane, &add("next_step", "open".into()))
            .is_err()
    );
    assert!(
        v.plan_person_edit(jane, &add("contact_person", jane.to_string()))
            .is_err()
    );
    assert!(
        v.plan_person_edit(jane, &add("contact_person", Uuid::now_v7().to_string()))
            .is_err()
    );
    let export = v
        .build_export(&crate::ExportSelection::All, crate::ExportFormat::Json)
        .unwrap();
    let json: serde_json::Value = serde_json::from_str(export.text()).unwrap();
    assert!(
        json["field_defs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["key"] == "next_step"
                && d["options"] == serde_json::json!(["Open", "Closed"]))
    );
    assert!(
        json["people"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|p| p["fields"].as_array().into_iter().flatten())
            .any(|f| f["key"] == "contact_person" && f["value"] == other.to_string())
    );
    let toml_export = v
        .build_export(&crate::ExportSelection::All, crate::ExportFormat::Toml)
        .unwrap();
    let parsed: toml::Value = toml::from_str(toml_export.text()).unwrap();
    assert!(
        parsed["field_defs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["key"].as_str() == Some("next_step")
                && d["options"].as_array().unwrap().len() == 2)
    );
    commit(&v, v.plan_person_purge(other).unwrap()).unwrap();
    let d = v.person_detail(jane, false).unwrap();
    let link = d.fields.iter().find(|f| f.key == "contact_person").unwrap();
    assert!(link.ref_person.is_none());
    assert_eq!(link.value, "(removed person)");
    assert_ne!(link.input_value, other.to_string());
    assert_eq!(
        count(
            &v,
            "SELECT count(*) FROM change_log WHERE entity='custom_fields' AND redacted_at IS NOT NULL"
        ),
        1
    );
    assert!(v.check().unwrap().is_ok());
    commit(&v, v.plan_person_purge(jane).unwrap()).unwrap();
    assert_eq!(
        count(
            &v,
            "SELECT count(*) FROM field_defs WHERE key='contact_person'"
        ),
        0
    );
    assert!(v.check().unwrap().is_ok());
}

#[test]
fn full_create_writes_everything_and_is_searchable() {
    let (_t, v) = vault();
    let p = plan(&v, JANE).unwrap();
    assert!(!p.is_empty());
    assert!(matches!(p.target(), Target::Create { .. }));
    let pv = p.preview(false);
    assert_eq!(pv.headline, "create person \"Jane Q. Example\"");
    assert!(
        pv.totals.contains("1 person")
            && pv.totals.contains("2 aliases")
            && pv.totals.contains("2 fields"),
        "{}",
        pv.totals
    );
    assert!(
        pv.totals.contains("2 tags (2 new)") && pv.totals.contains("3 citations"),
        "{}",
        pv.totals
    );
    assert!(pv.lines.iter().all(|l| l.marker == '+'));

    let out = commit(&v, p).unwrap();
    assert!(out.change_set.is_some());
    assert_eq!(out.counts.people_created, 1);
    assert_eq!(
        (
            out.counts.aliases,
            out.counts.fields,
            out.counts.tags,
            out.counts.notes
        ),
        (2, 2, 2, 1)
    );
    assert_eq!(out.counts.sources, 2);

    let s = v.status().unwrap().counts;
    assert_eq!(
        (
            s.people,
            s.aliases,
            s.fields,
            s.notes,
            s.sources,
            s.change_sets
        ),
        (1, 2, 2, 1, 2, 1)
    );
    assert_eq!(
        count(&v, "SELECT COUNT(*) FROM citations"),
        i64::from(out.counts.citations)
    );
    assert!(v.check().unwrap().is_ok());

    // searchable straight away: name, alias, email substring, note body
    let o = SearchOptions::default();
    assert_eq!(
        v.search("jane", &o)
            .unwrap()
            .iter()
            .filter(|h| h.hit_kind == HitKind::Person)
            .count(),
        1
    );
    assert_eq!(v.search("jqe", &o).unwrap()[0].hit_kind, HitKind::Alias);
    let sub = SearchOptions {
        substring: true,
        ..Default::default()
    };
    assert_eq!(
        v.search("jane@exam", &sub).unwrap()[0].hit_kind,
        HitKind::Field
    );
    assert_eq!(v.search("prefers", &o).unwrap()[0].hit_kind, HitKind::Note);
    let tagged = SearchOptions {
        tag: Some("VENDOR".into()),
        ..Default::default()
    };
    assert!(!v.search("jane", &tagged).unwrap().is_empty());
}

#[test]
fn audit_trail_records_counts_in_the_summary_and_values_in_the_log() {
    let (_t, v) = vault();
    let out = import(&v, JANE);
    let (summary, plan_sha, input_sha, origin): (String, String, String, String) = v
        .conn()
        .query_row(
            "SELECT summary, plan_sha256, input_sha256, origin FROM change_sets",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert_eq!(origin, "import");
    assert_eq!(plan_sha.len(), 64);
    assert_eq!(input_sha.len(), 64);
    assert!(
        !summary.contains("Jane") && !summary.contains("example.org"),
        "summary must hold counts only: {summary}"
    );
    assert!(summary.starts_with("created 1 person"));
    let logged: i64 = count(&v, "SELECT COUNT(*) FROM change_log");
    assert!(logged >= 10, "{logged}");
    let after: String = v
        .conn()
        .query_row(
            "SELECT after_json FROM change_log WHERE entity = 'entities' AND op = 'insert'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(after.contains("Jane Q. Example"));
    assert_eq!(
        out.counts.citations as i64,
        count(
            &v,
            "SELECT COUNT(*) FROM change_log WHERE entity = 'citations'"
        )
    );
    // append-only
    assert!(v.conn().execute("DELETE FROM change_log", []).is_err());
    assert!(
        v.conn()
            .execute("UPDATE change_sets SET summary = 'x'", [])
            .is_err()
    );
}

#[test]
fn a_confirmation_for_a_different_plan_is_refused() {
    let (_t, v) = vault();
    let a = plan(&v, JANE).unwrap();
    let b = plan(&v, &JANE.replace("Jane Q. Example", "Someone Else")).unwrap();
    assert_ne!(a.sha256(), b.sha256());
    let token_for_a = ConfirmToken::from_human_confirmation(a.sha256());
    assert!(matches!(
        b.confirm(token_for_a),
        Err(CoreError::PlanMismatch)
    ));
    assert_eq!(v.status().unwrap().counts.people, 0);
}

#[test]
fn building_a_plan_never_writes() {
    let (_t, v) = vault();
    let before = v.status().unwrap().counts;
    let _ = plan(&v, JANE).unwrap();
    let _ = issues(plan(&v, "schema = \"x\"\n[person]\n"));
    assert_eq!(v.status().unwrap().counts, before);
    assert_eq!(count(&v, "SELECT COUNT(*) FROM change_sets"), 0);
}

#[test]
fn errors_name_places_but_never_echo_values() {
    let (_t, v) = vault();
    let canary = "CANARY-9d41";
    let text = format!(
        r#"
schema = "proxydossier.person/1"
[person]
display_name = "Valid Name"
birth_date = "{canary}"
tags = ["{canary} bad tag"]
cite = [{{ field = "birth_date", source = "{canary}", credibility = "{canary}" }}]
[[aliases]]
kind = "{canary}"
value = "x"
[[fields]]
key = "email"
value = "{canary}"
[[fields]]
key = "{canary}"
value = "y"
[[relationships]]
type = "colleague"
to = {{ name = "{canary}" }}
[sources.s1]
kind = "url"
title = "t"
reliability = "{canary}"
content_sha256 = "{canary}"
"#
    );
    let list = issues(plan(&v, &text));
    assert!(list.len() >= 8, "{list:?}");
    for i in &list {
        assert!(
            !i.path.contains(canary) && !i.message.contains(canary),
            "{i:?}"
        );
    }
    let shown = CoreError::Validation(list).to_string();
    assert!(!shown.contains(canary));
    // type errors from the parser don't quote the value either
    let bad_type = "schema = \"proxydossier.person/1\"\n[person]\ndisplay_name = 12345\n";
    let e = PersonTemplate::parse(bad_type).unwrap_err();
    assert!(!format!("{e:?}").contains("12345"), "{e:?}");
    let typo = PersonTemplate::parse(
        "schema = \"proxydossier.person/1\"\n[person]\ndisplay_nmae = \"Zed\"\n",
    )
    .unwrap_err();
    assert!(typo[0].message.contains("unknown field"), "{typo:?}");
    assert!(!typo[0].message.contains("Zed"));
}

#[test]
fn validation_reports_every_problem_at_once_with_paths() {
    let (_t, v) = vault();
    let text = r#"
schema = "proxydossier.person/1"
[person]
display_name = "A"
birth_date = "1984-02-30"
[[aliases]]
kind = "nope"
value = "x"
[[aliases]]
kind = "aka"
value = "y"
platform = "github"
[[fields]]
key = "email"
value = "not-an-email"
[[fields]]
key = "unknown_key"
value = "z"
[[fields]]
key = "phone"
value = "12"
[[notes]]
body = "   "
[[relationships]]
type = "colleague"
to = { name = "Nobody" }
[[relationships]]
type = "nonsense"
to = { name = "Nobody" }
"#;
    let list = issues(plan(&v, text));
    for p in [
        "person.birth_date",
        "aliases[0].kind",
        "aliases[1].platform",
        "fields[0].value",
        "fields[1].key",
        "fields[2].value",
        "notes[0].body",
        "relationships[0].to",
        "relationships[1].type",
    ] {
        assert!(has(&list, p), "missing {p}: {list:#?}");
    }
}

#[test]
fn citations_must_point_at_defined_sources_and_valid_fields() {
    let (_t, v) = vault();
    let text = r#"
schema = "proxydossier.person/1"
[person]
display_name = "A"
cite = [{ source = "s1" }, { field = "shoe_size", source = "s1" }, { field = "summary", source = "gone" }]
[[aliases]]
kind = "aka"
value = "x"
cite = [{ field = "summary", source = "s1" }, { source = "s1", credibility = "certain" }]
[sources.s1]
kind = "url"
title = "t"
"#;
    let list = issues(plan(&v, text));
    for p in [
        "person.cite[0].field",
        "person.cite[1].field",
        "person.cite[2].source",
        "aliases[0].cite[0].field",
        "aliases[0].cite[1].credibility",
    ] {
        assert!(has(&list, p), "missing {p}: {list:#?}");
    }
}

#[test]
fn merge_adds_only_what_is_new_and_updates_changed_values() {
    let (_t, v) = vault();
    let first = import(&v, JANE);
    let merge = format!(
        r#"
schema = "proxydossier.person/1"
[person]
mode = "merge"
uuid = "{}"
summary = "Now a senior contact."
birth_date = "1984-06"
tags = ["vendor", "priority"]
[[aliases]]
kind = "nickname"
value = "jqe"
[[aliases]]
kind = "aka"
value = "Janey"
[[fields]]
key = "email"
value = "JANE@example.org"
[[fields]]
key = "phone"
value = "+1 555 010 0100"
[[notes]]
title = "Intake"
body = "Prefers email."
"#,
        first.person
    );
    let p = plan(&v, &merge).unwrap();
    let pv = p.preview(false);
    let markers: String = pv.lines.iter().map(|l| l.marker).collect();
    assert!(
        markers.contains('~') && markers.contains('=') && markers.contains('+'),
        "{markers}"
    );
    assert!(pv.headline.starts_with("merge into person"));
    // birth_date unchanged → no update line; summary changed → one
    assert_eq!(
        p.ops()
            .iter()
            .filter(|o| matches!(o, Op::PersonSet { .. }))
            .count(),
        1
    );
    let rev_before: i64 = count(&v, "SELECT rev FROM entities");
    let out = commit(&v, p).unwrap();
    assert_eq!(out.person, first.person);
    assert_eq!(
        (
            out.counts.aliases,
            out.counts.fields,
            out.counts.tags,
            out.counts.notes
        ),
        (1, 1, 1, 0)
    );
    assert_eq!(count(&v, "SELECT rev FROM entities"), rev_before + 1);
    let s = v.status().unwrap().counts;
    assert_eq!((s.people, s.aliases, s.fields, s.notes), (1, 3, 3, 1));
    let summary: String = v
        .conn()
        .query_row("SELECT summary FROM entities", [], |r| r.get(0))
        .unwrap();
    assert_eq!(summary, "Now a senior contact.");
}

#[test]
fn importing_the_same_file_twice_is_a_no_op() {
    let (_t, v) = vault();
    let first = import(&v, JANE);
    let again = JANE.replace(
        "[person]\n",
        &format!("[person]\nmode = \"merge\"\nuuid = \"{}\"\n", first.person),
    );
    let p = plan(&v, &again).unwrap();
    assert!(p.is_empty(), "{:?}", p.preview(true).lines);
    assert_eq!(p.preview(false).totals, "nothing new");
    let cs_before = count(&v, "SELECT COUNT(*) FROM change_sets");
    let out = commit(&v, p).unwrap();
    assert!(out.change_set.is_none());
    assert_eq!(
        count(&v, "SELECT COUNT(*) FROM change_sets"),
        cs_before,
        "a no-op leaves no audit row"
    );
    assert_eq!(
        count(&v, "SELECT rev FROM entities"),
        1,
        "and does not bump rev"
    );
}

#[test]
fn merge_into_flag_overrides_mode_and_unknown_targets_fail() {
    let (_t, v) = vault();
    let first = import(&v, JANE);
    let opts = BuildOptions {
        merge_into: Some(first.person),
        ..Default::default()
    };
    let p = v
        .plan_person_import(&JANE.replace("Intake\"", "Intake 2\""), &opts)
        .unwrap();
    assert!(matches!(p.target(), Target::Merge { .. }));
    assert!(p.warnings.iter().any(|w| w.path == "person.mode"));
    let opts = BuildOptions {
        merge_into: Some(Uuid::now_v7()),
        ..Default::default()
    };
    assert!(has(
        &issues(v.plan_person_import(JANE, &opts)),
        "person.uuid"
    ));
    // merge with no target at all
    let no_target = JANE.replace("[person]\n", "[person]\nmode = \"merge\"\n");
    assert!(has(&issues(plan(&v, &no_target)), "person.uuid"));
}

#[test]
fn a_plan_made_before_someone_else_changed_the_person_is_refused() {
    let (_t, v) = vault();
    let first = import(&v, JANE);
    let tpl = |extra: &str| {
        format!(
            "schema = \"proxydossier.person/1\"\n[person]\nmode = \"merge\"\nuuid = \"{}\"\n{extra}",
            first.person
        )
    };
    let stale = plan(&v, &tpl("summary = \"one\"\n")).unwrap();
    import(&v, &tpl("summary = \"two\"\n")); // another confirmed import lands first
    let e = commit(&v, stale).unwrap_err();
    assert!(matches!(e, CoreError::Conflict(_)), "{e:?}");
    let summary: String = v
        .conn()
        .query_row("SELECT summary FROM entities", [], |r| r.get(0))
        .unwrap();
    assert_eq!(summary, "two");
}

#[test]
fn a_failure_part_way_rolls_everything_back() {
    let (_t, v) = vault();
    import(
        &v,
        "schema = \"proxydossier.person/1\"\n[person]\ndisplay_name = \"John Example\"\n",
    );
    let with_rel = format!(
        "{JANE}\n[[relationships]]\ntype = \"colleague\"\nto = {{ name = \"John Example\" }}\n"
    );
    let p = plan(&v, &with_rel).unwrap();
    // John disappears between the preview and the confirm
    v.conn()
        .execute(
            "UPDATE entities SET deleted_at = 1 WHERE display_name = 'John Example'",
            [],
        )
        .unwrap();
    let before = v.status().unwrap().counts;
    let cs = count(&v, "SELECT COUNT(*) FROM change_sets");
    let e = commit(&v, p).unwrap_err();
    assert!(matches!(e, CoreError::Conflict(_)), "{e:?}");
    assert_eq!(
        v.status().unwrap().counts,
        before,
        "nothing from the failed plan may remain"
    );
    assert_eq!(count(&v, "SELECT COUNT(*) FROM change_sets"), cs);
    assert_eq!(count(&v, "SELECT COUNT(*) FROM sources"), 0);
    assert_eq!(count(&v, "SELECT COUNT(*) FROM tags"), 0);
    assert!(v.check().unwrap().is_ok());
}

#[test]
fn relationships_resolve_to_exactly_one_person() {
    let (_t, v) = vault();
    let john = import(
        &v,
        "schema = \"proxydossier.person/1\"\n[person]\ndisplay_name = \"John Example\"\n",
    );
    let rel = |to: &str, ty: &str| {
        format!(
            "schema = \"proxydossier.person/1\"\n[person]\ndisplay_name = \"Amy\"\n[[relationships]]\ntype = \"{ty}\"\nto = {to}\ndescription = \"Same team\"\n"
        )
    };

    // by name and by uuid
    let by_name = plan(&v, &rel("{ name = \"  JOHN   example \" }", "colleague")).unwrap();
    assert!(
        by_name
            .preview(false)
            .lines
            .iter()
            .any(|l| l.kind == "relationship" && l.text.contains("John Example"))
    );
    let by_uuid = plan(
        &v,
        &rel(&format!("{{ uuid = \"{}\" }}", john.person), "parent"),
    )
    .unwrap();
    commit(&v, by_uuid).unwrap();
    assert_eq!(count(&v, "SELECT COUNT(*) FROM edges"), 1);

    // unknown person / type, both-keys, neither-key, self-merge
    assert!(has(
        &issues(plan(&v, &rel("{ name = \"Nobody\" }", "colleague"))),
        "relationships[0].to"
    ));
    assert!(has(
        &issues(plan(&v, &rel("{ name = \"John Example\" }", "frenemy"))),
        "relationships[0].type"
    ));
    assert!(has(
        &issues(plan(
            &v,
            &rel(
                "{ name = \"x\", uuid = \"0192f3c2-0000-7000-8000-000000000000\" }",
                "friend"
            )
        )),
        "relationships[0].to"
    ));
    assert!(has(
        &issues(plan(&v, &rel("{}", "friend"))),
        "relationships[0].to"
    ));
    let selfie = format!(
        "schema = \"proxydossier.person/1\"\n[person]\nmode = \"merge\"\nuuid = \"{0}\"\n[[relationships]]\ntype = \"friend\"\nto = {{ uuid = \"{0}\" }}\n",
        john.person
    );
    assert!(has(&issues(plan(&v, &selfie)), "relationships[0].to"));

    // ambiguity
    import(
        &v,
        "schema = \"proxydossier.person/1\"\n[person]\ndisplay_name = \"john  EXAMPLE\"\n",
    );
    assert!(has(
        &issues(plan(&v, &rel("{ name = \"John Example\" }", "colleague"))),
        "relationships[0].to"
    ));
}

#[test]
fn symmetric_relationships_are_stored_once_in_canonical_order() {
    let (_t, v) = vault();
    let a = import(
        &v,
        "schema = \"proxydossier.person/1\"\n[person]\ndisplay_name = \"Aaa\"\n",
    );
    // b is created later (larger id) and names a as a friend; a then names b: same edge
    let b_text = format!(
        "schema = \"proxydossier.person/1\"\n[person]\ndisplay_name = \"Bbb\"\n[[relationships]]\ntype = \"friend\"\nto = {{ uuid = \"{}\" }}\n",
        a.person
    );
    let b = import(&v, &b_text);
    let (from, to): (i64, i64) = v
        .conn()
        .query_row("SELECT from_entity_id, to_entity_id FROM edges", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
    assert!(from < to);
    let back = format!(
        "schema = \"proxydossier.person/1\"\n[person]\nmode = \"merge\"\nuuid = \"{}\"\n[[relationships]]\ntype = \"friend\"\nto = {{ uuid = \"{}\" }}\n",
        a.person, b.person
    );
    let p = plan(&v, &back).unwrap();
    assert!(
        p.is_empty(),
        "the same friendship seen from the other side is already there"
    );
}

#[test]
fn single_value_fields_reject_a_second_value() {
    let (_t, v) = vault();
    v.conn().execute("INSERT INTO field_defs(key,label,value_type,multi,searchable) VALUES ('dob_note','DOB note','text',0,1)", []).unwrap();
    let one = "schema = \"proxydossier.person/1\"\n[person]\ndisplay_name = \"Zed\"\n[[fields]]\nkey = \"dob_note\"\nvalue = \"a\"\n";
    let two = format!("{one}[[fields]]\nkey = \"dob_note\"\nvalue = \"b\"\n");
    assert!(has(&issues(plan(&v, &two)), "fields[1]"));
    let out = import(&v, one);
    let merge = format!(
        "schema = \"proxydossier.person/1\"\n[person]\nmode = \"merge\"\nuuid = \"{}\"\n[[fields]]\nkey = \"dob_note\"\nvalue = \"b\"\n",
        out.person
    );
    assert!(
        has(&issues(plan(&v, &merge)), "fields[0]"),
        "a different value for a single-value field must be refused"
    );
    let same = merge.replace("\"b\"", "\"A\"");
    assert!(
        plan(&v, &same).unwrap().is_empty(),
        "the same value (any case) is already there"
    );
}

#[test]
fn field_values_are_checked_by_type_and_deduplicated_by_normal_form() {
    let (_t, v) = vault();
    let dup = "schema = \"proxydossier.person/1\"\n[person]\ndisplay_name = \"Zed\"\n[[fields]]\nkey = \"phone\"\nvalue = \"+1 (555) 010-0100\"\n[[fields]]\nkey = \"phone\"\nvalue = \"+15550100100\"\n";
    assert!(has(&issues(plan(&v, dup)), "fields[1]"));
    let number_like = "schema = \"proxydossier.person/1\"\n[person]\ndisplay_name = \"Zed\"\n[[fields]]\nkey = \"city\"\nvalue = 12345\n";
    assert!(
        plan(&v, number_like).is_ok(),
        "numbers are stored as text for text fields"
    );
    let arr = "schema = \"proxydossier.person/1\"\n[person]\ndisplay_name = \"Zed\"\n[[fields]]\nkey = \"city\"\nvalue = [\"a\", \"b\"]\n";
    assert!(has(&issues(plan(&v, arr)), "fields[0].value"));
}

#[test]
fn duplicate_people_are_flagged_but_not_blocked() {
    let (_t, v) = vault();
    import(&v, JANE);
    let near = "schema = \"proxydossier.person/1\"\n[person]\ndisplay_name = \"Jane Example\"\n";
    let p = plan(&v, near).unwrap();
    assert_eq!(p.duplicates.len(), 1);
    assert!(
        p.duplicates[0]
            .reasons
            .iter()
            .any(|r| r.starts_with("similar name"))
    );
    assert_eq!(p.duplicates[0].birth_date.as_deref(), Some("1984-06"));
    assert!(!p.preview(false).duplicates.is_empty());
    // same email under a different name
    let mail = "schema = \"proxydossier.person/1\"\n[person]\ndisplay_name = \"Totally Different\"\n[[fields]]\nkey = \"email\"\nvalue = \"Jane@Example.org\"\n";
    let p = plan(&v, mail).unwrap();
    assert!(
        p.duplicates
            .iter()
            .any(|d| d.reasons.contains(&"same email".to_string()))
    );
    // same handle
    let handle = "schema = \"proxydossier.person/1\"\n[person]\ndisplay_name = \"Other\"\n[[aliases]]\nkind = \"handle\"\nplatform = \"github\"\nvalue = \"JQExample\"\n";
    assert!(
        plan(&v, handle)
            .unwrap()
            .duplicates
            .iter()
            .any(|d| d.reasons.contains(&"same handle".to_string()))
    );
    // unrelated names are not flagged
    let none = "schema = \"proxydossier.person/1\"\n[person]\ndisplay_name = \"Zebediah Quux\"\n";
    assert!(plan(&v, none).unwrap().duplicates.is_empty());
    // flagged does not mean blocked
    assert!(commit(&v, plan(&v, near).unwrap()).is_ok());
}

#[test]
fn sources_are_reused_by_hash_or_uri_and_title() {
    let (_t, v) = vault();
    import(&v, JANE);
    let second = JANE
        .replace("Jane Q. Example", "Other Person")
        .replace("jane@example.org", "other@example.org")
        .replace("\"JQE\"", "\"OP\"")
        .replace("jqexample", "opexample");
    let p = plan(&v, &second).unwrap();
    let reused = p
        .ops()
        .iter()
        .filter(|o| {
            matches!(
                o,
                Op::Source {
                    existing: Some(_),
                    ..
                }
            )
        })
        .count();
    assert_eq!(
        reused, 2,
        "both sources already exist (one by sha256, one by uri+title)"
    );
    let out = commit(&v, p).unwrap();
    assert_eq!(out.counts.sources, 0);
    assert_eq!(count(&v, "SELECT COUNT(*) FROM sources"), 2);
    assert!(count(&v, "SELECT COUNT(*) FROM citations") >= 6);
}

#[test]
fn uncited_sources_are_not_stored() {
    let (_t, v) = vault();
    let text = "schema = \"proxydossier.person/1\"\n[person]\ndisplay_name = \"Zed\"\n[sources.s9]\nkind = \"url\"\ntitle = \"never used\"\n";
    let p = plan(&v, text).unwrap();
    assert!(p.warnings.iter().any(|w| w.path == "sources.s9"));
    commit(&v, p).unwrap();
    assert_eq!(count(&v, "SELECT COUNT(*) FROM sources"), 0);
}

#[test]
fn local_files_are_hashed_but_only_inside_the_template_folder() {
    let (t, v) = vault();
    let dir = t.path().join("case");
    std::fs::create_dir_all(dir.join("docs")).unwrap();
    std::fs::write(dir.join("docs/a.txt"), b"hello").unwrap();
    std::fs::write(t.path().join("outside.txt"), b"secret").unwrap();
    let mk = |uri: &str| {
        format!(
            "schema = \"proxydossier.person/1\"\n[person]\ndisplay_name = \"Zed\"\ncite = [{{ field = \"summary\", source = \"s\" }}]\nsummary = \"x\"\n[sources.s]\nkind = \"document\"\ntitle = \"d\"\nuri = \"{uri}\"\n"
        )
    };
    let opts = BuildOptions {
        base_dir: Some(dir.clone()),
        ..Default::default()
    };
    let hash_of = |p: &Plan| {
        p.ops().iter().find_map(|o| {
            if let Op::Source { content_sha256, .. } = o {
                content_sha256.clone()
            } else {
                None
            }
        })
    };

    let inside = v
        .plan_person_import(&mk("file:./docs/a.txt"), &opts)
        .unwrap();
    assert_eq!(
        hash_of(&inside).unwrap(),
        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    );
    let escape = v
        .plan_person_import(&mk("file:../outside.txt"), &opts)
        .unwrap();
    assert!(hash_of(&escape).is_none());
    assert!(
        escape
            .warnings
            .iter()
            .any(|w| w.message.contains("outside")),
        "{:?}",
        escape.warnings
    );
    let missing = v.plan_person_import(&mk("file:./nope.txt"), &opts).unwrap();
    assert!(hash_of(&missing).is_none());
    let no_base = plan(&v, &mk("file:./docs/a.txt")).unwrap();
    assert!(hash_of(&no_base).is_none());
    let web = v
        .plan_person_import(&mk("https://example.org/x"), &opts)
        .unwrap();
    assert!(hash_of(&web).is_none());
}

#[test]
fn input_limits_and_unknown_keys() {
    let (_t, v) = vault();
    let big = format!(
        "schema = \"proxydossier.person/1\"\n[person]\ndisplay_name = \"Z\"\nsummary = \"{}\"\n",
        "a".repeat(2 * 1024 * 1024)
    );
    assert!(matches!(plan(&v, &big), Err(CoreError::Validation(_))));
    for bad in [
        "schema = \"proxydossier.person/1\"\n[person]\ndisplay_name = \"Z\"\nextra = 1\n",
        "schema = \"proxydossier.person/1\"\nextra = 1\n[person]\ndisplay_name = \"Z\"\n",
        "schema = \"proxydossier.person/1\"\n[person]\ndisplay_name = \"Z\"\n[[aliases]]\nkind = \"aka\"\nvalue = \"x\"\nbogus = true\n",
        "[person]\ndisplay_name = \"Z\"\n",
        "schema = \"proxydossier.person/2\"\n[person]\ndisplay_name = \"Z\"\n",
        "this is not toml",
        "",
    ] {
        assert!(
            matches!(plan(&v, bad), Err(CoreError::Validation(_))),
            "{bad}"
        );
    }
    assert_eq!(count(&v, "SELECT COUNT(*) FROM entities"), 0);
}

#[test]
fn the_shipped_example_template_is_valid() {
    let tpl = PersonTemplate::parse(template::EXAMPLE).unwrap();
    let errors: Vec<_> = tpl
        .validate_static()
        .into_iter()
        .filter(|i| i.severity == Severity::Error)
        .collect();
    assert!(errors.is_empty(), "{errors:#?}");
    // and it builds against an empty vault once its file source can't be hashed
    let (_t, v) = vault();
    let p = plan(&v, template::EXAMPLE).unwrap();
    assert!(!p.is_empty());
}

#[test]
fn preview_text_is_safe_to_print() {
    let (_t, v) = vault();
    let text = "schema = \"proxydossier.person/1\"\n[person]\ndisplay_name = \"Zed\"\nsummary = \"line1\\nline2 \\u001b[31mred\"\n";
    // control characters in a summary are allowed in storage (newline) but never reach the terminal raw
    let p = plan(&v, text).unwrap();
    for l in p.preview(true).lines {
        assert!(!l.text.chars().any(char::is_control), "{:?}", l.text);
    }
    assert_eq!(render::clean("a\u{1b}b\nc", None), "a b c");
    assert_eq!(
        render::clean(&"é".repeat(100), Some(10)).chars().count(),
        11
    );
}

#[test]
fn credibility_and_reliability_default_to_cannot_judge_and_f() {
    let (_t, v) = vault();
    let text = "schema = \"proxydossier.person/1\"\n[person]\ndisplay_name = \"Zed\"\nsummary = \"s\"\ncite = [{ field = \"summary\", source = \"s\" }]\n[sources.s]\nkind = \"url\"\ntitle = \"t\"\n";
    import(&v, text);
    let (c, r): (String, String) = v.conn().query_row("SELECT c.credibility, s.reliability FROM citations c JOIN sources s ON s.id = c.source_id", [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
    assert_eq!((c.as_str(), r.as_str()), ("cannot_judge", "F"));
}

#[test]
fn people_can_be_found_by_uuid_prefix() {
    let (_t, v) = vault();
    let a = import(
        &v,
        "schema = \"proxydossier.person/1\"\n[person]\ndisplay_name = \"Aaa\"\n",
    );
    let full = a.person.hyphenated().to_string();
    assert_eq!(v.resolve_person(&full).unwrap(), a.person);
    assert_eq!(
        v.resolve_person(&full[..8].to_uppercase()).unwrap(),
        a.person
    );
    assert_eq!(
        v.resolve_person(&format!("  {}  ", &full[..13])).unwrap(),
        a.person
    );
    for bad in [
        "",
        "abc",
        "zzzzzzzz",
        "0000000-",
        "'; DROP TABLE entities;--",
        "%%%%%%%%",
    ] {
        assert!(
            matches!(v.resolve_person(bad), Err(CoreError::InvalidQuery(_))),
            "{bad}"
        );
    }
    assert!(matches!(
        v.resolve_person("ffffffff-ffff"),
        Err(CoreError::InvalidQuery("no person has that id"))
    ));
    // a deleted person is not found
    v.conn()
        .execute("UPDATE entities SET deleted_at = 1", [])
        .unwrap();
    assert!(v.resolve_person(&full).is_err());
}

#[test]
fn a_source_without_address_or_hash_is_reused_by_kind_and_title() {
    let (_t, v) = vault();
    let tpl = |name: &str, title: &str| {
        format!(
            "schema = \"proxydossier.person/1\"\n[person]\ndisplay_name = \"{name}\"\nsummary = \"s\"\ncite = [{{ field = \"summary\", source = \"s\" }}]\n[sources.s]\nkind = \"document\"\ntitle = \"{title}\"\n"
        )
    };
    import(&v, &tpl("Aaa", "Intake form"));
    import(&v, &tpl("Bbb Zzz", "Intake form"));
    assert_eq!(count(&v, "SELECT COUNT(*) FROM sources"), 1);
    import(&v, &tpl("Ccc Yyy", "A different document"));
    assert_eq!(count(&v, "SELECT COUNT(*) FROM sources"), 2);
}

// ======================================================================== person edits (pd person)

fn person_only(name: &str) -> String {
    format!("schema = \"proxydossier.person/1\"\n[person]\ndisplay_name = \"{name}\"\n")
}

fn set_edit(f: PersonField, v: &str) -> PersonEdit {
    PersonEdit {
        set: vec![(f, v.to_string())],
        ..Default::default()
    }
}

fn last_change_set(v: &Vault) -> (String, String) {
    v.conn()
        .query_row(
            "SELECT origin, summary FROM change_sets ORDER BY id DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
}

fn edit_issues(r: crate::Result<Plan>) -> Vec<Issue> {
    issues(r)
}

#[test]
fn editing_names_and_summary_is_previewed_applied_audited_and_searchable() {
    let (_t, v) = vault();
    let jane = import(&v, JANE).person;
    let e = PersonEdit {
        set: vec![
            (PersonField::DisplayName, "Janet Q. Example".into()),
            (PersonField::Summary, "Now at Acme.".into()),
        ],
        ..Default::default()
    };
    let p = v.plan_person_edit(jane, &e).unwrap();
    let pv = p.preview(false);
    assert!(pv.headline.starts_with("edit person "), "{}", pv.headline);
    assert!(
        pv.lines
            .iter()
            .any(|l| l.marker == '~' && l.text.starts_with("display_name"))
    );
    let out = commit(&v, p).unwrap();
    assert!(out.change_set.is_some());
    assert_eq!(count(&v, "SELECT rev FROM entities"), 2);
    let hits = v.search("Janet", &SearchOptions::default()).unwrap();
    assert!(hits.iter().any(|h| h.hit_kind == HitKind::Person));
    let hits = v.search("Acme", &SearchOptions::default()).unwrap();
    assert!(hits.iter().any(|h| h.hit_kind == HitKind::Person));
    let (origin, summary) = last_change_set(&v);
    assert_eq!(origin, "cli");
    assert!(summary.starts_with("updated 1 person"), "{summary}");
    assert!(!summary.contains("Janet") && !summary.contains("Acme"));
}

#[test]
fn editing_to_the_values_already_stored_changes_nothing() {
    let (_t, v) = vault();
    let jane = import(&v, JANE).person;
    let p = v
        .plan_person_edit(jane, &set_edit(PersonField::GivenName, "Jane"))
        .unwrap();
    assert!(p.is_empty());
    let out = commit(&v, p).unwrap();
    assert!(out.change_set.is_none());
    assert_eq!(count(&v, "SELECT COUNT(*) FROM change_sets"), 1);
    assert_eq!(count(&v, "SELECT rev FROM entities"), 1);
}

#[test]
fn edit_problems_are_named_by_place_and_never_echo_values() {
    let (_t, v) = vault();
    let jane = import(&v, JANE).person;
    let e = PersonEdit {
        set: vec![
            (PersonField::BirthDate, "1984-13-99 CANARY".into()),
            (PersonField::GivenName, "   ".into()),
        ],
        add_aliases: vec![NewAlias {
            kind: "nonsense".into(),
            value: "CANARY".into(),
            platform: None,
            valid_from: None,
            valid_to: None,
        }],
        add_fields: vec![NewField {
            key: "email".into(),
            value: "not an email CANARY".into(),
            label: None,
            valid_from: None,
            valid_to: None,
        }],
        ..Default::default()
    };
    let i = edit_issues(v.plan_person_edit(jane, &e));
    assert!(has(&i, "person.birth_date"), "{i:?}");
    assert!(has(&i, "person.given_name"));
    assert!(has(&i, "aliases[0].kind"));
    assert!(has(&i, "fields[0].value"));
    assert!(!format!("{i:?}").contains("CANARY"));
    // a person who is not there
    assert!(matches!(
        v.plan_person_edit(Uuid::now_v7(), &PersonEdit::default()),
        Err(CoreError::InvalidQuery(_))
    ));
}

#[test]
fn one_edit_can_add_a_tag_an_alias_a_field_and_a_note() {
    let (_t, v) = vault();
    let jane = import(&v, JANE).person;
    let e = PersonEdit {
        add_tags: vec!["new-tag".into(), "vendor".into()],
        add_aliases: vec![NewAlias {
            kind: "aka".into(),
            value: "Janey Q".into(),
            platform: None,
            valid_from: None,
            valid_to: None,
        }],
        add_fields: vec![NewField {
            key: "email".into(),
            value: "Jane.Two@Example.org".into(),
            label: Some("home".into()),
            valid_from: None,
            valid_to: None,
        }],
        add_notes: vec![NewNote {
            title: Some("Call".into()),
            body: "Called on Monday.".into(),
            pinned: true,
        }],
        ..Default::default()
    };
    let p = v.plan_person_edit(jane, &e).unwrap();
    let pv = p.preview(false);
    // the tag she already has is shown as already there
    assert!(
        pv.lines
            .iter()
            .any(|l| l.kind == "tag" && l.marker == '=' && l.text.starts_with("vendor"))
    );
    let out = commit(&v, p).unwrap();
    let c = &out.counts;
    assert_eq!((c.aliases, c.fields, c.tags, c.notes), (1, 1, 1, 1));
    assert_eq!(c.people_created, 0);
    let by = |q: &str, kind: HitKind| {
        v.search(
            q,
            &SearchOptions {
                kinds: vec![kind],
                ..Default::default()
            },
        )
        .unwrap()
        .len()
    };
    assert_eq!(by("Janey", HitKind::Alias), 1);
    assert_eq!(by("Monday", HitKind::Note), 1);
    let sub = v
        .search(
            "two@exam",
            &SearchOptions {
                substring: true,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(sub.len(), 1);
    let tagged = v
        .search(
            "Jane",
            &SearchOptions {
                tag: Some("NEW-TAG".into()),
                ..Default::default()
            },
        )
        .unwrap();
    assert!(!tagged.is_empty());
}

#[test]
fn adding_what_is_already_there_changes_nothing() {
    let (_t, v) = vault();
    let jane = import(&v, JANE).person;
    let e = PersonEdit {
        add_tags: vec!["VENDOR".into()],
        add_aliases: vec![NewAlias {
            kind: "nickname".into(),
            value: "  jqe ".into(),
            platform: None,
            valid_from: None,
            valid_to: None,
        }],
        add_fields: vec![NewField {
            key: "city".into(),
            value: "springfield".into(),
            label: None,
            valid_from: None,
            valid_to: None,
        }],
        ..Default::default()
    };
    assert!(v.plan_person_edit(jane, &e).unwrap().is_empty());
}

#[test]
fn removing_an_alias_takes_its_citations_and_search_rows_and_is_logged() {
    let (_t, v) = vault();
    let jane = import(&v, JANE).person;
    let e = PersonEdit {
        remove_aliases: vec![AliasRef {
            value: "jqe".into(),
            kind: None,
            platform: None,
        }],
        ..Default::default()
    };
    let p = v.plan_person_edit(jane, &e).unwrap();
    let pv = p.preview(false);
    let line = pv
        .lines
        .iter()
        .find(|l| l.marker == '-' && l.kind == "alias")
        .unwrap();
    assert!(
        line.note.as_deref().unwrap_or("").contains("1 citation"),
        "{line:?}"
    );
    assert!(pv.totals.contains("1 alias removed"), "{}", pv.totals);
    let out = commit(&v, p).unwrap();
    assert_eq!(out.counts.aliases_removed, 1);
    assert_eq!(out.counts.citations_removed, 1);
    assert_eq!(
        count(&v, "SELECT COUNT(*) FROM aliases WHERE value = 'JQE'"),
        0
    );
    assert_eq!(
        count(
            &v,
            "SELECT COUNT(*) FROM citations WHERE alias_id IS NOT NULL"
        ),
        0
    );
    assert_eq!(
        count(
            &v,
            "SELECT COUNT(*) FROM search_fts WHERE kind = 'alias' AND title = 'JQE'"
        ),
        0
    );
    assert_eq!(
        count(
            &v,
            "SELECT COUNT(*) FROM change_log WHERE op = 'delete' AND entity = 'aliases'"
        ),
        1
    );
    assert_eq!(
        count(
            &v,
            "SELECT COUNT(*) FROM change_log WHERE op = 'delete' AND entity = 'citations'"
        ),
        1
    );
    let (origin, summary) = last_change_set(&v);
    assert_eq!(origin, "cli");
    assert!(summary.contains("1 aliases removed"), "{summary}");
    assert!(!summary.contains("JQE"));
    // the other alias is untouched
    assert_eq!(count(&v, "SELECT COUNT(*) FROM aliases"), 1);
}

#[test]
fn an_alias_value_that_matches_two_needs_its_kind() {
    let (_t, v) = vault();
    let pat = import(&v, &person_only("Pat Example")).person;
    let mk = |kind: &str| NewAlias {
        kind: kind.into(),
        value: "Paddy".into(),
        platform: None,
        valid_from: None,
        valid_to: None,
    };
    commit(
        &v,
        v.plan_person_edit(
            pat,
            &PersonEdit {
                add_aliases: vec![mk("aka"), mk("nickname")],
                ..Default::default()
            },
        )
        .unwrap(),
    )
    .unwrap();
    let rm = |kind: Option<&str>| PersonEdit {
        remove_aliases: vec![AliasRef {
            value: "paddy".into(),
            kind: kind.map(str::to_string),
            platform: None,
        }],
        ..Default::default()
    };
    assert!(has(
        &edit_issues(v.plan_person_edit(pat, &rm(None))),
        "remove_aliases[0]"
    ));
    let out = commit(&v, v.plan_person_edit(pat, &rm(Some("aka"))).unwrap()).unwrap();
    assert_eq!(out.counts.aliases_removed, 1);
    assert_eq!(count(&v, "SELECT COUNT(*) FROM aliases"), 1);
}

#[test]
fn removing_a_field_value_a_tag_and_a_note() {
    let (_t, v) = vault();
    let jane = import(&v, JANE).person;
    let note = v.person_detail(jane, false).unwrap().notes[0].uuid;
    let e = PersonEdit {
        remove_fields: vec![FieldRef {
            key: "email".into(),
            value: "  JANE@Example.ORG ".into(),
        }],
        remove_tags: vec!["VENDOR".into()],
        remove_notes: vec![note.hyphenated().to_string()[..8].to_string()],
        ..Default::default()
    };
    let p = v.plan_person_edit(jane, &e).unwrap();
    let pv = p.preview(false);
    assert!(pv.totals.contains("1 field removed"), "{}", pv.totals);
    let out = commit(&v, p).unwrap();
    let c = &out.counts;
    assert_eq!(
        (
            c.fields_removed,
            c.tags_removed,
            c.notes_removed,
            c.citations_removed
        ),
        (1, 1, 1, 1)
    );
    let d = v.person_detail(jane, false).unwrap();
    assert!(d.fields.iter().all(|f| f.key != "email"));
    assert_eq!(d.tags, vec!["case-2026-014".to_string()]);
    assert!(d.notes.is_empty());
    // soft: the note row and the tag itself are still stored
    assert_eq!(
        count(
            &v,
            "SELECT COUNT(*) FROM notes WHERE deleted_at IS NOT NULL"
        ),
        1
    );
    assert_eq!(count(&v, "SELECT COUNT(*) FROM tags"), 2);
    assert!(
        v.search("Prefers", &SearchOptions::default())
            .unwrap()
            .is_empty()
    );
    // a second removal of the same note is an error, not a silent no-op
    let again = PersonEdit {
        remove_notes: vec![note.hyphenated().to_string()],
        ..Default::default()
    };
    assert!(has(
        &edit_issues(v.plan_person_edit(jane, &again)),
        "remove_notes[0]"
    ));
}

#[test]
fn removing_what_is_not_there_is_an_error_that_does_not_echo_the_value() {
    let (_t, v) = vault();
    let jane = import(&v, JANE).person;
    let e = PersonEdit {
        remove_aliases: vec![AliasRef {
            value: "ZZCANARYZZ".into(),
            kind: None,
            platform: None,
        }],
        remove_fields: vec![
            FieldRef {
                key: "nope".into(),
                value: "ZZCANARYZZ".into(),
            },
            FieldRef {
                key: "city".into(),
                value: "ZZCANARYZZ".into(),
            },
        ],
        remove_tags: vec!["ZZCANARYZZ".into()],
        remove_notes: vec!["not-hex-ZZ".into(), "ffffffff".into()],
        ..Default::default()
    };
    let i = edit_issues(v.plan_person_edit(jane, &e));
    for path in [
        "remove_aliases[0]",
        "remove_fields[0].key",
        "remove_fields[1]",
        "remove_tags[0]",
        "remove_notes[0]",
        "remove_notes[1]",
    ] {
        assert!(has(&i, path), "{path}: {i:?}");
    }
    assert!(!format!("{i:?}").contains("CANARY"));
}

#[test]
fn adding_and_removing_the_same_thing_in_one_edit_is_refused() {
    let (_t, v) = vault();
    let jane = import(&v, JANE).person;
    let e = PersonEdit {
        add_tags: vec!["vendor".into()],
        remove_tags: vec!["Vendor".into()],
        add_aliases: vec![NewAlias {
            kind: "nickname".into(),
            value: "jqe".into(),
            platform: None,
            valid_from: None,
            valid_to: None,
        }],
        remove_aliases: vec![AliasRef {
            value: "JQE".into(),
            kind: None,
            platform: None,
        }],
        add_fields: vec![NewField {
            key: "city".into(),
            value: "Springfield".into(),
            label: None,
            valid_from: None,
            valid_to: None,
        }],
        remove_fields: vec![FieldRef {
            key: "city".into(),
            value: "springfield".into(),
        }],
        ..Default::default()
    };
    let i = edit_issues(v.plan_person_edit(jane, &e));
    for path in ["remove_tags[0]", "remove_aliases[0]", "remove_fields[0]"] {
        assert!(has(&i, path), "{path}: {i:?}");
    }
}

#[test]
fn clearing_a_person_field_removes_the_citations_about_it() {
    let (_t, v) = vault();
    let jane = import(&v, JANE).person;
    let e = PersonEdit {
        clear: vec![
            PersonField::BirthDate,
            PersonField::Summary,
            PersonField::MiddleName, // not set: nothing to clear
        ],
        ..Default::default()
    };
    let p = v.plan_person_edit(jane, &e).unwrap();
    let pv = p.preview(false);
    assert_eq!(pv.lines.iter().filter(|l| l.marker == '-').count(), 2);
    assert!(
        pv.totals.contains("2 person fields cleared"),
        "{}",
        pv.totals
    );
    let out = commit(&v, p).unwrap();
    assert_eq!(out.counts.fields_cleared, 2);
    assert_eq!(out.counts.citations_removed, 1);
    let d = v.person_detail(jane, false).unwrap();
    assert!(d.birth_date.is_none() && d.summary.is_none());
    assert!(d.person_cites.is_empty());
    assert!(
        v.search("contact", &SearchOptions::default())
            .unwrap()
            .is_empty()
    );
    // clearing what is empty again is nothing to do
    assert!(
        v.plan_person_edit(
            jane,
            &PersonEdit {
                clear: vec![PersonField::BirthDate],
                ..Default::default()
            }
        )
        .unwrap()
        .is_empty()
    );
}

#[test]
fn the_display_name_cannot_be_cleared_and_a_field_cannot_be_set_and_cleared() {
    let (_t, v) = vault();
    let jane = import(&v, JANE).person;
    let e = PersonEdit {
        clear: vec![PersonField::DisplayName, PersonField::Summary],
        set: vec![(PersonField::Summary, "x".into())],
        ..Default::default()
    };
    let i = edit_issues(v.plan_person_edit(jane, &e));
    assert!(has(&i, "clear[0]") && has(&i, "clear[1]"), "{i:?}");
}

#[test]
fn delete_hides_a_person_everywhere_and_restore_brings_them_back() {
    let (_t, v) = vault();
    let jane = import(&v, JANE).person;
    let p = v.plan_person_delete(jane).unwrap();
    let pv = p.preview(false);
    assert!(pv.headline.starts_with("delete person "), "{}", pv.headline);
    assert!(pv.totals.contains("1 person deleted"));
    assert!(
        pv.lines
            .iter()
            .any(|l| l.marker == '-' && l.note.as_deref().unwrap_or("").contains("keeps 2 aliases"))
    );
    let out = commit(&v, p).unwrap();
    assert_eq!(out.counts.people_deleted, 1);
    assert!(
        v.search("Jane", &SearchOptions::default())
            .unwrap()
            .is_empty()
    );
    assert!(
        v.search("jqexample", &SearchOptions::default())
            .unwrap()
            .is_empty()
    );
    assert!(v.list_people(&ListOptions::default()).unwrap().is_empty());
    let gone = v
        .list_people(&ListOptions {
            deleted: true,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(gone.len(), 1);
    assert!(v.person_detail(jane, false).is_err());
    assert!(v.person_detail(jane, true).unwrap().deleted);
    let full = jane.hyphenated().to_string();
    assert!(v.resolve_person(&full).is_err());
    assert_eq!(v.resolve_deleted_person(&full[..8]).unwrap(), jane);
    // a deleted person cannot be edited or deleted again, only restored
    assert!(matches!(
        v.plan_person_edit(jane, &set_edit(PersonField::Summary, "x")),
        Err(CoreError::InvalidQuery(_))
    ));
    assert!(matches!(
        v.plan_person_delete(jane),
        Err(CoreError::InvalidQuery(_))
    ));
    // a live person cannot be "restored"
    let live = import(&v, &person_only("Live Person")).person;
    assert!(matches!(
        v.plan_person_restore(live),
        Err(CoreError::InvalidQuery(_))
    ));

    let r = v.plan_person_restore(jane).unwrap();
    assert!(r.preview(false).headline.starts_with("restore person "));
    let out = commit(&v, r).unwrap();
    assert_eq!(out.counts.people_restored, 1);
    assert!(
        !v.search("jqexample", &SearchOptions::default())
            .unwrap()
            .is_empty()
    );
    assert!(
        v.search("Jane", &SearchOptions::default())
            .unwrap()
            .iter()
            .any(|h| h.hit_kind == HitKind::Person)
    );
    assert_eq!(
        count(
            &v,
            &format!("SELECT rev FROM entities WHERE uuid = '{full}'")
        ),
        3
    );
    // audit: counts only in the summary, no name anywhere in it
    let sums: Vec<String> = {
        let mut st = v
            .conn()
            .prepare("SELECT summary FROM change_sets ORDER BY id")
            .unwrap();
        st.query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    };
    assert!(sums.iter().any(|s| s.starts_with("deleted 1 person")));
    assert!(sums.iter().any(|s| s.starts_with("restored 1 person")));
    assert!(sums.iter().all(|s| !s.contains("Jane")));
}

#[test]
fn a_stale_edit_plan_is_refused_after_someone_else_changed_the_person() {
    let (_t, v) = vault();
    let jane = import(&v, JANE).person;
    let first = v
        .plan_person_edit(jane, &set_edit(PersonField::Summary, "A"))
        .unwrap();
    let second = v
        .plan_person_edit(jane, &set_edit(PersonField::Summary, "B"))
        .unwrap();
    commit(&v, second).unwrap();
    assert!(matches!(commit(&v, first), Err(CoreError::Conflict(_))));

    // a delete plan made before an edit is refused too, and nothing is hidden
    let del = v.plan_person_delete(jane).unwrap();
    commit(
        &v,
        v.plan_person_edit(jane, &set_edit(PersonField::Summary, "C"))
            .unwrap(),
    )
    .unwrap();
    assert!(matches!(commit(&v, del), Err(CoreError::Conflict(_))));
    assert_eq!(v.list_people(&ListOptions::default()).unwrap().len(), 1);
}

#[test]
fn building_edit_plans_never_writes() {
    let (_t, v) = vault();
    let jane = import(&v, JANE).person;
    let before = (
        count(&v, "SELECT COUNT(*) FROM change_sets"),
        count(&v, "SELECT COUNT(*) FROM change_log"),
        count(&v, "SELECT rev FROM entities"),
    );
    let _ = v.plan_person_edit(
        jane,
        &PersonEdit {
            remove_tags: vec!["vendor".into()],
            clear: vec![PersonField::Summary],
            ..Default::default()
        },
    );
    let _ = v.plan_person_delete(jane);
    assert_eq!(
        before,
        (
            count(&v, "SELECT COUNT(*) FROM change_sets"),
            count(&v, "SELECT COUNT(*) FROM change_log"),
            count(&v, "SELECT rev FROM entities"),
        )
    );
}

#[test]
fn list_sorts_filters_and_limits() {
    let (_t, v) = vault();
    import(&v, JANE);
    let tagged = |name: &str, tag: &str| {
        format!(
            "{}tags = [\"{tag}\"]\n",
            person_only(name).trim_end_matches('\n').to_string() + "\n"
        )
    };
    import(&v, &tagged("Zed Example", "vendor"));
    import(&v, &tagged("Amy Example", "other"));
    v.conn()
        .execute(
            "UPDATE entities SET updated_at = CASE display_name WHEN 'Amy Example' THEN 3000 WHEN 'Zed Example' THEN 2000 ELSE 1000 END",
            [],
        )
        .unwrap();
    let names = |o: &ListOptions| -> Vec<String> {
        v.list_people(o)
            .unwrap()
            .into_iter()
            .map(|p| p.display_name)
            .collect()
    };
    assert_eq!(
        names(&ListOptions::default()),
        ["Amy Example", "Jane Q. Example", "Zed Example"]
    );
    assert_eq!(
        names(&ListOptions {
            sort: ListSort::Updated,
            ..Default::default()
        }),
        ["Amy Example", "Zed Example", "Jane Q. Example"]
    );
    assert_eq!(
        names(&ListOptions {
            tag: Some("VENDOR".into()),
            ..Default::default()
        }),
        ["Jane Q. Example", "Zed Example"]
    );
    assert_eq!(
        names(&ListOptions {
            limit: 1,
            ..Default::default()
        }),
        ["Amy Example"]
    );
    let jane = v
        .list_people(&ListOptions::default())
        .unwrap()
        .into_iter()
        .find(|p| p.display_name.starts_with("Jane"))
        .unwrap();
    assert_eq!(jane.tags, ["case-2026-014", "vendor"]);
    assert_eq!(jane.birth_date.as_deref(), Some("1984-06"));
    // user text in the tag filter is bound, never spliced into SQL
    assert!(
        names(&ListOptions {
            tag: Some("x' OR '1'='1".into()),
            ..Default::default()
        })
        .is_empty()
    );
}

#[test]
fn show_reads_back_everything_with_admiralty_codes() {
    let (_t, v) = vault();
    let jane = import(&v, JANE).person;
    let d = v.person_detail(jane, false).unwrap();
    assert_eq!(d.display_name, "Jane Q. Example");
    assert_eq!(d.birth_date.as_deref(), Some("1984-06"));
    assert_eq!(d.tags, ["case-2026-014", "vendor"]);
    assert_eq!(d.aliases.len(), 2);
    let jqe = d.aliases.iter().find(|a| a.value == "JQE").unwrap();
    assert_eq!(jqe.cites.len(), 1);
    assert_eq!(jqe.cites[0].reliability, "C");
    assert_eq!(jqe.cites[0].credibility, "confirmed");
    assert_eq!(jqe.cites[0].source_title, "Team page");
    let keys: Vec<&str> = d.fields.iter().map(|f| f.key.as_str()).collect();
    assert_eq!(keys, ["city", "email"]);
    let email = d.fields.iter().find(|f| f.key == "email").unwrap();
    assert_eq!(email.label.as_deref(), Some("work"));
    assert_eq!(email.field_label, "Email");
    assert_eq!(email.cites[0].reliability, "B");
    assert_eq!(email.cites[0].credibility, "possible");
    assert_eq!(email.cites[0].locator.as_deref(), Some("p.2"));
    assert_eq!(d.notes.len(), 1);
    assert_eq!(d.person_cites.len(), 1);
    assert_eq!(d.person_cites[0].field, "birth_date");
    assert_eq!(d.person_cites[0].cite.reliability, "B");
    assert_eq!(d.person_cites[0].cite.credibility, "probable");
    assert!(matches!(
        v.person_detail(Uuid::now_v7(), false),
        Err(CoreError::InvalidQuery(_))
    ));
}

#[test]
fn relationships_are_shown_from_each_side_with_the_right_label() {
    let (_t, v) = vault();
    let john = import(&v, &person_only("John Example")).person;
    let rel = |ty: &str| {
        format!(
            "{}[[relationships]]\ntype = \"{ty}\"\nto = {{ uuid = \"{john}\" }}\ndescription = \"d\"\n",
            person_only("Amy Example")
        )
    };
    let amy = import(&v, &rel("parent")).person;
    let amy_view = v.person_detail(amy, false).unwrap();
    assert_eq!(amy_view.relationships.len(), 1);
    assert_eq!(amy_view.relationships[0].label, "Parent of");
    assert_eq!(amy_view.relationships[0].other_uuid, john);
    let john_view = v.person_detail(john, false).unwrap();
    assert_eq!(john_view.relationships[0].label, "Child of");
    assert_eq!(john_view.relationships[0].other_name, "Amy Example");

    let bea = import(
        &v,
        &format!(
            "{}[[relationships]]\ntype = \"spouse\"\nto = {{ uuid = \"{john}\" }}\n",
            person_only("Bea Example")
        ),
    )
    .person;
    assert!(
        v.person_detail(john, false)
            .unwrap()
            .relationships
            .iter()
            .any(|r| r.label == "Spouse of" && r.other_uuid == bea)
    );
    assert_eq!(
        v.person_detail(bea, false).unwrap().relationships[0].label,
        "Spouse of"
    );
}

#[test]
fn delete_and_restore_plans_go_stale_when_the_person_changes_state_underneath() {
    let (_t, v) = vault();
    let jane = import(&v, JANE).person;
    let del_a = v.plan_person_delete(jane).unwrap();
    let del_b = v.plan_person_delete(jane).unwrap();
    commit(&v, del_a).unwrap();
    // the same delete again, built before the first one landed: refused, not applied twice
    assert!(matches!(commit(&v, del_b), Err(CoreError::Conflict(_))));
    let res_a = v.plan_person_restore(jane).unwrap();
    let res_b = v.plan_person_restore(jane).unwrap();
    commit(&v, res_a).unwrap();
    assert!(matches!(commit(&v, res_b), Err(CoreError::Conflict(_))));
    assert_eq!(v.list_people(&ListOptions::default()).unwrap().len(), 1);
}

#[test]
fn short_ids_tell_apart_rows_made_in_the_same_minute() {
    let (_t, v) = vault();
    let ids: Vec<Uuid> = (0..6)
        .map(|i| import(&v, &person_only(&format!("Person Number{i} Example"))).person)
        .collect();
    // UUIDv7 starts with the creation time: made back to back they share their first 8 characters
    let first8 = |u: &Uuid| u.hyphenated().to_string()[..8].to_string();
    assert!(ids.iter().all(|u| first8(u) == first8(&ids[0])));
    assert!(matches!(
        v.resolve_person(&first8(&ids[0])),
        Err(CoreError::InvalidQuery(
            "that id matches more than one person; type more of it"
        ))
    ));
    // the short id (the end of the UUID) is what is printed, and it finds exactly one
    for u in &ids {
        let s = crate::short_id(u);
        assert_eq!(s.len(), 8);
        assert_eq!(v.resolve_person(&s).unwrap(), *u, "{s}");
        assert_eq!(v.resolve_person(&s.to_uppercase()).unwrap(), *u);
        // the full UUID without hyphens works too
        assert_eq!(v.resolve_person(&u.simple().to_string()).unwrap(), *u);
    }
    // hyphens only make sense from the start
    let u = ids[0].hyphenated().to_string();
    assert!(v.resolve_person(&u[u.len() - 13..]).is_err());
}

#[test]
fn note_ids_resolve_by_their_short_id_too() {
    let (_t, v) = vault();
    let jane = import(&v, JANE).person;
    let add = |body: &str| PersonEdit {
        add_notes: vec![NewNote {
            title: None,
            body: body.into(),
            pinned: false,
        }],
        ..Default::default()
    };
    commit(&v, v.plan_person_edit(jane, &add("second note")).unwrap()).unwrap();
    let d = v.person_detail(jane, false).unwrap();
    assert_eq!(d.notes.len(), 2);
    let target = d.notes.iter().find(|n| n.body == "second note").unwrap();
    let e = PersonEdit {
        remove_notes: vec![crate::short_id(&target.uuid)],
        ..Default::default()
    };
    commit(&v, v.plan_person_edit(jane, &e).unwrap()).unwrap();
    let d = v.person_detail(jane, false).unwrap();
    assert_eq!(d.notes.len(), 1);
    assert_eq!(d.notes[0].body, "Prefers email.");
    // the first 8 characters are shared by both notes (same minute): that is "more than one"
    let both = PersonEdit {
        remove_notes: vec![d.notes[0].uuid.hyphenated().to_string()[..8].to_string()],
        ..Default::default()
    };
    // (only one live note is left, so the shared start now finds just that one)
    assert!(v.plan_person_edit(jane, &both).is_ok());
}

#[test]
fn a_changed_value_is_counted_in_the_totals() {
    let (_t, v) = vault();
    let jane = import(&v, JANE).person;
    let p = v
        .plan_person_edit(jane, &set_edit(PersonField::Summary, "New text"))
        .unwrap();
    assert_eq!(p.preview(false).totals, "1 changed");
}

// ======================================================================== links, status, cites, add

fn link(ty: &str, to: Uuid) -> NewLink {
    NewLink {
        edge_type: ty.into(),
        to,
        description: Some("d".into()),
        valid_from: None,
        valid_to: None,
    }
}

fn source(title: &str) -> CiteInput {
    CiteInput {
        kind: "document".into(),
        title: title.into(),
        uri: None,
        reliability: Some("B".into()),
        credibility: Some("probable".into()),
        locator: Some("p.4".into()),
    }
}

#[test]
fn links_are_added_and_removed_from_either_side() {
    let (_t, v) = vault();
    let amy = import(&v, &person_only("Amy Example")).person;
    let john = import(&v, &person_only("John Example")).person;
    let add = PersonEdit {
        add_links: vec![link("parent", john)],
        ..Default::default()
    };
    let out = commit(&v, v.plan_person_edit(amy, &add).unwrap()).unwrap();
    assert_eq!(out.counts.relationships, 1);
    assert_eq!(
        v.person_detail(john, false).unwrap().relationships[0].label,
        "Child of"
    );
    // adding it again changes nothing
    assert!(v.plan_person_edit(amy, &add).unwrap().is_empty());

    // john removes it by naming the inverse type: "john is the child of amy"
    let rm = |ty: &str, other: Uuid| PersonEdit {
        remove_links: vec![LinkRef {
            edge_type: ty.into(),
            other,
        }],
        ..Default::default()
    };
    let p = v.plan_person_edit(john, &rm("child", amy)).unwrap();
    let pv = p.preview(false);
    assert!(
        pv.totals.contains("1 relationship removed"),
        "{}",
        pv.totals
    );
    assert!(
        pv.lines
            .iter()
            .any(|l| l.marker == '-' && l.kind == "relationship" && l.text.contains("Child of"))
    );
    // the wrong direction is not the same relationship
    assert!(has(
        &edit_issues(v.plan_person_edit(john, &rm("parent", amy))),
        "remove_links[0]"
    ));
    let out = commit(&v, p).unwrap();
    assert_eq!(out.counts.links_removed, 1);
    assert_eq!(count(&v, "SELECT COUNT(*) FROM edges"), 0);
    assert_eq!(
        count(
            &v,
            "SELECT COUNT(*) FROM change_log WHERE op = 'delete' AND entity = 'edges'"
        ),
        1
    );
    // removing it again is an error, not a silent no-op
    assert!(has(
        &edit_issues(v.plan_person_edit(amy, &rm("parent", john))),
        "remove_links[0]"
    ));
    // unknown type / unknown person
    assert!(has(
        &edit_issues(v.plan_person_edit(amy, &rm("frenemy", john))),
        "remove_links[0].type"
    ));
    assert!(has(
        &edit_issues(v.plan_person_edit(amy, &rm("parent", Uuid::now_v7()))),
        "remove_links[0].to"
    ));
}

#[test]
fn symmetric_links_are_removed_from_both_sides_and_cited_ones_lose_their_citations() {
    let (_t, v) = vault();
    let amy = import(&v, &person_only("Amy Example")).person;
    let bea = import(&v, &person_only("Bea Example")).person;
    let add = PersonEdit {
        add_links: vec![link("friend", bea)],
        cite: Some(source("Photo")),
        ..Default::default()
    };
    commit(&v, v.plan_person_edit(amy, &add).unwrap()).unwrap();
    assert_eq!(
        count(
            &v,
            "SELECT COUNT(*) FROM citations WHERE edge_id IS NOT NULL"
        ),
        1
    );
    let rm = PersonEdit {
        remove_links: vec![LinkRef {
            edge_type: "friend".into(),
            other: amy,
        }],
        ..Default::default()
    };
    let p = v.plan_person_edit(bea, &rm).unwrap();
    assert!(
        p.preview(false).lines.iter().any(|l| l
            .note
            .as_deref()
            .unwrap_or("")
            .contains("1 citation"))
    );
    let out = commit(&v, p).unwrap();
    assert_eq!(
        (out.counts.links_removed, out.counts.citations_removed),
        (1, 1)
    );
    assert_eq!(
        count(
            &v,
            "SELECT COUNT(*) FROM citations WHERE edge_id IS NOT NULL"
        ),
        0
    );
}

#[test]
fn a_link_added_and_removed_in_one_edit_is_refused() {
    let (_t, v) = vault();
    let amy = import(&v, &person_only("Amy Example")).person;
    let john = import(&v, &person_only("John Example")).person;
    let e = PersonEdit {
        add_links: vec![link("colleague", john)],
        remove_links: vec![LinkRef {
            edge_type: "colleague".into(),
            other: john,
        }],
        ..Default::default()
    };
    assert!(has(
        &edit_issues(v.plan_person_edit(amy, &e)),
        "remove_links[0]"
    ));
    // and when the link already exists, "add" would be a no-op and "remove" would delete it:
    // the two disagree, so the edit is refused instead of quietly removing
    let add_only = PersonEdit {
        add_links: vec![link("colleague", john)],
        ..Default::default()
    };
    commit(&v, v.plan_person_edit(amy, &add_only).unwrap()).unwrap();
    let issues = edit_issues(v.plan_person_edit(amy, &e));
    assert!(
        issues
            .iter()
            .any(|i| i.path == "remove_links[0]" && i.message.contains("both added and removed")),
        "{issues:?}"
    );
    assert_eq!(count(&v, "SELECT COUNT(*) FROM edges"), 1);
}

#[test]
fn status_can_be_set_and_filtered_and_archived_people_stay_searchable() {
    let (_t, v) = vault();
    let jane = import(&v, JANE).person;
    import(&v, &person_only("Other Person"));
    let set = |s| PersonEdit {
        status: Some(s),
        ..Default::default()
    };
    // already active: nothing to do
    assert!(
        v.plan_person_edit(jane, &set(PersonStatus::Active))
            .unwrap()
            .is_empty()
    );
    let p = v
        .plan_person_edit(jane, &set(PersonStatus::Archived))
        .unwrap();
    let pv = p.preview(false);
    assert!(
        pv.lines
            .iter()
            .any(|l| l.marker == '~' && l.text.contains("active → archived"))
    );
    let out = commit(&v, p).unwrap();
    assert_eq!(out.counts.status_changes, 1);
    let names = |st: Option<PersonStatus>| -> Vec<String> {
        v.list_people(&ListOptions {
            status: st,
            ..Default::default()
        })
        .unwrap()
        .into_iter()
        .map(|p| p.display_name)
        .collect()
    };
    assert_eq!(names(None).len(), 2);
    assert_eq!(names(Some(PersonStatus::Archived)), ["Jane Q. Example"]);
    assert_eq!(names(Some(PersonStatus::Active)), ["Other Person"]);
    assert_eq!(v.person_detail(jane, false).unwrap().status, "archived");
    assert!(
        !v.search("Jane", &SearchOptions::default())
            .unwrap()
            .is_empty()
    );
    // and back
    commit(
        &v,
        v.plan_person_edit(jane, &set(PersonStatus::Active))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(names(Some(PersonStatus::Active)).len(), 2);
    let (_, summary) = last_change_set(&v);
    assert!(summary.contains("1 status changes"), "{summary}");
}

#[test]
fn a_stale_status_plan_is_refused() {
    let (_t, v) = vault();
    let jane = import(&v, JANE).person;
    let a = PersonEdit {
        status: Some(PersonStatus::Archived),
        ..Default::default()
    };
    let p1 = v.plan_person_edit(jane, &a).unwrap();
    let p2 = v.plan_person_edit(jane, &a).unwrap();
    commit(&v, p1).unwrap();
    assert!(matches!(commit(&v, p2), Err(CoreError::Conflict(_))));
}

#[test]
fn an_edit_can_cite_one_source_for_everything_it_adds() {
    let (_t, v) = vault();
    let jane = import(&v, JANE).person;
    let e = PersonEdit {
        set: vec![(PersonField::DeathDate, "2020".into())],
        add_aliases: vec![NewAlias {
            kind: "aka".into(),
            value: "Janey".into(),
            platform: None,
            valid_from: None,
            valid_to: None,
        }],
        add_fields: vec![NewField {
            key: "city".into(),
            value: "Shelbyville".into(),
            label: None,
            valid_from: None,
            valid_to: None,
        }],
        add_notes: vec![NewNote {
            title: None,
            body: "Seen at the fair.".into(),
            pinned: false,
        }],
        cite: Some(source("Newspaper clipping")),
        ..Default::default()
    };
    let p = v.plan_person_edit(jane, &e).unwrap();
    let pv = p.preview(false);
    assert!(pv.totals.contains("4 citations"), "{}", pv.totals);
    let out = commit(&v, p).unwrap();
    assert_eq!(out.counts.citations, 4);
    assert_eq!(out.counts.sources, 1);
    let d = v.person_detail(jane, false).unwrap();
    let janey = d.aliases.iter().find(|a| a.value == "Janey").unwrap();
    assert_eq!(janey.cites[0].reliability, "B");
    assert_eq!(janey.cites[0].credibility, "probable");
    assert_eq!(janey.cites[0].locator.as_deref(), Some("p.4"));
    assert!(
        d.person_cites
            .iter()
            .any(|c| c.field == "death_date" && c.cite.source_title == "Newspaper clipping")
    );
    // the same source is reused by a later edit
    let again = PersonEdit {
        add_tags: vec![],
        add_aliases: vec![NewAlias {
            kind: "aka".into(),
            value: "J.Q.E.".into(),
            platform: None,
            valid_from: None,
            valid_to: None,
        }],
        cite: Some(source("Newspaper clipping")),
        ..Default::default()
    };
    let out = commit(&v, v.plan_person_edit(jane, &again).unwrap()).unwrap();
    assert_eq!(out.counts.sources, 0);
    assert_eq!(count(&v, "SELECT COUNT(*) FROM sources"), 3); // the fixture's two + this one, once
}

#[test]
fn a_bad_source_is_reported_by_place_and_a_source_with_nothing_to_cite_is_refused() {
    let (_t, v) = vault();
    let jane = import(&v, JANE).person;
    let mut c = source("T");
    c.reliability = Some("Z".into());
    c.credibility = Some("maybe".into());
    c.kind = "bogus".into();
    let e = PersonEdit {
        add_notes: vec![NewNote {
            title: None,
            body: "x".into(),
            pinned: false,
        }],
        cite: Some(c),
        ..Default::default()
    };
    let i = edit_issues(v.plan_person_edit(jane, &e));
    assert!(has(&i, "sources.cli.kind"), "{i:?}");
    assert!(has(&i, "sources.cli.reliability"), "{i:?}");
    let tags_only = PersonEdit {
        add_tags: vec!["x".into()],
        cite: Some(source("T")),
        ..Default::default()
    };
    assert!(has(
        &edit_issues(v.plan_person_edit(jane, &tags_only)),
        "cite"
    ));
}

#[test]
fn a_new_person_can_be_planned_without_a_template() {
    let (_t, v) = vault();
    let amy = import(&v, &person_only("Amy Example")).person;
    let e = PersonEdit {
        set: vec![
            (PersonField::DisplayName, "Zoe Q. Newperson".into()),
            (PersonField::BirthDate, "1990-02-03".into()),
        ],
        add_tags: vec!["lead".into()],
        add_aliases: vec![NewAlias {
            kind: "handle".into(),
            value: "zoeq".into(),
            platform: Some("github".into()),
            valid_from: None,
            valid_to: None,
        }],
        add_fields: vec![NewField {
            key: "email".into(),
            value: "zoe@example.org".into(),
            label: Some("work".into()),
            valid_from: None,
            valid_to: None,
        }],
        add_notes: vec![NewNote {
            title: Some("Met".into()),
            body: "Met at the expo.".into(),
            pinned: false,
        }],
        add_links: vec![link("colleague", amy)],
        cite: Some(source("Expo badge")),
        ..Default::default()
    };
    let p = v.plan_person_add(&e).unwrap();
    assert!(p.preview(false).headline.starts_with("create person"));
    let out = commit(&v, p).unwrap();
    assert_eq!(out.counts.people_created, 1);
    assert_eq!(out.counts.relationships, 1);
    let d = v.person_detail(out.person, false).unwrap();
    assert_eq!(d.display_name, "Zoe Q. Newperson");
    assert_eq!(d.tags, ["lead"]);
    assert_eq!(d.relationships[0].other_uuid, amy);
    assert!(d.person_cites.iter().any(|c| c.field == "birth_date"));
    let (origin, summary) = last_change_set(&v);
    assert_eq!(origin, "cli");
    assert!(summary.starts_with("created 1 person"));
    assert!(
        !v.search("expo", &SearchOptions::default())
            .unwrap()
            .is_empty()
    );
}

#[test]
fn adding_a_person_needs_a_name_and_warns_about_lookalikes() {
    let (_t, v) = vault();
    import(&v, JANE);
    let no_name = PersonEdit {
        add_tags: vec!["x".into()],
        ..Default::default()
    };
    assert!(has(
        &edit_issues(v.plan_person_add(&no_name)),
        "person.display_name"
    ));
    let lookalike = set_edit(PersonField::DisplayName, "Jane Q Example");
    let p = v.plan_person_add(&lookalike).unwrap();
    assert!(!p.preview(false).duplicates.is_empty());
    // removals and archived-on-arrival make no sense for a new person; each kind is refused
    let named = || PersonEdit {
        set: vec![(PersonField::DisplayName, "Someone New".into())],
        ..Default::default()
    };
    let removals: Vec<PersonEdit> = vec![
        PersonEdit {
            clear: vec![PersonField::Summary],
            ..named()
        },
        PersonEdit {
            remove_tags: vec!["x".into()],
            ..named()
        },
        PersonEdit {
            remove_aliases: vec![AliasRef {
                value: "x".into(),
                kind: None,
                platform: None,
            }],
            ..named()
        },
        PersonEdit {
            remove_fields: vec![FieldRef {
                key: "city".into(),
                value: "x".into(),
            }],
            ..named()
        },
        PersonEdit {
            remove_notes: vec!["x".into()],
            ..named()
        },
        PersonEdit {
            remove_links: vec![LinkRef {
                edge_type: "friend".into(),
                other: Uuid::now_v7(),
            }],
            ..named()
        },
    ];
    for (n, e) in removals.iter().enumerate() {
        let i = edit_issues(v.plan_person_add(e));
        assert!(has(&i, "remove"), "removal kind {n}: {i:?}");
    }
    let archived = PersonEdit {
        status: Some(PersonStatus::Archived),
        ..named()
    };
    assert!(has(&edit_issues(v.plan_person_add(&archived)), "status"));
    // adding writes nothing until confirmed
    assert_eq!(count(&v, "SELECT COUNT(*) FROM entities"), 1);
}

// ------------------------------------------------------------------------------------- purge

/// Text that only Jane's records contain: none of it may survive a purge anywhere in the vault.
const JANE_TRACES: [&str; 12] = [
    "Jane",
    "jqexample",
    "JQE",
    "Springfield",
    "jane@example.org",
    "Intake",
    "Team page",
    "example.org",
    "Vendor contact",
    "case-2026-014",
    "vendor",
    "Photo of both",
];

/// Every place text could be left in the vault: all rows of the tables that hold values and the
/// audit log's JSON. Returns the first table that still holds one of `needles`.
fn leftover(v: &Vault, needles: &[&str]) -> Option<String> {
    for needle in needles {
        let pat = format!("%{needle}%");
        for (name, sql) in [
            (
                "entities",
                "SELECT count(*) FROM entities WHERE display_name LIKE ?1 OR coalesce(summary,'') LIKE ?1",
            ),
            (
                "person_details",
                "SELECT count(*) FROM person_details WHERE coalesce(given_name,'') LIKE ?1 OR coalesce(family_name,'') LIKE ?1",
            ),
            (
                "aliases",
                "SELECT count(*) FROM aliases WHERE value LIKE ?1 OR coalesce(platform,'') LIKE ?1",
            ),
            (
                "custom_fields",
                "SELECT count(*) FROM custom_fields WHERE value LIKE ?1",
            ),
            (
                "notes",
                "SELECT count(*) FROM notes WHERE body_md LIKE ?1 OR coalesce(title,'') LIKE ?1",
            ),
            ("tags", "SELECT count(*) FROM tags WHERE name LIKE ?1"),
            (
                "sources",
                "SELECT count(*) FROM sources WHERE title LIKE ?1 OR coalesce(uri,'') LIKE ?1",
            ),
            (
                "citations",
                "SELECT count(*) FROM citations WHERE coalesce(locator,'') LIKE ?1 OR coalesce(excerpt,'') LIKE ?1",
            ),
            (
                "search_fts",
                "SELECT count(*) FROM search_fts WHERE title LIKE ?1 OR body LIKE ?1",
            ),
            (
                "search_trgm",
                "SELECT count(*) FROM search_trgm WHERE value LIKE ?1",
            ),
            (
                "change_log",
                "SELECT count(*) FROM change_log WHERE coalesce(before_json,'') LIKE ?1 OR coalesce(after_json,'') LIKE ?1 OR entity_ref LIKE ?1",
            ),
            (
                "change_sets",
                "SELECT count(*) FROM change_sets WHERE summary LIKE ?1",
            ),
        ] {
            let n: i64 = v.conn().query_row(sql, [&pat], |r| r.get(0)).unwrap();
            if n > 0 {
                return Some(format!("{name} still holds {needle:?}"));
            }
        }
    }
    None
}

/// Jane plus a second person linked to her, each fact cited. Returns (jane, other).
fn jane_and_a_friend(v: &Vault) -> (Uuid, Uuid) {
    let jane = import(v, JANE).person;
    let other = import(v, &person_only("Other Person")).person;
    let add = PersonEdit {
        add_links: vec![link("friend", jane)],
        cite: Some(source("Photo of both")),
        ..Default::default()
    };
    commit(v, v.plan_person_edit(other, &add).unwrap()).unwrap();
    (jane, other)
}

#[test]
fn purge_erases_the_person_and_every_trace_and_keeps_everyone_else() {
    let (_t, v) = vault();
    let (jane, other) = jane_and_a_friend(&v);
    // sanity: the traces really are there to begin with
    assert!(leftover(&v, &JANE_TRACES).is_some());
    let old_id: i64 = count(
        &v,
        &format!(
            "SELECT id FROM entities WHERE uuid = '{}'",
            jane.hyphenated()
        ),
    );
    let other_rev = v.person_detail(other, false).unwrap().rev;

    let p = v.plan_person_purge(jane).unwrap();
    assert_eq!(p.purge_name(), Some("Jane Q. Example"));
    let pv = p.preview(false);
    assert!(pv.headline.starts_with("PURGE person"), "{}", pv.headline);
    assert!(pv.warnings.iter().any(|w| w.contains("NOT erased")));
    assert!(pv.warnings.iter().any(|w| w.contains("cannot be undone")));
    assert!(pv.lines.iter().any(|l| l.kind == "PURGE"));
    // planning writes nothing
    assert_eq!(count(&v, "SELECT COUNT(*) FROM entities"), 2);
    assert_eq!(
        count(
            &v,
            "SELECT COUNT(*) FROM change_sets WHERE action = 'purge'"
        ),
        0
    );

    let out = commit(&v, p).unwrap();
    assert_eq!(out.person, jane);
    assert_eq!(out.scrubbed, Some(true));
    let c = &out.counts;
    assert_eq!(
        (
            c.people_purged,
            c.aliases_removed,
            c.fields_removed,
            c.notes_removed
        ),
        (1, 2, 2, 1)
    );
    assert_eq!(
        (c.links_removed, c.sources_erased, c.tags_erased),
        (1, 3, 2)
    );
    assert!(c.history_redacted > 0);

    // the person and everything under them are gone ...
    for table in [
        "aliases",
        "custom_fields",
        "notes",
        "entity_tags",
        "edges",
        "citations",
        "sources",
        "tags",
    ] {
        assert_eq!(
            count(&v, &format!("SELECT COUNT(*) FROM {table}")),
            0,
            "{table}"
        );
    }
    assert_eq!(count(&v, "SELECT COUNT(*) FROM entities"), 1);
    assert_eq!(
        count(
            &v,
            &format!("SELECT COUNT(*) FROM person_details WHERE entity_id = {old_id}")
        ),
        0
    );
    assert_eq!(count(&v, "SELECT COUNT(*) FROM person_details"), 1); // the other person
    for t in ["search_fts", "search_trgm"] {
        assert_eq!(
            count(
                &v,
                &format!("SELECT COUNT(*) FROM {t} WHERE entity_id = {old_id}")
            ),
            0,
            "{t}"
        );
    }
    // ... and nothing readable is left anywhere, including the audit log and its summaries
    assert_eq!(leftover(&v, &JANE_TRACES), None);
    assert!(
        v.search("Jane", &SearchOptions::default())
            .unwrap()
            .is_empty()
            && v.search("jqexample", &SearchOptions::default())
                .unwrap()
                .is_empty()
    );

    // the other person is intact, no longer linked, and their revision moved on
    let o = v.person_detail(other, false).unwrap();
    assert_eq!(o.display_name, "Other Person");
    assert!(o.relationships.is_empty());
    assert_eq!(o.rev, other_rev + 1);

    // the audit trail records it: a purge change set with counts only, one tombstone without values
    assert_eq!(
        count(
            &v,
            "SELECT COUNT(*) FROM change_sets WHERE action = 'purge'"
        ),
        1
    );
    let (_, summary) = last_change_set(&v);
    assert!(summary.starts_with("purged 1 person;"), "{summary}");
    assert_eq!(
        count(
            &v,
            &format!(
                "SELECT COUNT(*) FROM change_log WHERE op = 'purge' AND entity_ref = '{}' \
                 AND before_json IS NULL AND after_json IS NULL",
                jane.hyphenated()
            )
        ),
        1
    );
    // every redacted row says so, and the count matches what the outcome reported
    assert_eq!(
        count(
            &v,
            "SELECT COUNT(*) FROM change_log WHERE redacted_at IS NOT NULL"
        ),
        i64::from(c.history_redacted)
    );
    // the audit log is still append-only
    assert!(v.conn().execute("DELETE FROM change_log", []).is_err());
    // the search index is still sound
    v.conn()
        .execute(
            "INSERT INTO search_fts(search_fts, rank) VALUES('integrity-check', 0)",
            [],
        )
        .unwrap();
}

#[test]
fn a_hidden_person_can_be_purged_and_unknown_ids_are_refused() {
    let (_t, v) = vault();
    let jane = import(&v, JANE).person;
    commit(&v, v.plan_person_delete(jane).unwrap()).unwrap();
    // hidden people are found for a purge, and live ones too
    assert_eq!(
        v.resolve_person_for_purge(&jane.hyphenated().to_string())
            .unwrap(),
        jane
    );
    let other = import(&v, &person_only("Other Person")).person;
    assert_eq!(
        v.resolve_person_for_purge(&other.hyphenated().to_string())
            .unwrap(),
        other
    );
    assert!(matches!(
        v.resolve_person_for_purge(&Uuid::now_v7().hyphenated().to_string()),
        Err(CoreError::InvalidQuery(m)) if m.contains("no person")
    ));
    assert!(matches!(
        v.plan_person_purge(Uuid::now_v7()),
        Err(CoreError::InvalidQuery(_))
    ));
    commit(&v, v.plan_person_purge(jane).unwrap()).unwrap();
    assert_eq!(leftover(&v, &JANE_TRACES), None);
    assert_eq!(count(&v, "SELECT COUNT(*) FROM entities"), 1);
}

#[test]
fn a_purge_plan_made_before_a_change_is_refused_and_changes_nothing() {
    let (_t, v) = vault();
    let jane = import(&v, JANE).person;
    let stale = v.plan_person_purge(jane).unwrap();
    let edit = PersonEdit {
        set: vec![(PersonField::Summary, "Changed.".into())],
        ..Default::default()
    };
    commit(&v, v.plan_person_edit(jane, &edit).unwrap()).unwrap();
    assert!(matches!(commit(&v, stale), Err(CoreError::Conflict(_))));
    assert_eq!(count(&v, "SELECT COUNT(*) FROM entities"), 1);
    assert_eq!(count(&v, "SELECT COUNT(*) FROM aliases"), 2);
    assert_eq!(
        count(
            &v,
            "SELECT COUNT(*) FROM change_sets WHERE action = 'purge'"
        ),
        0
    );
    // a purge plan is not confirmed by the hash of some other plan
    let p = v.plan_person_purge(jane).unwrap();
    let wrong = ConfirmToken::from_human_confirmation("0".repeat(64).as_str());
    assert!(matches!(p.confirm(wrong), Err(CoreError::PlanMismatch)));
}

#[test]
fn purge_keeps_a_source_or_tag_that_someone_else_still_uses() {
    let (_t, v) = vault();
    let jane = import(&v, JANE).person;
    let other = import(&v, &person_only("Other Person")).person;
    // another person cites Jane's "Intake form" source and carries her "vendor" tag
    v.conn()
        .execute(
            "INSERT INTO citations(source_id, entity_id, entity_field, credibility, created_at) \
             SELECT s.id, e.id, 'summary', 'possible', 0 FROM sources s, entities e \
             WHERE s.title = 'Intake form' AND e.uuid = ?1",
            [other.hyphenated().to_string()],
        )
        .unwrap();
    v.conn()
        .execute(
            "INSERT INTO entity_tags(entity_id, tag_id, created_at) \
             SELECT e.id, t.id, 0 FROM entities e, tags t WHERE e.uuid = ?1 AND t.name = 'vendor'",
            [other.hyphenated().to_string()],
        )
        .unwrap();
    let p = v.plan_person_purge(jane).unwrap();
    let pv = p.preview(false);
    assert!(
        pv.lines[0]
            .note
            .as_deref()
            .unwrap()
            .contains("1 source used only here")
    );
    assert!(
        pv.lines[0]
            .note
            .as_deref()
            .unwrap()
            .contains("1 tag used only here")
    );
    let out = commit(&v, p).unwrap();
    assert_eq!((out.counts.sources_erased, out.counts.tags_erased), (1, 1));
    assert_eq!(
        count(
            &v,
            "SELECT COUNT(*) FROM sources WHERE title = 'Intake form'"
        ),
        1
    );
    assert_eq!(
        count(&v, "SELECT COUNT(*) FROM sources WHERE title = 'Team page'"),
        0
    );
    assert_eq!(
        count(&v, "SELECT COUNT(*) FROM tags WHERE name = 'vendor'"),
        1
    );
    assert_eq!(
        count(&v, "SELECT COUNT(*) FROM tags WHERE name = 'case-2026-014'"),
        0
    );
    // the other person's own citation and link to the shared source are untouched
    assert_eq!(
        count(
            &v,
            "SELECT COUNT(*) FROM citations WHERE entity_id IS NOT NULL"
        ),
        1
    );
    // what Jane's records said is gone; the shared source and tag stay
    assert_eq!(
        leftover(
            &v,
            &[
                "Jane",
                "jqexample",
                "Springfield",
                "Team page",
                "case-2026-014"
            ]
        ),
        None
    );
}

#[test]
fn history_written_before_person_ids_were_stored_is_redacted_too() {
    let (_t, v) = vault();
    let (jane, _other) = jane_and_a_friend(&v);
    // pretend the log was written by an older version: no person id inside the JSON
    v.conn()
        .execute("DROP TRIGGER change_log_redact_only", [])
        .unwrap();
    v.conn()
        .execute(
            "UPDATE change_log SET before_json = json_remove(before_json, '$.person'), \
             after_json = json_remove(after_json, '$.person')",
            [],
        )
        .unwrap();
    assert_eq!(
        count(
            &v,
            "SELECT COUNT(*) FROM change_log WHERE json_extract(after_json, '$.person') IS NOT NULL"
        ),
        0
    );
    commit(&v, v.plan_person_purge(jane).unwrap()).unwrap();
    assert_eq!(leftover(&v, &JANE_TRACES), None);
}

#[test]
fn a_reused_entity_id_never_inherits_the_purged_persons_search_rows() {
    let (_t, v) = vault();
    let jane = import(&v, JANE).person;
    commit(&v, v.plan_person_purge(jane).unwrap()).unwrap();
    // the next person gets the freed row id back
    let amy = import(&v, &person_only("Amy Newcomer")).person;
    assert!(
        v.search("Jane", &SearchOptions::default())
            .unwrap()
            .is_empty()
    );
    assert!(
        v.search("jqexample", &SearchOptions::default())
            .unwrap()
            .is_empty()
    );
    let hits = v.search("Newcomer", &SearchOptions::default()).unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].entity_uuid, amy);
}

#[test]
fn purging_people_does_not_disturb_anyone_elses_history() {
    let (_t, v) = vault();
    let jane = import(&v, JANE).person;
    let other = import(&v, &person_only("Other Person")).person;
    let before = count(
        &v,
        &format!(
            "SELECT COUNT(*) FROM change_log WHERE redacted_at IS NULL AND entity_ref = '{}'",
            other.hyphenated()
        ),
    );
    assert!(before > 0);
    commit(&v, v.plan_person_purge(jane).unwrap()).unwrap();
    let after = count(
        &v,
        &format!(
            "SELECT COUNT(*) FROM change_log WHERE redacted_at IS NULL AND entity_ref = '{}'",
            other.hyphenated()
        ),
    );
    assert_eq!(before, after);
    // and the other person's change sets are still there, with their rows intact
    assert_eq!(
        count(
            &v,
            "SELECT COUNT(*) FROM change_log WHERE redacted_at IS NULL AND entity = 'entities'"
        ),
        count(
            &v,
            "SELECT COUNT(*) FROM change_log WHERE redacted_at IS NULL AND entity = 'entities' AND op <> 'purge'"
        ) + count(&v, "SELECT COUNT(*) FROM change_log WHERE op = 'purge'")
    );
}

#[test]
fn history_of_a_relationship_removed_before_the_purge_is_redacted_too() {
    let (_t, v) = vault();
    let jane = import(&v, JANE).person;
    let other = import(&v, &person_only("Other Person")).person;
    // other -> jane, then removed again: the edge row is gone, only history names jane now
    let add = PersonEdit {
        add_links: vec![link("friend", jane)],
        ..Default::default()
    };
    commit(&v, v.plan_person_edit(other, &add).unwrap()).unwrap();
    let rm = PersonEdit {
        remove_links: vec![LinkRef {
            edge_type: "friend".into(),
            other: jane,
        }],
        ..Default::default()
    };
    commit(&v, v.plan_person_edit(other, &rm).unwrap()).unwrap();
    assert_eq!(count(&v, "SELECT COUNT(*) FROM edges"), 0);
    let names_jane = format!(
        "SELECT COUNT(*) FROM change_log WHERE coalesce(before_json,'') LIKE '%{0}%' OR coalesce(after_json,'') LIKE '%{0}%'",
        jane.hyphenated()
    );
    assert!(
        count(&v, &names_jane) >= 2,
        "the history should name her before the purge"
    );
    commit(&v, v.plan_person_purge(jane).unwrap()).unwrap();
    assert_eq!(count(&v, &names_jane), 0);
    // the other person's own history of those edits remains, minus the values that named jane
    assert!(
        count(
            &v,
            &format!(
                "SELECT COUNT(*) FROM change_log WHERE entity_ref = '{}' AND redacted_at IS NULL",
                other.hyphenated()
            )
        ) > 0
    );
}

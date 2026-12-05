use std::os::unix::fs::PermissionsExt as _;

use super::*;
use crate::Environment;
use crate::paths::TempDir;
use crate::store::tests::{KSEF_A, KSEF_B, package, test_profile};
use crate::store::{JsonStore, Store};

fn month(s: &str) -> Month {
    s.parse().expect("month")
}

fn filled_store(t: &TempDir) -> JsonStore {
    let store = JsonStore::in_dir(&t.path().join("store"), &test_profile(Environment::Test));
    store
        .ingest(
            Role::Buyer,
            &package(&[(KSEF_A, "2026-11-01", "2026-11-01T10:00:00Z", b"<A/>")]),
        )
        .expect("ingest A");
    store
        .ingest(
            Role::Seller,
            &package(&[(KSEF_B, "2026-11-30", "2026-12-01T10:00:00Z", b"<B/>")]),
        )
        .expect("ingest B");
    store
}

#[test]
fn parses_months() {
    let m = month("2026-11");
    assert_eq!(m.to_string(), "2026-11");
    assert_eq!(m.first_day(), jiff::civil::date(2026, 11, 1));
    assert_eq!(m.last_day(), jiff::civil::date(2026, 11, 30));
    assert!(m.contains(jiff::civil::date(2026, 11, 30)));
    assert!(!m.contains(jiff::civil::date(2026, 12, 1)));
    for bad in [
        "2026-13",
        "2026-1",
        "26-11",
        "2026/11",
        "2026-11-01",
        "",
        "+026-11",
    ] {
        assert!(bad.parse::<Month>().is_err(), "{bad:?}");
    }
}

#[test]
fn copies_a_month_and_reports_changes() {
    let t = TempDir::new("month");
    let store = filled_store(&t);
    let out = t.path().join("out").join("2026-11");
    let all = store.invoices().expect("invoices");

    let r = copy_month(&all, store.dir(), month("2026-11"), &Role::ALL, &out).expect("copy");
    assert_eq!((r.invoices, r.new, r.replaced, r.unchanged), (2, 2, 0, 0));
    assert!(r.metadata_written);
    assert_eq!(
        std::fs::metadata(&out).expect("dir").permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        std::fs::read(out.join(format!("{KSEF_A}.xml"))).expect("A"),
        b"<A/>"
    );
    // `_metadata.json` has the KSeF export shape and keeps the amount text.
    let meta = std::fs::read_to_string(out.join(METADATA_FILE)).expect("meta");
    let v: serde_json::Value = serde_json::from_str(&meta).expect("json");
    assert_eq!(v["invoices"].as_array().expect("array").len(), 2);
    assert!(meta.contains("\"grossAmount\":1230.10"), "{meta}");

    // A second run changes nothing.
    let r = copy_month(&all, store.dir(), month("2026-11"), &Role::ALL, &out).expect("again");
    assert_eq!((r.new, r.replaced, r.unchanged), (0, 0, 2));
    assert!(!r.metadata_written);

    // A changed file in the folder is replaced and reported; foreign files stay.
    std::fs::write(out.join(format!("{KSEF_B}.xml")), b"<edited/>").expect("edit");
    std::fs::write(out.join("notes.txt"), b"mine").expect("foreign");
    let r = copy_month(&all, store.dir(), month("2026-11"), &Role::ALL, &out).expect("replace");
    assert_eq!((r.replaced, r.unchanged), (1, 1));
    assert_eq!(r.replaced_files, [KSEF_B]);
    assert_eq!(
        std::fs::read(out.join(format!("{KSEF_B}.xml"))).expect("B"),
        b"<B/>"
    );
    assert!(out.join("notes.txt").exists());
}

#[test]
fn filters_by_role_and_month() {
    let t = TempDir::new("month-roles");
    let store = filled_store(&t);
    let all = store.invoices().expect("invoices");

    let out = t.path().join("buyer");
    let r = copy_month(&all, store.dir(), month("2026-11"), &[Role::Buyer], &out).expect("copy");
    assert_eq!(r.invoices, 1);
    assert!(out.join(format!("{KSEF_A}.xml")).exists());
    assert!(!out.join(format!("{KSEF_B}.xml")).exists());

    let out = t.path().join("empty");
    let r = copy_month(&all, store.dir(), month("2026-10"), &Role::ALL, &out).expect("copy");
    assert_eq!(r.invoices, 0);
    let v: serde_json::Value =
        serde_json::from_slice(&std::fs::read(out.join(METADATA_FILE)).expect("meta"))
            .expect("json");
    assert_eq!(v, serde_json::json!({"invoices": []}));
}

#[test]
fn refuses_a_folder_inside_the_store() {
    let t = TempDir::new("month-inside");
    let store = filled_store(&t);
    let all = store.invoices().expect("invoices");
    let err = copy_month(
        &all,
        store.dir(),
        month("2026-11"),
        &Role::ALL,
        &store.dir().join("xml").join("export"),
    )
    .expect_err("inside");
    assert!(matches!(err, MonthError::InsideStore(_)), "{err}");
}

#[test]
fn a_missing_stored_xml_is_an_error() {
    let t = TempDir::new("month-missing");
    let store = filled_store(&t);
    let all = store.invoices().expect("invoices");
    std::fs::remove_file(&all[0].xml_path).expect("remove");
    let err = copy_month(
        &all,
        store.dir(),
        month("2026-11"),
        &Role::ALL,
        &t.path().join("out"),
    )
    .expect_err("missing");
    assert!(matches!(err, MonthError::Io { .. }), "{err}");
}

fn state_with(role: Role, from: jiff::civil::Date) -> SyncState {
    let mut roles = std::collections::BTreeMap::new();
    roles.insert(
        role,
        crate::store::RoleState {
            sync_start: Some(from),
            ..Default::default()
        },
    );
    SyncState {
        version: 1,
        nip: "6772381519".into(),
        environment: Environment::Test,
        roles,
    }
}

fn plan(roles: &[Role], start: jiff::civil::Date) -> SyncPlan {
    SyncPlan {
        roles: roles.to_vec(),
        sync_start: start,
        force: false,
    }
}

#[test]
fn completeness_warnings_cover_stops_gaps_and_open_months() {
    let m = month("2026-11");
    let feb = jiff::civil::date(2026, 2, 1);
    let dec = jiff::civil::date(2026, 12, 5);
    let st = state_with(Role::Buyer, feb);
    assert!(completeness_warnings(m, &st, &plan(&[Role::Buyer], feb), false, dec).is_empty());
    assert_eq!(
        completeness_warnings(m, &st, &plan(&[Role::Buyer], feb), true, dec).len(),
        1
    );
    // The buyer role was first synced from 2026-11-15: early November is not covered.
    let st = state_with(Role::Buyer, jiff::civil::date(2026, 11, 15));
    let w = completeness_warnings(m, &st, &plan(&[Role::Buyer], feb), false, dec);
    assert!(w[0].contains("2026-11-15"), "{w:?}");
    // The month is still running.
    let w = completeness_warnings(
        m,
        &state_with(Role::Buyer, feb),
        &plan(&[Role::Buyer], feb),
        false,
        jiff::civil::date(2026, 11, 20),
    );
    assert!(w[0].contains("not over"), "{w:?}");
}

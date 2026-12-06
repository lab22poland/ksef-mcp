use std::os::unix::fs::PermissionsExt as _;

use super::*;
use crate::paths::TempDir;
use crate::{Credentials, Nip, TokenSource};

pub(crate) const KSEF_A: &str = "5265877635-20261101-0100001AF629-AF";
pub(crate) const KSEF_B: &str = "5265877635-20261102-0100001AF630-B0";

pub(crate) fn test_profile(environment: Environment) -> Profile {
    Profile {
        name: "test".into(),
        nip: "6772381519".parse::<Nip>().expect("nip"),
        environment,
        roles: Role::ALL.to_vec(),
        sync_start: crate::config::DEFAULT_SYNC_START,
        credentials: Credentials::Token(TokenSource::default()),
        bind_ip: false,
    }
}

/// One `InvoiceMetadata` object as text, with amounts written the way KSeF might (`1230.10`).
pub(crate) fn meta_json(ksef: &str, issue: &str, storage: &str, gross: &str) -> String {
    format!(
        r#"{{"ksefNumber":"{ksef}","invoiceNumber":"FV/1","issueDate":"{issue}","permanentStorageDate":"{storage}","grossAmount":{gross},"netAmount":1000.00,"invoiceHash":"x"}}"#
    )
}

/// A package as `export::read_package` would return it (hashes are not checked here).
pub(crate) fn package(invoices: &[(&str, &str, &str, &[u8])]) -> Package {
    let list: Vec<String> = invoices
        .iter()
        .map(|(n, issue, storage, _)| meta_json(n, issue, storage, "1230.10"))
        .collect();
    Package {
        metadata_json: format!("{{\"invoices\":[{}]}}", list.join(",")).into_bytes(),
        invoices: invoices
            .iter()
            .map(|(n, _, _, xml)| ((*n).to_owned(), xml.to_vec()))
            .collect(),
    }
}

fn mode(p: &Path) -> u32 {
    std::fs::metadata(p).expect("meta").permissions().mode() & 0o777
}

#[test]
fn ingests_dedups_and_merges_roles() {
    let t = TempDir::new("store");
    let store = JsonStore::in_dir(&t.path().join("p"), &test_profile(Environment::Test));
    assert!(store.invoices().expect("empty").is_empty());

    let p1 = package(&[
        (KSEF_A, "2026-10-31", "2026-11-01T10:00:00Z", b"<A/>"),
        (KSEF_B, "2026-11-02", "2026-11-02T10:00:00Z", b"<B/>"),
    ]);
    let r = store.ingest(Role::Buyer, &p1).expect("ingest");
    assert_eq!(
        r,
        IngestReport {
            invoices: 2,
            new: 2,
            replaced_xml: 0,
            unchanged: 0
        }
    );

    // Overlapping package (same invoice again) under another role: no duplicate, roles merged.
    let p2 = package(&[(KSEF_B, "2026-11-02", "2026-11-02T10:00:00Z", b"<B/>")]);
    let r = store.ingest(Role::Seller, &p2).expect("ingest");
    assert_eq!((r.new, r.unchanged), (0, 1));

    let all = store.invoices().expect("load");
    assert_eq!(all.len(), 2);
    assert_eq!(all[0].ksef_number, KSEF_A);
    assert_eq!(all[0].roles, BTreeSet::from([Role::Buyer]));
    assert_eq!(all[1].roles, BTreeSet::from([Role::Seller, Role::Buyer]));
    // Bucketed by issue date, not by KSeF or storage date.
    assert!(
        all[0]
            .xml_path
            .ends_with(format!("xml/2026/10/{KSEF_A}.xml"))
    );
    assert_eq!(std::fs::read(&all[1].xml_path).expect("xml"), b"<B/>");
    // Amounts keep their original text.
    assert!(all[0].metadata.get().contains(r#""grossAmount":1230.10"#));
    assert!(all[0].metadata.get().contains(r#""netAmount":1000.00"#));

    // Private modes everywhere.
    assert_eq!(mode(store.dir()), 0o700);
    assert_eq!(mode(&store.dir().join("xml/2026/10")), 0o700);
    assert_eq!(mode(&all[0].xml_path), 0o600);
    assert_eq!(mode(&store.dir().join("metadata.json")), 0o600);
}

#[test]
fn changed_xml_is_replaced_and_reported() {
    let t = TempDir::new("store-replace");
    let store = JsonStore::in_dir(t.path(), &test_profile(Environment::Test));
    let inv = |xml: &'static [u8]| package(&[(KSEF_A, "2026-11-01", "2026-11-01T10:00:00Z", xml)]);
    store.ingest(Role::Buyer, &inv(b"<A>1</A>")).expect("first");
    let r = store
        .ingest(Role::Buyer, &inv(b"<A>2</A>"))
        .expect("second");
    assert_eq!(r.replaced_xml, 1);
    let all = store.invoices().expect("load");
    assert_eq!(std::fs::read(&all[0].xml_path).expect("xml"), b"<A>2</A>");
}

#[test]
fn metadata_file_is_sorted_one_entry_per_line() {
    let t = TempDir::new("store-format");
    let store = JsonStore::in_dir(t.path(), &test_profile(Environment::Test));
    store
        .ingest(
            Role::Buyer,
            &package(&[
                (KSEF_B, "2026-11-02", "2026-11-02T10:00:00Z", b"<B/>"),
                (KSEF_A, "2026-11-01", "2026-11-01T10:00:00Z", b"<A/>"),
            ]),
        )
        .expect("ingest");
    let text = std::fs::read_to_string(t.path().join("metadata.json")).expect("read");
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 4, "{text}");
    assert_eq!(lines[0], r#"{"version":1,"invoices":["#);
    assert!(
        lines[1].starts_with(r#"{"roles":["buyer"],"metadata":{"ksefNumber":"5265877635-20261101"#)
    );
    assert!(lines[2].contains(KSEF_B));
    serde_json::from_str::<serde_json::Value>(&text).expect("valid JSON");
}

#[test]
fn empty_package_creates_an_empty_store() {
    let t = TempDir::new("store-empty");
    let store = JsonStore::in_dir(&t.path().join("p"), &test_profile(Environment::Test));
    let r = store
        .ingest(
            Role::Buyer,
            &Package {
                metadata_json: crate::export::EMPTY_METADATA.to_vec(),
                invoices: BTreeMap::new(),
            },
        )
        .expect("ingest");
    assert_eq!(r, IngestReport::default());
    assert!(store.invoices().expect("load").is_empty());
}

#[test]
fn bad_package_metadata_is_rejected_before_writing() {
    let t = TempDir::new("store-bad");
    let store = JsonStore::in_dir(t.path(), &test_profile(Environment::Test));
    let mut p = package(&[(KSEF_A, "2026-11-01", "2026-11-01T10:00:00Z", b"<A/>")]);
    p.invoices.clear();
    assert!(matches!(
        store.ingest(Role::Buyer, &p),
        Err(StoreError::Package(_))
    ));
    let p = Package {
        metadata_json: br#"{"invoices":[{"ksefNumber":"../../x","issueDate":"2026-11-01"}]}"#
            .to_vec(),
        invoices: BTreeMap::new(),
    };
    assert!(matches!(
        store.ingest(Role::Buyer, &p),
        Err(StoreError::Package(_))
    ));
    assert!(!t.path().join("xml").exists());
    assert!(!t.path().join("metadata.json").exists());
}

#[test]
fn sync_state_round_trip_and_identity_check() {
    let t = TempDir::new("store-state");
    let store = JsonStore::in_dir(t.path(), &test_profile(Environment::Test));
    let mut state = store.sync_state().expect("fresh");
    assert!(state.roles.is_empty());
    state.roles.insert(
        Role::Authorised,
        RoleState {
            sync_start: Some(jiff::civil::date(2026, 2, 1)),
            checkpoint: Some("2026-12-05T10:00:00.123456Z".parse().expect("ts")),
            last_run: None,
            last_hwm: None,
            last_export: Some("ref".into()),
        },
    );
    store.save_sync_state(&state).expect("save");
    assert_eq!(store.sync_state().expect("load"), state);
    let text = std::fs::read_to_string(t.path().join("sync-state.json")).expect("read");
    assert!(text.contains(r#""authorised""#), "{text}");
    assert_eq!(mode(&t.path().join("sync-state.json")), 0o600);

    // The same directory used by a prod profile must be refused.
    let other = JsonStore::in_dir(t.path(), &test_profile(Environment::Prod));
    assert!(matches!(
        other.sync_state(),
        Err(StoreError::Identity { .. })
    ));
}

#[test]
fn only_one_sync_lock_at_a_time() {
    let t = TempDir::new("store-lock");
    let store = JsonStore::in_dir(t.path(), &test_profile(Environment::Test));
    let lock = store.lock_for_sync().expect("first lock");
    assert!(matches!(
        store.lock_for_sync(),
        Err(StoreError::Busy { .. })
    ));
    drop(lock);
    store.lock_for_sync().expect("lock again after release");
}

#[test]
fn corrupt_files_are_reported() {
    let t = TempDir::new("store-corrupt");
    let store = JsonStore::in_dir(t.path(), &test_profile(Environment::Test));
    std::fs::write(
        t.path().join("metadata.json"),
        b"{\"version\":2,\"invoices\":[]}",
    )
    .expect("w");
    assert!(matches!(store.invoices(), Err(StoreError::Corrupt { .. })));
    std::fs::write(t.path().join("sync-state.json"), b"not json").expect("w");
    assert!(matches!(
        store.sync_state(),
        Err(StoreError::Corrupt { .. })
    ));
}

fn package_with_form(xml: &str, form: &str) -> Package {
    let meta = format!(
        r#"{{"ksefNumber":"{KSEF_A}","issueDate":"2026-11-03","permanentStorageDate":"2026-11-03T10:00:00Z","grossAmount":1230.10,"formCode":{{"systemCode":"{form}","schemaVersion":"1-0E","value":"FA"}}}}"#
    );
    Package {
        metadata_json: format!("{{\"invoices\":[{meta}]}}").into_bytes(),
        invoices: [(KSEF_A.to_owned(), xml.as_bytes().to_vec())].into(),
    }
}

#[test]
fn summary_and_details_of_a_stored_invoice() {
    let t = TempDir::new("store-details");
    let store = JsonStore::in_dir(t.path(), &test_profile(Environment::Test));
    store
        .ingest(
            Role::Buyer,
            &package_with_form(crate::fa::tests::FA3_KOR, "FA (3)"),
        )
        .expect("ingest");
    let inv = &store.invoices().expect("load")[0];
    let s = inv.summary().expect("summary");
    assert_eq!(s.gross_amount.as_deref(), Some("1230.10"));
    assert_eq!(s.form.as_deref(), Some("FA (3)"));
    let d = inv.details(true).expect("details");
    assert_eq!(d.number.as_deref(), Some("FV/KOR/11/2026"));
    assert_eq!(d.lines.expect("lines").len(), 2);

    // The metadata says FA (2) but the XML is FA (3).
    store
        .ingest(
            Role::Buyer,
            &package_with_form(crate::fa::tests::FA3_KOR, "FA (2)"),
        )
        .expect("ingest");
    let inv = &store.invoices().expect("load")[0];
    assert!(matches!(
        inv.details(false),
        Err(StoreError::Invoice {
            source: crate::fa::FaError::FormMismatch { .. },
            ..
        })
    ));

    // A PEF invoice is not parsed.
    store
        .ingest(Role::Buyer, &package_with_form("<Invoice/>", "PEF (3)"))
        .expect("ingest");
    let inv = &store.invoices().expect("load")[0];
    assert!(matches!(
        inv.details(false),
        Err(StoreError::Invoice {
            source: crate::fa::FaError::UnsupportedForm(_),
            ..
        })
    ));
}

use std::cell::Cell;
use std::sync::{Arc, Mutex};

use aws_lc_rs::rsa::OaepPrivateDecryptingKey;
use serde_json::json;

use super::*;
use crate::Environment;
use crate::crypto::KeyUsage;
use crate::crypto::tests::test_key;
use crate::export::tests::{encrypt, sha_b64, tar_gz, unwrap_key};
use crate::paths::TempDir;
use crate::store::JsonStore;
use crate::store::tests::{KSEF_A, KSEF_B, test_profile};
use crate::test_server::{self, MockRequest, MockResponse};

const KSEF_C: &str = "5265877635-20261103-0100001AF631-B1";

#[derive(Clone)]
struct Inv {
    ksef: &'static str,
    issue: &'static str,
    xml: &'static [u8],
}

const A: Inv = Inv {
    ksef: KSEF_A,
    issue: "2026-11-01",
    xml: b"<A/>",
};
const B: Inv = Inv {
    ksef: KSEF_B,
    issue: "2026-11-02",
    xml: b"<B/>",
};
const C: Inv = Inv {
    ksef: KSEF_C,
    issue: "2026-12-03",
    xml: b"<C/>",
};

/// What the mock does for the n-th export start.
#[derive(Clone)]
enum Step {
    Package {
        invoices: Vec<Inv>,
        last_storage: Option<jiff::Timestamp>,
        hwm: Option<jiff::Timestamp>,
    },
    NothingNew,
    RateLimited,
    Fail(i64),
}

fn pkg(invoices: Vec<Inv>, hwm: jiff::Timestamp) -> Step {
    Step::Package {
        invoices,
        last_storage: None,
        hwm: Some(hwm),
    }
}

fn reference(n: usize) -> String {
    format!("20261205-EH-1B6C9EB000-4B15D3AEB9-{n:02}")
}

struct SyncMock {
    private: OaepPrivateDecryptingKey,
    certs: serde_json::Value,
    steps: Vec<Step>,
    starts: Mutex<Vec<serde_json::Value>>,
}

impl SyncMock {
    fn new(steps: Vec<Step>) -> Self {
        let (private, entry) = test_key(KeyUsage::SymmetricKeyEncryption);
        let certs = json!([{
            "certificate": entry.certificate,
            "publicKeyId": entry.public_key_id,
            "validFrom": "2025-01-01T00:00:00+00:00",
            "validTo": "2030-01-01T00:00:00+00:00",
            "usage": ["SymmetricKeyEncryption"],
        }]);
        Self {
            private,
            certs,
            steps,
            starts: Mutex::new(Vec::new()),
        }
    }

    fn starts(&self) -> Vec<serde_json::Value> {
        self.starts.lock().expect("lock").clone()
    }

    fn archive(invoices: &[Inv]) -> Vec<u8> {
        // Amount text that an f64 round trip would change.
        let meta: Vec<String> = invoices
            .iter()
            .map(|i| {
                format!(
                    r#"{{"ksefNumber":"{}","issueDate":"{}","permanentStorageDate":"2026-11-05T10:00:00Z","grossAmount":1230.10,"invoiceHash":"{}"}}"#,
                    i.ksef,
                    i.issue,
                    sha_b64(i.xml)
                )
            })
            .collect();
        let meta = format!(r#"{{"invoices":[{}]}}"#, meta.join(","));
        let names: Vec<String> = invoices.iter().map(|i| format!("{}.xml", i.ksef)).collect();
        let f = tar::EntryType::Regular;
        let mut entries: Vec<(&[u8], tar::EntryType, &[u8])> =
            vec![(b"_metadata.json", f, meta.as_bytes())];
        for (i, n) in invoices.iter().zip(&names) {
            entries.push((n.as_bytes(), f, i.xml));
        }
        tar_gz(&entries)
    }

    fn key(&self, n: usize) -> ([u8; 32], [u8; 16]) {
        unwrap_key(
            &self.private,
            &self.starts.lock().expect("lock")[n]["encryption"],
        )
    }

    fn handle(&self, r: &MockRequest) -> MockResponse {
        let host = r.header("host").expect("host").to_owned();
        let path = r.path.as_str();
        match (r.method.as_str(), path) {
            ("GET", "/security/public-key-certificates") => {
                MockResponse::json(200, self.certs.clone())
            }
            ("GET", "/rate-limits") => MockResponse::json(
                200,
                json!({"invoiceExport": {"perSecond": 8, "perMinute": 16, "perHour": 20}}),
            ),
            ("POST", "/invoices/exports") => {
                let mut starts = self.starts.lock().expect("lock");
                let n = starts.len();
                starts.push(r.json());
                match self.steps.get(n) {
                    Some(Step::RateLimited) => MockResponse {
                        status: 429,
                        headers: vec![
                            ("Content-Type".into(), "application/json".into()),
                            ("Retry-After".into(), "3600".into()),
                        ],
                        body: br#"{"status":{"code":429,"description":"Too many requests"}}"#
                            .to_vec(),
                    },
                    Some(_) => MockResponse::json(201, json!({ "referenceNumber": reference(n) })),
                    None => panic!("unexpected export start #{n}: {}", r.json()),
                }
            }
            ("GET", p) if p.starts_with("/invoices/exports/") => {
                let n: usize = p
                    .rsplit('-')
                    .next()
                    .and_then(|s| s.parse().ok())
                    .expect("n");
                let status = |code: i64| json!({"status": {"code": code, "description": format!("status {code}")}});
                match &self.steps[n] {
                    Step::NothingNew => MockResponse::json(200, status(420)),
                    Step::Fail(code) => MockResponse::json(200, status(*code)),
                    Step::RateLimited => unreachable!(),
                    Step::Package {
                        invoices,
                        last_storage,
                        hwm,
                    } => {
                        let archive = Self::archive(invoices);
                        let enc = encrypt(&self.key(n), &archive);
                        let mut body = status(200);
                        body["package"] = json!({
                            "invoiceCount": invoices.len(),
                            "size": archive.len(),
                            "parts": [{
                                "ordinalNumber": 1,
                                "partName": "p-001.tar.gz.aes",
                                "method": "GET",
                                "url": format!("http://{host}/storage/part-{n}?sig=SECRET"),
                                "partSize": archive.len(),
                                "partHash": sha_b64(&archive),
                                "encryptedPartSize": enc.len(),
                                "encryptedPartHash": sha_b64(&enc),
                                "expirationDate": "2099-01-01T00:00:00+00:00",
                            }],
                            "isTruncated": last_storage.is_some(),
                            "compressionType": "TarGz",
                        });
                        if let Some(l) = last_storage {
                            body["package"]["lastPermanentStorageDate"] = json!(l.to_string());
                        }
                        // Like KSeF (live TEST, 2026-12-05): the HWM of a bounded window is
                        // capped at its `to`.
                        let to: Option<jiff::Timestamp> =
                            self.starts.lock().expect("lock")[n]["filters"]["dateRange"]["to"]
                                .as_str()
                                .map(|s| s.parse().expect("to"));
                        if let Some(h) = hwm {
                            let h = to.map_or(*h, |to| to.min(*h));
                            body["package"]["permanentStorageHwmDate"] = json!(h.to_string());
                        }
                        MockResponse::json(200, body)
                    }
                }
            }
            ("GET", p) if p.starts_with("/storage/part-") => {
                let n: usize = p["/storage/part-".len()..]
                    .split('?')
                    .next()
                    .and_then(|s| s.parse().ok())
                    .expect("n");
                let Step::Package { invoices, .. } = &self.steps[n] else {
                    panic!("no package for {n}");
                };
                MockResponse::bytes(200, vec![], encrypt(&self.key(n), &Self::archive(invoices)))
            }
            other => MockResponse::json(404, json!({"title": format!("unexpected {other:?}")})),
        }
    }
}

struct Run {
    report: Result<SyncReport, SyncError>,
    mock: Arc<SyncMock>,
    auth_calls: usize,
}

async fn run_sync(store: &JsonStore, steps: Vec<Step>, plan: &SyncPlan) -> Run {
    let mock = Arc::new(SyncMock::new(steps));
    let m2 = Arc::clone(&mock);
    let base = test_server::start(move |r| m2.handle(r)).await;
    let (api, _dir) = test_server::client(base);
    let calls = Cell::new(0);
    let report = run(&api, &PartDownloader::for_tests(), store, plan, || async {
        calls.set(calls.get() + 1);
        Ok(Session::for_tests("jwt-access"))
    })
    .await;
    Run {
        report,
        mock,
        auth_calls: calls.get(),
    }
}

fn plan(roles: &[Role], days_ago: i64) -> SyncPlan {
    let today = jiff::Timestamp::now()
        .in_tz(SYNC_START_TZ)
        .expect("tz")
        .date();
    SyncPlan {
        roles: roles.to_vec(),
        sync_start: today
            .checked_sub(jiff::Span::new().days(days_ago))
            .expect("date"),
        force: false,
    }
}

fn store(t: &TempDir) -> JsonStore {
    JsonStore::in_dir(&t.path().join("store"), &test_profile(Environment::Test))
}

fn ts(s: &serde_json::Value) -> jiff::Timestamp {
    s.as_str().expect("string").parse().expect("timestamp")
}

fn hwm_now() -> jiff::Timestamp {
    jiff::Timestamp::now() - jiff::SignedDuration::from_secs(5)
}

#[tokio::test]
async fn backfill_windows_truncation_and_overlap() {
    let t = TempDir::new("sync-backfill");
    let s = store(&t);
    let p = plan(&[Role::Buyer], 150);
    let start = start_of_day(p.sync_start).expect("start");
    let hwm = hwm_now();
    let last = jiff::Timestamp::now() - jiff::SignedDuration::from_hours(24 * 10);
    let steps = vec![
        // Bounded window, complete: next window starts at its `to`, not at the (later) HWM.
        pkg(vec![A], hwm),
        // Open window, truncated: next starts at lastPermanentStorageDate.
        Step::Package {
            invoices: vec![B],
            last_storage: Some(last),
            hwm: Some(hwm),
        },
        // Overlaps with the previous package (B again), complete: caught up.
        pkg(vec![B, C], hwm),
    ];
    let r = run_sync(&s, steps, &p).await;
    let report = r.report.expect("sync");
    assert!(report.authenticated);
    assert_eq!(r.auth_calls, 1);
    let RoleOutcome::Synced {
        exports,
        stored,
        checkpoint,
        ..
    } = &report.roles[0].1
    else {
        panic!("{report:?}");
    };
    assert_eq!(*exports, 3);
    assert_eq!((stored.invoices, stored.new, stored.unchanged), (4, 3, 1));
    assert_eq!(*checkpoint, hwm);

    let starts = r.mock.starts();
    let range = |i: usize| starts[i]["filters"]["dateRange"].clone();
    assert_eq!(starts[0]["filters"]["subjectType"], "Subject2");
    assert_eq!(ts(&range(0)["from"]), start);
    let to0 = ts(&range(0)["to"]);
    assert_eq!(to0, start + WINDOW);
    assert_eq!(ts(&range(1)["from"]), to0);
    assert!(range(1).get("to").is_none());
    assert_eq!(ts(&range(2)["from"]), last);
    assert!(range(2).get("to").is_none());

    let invoices = s.invoices().expect("store");
    assert_eq!(
        invoices
            .iter()
            .map(|i| i.ksef_number.as_str())
            .collect::<Vec<_>>(),
        vec![KSEF_A, KSEF_B, KSEF_C]
    );
    assert!(invoices[0].metadata.get().contains("1230.10"));
    let state = s.sync_state().expect("state");
    let rs = &state.roles[&Role::Buyer];
    assert_eq!(rs.checkpoint, Some(hwm));
    assert_eq!(rs.last_hwm, Some(hwm));
    assert_eq!(rs.last_export.as_deref(), Some(reference(2).as_str()));
    assert!(rs.last_run.is_some());
}

#[tokio::test]
async fn bounded_window_reaching_the_hwm_ends_the_role() {
    let t = TempDir::new("sync-hwm");
    let s = store(&t);
    let p = plan(&[Role::Seller], 150);
    let start = start_of_day(p.sync_start).expect("start");
    // KSeF's HWM lies inside the first window (data lags): the role is caught up after one export.
    let hwm = start + jiff::SignedDuration::from_hours(24);
    let r = run_sync(&s, vec![pkg(vec![A], hwm)], &p).await;
    let report = r.report.expect("sync");
    assert!(
        matches!(report.roles[0].1, RoleOutcome::Synced { exports: 1, checkpoint, .. } if checkpoint == hwm),
        "{report:?}"
    );
}

#[tokio::test]
async fn fifteen_minute_rule_and_force() {
    let t = TempDir::new("sync-15min");
    let s = store(&t);
    let mut p = plan(&[Role::Buyer, Role::Seller], 10);
    let r = run_sync(&s, vec![pkg(vec![], hwm_now()), Step::NothingNew], &p).await;
    let report = r.report.expect("first sync");
    assert!(
        matches!(report.roles[0].1, RoleOutcome::Synced { exports: 1, .. }),
        "{report:?}"
    );
    assert!(
        matches!(report.roles[1].1, RoleOutcome::Synced { exports: 1, .. }),
        "{report:?}"
    );
    // An empty export leaves an empty, valid store.
    assert!(s.invoices().expect("store").is_empty());

    // Again right away: every role is skipped, with no authentication and no request.
    let r = run_sync(&s, vec![], &p).await;
    let report = r.report.expect("second sync");
    assert!(!report.authenticated);
    assert_eq!(r.auth_calls, 0);
    assert!(
        report
            .roles
            .iter()
            .all(|(_, o)| matches!(o, RoleOutcome::Skipped { .. }))
    );

    // Forced: runs again from the saved checkpoint.
    let checkpoint = s.sync_state().expect("state").roles[&Role::Buyer].checkpoint;
    p.force = true;
    let r = run_sync(&s, vec![Step::NothingNew, Step::NothingNew], &p).await;
    let report = r.report.expect("forced sync");
    assert_eq!(r.mock.starts().len(), 2);
    assert_eq!(
        ts(&r.mock.starts()[0]["filters"]["dateRange"]["from"]),
        checkpoint.expect("checkpoint")
    );
    assert!(report.error().is_none());
}

#[tokio::test]
async fn rate_limit_stops_cleanly_and_a_rerun_resumes() {
    let t = TempDir::new("sync-429");
    let s = store(&t);
    let p = plan(&[Role::Seller, Role::Buyer, Role::Third], 10);
    let r = run_sync(&s, vec![pkg(vec![A], hwm_now()), Step::RateLimited], &p).await;
    let report = r.report.expect("sync");
    assert!(
        matches!(report.roles[0].1, RoleOutcome::Synced { .. }),
        "{report:?}"
    );
    let RoleOutcome::Stopped {
        checkpoint, error, ..
    } = &report.roles[1].1
    else {
        panic!("{report:?}");
    };
    assert!(error.is_rate_limit(), "{error}");
    assert!(checkpoint.is_none());
    assert!(matches!(report.roles[2].1, RoleOutcome::NotStarted));
    assert!(report.error().is_some_and(SyncError::is_rate_limit));
    let summary = RoleSummary::from(&report.roles[1].1);
    assert!(
        serde_json::to_string(&summary)
            .expect("json")
            .contains(r#""rate_limited":true"#)
    );

    // Rerun: the seller is skipped (15 minutes), the others are synced.
    let r = run_sync(
        &s,
        vec![pkg(vec![B], hwm_now()), pkg(vec![], hwm_now())],
        &p,
    )
    .await;
    let report = r.report.expect("rerun");
    assert!(
        matches!(report.roles[0].1, RoleOutcome::Skipped { .. }),
        "{report:?}"
    );
    assert!(
        matches!(report.roles[1].1, RoleOutcome::Synced { .. }),
        "{report:?}"
    );
    assert!(
        matches!(report.roles[2].1, RoleOutcome::Synced { .. }),
        "{report:?}"
    );
    assert_eq!(r.mock.starts()[0]["filters"]["subjectType"], "Subject2");
    assert_eq!(s.invoices().expect("store").len(), 2);
}

#[tokio::test]
async fn failure_keeps_the_checkpoint_of_finished_windows() {
    let t = TempDir::new("sync-fail");
    let s = store(&t);
    let p = plan(&[Role::Buyer], 150);
    let start = start_of_day(p.sync_start).expect("start");
    let r = run_sync(&s, vec![pkg(vec![A], hwm_now()), Step::Fail(415)], &p).await;
    let report = r.report.expect("sync");
    let RoleOutcome::Stopped {
        checkpoint,
        error,
        exports,
        ..
    } = &report.roles[0].1
    else {
        panic!("{report:?}");
    };
    assert_eq!(*exports, 1);
    assert!(!error.is_rate_limit());
    assert_eq!(*checkpoint, Some(start + WINDOW));
    let state = s.sync_state().expect("state");
    assert_eq!(state.roles[&Role::Buyer].checkpoint, Some(start + WINDOW));
    assert!(
        state.roles[&Role::Buyer].last_run.is_none(),
        "not a complete run"
    );

    // The rerun starts after the finished window, not at sync_start, and is not held back by the
    // 15-minute rule.
    let r = run_sync(&s, vec![Step::NothingNew], &p).await;
    r.report.expect("rerun");
    assert_eq!(
        ts(&r.mock.starts()[0]["filters"]["dateRange"]["from"]),
        start + WINDOW
    );
}

#[tokio::test]
async fn crash_before_checkpoint_redownloads_without_duplicates() {
    let t = TempDir::new("sync-crash");
    let s = store(&t);
    // A previous run stored A but died before saving the checkpoint.
    s.ingest(
        Role::Buyer,
        &crate::store::tests::package(&[(KSEF_A, "2026-11-01", "2026-11-05T10:00:00Z", b"<A/>")]),
    )
    .expect("ingest");
    assert!(s.sync_state().expect("state").roles.is_empty());

    let r = run_sync(
        &s,
        vec![pkg(vec![A, B], hwm_now())],
        &plan(&[Role::Buyer], 10),
    )
    .await;
    let report = r.report.expect("sync");
    let stored = report.stored();
    assert_eq!((stored.new, stored.unchanged), (1, 1));
    assert_eq!(s.invoices().expect("store").len(), 2);
}

#[tokio::test]
async fn a_second_sync_of_the_same_profile_is_refused() {
    let t = TempDir::new("sync-busy");
    let s = store(&t);
    let _held = s.lock_for_sync().expect("lock");
    let r = run_sync(&s, vec![], &plan(&[Role::Buyer], 10)).await;
    assert!(
        matches!(&r.report, Err(SyncError::Store(e)) if matches!(**e, StoreError::Busy { .. })),
        "{:?}",
        r.report
    );
    assert_eq!(r.auth_calls, 0);
}

#[test]
fn sync_start_is_midnight_in_warsaw() {
    let winter = start_of_day(jiff::civil::date(2026, 2, 1)).expect("ts");
    assert_eq!(winter.to_string(), "2026-01-31T23:00:00Z");
    let summer = start_of_day(jiff::civil::date(2026, 7, 1)).expect("ts");
    assert_eq!(summer.to_string(), "2026-06-30T22:00:00Z");
}

#[test]
fn windows_are_bounded_until_the_last_one() {
    let now: jiff::Timestamp = "2026-12-05T12:00:00Z".parse().expect("ts");
    let old: jiff::Timestamp = "2026-01-31T23:00:00Z".parse().expect("ts");
    assert_eq!(window_end(old, now), Some(old + WINDOW));
    let recent = now - jiff::SignedDuration::from_hours(24 * 98);
    assert_eq!(window_end(recent, now), None);
}

#[test]
fn checkpoint_rules() {
    let t = |s: &str| -> jiff::Timestamp { s.parse().expect("ts") };
    let info = |truncated: bool, last: Option<&str>, hwm: Option<&str>| export::PackageInfo {
        invoice_count: 0,
        size: 0,
        parts: vec![],
        is_truncated: truncated,
        last_permanent_storage_date: last.map(t),
        permanent_storage_hwm_date: hwm.map(t),
        compression_type: "TarGz".into(),
    };
    let w = |to: Option<&str>| ExportWindow {
        role: Role::Buyer,
        from: t("2026-02-01T00:00:00Z"),
        to: to.map(t),
    };
    let bounded = w(Some("2026-05-01T00:00:00Z"));
    let open = w(None);

    let ok = |w: &ExportWindow, i| next_checkpoint(w, &i).expect("ok");
    assert_eq!(
        ok(&bounded, info(false, None, Some("2026-12-05T00:00:00Z"))),
        (t("2026-05-01T00:00:00Z"), false)
    );
    // KSeF caps the HWM of a bounded window at `to`: HWM == to means "go on" (ADR-0015).
    assert_eq!(
        ok(&bounded, info(false, None, Some("2026-05-01T00:00:00Z"))),
        (t("2026-05-01T00:00:00Z"), false)
    );
    assert_eq!(
        ok(&bounded, info(false, None, Some("2026-04-01T00:00:00Z"))),
        (t("2026-04-01T00:00:00Z"), true)
    );
    assert_eq!(
        ok(&bounded, info(false, None, None)),
        (t("2026-05-01T00:00:00Z"), false)
    );
    assert_eq!(
        ok(&open, info(false, None, Some("2026-12-05T00:00:00Z"))),
        (t("2026-12-05T00:00:00Z"), true)
    );
    assert_eq!(
        ok(
            &open,
            info(
                true,
                Some("2026-03-01T00:00:00Z"),
                Some("2026-12-05T00:00:00Z")
            )
        ),
        (t("2026-03-01T00:00:00Z"), false)
    );
    for (window, i) in [
        (&open, info(false, None, None)),
        (&open, info(true, None, Some("2026-12-05T00:00:00Z"))),
        (&open, info(true, Some("2026-02-01T00:00:00Z"), None)),
        (&open, info(false, None, Some("2026-01-01T00:00:00Z"))),
    ] {
        assert!(matches!(
            next_checkpoint(window, &i),
            Err(SyncError::Checkpoint(_))
        ));
    }
}

#[tokio::test]
async fn records_sync_start_and_reports_an_earlier_one() {
    let t = TempDir::new("sync-start-gap");
    let s = store(&t);
    let p = plan(&[Role::Seller, Role::Buyer], 10);
    let r = run_sync(&s, vec![Step::NothingNew, pkg(vec![A], hwm_now())], &p).await;
    r.report.expect("sync");
    let state = s.sync_state().expect("state");
    for role in [Role::Seller, Role::Buyer] {
        assert_eq!(
            state.roles[&role].sync_start,
            Some(p.sync_start),
            "{role:?}"
        );
    }
    assert!(start_gaps(&state, &p.roles, p.sync_start).is_empty());
    let later = p
        .sync_start
        .checked_add(jiff::Span::new().days(3))
        .expect("date");
    assert!(
        start_gaps(&state, &p.roles, later).is_empty(),
        "a later start is no gap"
    );

    let earlier = p
        .sync_start
        .checked_sub(jiff::Span::new().days(30))
        .expect("date");
    assert_eq!(
        start_gaps(&state, &[Role::Buyer, Role::Third], earlier),
        [StartGap {
            role: Role::Buyer,
            synced_from: p.sync_start
        }]
    );

    // A forced rerun keeps the first sync_start (checkpoints win, ADR-0014).
    let mut p2 = p.clone();
    p2.sync_start = earlier;
    p2.force = true;
    let r = run_sync(&s, vec![Step::NothingNew, Step::NothingNew], &p2).await;
    r.report.expect("rerun");
    let state = s.sync_state().expect("state");
    assert_eq!(state.roles[&Role::Seller].sync_start, Some(p.sync_start));
}

#[test]
fn classifies_errors_for_exit_codes() {
    use crate::http::ApiError;
    let limited = || ApiError::RateLimited {
        endpoint: "/x",
        retry_after: None,
        detail: String::new(),
    };
    let rejected = || AuthError::Rejected {
        code: 450,
        description: "invalid token".into(),
        details: vec![],
    };
    let e = SyncError::from(ExportError::Api(limited()));
    assert!(e.is_rate_limit() && !e.is_auth_failure());
    let e = SyncError::from(ExportError::Auth(AuthError::Api(limited())));
    assert!(e.is_rate_limit() && !e.is_auth_failure());
    let e = SyncError::Auth(AuthError::Api(limited()));
    assert!(e.is_rate_limit() && !e.is_auth_failure());
    let e = SyncError::Auth(rejected());
    assert!(!e.is_rate_limit() && e.is_auth_failure());
    let e = SyncError::from(ExportError::Auth(rejected()));
    assert!(e.is_auth_failure());
    let e = SyncError::Checkpoint("x".into());
    assert!(!e.is_rate_limit() && !e.is_auth_failure());
}

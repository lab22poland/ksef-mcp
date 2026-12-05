//! Live tests against the KSeF TEST environment (design §6). Ignored by default; never run in CI.
//!
//! Anonymous checks:   cargo test -p ksef-core --test live_test_env -- --ignored anonymous
//! With a token:       KSEF_MCP_LIVE_PROFILE=test cargo test -p ksef-core --test live_test_env -- --ignored
//! Sync engine only:   KSEF_MCP_LIVE_PROFILE=test cargo test -p ksef-core --test live_test_env -- --ignored --nocapture sync_engine
//!
//! `KSEF_MCP_LIVE_PROFILE` names a profile in the normal configuration file (never a token).
//! The profile must use `environment = "test"`; anything else is refused.

use std::net::Ipv4Addr;

use ksef_core::auth::{self, AuthOptions};
use ksef_core::crypto::{self, KeyUsage, PublicKeyCertificate};
use ksef_core::http::{ApiClient, ApiError};
use ksef_core::store::{JsonStore, Store as _};
use ksef_core::sync::{self, RoleOutcome, SyncPlan};
use ksef_core::{Config, Endpoint, Environment, RateLimiter, Role, export, limits, token};

/// A TEST client that spends the rate budget of `profile` (the anonymous test uses the
/// `KSEF_MCP_LIVE_PROFILE` profile's budget if set, else `test`).
fn test_api(profile: &str) -> ApiClient {
    let limiter = RateLimiter::for_profile(profile).expect("rate limiter");
    ApiClient::new(Environment::Test, limiter).expect("client")
}

#[tokio::test]
#[ignore = "talks to the live KSeF TEST environment"]
async fn anonymous_public_keys_and_challenge() {
    let profile = std::env::var("KSEF_MCP_LIVE_PROFILE").unwrap_or_else(|_| "test".into());
    let api = test_api(&profile);
    let certs: Vec<PublicKeyCertificate> = api
        .get(Endpoint::PublicKeyCertificates, &[], None)
        .await
        .expect("public keys");
    let now = jiff::Timestamp::now();
    for usage in [
        KeyUsage::KsefTokenEncryption,
        KeyUsage::SymmetricKeyEncryption,
    ] {
        crypto::select_key(&certs, usage, now).expect("valid key with matching publicKeyId");
    }
    let challenge: serde_json::Value = api
        .post::<(), _>(Endpoint::AuthChallenge, None, None)
        .await
        .expect("challenge");
    assert_eq!(challenge["challenge"].as_str().map(str::len), Some(36));
    assert!(challenge["timestampMs"].as_i64().is_some());
}

#[tokio::test]
#[ignore = "talks to the live KSeF TEST environment and reads a token from the Keychain"]
async fn token_auth_refresh_and_ip_binding() {
    let Ok(name) = std::env::var("KSEF_MCP_LIVE_PROFILE") else {
        eprintln!("KSEF_MCP_LIVE_PROFILE not set; skipping");
        return;
    };
    let config = Config::load(&Config::default_path().expect("path")).expect("config");
    let profile = config.profile(Some(&name)).expect("profile");
    assert_eq!(
        profile.environment,
        Environment::Test,
        "live tests run only against the TEST environment"
    );
    let token = token::read_token(profile).expect("token");
    let api = test_api(&profile.name);

    // Normal session: an authenticated call works, and refresh works.
    let mut session = auth::authenticate(&api, &profile.nip, &token, AuthOptions::default())
        .await
        .expect("authenticates");
    let limits = limits::fetch(&api, &session).await.expect("rate limits");
    assert!(limits.contains_key("invoiceMetadata"));
    session.refresh(&api).await.expect("refresh");
    limits::fetch(&api, &session)
        .await
        .expect("rate limits with refreshed token");

    // Session bound to an address we don't have: KSeF must refuse the access token.
    let bound = auth::authenticate(
        &api,
        &profile.nip,
        &token,
        AuthOptions {
            bind_ip_override: Some(Ipv4Addr::new(192, 0, 2, 1)),
            ..AuthOptions::default()
        },
    )
    .await
    .expect("authenticates with a foreign IP binding");
    assert!(bound.ip_bound);
    match limits::fetch(&api, &bound).await {
        Err(ApiError::Http {
            status, problem, ..
        }) => {
            eprintln!("IP binding enforced: HTTP {status}: {problem}");
            assert!(status == 401 || status == 403, "unexpected status {status}");
        }
        other => panic!("access token bound to 192.0.2.1 was accepted: {other:?}"),
    }
}

#[tokio::test]
#[ignore = "talks to the live KSeF TEST environment, reads a token and spends one export request"]
async fn export_recent_window() {
    let Ok(name) = std::env::var("KSEF_MCP_LIVE_PROFILE") else {
        eprintln!("KSEF_MCP_LIVE_PROFILE not set; skipping");
        return;
    };
    let config = Config::load(&Config::default_path().expect("path")).expect("config");
    let profile = config.profile(Some(&name)).expect("profile");
    assert_eq!(
        profile.environment,
        Environment::Test,
        "live tests run only against the TEST environment"
    );
    let token = token::read_token(profile).expect("token");
    let api = test_api(&profile.name);
    let mut session = auth::authenticate(&api, &profile.nip, &token, AuthOptions::default())
        .await
        .expect("authenticates");
    drop(token);
    limits::cross_check_if_due(&api, &session)
        .await
        .expect("rate limits");

    // Optional: KSEF_MCP_LIVE_ROLE (seller | buyer | third | authorised, default buyer) and
    // KSEF_MCP_LIVE_DAYS (1..=100, default 30).
    let role = match std::env::var("KSEF_MCP_LIVE_ROLE").as_deref() {
        Ok("seller") => Role::Seller,
        Ok("third") => Role::Third,
        Ok("authorised") => Role::Authorised,
        _ => Role::Buyer,
    };
    let days: i64 = std::env::var("KSEF_MCP_LIVE_DAYS")
        .ok()
        .and_then(|d| d.parse().ok())
        .filter(|d| (1..=100).contains(d))
        .unwrap_or(30);
    let now = jiff::Timestamp::now();
    let window = export::ExportWindow {
        role,
        from: now - jiff::SignedDuration::from_hours(days * 24 - 1),
        to: None,
    };
    eprintln!("role {}, last {days} days", role.api_subject_type());
    let pending = export::start(&api, &session, &window)
        .await
        .expect("export starts");
    eprintln!("export {}", pending.reference_number);
    let info = match export::wait(&api, &mut session, &pending)
        .await
        .expect("export finishes")
    {
        export::ExportStatus::Ready(info) => info,
        export::ExportStatus::NothingNew => {
            eprintln!("status 420: nothing new");
            return;
        }
    };
    eprintln!(
        "invoices {}, size {}, truncated {}, HWM {:?}, compression {}, parts {}",
        info.invoice_count,
        info.size,
        info.is_truncated,
        info.permanent_storage_hwm_date,
        info.compression_type,
        info.parts.len()
    );
    for p in &info.parts {
        eprintln!(
            "part {} {:?} from {} ({} -> {} bytes)",
            p.ordinal_number,
            p.part_name,
            p.url_origin(),
            p.encrypted_part_size,
            p.part_size
        );
    }
    let downloader = export::PartDownloader::new(Environment::Test).expect("downloader");
    let package = export::download(&downloader, &info, &pending)
        .await
        .expect("package downloads and checks out");
    eprintln!("{package:?}");
}

#[tokio::test]
#[ignore = "talks to the live KSeF TEST environment, reads a token and spends one export request per role"]
async fn sync_engine_into_a_temporary_store() {
    let Ok(name) = std::env::var("KSEF_MCP_LIVE_PROFILE") else {
        eprintln!("KSEF_MCP_LIVE_PROFILE not set; skipping");
        return;
    };
    let config = Config::load(&Config::default_path().expect("path")).expect("config");
    let profile = config.profile(Some(&name)).expect("profile").clone();
    assert_eq!(
        profile.environment,
        Environment::Test,
        "live tests run only against the TEST environment"
    );

    // Optional: KSEF_MCP_LIVE_ROLES (comma-separated, default "seller,buyer") and
    // KSEF_MCP_LIVE_DAYS (1..=98, default 30): sync_start is that many days ago, so each role
    // needs exactly one export.
    let roles: Vec<Role> = std::env::var("KSEF_MCP_LIVE_ROLES")
        .unwrap_or_else(|_| "seller,buyer".into())
        .split(',')
        .map(|r| match r.trim() {
            "seller" => Role::Seller,
            "buyer" => Role::Buyer,
            "third" => Role::Third,
            "authorised" => Role::Authorised,
            other => panic!("unknown role {other:?}"),
        })
        .collect();
    let days: i64 = std::env::var("KSEF_MCP_LIVE_DAYS")
        .ok()
        .and_then(|d| d.parse().ok())
        .filter(|d| (1..=98).contains(d))
        .unwrap_or(30);
    let today = jiff::Timestamp::now()
        .in_tz("Europe/Warsaw")
        .expect("tz")
        .date();
    let plan = SyncPlan {
        roles,
        sync_start: today
            .checked_sub(jiff::Span::new().days(days))
            .expect("date"),
        force: false,
    };

    let dir = std::env::temp_dir().join(format!("ksef-mcp-live-sync-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let store = JsonStore::in_dir(&dir, &profile);
    let api = test_api(&profile.name);
    let parts = export::PartDownloader::new(Environment::Test).expect("downloader");
    let authenticate = || async {
        let token = token::read_token(&profile).expect("token");
        Ok(auth::authenticate(&api, &profile.nip, &token, AuthOptions::default()).await?)
    };

    let report = sync::run(&api, &parts, &store, &plan, authenticate)
        .await
        .expect("sync runs");
    for (role, outcome) in &report.roles {
        eprintln!(
            "{}: {}",
            role.api_subject_type(),
            serde_json::to_string(&sync::RoleSummary::from(outcome)).expect("json")
        );
        assert!(
            matches!(outcome, RoleOutcome::Synced { .. }),
            "{role:?} did not finish: {outcome:?}"
        );
    }
    let state = store.sync_state().expect("state");
    eprintln!(
        "sync-state.json:\n{}",
        serde_json::to_string_pretty(&state).expect("json")
    );
    eprintln!(
        "stored invoices: {}",
        store.invoices().expect("store").len()
    );

    // A second run right away is skipped by the 15-minute rule, without authenticating.
    let again = sync::run(&api, &parts, &store, &plan, || async {
        panic!("the second run must not authenticate")
    })
    .await
    .expect("second run");
    assert!(!again.authenticated);
    assert!(
        again
            .roles
            .iter()
            .all(|(_, o)| matches!(o, RoleOutcome::Skipped { .. }))
    );
    let _ = std::fs::remove_dir_all(&dir);
}

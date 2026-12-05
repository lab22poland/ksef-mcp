//! Authentication with a KSeF token (ADR-0008, `uwierzytelnianie.md`).
//!
//! challenge -> RSA-OAEP(`token|timestampMs`) with `publicKeyId` -> `POST /auth/ksef-token` ->
//! poll `GET /auth/rev2/{ref}` -> `POST /auth/token/redeem`. Tokens stay in memory only.

use std::net::Ipv4Addr;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde::Deserialize;
use serde_json::json;
use zeroize::Zeroizing;

use crate::crypto::{self, CryptoError, KeyUsage, PublicKeyCertificate};
use crate::http::{ApiClient, ApiError};
use crate::token;
use crate::{Endpoint, Nip, SecretString};

/// KSeF error code for an unknown or retired `publicKeyId`.
const UNKNOWN_PUBLIC_KEY: i64 = 21470;
/// Status code meaning "authentication in progress".
const STATUS_IN_PROGRESS: i64 = 100;
/// Status code meaning success.
const STATUS_OK: i64 = 200;

/// How long to wait for KSeF to finish the authentication operation.
const POLL_TIMEOUT: Duration = Duration::from_secs(120);
const POLL_FIRST: Duration = if cfg!(test) {
    Duration::from_millis(5)
} else {
    Duration::from_millis(500)
};
const POLL_MAX: Duration = Duration::from_secs(5);

/// Errors during authentication.
#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    /// The API call failed.
    #[error(transparent)]
    Api(#[from] ApiError),
    /// Key selection or encryption failed.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    /// The token was generated for another NIP (checked locally, before contacting KSeF).
    #[error("the token belongs to NIP {token_nip}, but the profile uses NIP {profile_nip}")]
    NipMismatch {
        /// NIP in the token.
        token_nip: String,
        /// NIP in the profile.
        profile_nip: String,
    },
    /// KSeF finished the operation with a failure status.
    #[error("KSeF rejected the authentication: [{code}] {description}{}", details_text(.details))]
    Rejected {
        /// Status code (e.g. 450 invalid token, 415 no permissions).
        code: i64,
        /// Status description.
        description: String,
        /// Details.
        details: Vec<String>,
    },
    /// The operation stayed "in progress" for too long.
    #[error("KSeF did not finish authentication within {0:?}")]
    Timeout(Duration),
}

fn details_text(d: &[String]) -> String {
    if d.is_empty() {
        String::new()
    } else {
        format!(" ({})", d.join("; "))
    }
}

/// Options for [`authenticate`].
#[derive(Debug, Clone, Copy, Default)]
pub struct AuthOptions {
    /// Bind the access token to the client's public IPv4 (opt-in, ADR-0008).
    pub bind_ip: bool,
    /// Bind to this address instead of the one KSeF reports. Only for the live test that checks
    /// KSeF enforces the binding; leave `None` otherwise.
    #[doc(hidden)]
    pub bind_ip_override: Option<Ipv4Addr>,
}

/// An authenticated session. `Debug` never shows the tokens.
#[derive(Debug)]
pub struct Session {
    /// Reference number of the authentication operation.
    pub reference_number: String,
    /// Authentication method as reported by KSeF (e.g. "Token KSeF").
    pub method: Option<String>,
    /// Client IP as seen by KSeF.
    pub client_ip: String,
    /// Whether the access token is bound to `client_ip`.
    pub ip_bound: bool,
    access: SecretString,
    /// Access token expiry.
    pub access_valid_until: jiff::Timestamp,
    refresh: SecretString,
    /// Refresh token expiry.
    pub refresh_valid_until: jiff::Timestamp,
}

impl Session {
    /// The access token, for API calls in this crate.
    #[must_use]
    pub fn access_token(&self) -> &SecretString {
        &self.access
    }

    /// A session with fixed tokens for the mock server. Test-only.
    #[cfg(test)]
    pub(crate) fn for_tests(access: &str) -> Self {
        let far = "2099-01-01T00:00:00Z".parse().expect("timestamp");
        Self {
            reference_number: "test".into(),
            method: None,
            client_ip: "127.0.0.1".into(),
            ip_bound: false,
            access: SecretString::new(access.to_owned()),
            access_valid_until: far,
            refresh: SecretString::new("refresh".into()),
            refresh_valid_until: far,
        }
    }

    /// Gets a new access token with the refresh token.
    ///
    /// # Errors
    /// [`AuthError::Api`] if KSeF rejects the refresh.
    pub async fn refresh(&mut self, api: &ApiClient) -> Result<(), AuthError> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Refreshed {
            access_token: TokenInfo,
        }
        let r: Refreshed = api
            .post::<(), _>(Endpoint::AuthRefresh, None, Some(&self.refresh))
            .await?;
        self.access = r.access_token.token;
        self.access_valid_until = r.access_token.valid_until;
        Ok(())
    }

    /// Refreshes the access token if it expires within `margin`.
    ///
    /// # Errors
    /// [`AuthError::Api`] if KSeF rejects the refresh.
    pub async fn refresh_if_expiring(
        &mut self,
        api: &ApiClient,
        margin: jiff::SignedDuration,
    ) -> Result<(), AuthError> {
        if jiff::Timestamp::now().duration_until(self.access_valid_until) < margin {
            tracing::debug!("access token expires soon; refreshing");
            self.refresh(api).await?;
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TokenInfo {
    token: SecretString,
    valid_until: jiff::Timestamp,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Challenge {
    challenge: String,
    timestamp_ms: i64,
    client_ip: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InitResponse {
    reference_number: String,
    authentication_token: TokenInfo,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StatusResponse {
    status: StatusInfo,
    #[serde(default)]
    authentication_method_info: Option<MethodInfo>,
}

#[derive(Deserialize)]
struct StatusInfo {
    code: i64,
    description: String,
    #[serde(default)]
    details: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MethodInfo {
    display_name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Tokens {
    access_token: TokenInfo,
    refresh_token: TokenInfo,
}

/// Authenticates in the context of `nip` with the KSeF `token`.
///
/// # Errors
/// Any [`AuthError`]. Messages never contain the token.
pub async fn authenticate(
    api: &ApiClient,
    nip: &Nip,
    token: &SecretString,
    options: AuthOptions,
) -> Result<Session, AuthError> {
    if let Some(token_nip) = token::hints(token).nip
        && token_nip != nip.as_str()
    {
        return Err(AuthError::NipMismatch {
            token_nip,
            profile_nip: nip.to_string(),
        });
    }

    let challenge: Challenge = api
        .post::<(), _>(Endpoint::AuthChallenge, None, None)
        .await?;
    let policy = if let Some(ip) = options.bind_ip_override {
        Some(json!({ "allowedIps": { "ip4Addresses": [ip.to_string()] } }))
    } else if options.bind_ip {
        match challenge.client_ip.parse::<Ipv4Addr>() {
            Ok(ip) => Some(json!({ "allowedIps": { "ip4Addresses": [ip.to_string()] } })),
            Err(_) => {
                tracing::warn!(
                    client_ip = %challenge.client_ip,
                    "bind_ip is set but the client IP is not IPv4; the access token is not IP-bound"
                );
                None
            }
        }
    } else {
        None
    };

    let mut certs = fetch_keys(api).await?;
    let mut retried = false;
    let init: InitResponse = loop {
        let key = crypto::select_key(
            &certs,
            KeyUsage::KsefTokenEncryption,
            jiff::Timestamp::now(),
        )?;
        let plaintext = token.expose(|t| Zeroizing::new(format!("{t}|{}", challenge.timestamp_ms)));
        let encrypted = B64.encode(key.encrypt_oaep(plaintext.as_bytes())?);
        let mut body = json!({
            "challenge": challenge.challenge,
            "contextIdentifier": { "type": "Nip", "value": nip.as_str() },
            "encryptedToken": encrypted,
            "publicKeyId": key.public_key_id,
        });
        if let Some(p) = &policy {
            body["authorizationPolicy"] = p.clone();
        }
        match api.post(Endpoint::AuthKsefToken, Some(&body), None).await {
            Ok(r) => break r,
            Err(e) if e.has_code(UNKNOWN_PUBLIC_KEY) && !retried => {
                tracing::info!("KSeF rejected the public key id (21470); refreshing keys");
                retried = true;
                certs = fetch_keys(api).await?;
            }
            Err(e) => return Err(e.into()),
        }
    };

    let auth_token = init.authentication_token.token;
    let method = wait_for_status(api, &init.reference_number, &auth_token).await?;
    let tokens: Tokens = api
        .post::<(), _>(Endpoint::AuthRedeem, None, Some(&auth_token))
        .await?;

    Ok(Session {
        reference_number: init.reference_number,
        method,
        client_ip: challenge.client_ip,
        ip_bound: policy.is_some(),
        access: tokens.access_token.token,
        access_valid_until: tokens.access_token.valid_until,
        refresh: tokens.refresh_token.token,
        refresh_valid_until: tokens.refresh_token.valid_until,
    })
}

pub(crate) async fn fetch_keys(api: &ApiClient) -> Result<Vec<PublicKeyCertificate>, ApiError> {
    api.get(Endpoint::PublicKeyCertificates, &[], None).await
}

async fn wait_for_status(
    api: &ApiClient,
    reference: &str,
    auth_token: &SecretString,
) -> Result<Option<String>, AuthError> {
    let started = std::time::Instant::now();
    let mut delay = POLL_FIRST;
    loop {
        let s: StatusResponse = api
            .get(Endpoint::AuthStatusRev2, &[reference], Some(auth_token))
            .await?;
        match s.status.code {
            STATUS_OK => return Ok(s.authentication_method_info.map(|m| m.display_name)),
            STATUS_IN_PROGRESS => {}
            code => {
                return Err(AuthError::Rejected {
                    code,
                    description: s.status.description,
                    details: s.status.details.unwrap_or_default(),
                });
            }
        }
        if started.elapsed() >= POLL_TIMEOUT {
            return Err(AuthError::Timeout(POLL_TIMEOUT));
        }
        tokio::time::sleep(delay).await;
        delay = (delay * 2).min(POLL_MAX);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::tests::test_key;
    use crate::paths::TempDir;
    use crate::test_server::{self, MockRequest, MockResponse};
    use aws_lc_rs::rsa::{OAEP_SHA256_MGF1SHA256, OaepPrivateDecryptingKey};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    const CANARY: &str =
        "20261205-EC-0000000000-0000000000-00|nip-6772381519|canarysecret0123456789";
    const REF: &str = "20261205-AU-2DFC46C000-3AC6D5877F-D4";
    const CHALLENGE: &str = "20261205-CR-2FDC223000-C2BFC98A9C-4E";
    const TS: i64 = 1_765_000_000_000;

    #[derive(Default)]
    struct Seen {
        decrypted: Vec<String>,
        ksef_token_bodies: Vec<serde_json::Value>,
        auth_headers: Vec<(String, Option<String>)>,
    }

    struct Mock {
        private: OaepPrivateDecryptingKey,
        certs: serde_json::Value,
        status_calls: AtomicUsize,
        final_status: (i64, &'static str),
        reject_key_once: AtomicUsize,
        seen: Mutex<Seen>,
    }

    fn mock(final_status: (i64, &'static str), reject_key_once: bool) -> Arc<Mock> {
        let (private, entry) = test_key(KeyUsage::KsefTokenEncryption);
        let certs = json!([{
            "certificate": entry.certificate,
            "certificateId": "x",
            "publicKeyId": entry.public_key_id,
            "validFrom": "2025-01-01T00:00:00+00:00",
            "validTo": "2030-01-01T00:00:00+00:00",
            "usage": ["KsefTokenEncryption"],
        }]);
        Arc::new(Mock {
            private,
            certs,
            status_calls: AtomicUsize::new(0),
            final_status,
            reject_key_once: AtomicUsize::new(usize::from(reject_key_once)),
            seen: Mutex::new(Seen::default()),
        })
    }

    fn handle(m: &Mock, r: &MockRequest) -> MockResponse {
        m.seen
            .lock()
            .expect("lock")
            .auth_headers
            .push((r.path.clone(), r.header("authorization").map(str::to_owned)));
        assert_eq!(r.header("x-error-format"), Some("problem-details"));
        match (r.method.as_str(), r.path.as_str()) {
            ("GET", "/security/public-key-certificates") => {
                MockResponse::json(200, m.certs.clone())
            }
            ("POST", "/auth/challenge") => MockResponse::json(
                200,
                json!({"challenge": CHALLENGE, "timestamp": "2025-12-06T05:46:40Z",
                       "timestampMs": TS, "clientIp": "203.0.113.7"}),
            ),
            ("POST", "/auth/ksef-token") => {
                let body = r.json();
                let ct = B64
                    .decode(body["encryptedToken"].as_str().expect("encryptedToken"))
                    .expect("base64");
                let mut buf = vec![0; m.private.min_output_size()];
                let pt = m
                    .private
                    .decrypt(&OAEP_SHA256_MGF1SHA256, &ct, &mut buf, None)
                    .expect("decrypts");
                let mut seen = m.seen.lock().expect("lock");
                seen.decrypted
                    .push(String::from_utf8(pt.to_vec()).expect("utf8"));
                seen.ksef_token_bodies.push(body);
                if m.reject_key_once.swap(0, Ordering::SeqCst) == 1 {
                    return MockResponse::json(
                        400,
                        json!({"title": "Bad Request", "status": 400, "detail": "x",
                               "errors": [{"code": 21470, "description": "unknown key"}],
                               "traceId": "t", "instance": "i", "timestamp": "2026-12-05T00:00:00Z"}),
                    );
                }
                MockResponse::json(
                    202,
                    json!({"referenceNumber": REF,
                           "authenticationToken": {"token": "jwt-auth-op", "validUntil": "2026-12-05T13:00:00+00:00"}}),
                )
            }
            ("GET", p) if p == format!("/auth/rev2/{REF}") => {
                let n = m.status_calls.fetch_add(1, Ordering::SeqCst);
                let (code, desc) = if n == 0 {
                    (100, "Uwierzytelnianie w toku")
                } else {
                    m.final_status
                };
                let details = if code == 450 {
                    json!(["Nieprawidłowy token"])
                } else {
                    json!(null)
                };
                MockResponse::json(
                    200,
                    json!({"startDate": "2026-12-05T12:00:00Z",
                           "authenticationMethodInfo": {"category": "Token", "code": "token", "displayName": "Token KSeF"},
                           "status": {"code": code, "description": desc, "details": details}}),
                )
            }
            ("POST", "/auth/token/redeem") => MockResponse::json(
                200,
                json!({"accessToken": {"token": "jwt-access", "validUntil": "2026-12-05T12:15:00+00:00"},
                       "refreshToken": {"token": "jwt-refresh", "validUntil": "2026-12-12T12:00:00+00:00"}}),
            ),
            ("POST", "/auth/token/refresh") => MockResponse::json(
                200,
                json!({"accessToken": {"token": "jwt-access-2", "validUntil": "2026-12-05T12:30:00+00:00"}}),
            ),
            other => MockResponse::json(404, json!({"title": format!("unexpected {other:?}")})),
        }
    }

    async fn run(
        m: &Arc<Mock>,
        options: AuthOptions,
    ) -> (Result<Session, AuthError>, ApiClient, TempDir) {
        let m2 = Arc::clone(m);
        let base = test_server::start(move |r| handle(&m2, r)).await;
        let (api, dir) = test_server::client(base);
        let nip: Nip = "6772381519".parse().expect("nip");
        let token = SecretString::new(CANARY.to_owned());
        (authenticate(&api, &nip, &token, options).await, api, dir)
    }

    #[tokio::test]
    async fn full_flow_with_ip_binding_and_refresh() {
        let m = mock((200, "Uwierzytelnianie zakończone sukcesem"), false);
        let (session, api, _dir) = run(
            &m,
            AuthOptions {
                bind_ip: true,
                ..AuthOptions::default()
            },
        )
        .await;
        let mut session = session.expect("authenticated");
        assert_eq!(session.reference_number, REF);
        assert_eq!(session.method.as_deref(), Some("Token KSeF"));
        assert_eq!(session.client_ip, "203.0.113.7");
        assert!(session.ip_bound);
        assert!(session.access_token().expose(|t| t == "jwt-access"));

        {
            let seen = m.seen.lock().expect("lock");
            assert_eq!(seen.decrypted, vec![format!("{CANARY}|{TS}")]);
            let body = &seen.ksef_token_bodies[0];
            assert_eq!(body["challenge"], CHALLENGE);
            assert_eq!(
                body["contextIdentifier"],
                json!({"type": "Nip", "value": "6772381519"})
            );
            assert_eq!(
                body["authorizationPolicy"]["allowedIps"]["ip4Addresses"],
                json!(["203.0.113.7"])
            );
            assert!(body["publicKeyId"].as_str().is_some_and(|s| s.len() == 44));
            // The plain token never travels: not in any request body or header.
            assert!(!body.to_string().contains("canarysecret"));
            for (path, h) in &seen.auth_headers {
                let expected = match path.as_str() {
                    "/auth/token/redeem" => Some("Bearer jwt-auth-op"),
                    p if p.starts_with("/auth/rev2/") => Some("Bearer jwt-auth-op"),
                    _ => None,
                };
                assert_eq!(h.as_deref(), expected, "{path}");
            }
        }

        session.refresh(&api).await.expect("refresh");
        assert!(session.access_token().expose(|t| t == "jwt-access-2"));

        let shown = format!("{session:?}");
        for secret in ["canarysecret", "jwt-access", "jwt-refresh"] {
            assert!(!shown.contains(secret), "{secret} leaked in Debug: {shown}");
        }
    }

    #[tokio::test]
    async fn retries_once_after_unknown_public_key() {
        let m = mock((200, "ok"), true);
        let (session, _, _dir) = run(&m, AuthOptions::default()).await;
        session.expect("authenticated after key refresh");
        let seen = m.seen.lock().expect("lock");
        assert_eq!(seen.ksef_token_bodies.len(), 2);
        assert!(
            seen.ksef_token_bodies[1]
                .get("authorizationPolicy")
                .is_none()
        );
    }

    #[tokio::test]
    async fn rejected_token_reports_status_without_secrets() {
        let m = mock(
            (
                450,
                "Uwierzytelnianie zakończone niepowodzeniem z powodu błędnego tokenu",
            ),
            false,
        );
        let (result, _, _dir) = run(&m, AuthOptions::default()).await;
        let err = result.expect_err("rejected");
        let shown = format!("{err} {err:?}");
        assert!(shown.contains("[450]"), "{shown}");
        assert!(shown.contains("Nieprawidłowy token"), "{shown}");
        assert!(!shown.contains("canarysecret"), "{shown}");
    }

    #[tokio::test]
    async fn nip_mismatch_is_caught_before_any_request() {
        let m = mock((200, "ok"), false);
        let m2 = Arc::clone(&m);
        let base = test_server::start(move |r| handle(&m2, r)).await;
        let (api, _dir) = test_server::client(base);
        let other: Nip = "5265877635".parse().expect("nip");
        let token = SecretString::new(CANARY.to_owned());
        let err = authenticate(&api, &other, &token, AuthOptions::default())
            .await
            .expect_err("mismatch");
        assert!(matches!(err, AuthError::NipMismatch { .. }));
        assert!(m.seen.lock().expect("lock").auth_headers.is_empty());
    }

    fn too_many_requests(retry_after: &str) -> MockResponse {
        MockResponse {
            status: 429,
            headers: vec![
                ("Content-Type".into(), "application/json".into()),
                ("Retry-After".into(), retry_after.into()),
            ],
            body: r#"{"status":{"code":429,"description":"Too Many Requests","details":["Przekroczono limit"]}}"#.into(),
        }
    }

    #[tokio::test]
    async fn long_retry_after_fails_fast_and_blocks_other_clients() {
        let calls = Arc::new(AtomicUsize::new(0));
        let c2 = Arc::clone(&calls);
        let base = test_server::start(move |_| {
            c2.fetch_add(1, Ordering::SeqCst);
            too_many_requests("3600")
        })
        .await;
        let (api, dir) = test_server::client(base);
        let nip: Nip = "6772381519".parse().expect("nip");
        let err = authenticate(
            &api,
            &nip,
            &SecretString::new("opaque".into()),
            AuthOptions::default(),
        )
        .await
        .expect_err("429");
        assert!(
            matches!(
                err,
                AuthError::Api(ApiError::RateLimited {
                    retry_after: Some(3600),
                    ..
                })
            ),
            "{err:?}"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1, "no retry for a long block");

        // Another process of the same profile now refuses locally, without calling KSeF.
        let other = crate::RateLimiter::in_dir(dir.path(), "test").expect("limiter");
        let err = other
            .acquire(Endpoint::AuthChallenge)
            .await
            .expect_err("blocked");
        assert!(err.to_string().contains("next slot at"), "{err}");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn short_retry_after_is_waited_out_once() {
        let calls = Arc::new(AtomicUsize::new(0));
        let c2 = Arc::clone(&calls);
        let base = test_server::start(move |_| {
            if c2.fetch_add(1, Ordering::SeqCst) == 0 {
                too_many_requests("1")
            } else {
                MockResponse::json(
                    200,
                    json!({"challenge": CHALLENGE, "timestampMs": TS, "clientIp": "203.0.113.7"}),
                )
            }
        })
        .await;
        let (api, _dir) = test_server::client(base);
        let started = std::time::Instant::now();
        let challenge: serde_json::Value = api
            .post::<(), _>(Endpoint::AuthChallenge, None, None)
            .await
            .expect("succeeds after one retry");
        assert_eq!(challenge["challenge"], CHALLENGE);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert!(started.elapsed() >= std::time::Duration::from_millis(900));
    }
}

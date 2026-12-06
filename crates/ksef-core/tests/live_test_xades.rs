//! Live test of certificate (XAdES) authentication against the KSeF TEST environment (ADR-0017).
//! Ignored by default; never run in CI.
//!
//!     cargo test -p ksef-core --test live_test_xades -- --ignored --nocapture
//!
//! It needs no secrets: TEST accepts self-signed certificates (`srodowiska.md`), so the test
//! generates a seal certificate for a random NIP with `openssl` (on `PATH`) and encrypts its key
//! the way Aplikacja Podatnika does (PBES2, PBKDF2-HMAC-SHA256, AES-256-CBC). Data on TEST is
//! shared, hence the random NIP. The rate budget of the `test` profile is used.

use std::net::Ipv4Addr;
use std::path::Path;
use std::process::Command;

use ksef_core::auth::{self, AuthOptions};
use ksef_core::http::ApiClient;
use ksef_core::http::ApiError;
use ksef_core::xades::{SubjectIdentifier, XadesCredential};
use ksef_core::{Environment, Nip, RateLimiter, SecretString, limits};

const PASSWORD: &str = "live-test-password-1";

/// A random NIP with a valid checksum.
fn random_nip() -> Nip {
    const WEIGHTS: [u32; 9] = [6, 5, 7, 2, 3, 4, 5, 6, 7];
    loop {
        let mut bytes = [0_u8; 9];
        aws_lc_rs::rand::fill(&mut bytes).expect("random");
        // First digit 1-9, so it never starts with 0.
        let digits: Vec<u32> = bytes
            .iter()
            .enumerate()
            .map(|(i, b)| {
                if i == 0 {
                    1 + u32::from(*b) % 9
                } else {
                    u32::from(*b) % 10
                }
            })
            .collect();
        let check = digits.iter().zip(WEIGHTS).map(|(d, w)| d * w).sum::<u32>() % 11;
        if check == 10 {
            continue;
        }
        let nip: String = digits
            .iter()
            .chain(std::iter::once(&check))
            .map(|d| char::from_digit(*d, 10).expect("digit"))
            .collect();
        return nip.parse().expect("valid NIP");
    }
}

fn openssl(dir: &Path, args: &[&str]) {
    let status = Command::new("openssl")
        .args(args)
        .current_dir(dir)
        .status()
        .expect("openssl on PATH");
    assert!(status.success(), "openssl {args:?} failed");
}

/// Generates a self-signed seal certificate (`organizationIdentifier = VATPL-<nip>`) and an
/// encrypted PKCS#8 key in `dir`.
fn self_signed_seal(dir: &Path, nip: &Nip, ec: bool) {
    let keygen: &[&str] = if ec {
        &[
            "genpkey",
            "-algorithm",
            "EC",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-out",
            "plain.pem",
        ]
    } else {
        &[
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
            "-out",
            "plain.pem",
        ]
    };
    openssl(dir, keygen);
    let subject = format!("/CN=ksef-mcp live test/O=ksef-mcp live test/2.5.4.97=VATPL-{nip}/C=PL");
    openssl(
        dir,
        &[
            "req",
            "-x509",
            "-new",
            "-key",
            "plain.pem",
            "-sha256",
            "-days",
            "2",
            "-subj",
            &subject,
            "-out",
            "cert.crt",
        ],
    );
    let pass = format!("pass:{PASSWORD}");
    openssl(
        dir,
        &[
            "pkcs8",
            "-topk8",
            "-in",
            "plain.pem",
            "-v2",
            "aes-256-cbc",
            "-v2prf",
            "hmacWithSHA256",
            "-iter",
            "100000",
            "-passout",
            &pass,
            "-out",
            "cert.key",
        ],
    );
    std::fs::remove_file(dir.join("plain.pem")).expect("remove the plain key");
}

fn test_api() -> ApiClient {
    let limiter = RateLimiter::for_profile("test").expect("rate limiter");
    ApiClient::new(Environment::Test, limiter).expect("client")
}

async fn run(ec: bool) {
    let nip = random_nip();
    let dir = std::env::current_dir()
        .expect("cwd")
        .join("../../tmp/live-xades")
        .join(if ec { "ec" } else { "rsa" });
    std::fs::create_dir_all(&dir).expect("scratch dir");
    self_signed_seal(&dir, &nip, ec);
    let credential = XadesCredential::load(
        &dir.join("cert.crt"),
        &dir.join("cert.key"),
        &SecretString::new(PASSWORD.into()),
    )
    .expect("certificate and key load");
    eprintln!(
        "NIP {nip}, {}, issuer {}",
        credential.key_algorithm(),
        credential.issuer()
    );
    let api = test_api();

    let mut session = auth::authenticate_xades(
        &api,
        &nip,
        &credential,
        SubjectIdentifier::CertificateSubject,
        AuthOptions::default(),
    )
    .await
    .expect("KSeF TEST accepts the XAdES-signed request");
    eprintln!("authenticated: method {:?}", session.method);
    let limits = limits::fetch(&api, &session).await.expect("rate limits");
    assert!(limits.contains_key("invoiceMetadata"));
    session.refresh(&api).await.expect("refresh");

    // IP binding goes into AuthorizationPolicy of the signed request.
    let bound = auth::authenticate_xades(
        &api,
        &nip,
        &credential,
        SubjectIdentifier::CertificateSubject,
        AuthOptions {
            bind_ip_override: Some(Ipv4Addr::new(192, 0, 2, 1)),
            ..AuthOptions::default()
        },
    )
    .await
    .expect("authenticates with a foreign IP binding");
    match limits::fetch(&api, &bound).await {
        Err(ApiError::Http { status, .. }) => {
            assert!(status == 401 || status == 403, "unexpected status {status}");
        }
        other => panic!("access token bound to 192.0.2.1 was accepted: {other:?}"),
    }
    std::fs::remove_dir_all(&dir).expect("clean up");
}

#[tokio::test]
#[ignore = "talks to the live KSeF TEST environment"]
async fn xades_auth_with_self_signed_ec_seal() {
    run(true).await;
}

#[tokio::test]
#[ignore = "talks to the live KSeF TEST environment"]
async fn xades_auth_with_self_signed_rsa_seal() {
    run(false).await;
}

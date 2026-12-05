use std::io::Write as _;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use aws_lc_rs::cipher::{EncryptionContext, PaddedBlockEncryptingKey};
use aws_lc_rs::rsa::{OAEP_SHA256_MGF1SHA256, OaepPrivateDecryptingKey};

use super::*;
use crate::crypto::tests::test_key;
use crate::test_server::{self, MockRequest, MockResponse};

const KSEF_1: &str = "5265877635-20261101-0100001AF629-AF";
const KSEF_2: &str = "5265877635-20261102-0100001AF630-B0";
const EXPORT_REF: &str = "20261205-EH-1B6C9EB000-4B15D3AEB9-89";

pub(crate) fn sha_b64(data: &[u8]) -> String {
    B64.encode(digest::digest(&digest::SHA256, data))
}

fn metadata_for(invoices: &[(&str, &[u8])]) -> Vec<u8> {
    let list: Vec<_> = invoices
        .iter()
        .map(|(n, x)| json!({"ksefNumber": n, "invoiceHash": sha_b64(x), "grossAmount": 123.45}))
        .collect();
    json!({ "invoices": list }).to_string().into_bytes()
}

/// A tar header with a raw name (no path validation, so hostile names can be built).
fn header(name: &[u8], kind: tar::EntryType, size: u64) -> tar::Header {
    let mut h = tar::Header::new_gnu();
    h.as_old_mut().name[..name.len()].copy_from_slice(name);
    h.set_entry_type(kind);
    h.set_size(size);
    h.set_mode(0o644);
    h.set_cksum();
    h
}

/// Builds a TarGz archive from `(name, type, data)` entries.
pub(crate) fn tar_gz(entries: &[(&[u8], tar::EntryType, &[u8])]) -> Vec<u8> {
    let mut b = tar::Builder::new(Vec::new());
    for (name, kind, data) in entries {
        let h = header(name, *kind, data.len() as u64);
        b.append(&h, *data).expect("append");
    }
    let tar = b.into_inner().expect("tar");
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(&tar).expect("gzip");
    gz.finish().expect("gzip")
}

fn good_package() -> Vec<u8> {
    let (x1, x2): (&[u8], &[u8]) = (b"<Faktura>1</Faktura>", b"<Faktura>2</Faktura>");
    let meta = metadata_for(&[(KSEF_1, x1), (KSEF_2, x2)]);
    let f = tar::EntryType::Regular;
    tar_gz(&[
        (b"./", tar::EntryType::Directory, b""),
        (b"_metadata.json", f, &meta),
        (format!("./{KSEF_1}.xml").as_bytes(), f, x1),
        (format!("{KSEF_2}.xml").as_bytes(), f, x2),
    ])
}

#[test]
fn reads_a_good_package() {
    let p = read_package(&good_package(), 2).expect("reads");
    assert_eq!(p.invoices.keys().collect::<Vec<_>>(), vec![KSEF_1, KSEF_2]);
    assert_eq!(p.invoices[KSEF_1], b"<Faktura>1</Faktura>");
    // Kept byte for byte, so amounts keep their original text.
    assert!(String::from_utf8_lossy(&p.metadata_json).contains("123.45"));
}

#[test]
fn rejects_hostile_or_inconsistent_packages() {
    let x: &[u8] = b"<Faktura/>";
    let meta = metadata_for(&[(KSEF_1, x)]);
    let name = format!("{KSEF_1}.xml");
    let f = tar::EntryType::Regular;
    let cases: Vec<(&str, Vec<u8>, u64)> = vec![
        (
            "symlink",
            tar_gz(&[
                (b"_metadata.json", f, &meta),
                (name.as_bytes(), tar::EntryType::Symlink, b""),
            ]),
            1,
        ),
        (
            "hard link",
            tar_gz(&[
                (b"_metadata.json", f, &meta),
                (name.as_bytes(), tar::EntryType::Link, b""),
            ]),
            1,
        ),
        (
            "parent path",
            tar_gz(&[
                (b"_metadata.json", f, &meta),
                (format!("../{name}").as_bytes(), f, x),
            ]),
            1,
        ),
        (
            "subdirectory",
            tar_gz(&[
                (b"_metadata.json", f, &meta),
                (format!("a/{name}").as_bytes(), f, x),
            ]),
            1,
        ),
        (
            "other file",
            tar_gz(&[
                (b"_metadata.json", f, &meta),
                (name.as_bytes(), f, x),
                (b"evil.sh", f, b"x"),
            ]),
            1,
        ),
        (
            "duplicate",
            tar_gz(&[
                (b"_metadata.json", f, &meta),
                (name.as_bytes(), f, x),
                (name.as_bytes(), f, x),
            ]),
            2,
        ),
        ("no metadata", tar_gz(&[(name.as_bytes(), f, x)]), 1),
        (
            "hash mismatch",
            tar_gz(&[
                (b"_metadata.json", f, &meta),
                (name.as_bytes(), f, b"<Faktura>changed</Faktura>"),
            ]),
            1,
        ),
        (
            "unlisted invoice",
            tar_gz(&[
                (b"_metadata.json", f, &meta),
                (name.as_bytes(), f, x),
                (format!("{KSEF_2}.xml").as_bytes(), f, x),
            ]),
            2,
        ),
        (
            "missing invoice",
            tar_gz(&[
                (
                    b"_metadata.json",
                    f,
                    &metadata_for(&[(KSEF_1, x), (KSEF_2, x)]),
                ),
                (name.as_bytes(), f, x),
            ]),
            1,
        ),
        (
            "count differs from status",
            tar_gz(&[(b"_metadata.json", f, &meta), (name.as_bytes(), f, x)]),
            3,
        ),
        (
            "more files than reported",
            tar_gz(&[(b"_metadata.json", f, &meta), (name.as_bytes(), f, x)]),
            0,
        ),
        ("not gzip", b"plain bytes".to_vec(), 0),
    ];
    for (label, archive, expected) in cases {
        let r = read_package(&archive, expected);
        assert!(matches!(r, Err(ExportError::Package(_))), "{label}: {r:?}");
    }
}

#[test]
fn rejects_oversized_entries_before_reading_them() {
    // The header claims 5 MB; the reader must refuse it from the header alone.
    let mut h = header(
        format!("{KSEF_1}.xml").as_bytes(),
        tar::EntryType::Regular,
        0,
    );
    h.set_size(5 * 1024 * 1024);
    h.set_cksum();
    let mut tar = h.as_bytes().to_vec();
    tar.extend_from_slice(&[0; 1024]);
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(&tar).expect("gzip");
    let archive = gz.finish().expect("gzip");
    let err = read_package(&archive, 1).expect_err("oversized");
    assert!(err.to_string().contains("cap"), "{err}");
}

#[test]
fn pax_path_cannot_smuggle_a_path() {
    // A PAX header that renames the next entry to "../<ksef>.xml" must still be rejected.
    let x: &[u8] = b"<Faktura/>";
    let meta = metadata_for(&[(KSEF_1, x)]);
    let record = format!("../{KSEF_1}.xml");
    let line_body = format!(" path={record}\n");
    let len = line_body.len() + 2; // two-digit length prefix
    let pax = format!("{len}{line_body}");
    let f = tar::EntryType::Regular;
    let archive = tar_gz(&[
        (b"_metadata.json", f, &meta),
        (b"PaxHeader", tar::EntryType::XHeader, pax.as_bytes()),
        (format!("{KSEF_1}.xml").as_bytes(), f, x),
    ]);
    let err = read_package(&archive, 1).expect_err("PAX path");
    assert!(err.to_string().contains("unexpected entry"), "{err}");
}

#[test]
fn package_key_round_trip_and_wrapping() {
    let (private, entry) = test_key(KeyUsage::SymmetricKeyEncryption);
    let rsa = crypto::select_key(
        std::slice::from_ref(&entry),
        KeyUsage::SymmetricKeyEncryption,
        "2026-12-05T00:00:00Z".parse().expect("ts"),
    )
    .expect("key");
    let key = PackageKey::generate().expect("key");
    let info = key.encryption_info(&rsa).expect("wraps");
    assert_eq!(info["publicKeyId"], entry.public_key_id);
    let unwrapped = unwrap_key(&private, &info);
    assert_eq!(unwrapped.0, *key.key);
    assert_eq!(unwrapped.1, key.iv);

    let mut data = encrypt(&unwrapped, b"hello export");
    assert_eq!(data.len(), 16);
    key.decrypt(&mut data).expect("decrypts");
    assert_eq!(data, b"hello export");
    assert!(format!("{key:?}").contains(".."));
}

pub(crate) fn unwrap_key(
    private: &OaepPrivateDecryptingKey,
    info: &serde_json::Value,
) -> ([u8; 32], [u8; 16]) {
    let ct = B64
        .decode(info["encryptedSymmetricKey"].as_str().expect("key"))
        .expect("b64");
    let mut buf = vec![0; private.min_output_size()];
    let key = private
        .decrypt(&OAEP_SHA256_MGF1SHA256, &ct, &mut buf, None)
        .expect("unwraps");
    let iv = B64
        .decode(info["initializationVector"].as_str().expect("iv"))
        .expect("b64");
    (
        key.try_into().expect("32 bytes"),
        iv.try_into().expect("16 bytes"),
    )
}

pub(crate) fn encrypt(key_iv: &([u8; 32], [u8; 16]), plain: &[u8]) -> Vec<u8> {
    let key = UnboundCipherKey::new(&AES_256, &key_iv.0).expect("key");
    let key = PaddedBlockEncryptingKey::cbc_pkcs7(key).expect("key");
    let mut data = plain.to_vec();
    key.less_safe_encrypt(
        &mut data,
        EncryptionContext::Iv128(FixedLength::from(key_iv.1)),
    )
    .expect("encrypts");
    data
}

#[test]
fn part_hosts_are_checked() {
    let d = PartDownloader::new(Environment::Prod).expect("client");
    let part = |url: &str| PartInfo {
        ordinal_number: 1,
        part_name: "p".into(),
        method: "GET".into(),
        url: url.into(),
        part_size: 1,
        part_hash: String::new(),
        encrypted_part_size: 16,
        encrypted_part_hash: String::new(),
        expiration_date: "2099-01-01T00:00:00Z".parse().expect("ts"),
    };
    for url in [
        "http://127.0.0.1/storage/p",
        "https://evil.example/storage/p",
        "https://user:pw@evil.example/storage/p",
        "not a url",
    ] {
        assert!(d.checked_url(&part(url)).is_err(), "{url}");
    }
    let ok = "https://api.ksef.mf.gov.pl/storage/06/x/invoice-package/x-001.tar.gz.aes?sig=SECRET";
    assert!(d.checked_url(&part(ok)).is_ok());
    for url in [
        "https://api.ksef.mf.gov.pl:8443/storage/p",
        "https://api-test.ksef.mf.gov.pl/storage/p",
        "https://api.ksef.mf.gov.pl.evil.example/storage/p",
    ] {
        assert!(d.checked_url(&part(url)).is_err(), "{url}");
    }
    let shown = format!("{:?}", part("https://h.example/p?sig=SECRET"));
    assert!(!shown.contains("SECRET"), "{shown}");
}

// ---- Full flow against the mock server -------------------------------------------------------

struct Mock {
    private: OaepPrivateDecryptingKey,
    certs: serde_json::Value,
    /// Status codes to return in order; the last one repeats.
    statuses: Vec<i64>,
    status_calls: AtomicUsize,
    starts: Mutex<Vec<serde_json::Value>>,
    /// Plaintext archive, split into this many separately encrypted parts.
    archive: Vec<u8>,
    part_count: usize,
    invoice_count: u64,
    /// Fail the first download of part 1 with this status.
    first_part_status: Option<u16>,
    corrupt_part: bool,
    part_requests: Mutex<Vec<(String, Option<String>)>>,
}

fn mock(statuses: Vec<i64>) -> Mock {
    let (private, entry) = test_key(KeyUsage::SymmetricKeyEncryption);
    let certs = json!([{
        "certificate": entry.certificate,
        "publicKeyId": entry.public_key_id,
        "validFrom": "2025-01-01T00:00:00+00:00",
        "validTo": "2030-01-01T00:00:00+00:00",
        "usage": ["SymmetricKeyEncryption"],
    }]);
    Mock {
        private,
        certs,
        statuses,
        status_calls: AtomicUsize::new(0),
        starts: Mutex::new(Vec::new()),
        archive: good_package(),
        part_count: 2,
        invoice_count: 2,
        first_part_status: None,
        corrupt_part: false,
        part_requests: Mutex::new(Vec::new()),
    }
}

impl Mock {
    fn chunks(&self) -> Vec<Vec<u8>> {
        if self.archive.is_empty() {
            return Vec::new();
        }
        let size = self.archive.len().div_ceil(self.part_count);
        self.archive.chunks(size).map(<[u8]>::to_vec).collect()
    }

    fn key_iv(&self) -> ([u8; 32], [u8; 16]) {
        let starts = self.starts.lock().expect("lock");
        unwrap_key(
            &self.private,
            &starts.last().expect("started")["encryption"],
        )
    }

    fn handle(&self, r: &MockRequest) -> MockResponse {
        let host = r.header("host").expect("host").to_owned();
        match (r.method.as_str(), r.path.as_str()) {
            ("GET", "/security/public-key-certificates") => {
                assert!(r.header("authorization").is_none());
                MockResponse::json(200, self.certs.clone())
            }
            ("POST", "/invoices/exports") => {
                assert_eq!(r.header("authorization"), Some("Bearer jwt-access"));
                self.starts.lock().expect("lock").push(r.json());
                MockResponse::json(201, json!({ "referenceNumber": EXPORT_REF }))
            }
            ("GET", p) if p == format!("/invoices/exports/{EXPORT_REF}") => {
                let n = self.status_calls.fetch_add(1, Ordering::SeqCst);
                let code = *self
                    .statuses
                    .get(n)
                    .or(self.statuses.last())
                    .expect("status");
                let mut body =
                    json!({"status": {"code": code, "description": format!("status {code}")}});
                if code == 200 {
                    let key = self.key_iv();
                    let parts: Vec<_> = self
                        .chunks()
                        .iter()
                        .enumerate()
                        .map(|(i, plain)| {
                            let enc = encrypt(&key, plain);
                            json!({
                                "ordinalNumber": i + 1,
                                "partName": format!("{EXPORT_REF}-{:03}.tar.gz.aes", i + 1),
                                "method": "GET",
                                "url": format!("http://{host}/storage/part-{}?sig=SECRET", i + 1),
                                "partSize": plain.len(),
                                "partHash": sha_b64(plain),
                                "encryptedPartSize": enc.len(),
                                "encryptedPartHash": sha_b64(&enc),
                                "expirationDate": "2099-01-01T00:00:00+00:00",
                            })
                        })
                        .collect();
                    body["package"] = json!({
                        "invoiceCount": self.invoice_count,
                        "size": self.archive.len(),
                        "parts": parts,
                        "isTruncated": false,
                        "permanentStorageHwmDate": "2026-12-05T11:00:00.123456+00:00",
                        "compressionType": "TarGz",
                    });
                }
                MockResponse::json(200, body)
            }
            ("GET", p) if p.starts_with("/storage/part-") => {
                self.part_requests
                    .lock()
                    .expect("lock")
                    .push((p.to_owned(), r.header("authorization").map(str::to_owned)));
                let i: usize = p["/storage/part-".len()..]
                    .split('?')
                    .next()
                    .and_then(|s| s.parse().ok())
                    .expect("part number");
                if i == 1 {
                    let first = self.part_requests.lock().expect("lock").len() == 1;
                    if let (Some(status), true) = (self.first_part_status, first) {
                        return MockResponse::bytes(status, vec![], Vec::new());
                    }
                }
                let mut enc = encrypt(&self.key_iv(), &self.chunks()[i - 1]);
                if self.corrupt_part {
                    enc[0] ^= 1;
                }
                let hash = sha_b64(&enc);
                MockResponse::bytes(200, vec![("x-ms-meta-hash".into(), hash)], enc)
            }
            other => MockResponse::json(404, json!({"title": format!("unexpected {other:?}")})),
        }
    }
}

async fn run_mock(m: Mock) -> (Result<ExportOutcome, ExportError>, Arc<Mock>) {
    let m = Arc::new(m);
    let m2 = Arc::clone(&m);
    let base = test_server::start(move |r| m2.handle(r)).await;
    let (api, _dir) = test_server::client(base);
    let mut session = Session::for_tests("jwt-access");
    let window = ExportWindow {
        role: Role::Buyer,
        from: "2026-02-01T00:00:00Z".parse().expect("ts"),
        to: Some("2026-05-12T00:00:00Z".parse().expect("ts")),
    };
    let r = run(&api, &mut session, &PartDownloader::for_tests(), &window).await;
    (r, m)
}

#[tokio::test]
async fn full_export_flow_with_two_parts() {
    let (r, m) = run_mock(mock(vec![100, 200])).await;
    let ExportOutcome::Downloaded {
        reference_number,
        info,
        package,
    } = r.expect("export succeeds")
    else {
        panic!("expected a package");
    };
    assert_eq!(reference_number, EXPORT_REF);
    assert_eq!(package.invoices.len(), 2);
    assert!(!info.is_truncated);
    assert_eq!(
        info.permanent_storage_hwm_date.map(|t| t.to_string()),
        Some("2026-12-05T11:00:00.123456Z".into())
    );

    let starts = m.starts.lock().expect("lock");
    let body = &starts[0];
    assert_eq!(body["compressionType"], "TarGz");
    assert_eq!(body["onlyMetadata"], false);
    assert_eq!(body["filters"]["subjectType"], "Subject2");
    let range = &body["filters"]["dateRange"];
    assert_eq!(range["dateType"], "PermanentStorage");
    assert_eq!(range["restrictToPermanentStorageHwmDate"], true);
    assert_eq!(range["from"], "2026-02-01T00:00:00Z");
    assert_eq!(range["to"], "2026-05-12T00:00:00Z");
    assert_eq!(
        body["encryption"]["publicKeyId"].as_str().map(str::len),
        Some(44)
    );

    // Parts were fetched in order and never with the access token.
    let parts = m.part_requests.lock().expect("lock");
    assert_eq!(parts.len(), 2);
    assert!(parts.iter().all(|(_, auth)| auth.is_none()));
}

#[tokio::test]
async fn nothing_new_beyond_hwm() {
    let (r, _) = run_mock(mock(vec![100, 420])).await;
    assert!(matches!(r, Ok(ExportOutcome::NothingNew { .. })), "{r:?}");
}

#[tokio::test]
async fn system_cancellation_is_retried_once() {
    let (r, m) = run_mock(mock(vec![550, 200])).await;
    assert!(matches!(r, Ok(ExportOutcome::Downloaded { .. })), "{r:?}");
    assert_eq!(m.starts.lock().expect("lock").len(), 2);

    let (r, m) = run_mock(mock(vec![550])).await;
    assert!(
        matches!(r, Err(ExportError::Failed { code: 550, .. })),
        "{r:?}"
    );
    assert_eq!(m.starts.lock().expect("lock").len(), 2);
}

#[tokio::test]
async fn other_failure_statuses_are_reported() {
    let (r, _) = run_mock(mock(vec![415])).await;
    let err = r.expect_err("fails");
    assert!(
        matches!(err, ExportError::Failed { code: 415, .. }),
        "{err}"
    );
    assert!(err.to_string().contains(EXPORT_REF));
}

#[tokio::test]
async fn part_server_errors_are_retried() {
    let mut m = mock(vec![200]);
    m.first_part_status = Some(503);
    let (r, m) = run_mock(m).await;
    assert!(matches!(r, Ok(ExportOutcome::Downloaded { .. })), "{r:?}");
    assert_eq!(m.part_requests.lock().expect("lock").len(), 3);

    let mut m = mock(vec![200]);
    m.first_part_status = Some(403);
    let (r, m) = run_mock(m).await;
    let err = r.expect_err("403 is not retried");
    assert!(matches!(err, ExportError::Part { ordinal: 1, .. }), "{err}");
    assert!(!err.to_string().contains("SECRET"), "{err}");
    assert_eq!(m.part_requests.lock().expect("lock").len(), 1);
}

#[tokio::test]
async fn corrupted_part_is_rejected() {
    let mut m = mock(vec![200]);
    m.corrupt_part = true;
    let (r, _) = run_mock(m).await;
    let err = r.expect_err("corrupted");
    assert!(
        err.to_string().contains("x-ms-meta-hash") || err.to_string().contains("encryptedPartHash"),
        "{err}"
    );
}

#[tokio::test]
async fn invoice_count_mismatch_fails_the_package() {
    let mut m = mock(vec![200]);
    m.invoice_count = 3;
    let (r, _) = run_mock(m).await;
    assert!(matches!(r, Err(ExportError::Package(_))), "{r:?}");
}

#[tokio::test]
async fn empty_export_has_no_parts() {
    let mut m = mock(vec![200]);
    m.archive = Vec::new();
    m.part_count = 1;
    m.invoice_count = 0;
    let (r, m) = run_mock(m).await;
    let Ok(ExportOutcome::Downloaded { package, .. }) = r else {
        panic!("expected an empty package: {r:?}");
    };
    assert!(package.invoices.is_empty());
    assert_eq!(package.metadata_json, EMPTY_METADATA);
    assert!(m.part_requests.lock().expect("lock").is_empty());

    let mut m = mock(vec![200]);
    m.archive = Vec::new();
    m.part_count = 1;
    m.invoice_count = 1;
    let (r, _) = run_mock(m).await;
    assert!(matches!(r, Err(ExportError::Package(_))), "{r:?}");
}

#[test]
fn part_hosts_match_the_api_hosts() {
    for env in Environment::ALL {
        let host = env
            .base_url()
            .strip_prefix("https://")
            .and_then(|u| u.strip_suffix("/v2"))
            .expect("base URL shape");
        assert_eq!(part_hosts(env), &[host]);
    }
}

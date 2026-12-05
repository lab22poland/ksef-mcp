//! Invoice export packages (design §2.7 steps 2–4, ADR-0003).
//!
//! `POST /invoices/exports` with a fresh AES-256 key wrapped by RSA-OAEP -> poll
//! `GET /invoices/exports/{ref}` -> download every part with a separate client that sends no
//! `Authorization` -> check `encryptedPartHash` -> AES-256-CBC/PKCS#7 decrypt each part -> check
//! `partHash` -> concatenate -> gunzip -> read the tar entries in memory.
//!
//! The archive is never unpacked to disk: only regular files named `<ksefNumber>.xml` or
//! `_metadata.json` are read, each with a size cap, and every invoice is checked against the
//! `invoiceHash` in `_metadata.json`. Part URLs carry a storage signature, so they are never logged
//! or shown in errors.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::Read as _;
use std::time::Duration;

use aws_lc_rs::cipher::{
    AES_256, AES_256_KEY_LEN, AES_CBC_IV_LEN, DecryptionContext, PaddedBlockDecryptingKey,
    UnboundCipherKey,
};
use aws_lc_rs::digest;
use aws_lc_rs::iv::FixedLength;
use aws_lc_rs::rand::{SecureRandom as _, SystemRandom};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde::Deserialize;
use serde_json::json;
use zeroize::Zeroizing;

use crate::auth::{self, AuthError, Session};
use crate::crypto::{self, CryptoError, EncryptionKey, KeyUsage};
use crate::http::{ApiClient, ApiError};
use crate::{Endpoint, Environment, Role, ksef_number};

/// KSeF error code for an unknown or retired `publicKeyId`.
const UNKNOWN_PUBLIC_KEY: i64 = 21470;
/// Export status: in progress.
const STATUS_IN_PROGRESS: i64 = 100;
/// Export status: done.
const STATUS_OK: i64 = 200;
/// Export status: `dateRange.from` is later than the HWM, so there is nothing new yet.
const STATUS_BEYOND_HWM: i64 = 420;
/// Export status: cancelled by the system; MF says to try again.
pub const STATUS_CANCELLED: i64 = 550;

/// Name of the metadata file in every package.
pub const METADATA_FILE: &str = "_metadata.json";
/// Metadata of an empty package, which KSeF delivers without any parts.
pub const EMPTY_METADATA: &[u8] = br#"{"invoices":[]}"#;
/// Largest accepted invoice entry. KSeF caps an invoice at 3 MB with attachments.
const MAX_INVOICE_BYTES: u64 = 4 * 1024 * 1024;
/// Largest accepted `_metadata.json` (10,000 entries of a few kB each).
const MAX_METADATA_BYTES: u64 = 64 * 1024 * 1024;
/// Largest accepted encrypted part. KSeF splits packages into parts of at most 50 MB.
const MAX_PART_BYTES: u64 = 64 * 1024 * 1024;
/// Most parts accepted in one package (1 GB / 50 MB = 20, with headroom).
const MAX_PARTS: usize = 64;
/// Most invoices in one package, per the API.
const MAX_INVOICES: u64 = 10_000;

/// Refresh the access token if it expires within this margin before each status poll.
const TOKEN_MARGIN: jiff::SignedDuration = jiff::SignedDuration::from_mins(2);
/// How long to wait for KSeF to prepare a package.
const POLL_TIMEOUT: Duration = Duration::from_secs(30 * 60);
const POLL_FIRST: Duration = if cfg!(test) {
    Duration::from_millis(5)
} else {
    Duration::from_secs(2)
};
const POLL_MAX: Duration = if cfg!(test) {
    Duration::from_millis(20)
} else {
    Duration::from_secs(15)
};
/// Part downloads: attempts on network errors and 5xx, and the first backoff.
const PART_ATTEMPTS: u32 = 3;
const PART_BACKOFF: Duration = if cfg!(test) {
    Duration::from_millis(5)
} else {
    Duration::from_secs(2)
};
const PART_TIMEOUT: Duration = Duration::from_secs(10 * 60);

/// Hosts that serve export parts: the API host of the environment. MF says URLs in responses use
/// the host of the environment's endpoints (ksef-api#331, 2025-11-11), and a prod status shows
/// `https://api.ksef.mf.gov.pl/storage/…` (ksef-api#817, 2026-05-25). Confirmed live on prod on
/// 2026-12-05: every part of the first backfill came from `api.ksef.mf.gov.pl`.
const fn part_hosts(environment: Environment) -> &'static [&'static str] {
    match environment {
        Environment::Test => &["api-test.ksef.mf.gov.pl"],
        Environment::Demo => &["api-demo.ksef.mf.gov.pl"],
        Environment::Prod => &["api.ksef.mf.gov.pl"],
    }
}

/// Errors while exporting or reading a package.
#[derive(Debug, thiserror::Error)]
pub enum ExportError {
    /// An API call failed.
    #[error(transparent)]
    Api(#[from] ApiError),
    /// Refreshing the access token failed.
    #[error(transparent)]
    Auth(#[from] AuthError),
    /// Key selection or wrapping failed.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    /// The system random generator failed.
    #[error("cannot generate the package encryption key")]
    Random,
    /// KSeF finished the export with a failure status.
    #[error("KSeF export {reference} failed: [{code}] {description}{}", details_text(.details))]
    Failed {
        /// Export reference number.
        reference: String,
        /// Status code (e.g. 415 key decryption error, 550 cancelled by the system).
        code: i64,
        /// Status description.
        description: String,
        /// Details.
        details: Vec<String>,
    },
    /// The export stayed "in progress" for too long.
    #[error("KSeF did not finish export {reference} within {timeout:?}")]
    Timeout {
        /// Export reference number.
        reference: String,
        /// How long we waited.
        timeout: Duration,
    },
    /// Downloading or checking one part failed.
    #[error("export part {ordinal}: {message}")]
    Part {
        /// Ordinal number of the part.
        ordinal: u32,
        /// What went wrong (never contains the part URL).
        message: String,
    },
    /// The package is malformed or inconsistent.
    #[error("invalid export package: {0}")]
    Package(String),
}

fn details_text(d: &[String]) -> String {
    if d.is_empty() {
        String::new()
    } else {
        format!(" ({})", d.join("; "))
    }
}

/// One incremental export window (design §2.7): `dateType = PermanentStorage`,
/// `restrictToPermanentStorageHwmDate = true`. `to` is omitted for the final window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExportWindow {
    /// Subject type to export for.
    pub role: Role,
    /// Start of the `PermanentStorage` range.
    pub from: jiff::Timestamp,
    /// End of the range; `None` means "now", capped at the HWM by KSeF.
    pub to: Option<jiff::Timestamp>,
}

impl ExportWindow {
    fn request_filters(&self) -> serde_json::Value {
        let mut range = json!({
            "dateType": "PermanentStorage",
            "from": self.from.to_string(),
            "restrictToPermanentStorageHwmDate": true,
        });
        if let Some(to) = self.to {
            range["to"] = json!(to.to_string());
        }
        json!({ "subjectType": self.role.api_subject_type(), "dateRange": range })
    }
}

/// The AES-256 key and IV of one export. Never printed; the key is zeroised on drop.
struct PackageKey {
    key: Zeroizing<[u8; AES_256_KEY_LEN]>,
    iv: [u8; AES_CBC_IV_LEN],
}

impl fmt::Debug for PackageKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PackageKey(..)")
    }
}

impl PackageKey {
    fn generate() -> Result<Self, ExportError> {
        let rng = SystemRandom::new();
        let mut key = Zeroizing::new([0_u8; AES_256_KEY_LEN]);
        let mut iv = [0_u8; AES_CBC_IV_LEN];
        rng.fill(key.as_mut()).map_err(|_| ExportError::Random)?;
        rng.fill(&mut iv).map_err(|_| ExportError::Random)?;
        Ok(Self { key, iv })
    }

    /// The `encryption` object of the export request.
    fn encryption_info(&self, rsa: &EncryptionKey) -> Result<serde_json::Value, CryptoError> {
        Ok(json!({
            "encryptedSymmetricKey": B64.encode(rsa.encrypt_oaep(self.key.as_ref())?),
            "initializationVector": B64.encode(self.iv),
            "publicKeyId": rsa.public_key_id,
        }))
    }

    /// Decrypts one part in place and drops the padding.
    fn decrypt(&self, data: &mut Vec<u8>) -> Result<(), &'static str> {
        let key = UnboundCipherKey::new(&AES_256, self.key.as_ref()).map_err(|_| "bad AES key")?;
        let key = PaddedBlockDecryptingKey::cbc_pkcs7(key).map_err(|_| "bad AES key")?;
        let plain = key
            .decrypt(data, DecryptionContext::Iv128(FixedLength::from(self.iv)))
            .map_err(|_| "AES decryption failed")?
            .len();
        data.truncate(plain);
        Ok(())
    }
}

/// A started export whose package is being prepared.
#[derive(Debug)]
pub struct PendingExport {
    /// Export reference number.
    pub reference_number: String,
    key: PackageKey,
}

/// One part of a package, as reported by the export status. `Debug` hides the URL.
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PartInfo {
    /// Sequence number, from 1.
    pub ordinal_number: u32,
    /// File name of the part.
    pub part_name: String,
    /// HTTP method to use; must be `GET`.
    pub method: String,
    url: String,
    /// Decrypted size in bytes.
    pub part_size: u64,
    /// base64 SHA-256 of the decrypted part.
    pub part_hash: String,
    /// Encrypted size in bytes.
    pub encrypted_part_size: u64,
    /// base64 SHA-256 of the encrypted part.
    pub encrypted_part_hash: String,
    /// When the download link expires.
    pub expiration_date: jiff::Timestamp,
}

impl fmt::Debug for PartInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PartInfo")
            .field("ordinal_number", &self.ordinal_number)
            .field("part_name", &self.part_name)
            .field("part_size", &self.part_size)
            .field("encrypted_part_size", &self.encrypted_part_size)
            .field("expiration_date", &self.expiration_date)
            .finish_non_exhaustive()
    }
}

impl PartInfo {
    /// Scheme and host of the download URL, without path or query (the query is a credential).
    #[must_use]
    pub fn url_origin(&self) -> String {
        reqwest::Url::parse(&self.url).map_or_else(
            |_| "<unparseable URL>".into(),
            |u| format!("{}://{}", u.scheme(), u.host_str().unwrap_or("")),
        )
    }
}

/// A prepared package (`package` in the export status).
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PackageInfo {
    /// Number of invoices in the package.
    pub invoice_count: u64,
    /// Package size in bytes.
    pub size: u64,
    /// Parts to download.
    pub parts: Vec<PartInfo>,
    /// Whether the package hit the 10,000-invoice or 1 GB cap.
    pub is_truncated: bool,
    /// `PermanentStorage` date of the last invoice in a truncated package.
    #[serde(default)]
    pub last_permanent_storage_date: Option<jiff::Timestamp>,
    /// Everything up to this point is final (HWM).
    #[serde(default)]
    pub permanent_storage_hwm_date: Option<jiff::Timestamp>,
    /// `Zip` or `TarGz`; we request `TarGz`.
    pub compression_type: String,
}

/// Result of waiting for an export.
#[derive(Debug, Clone)]
pub enum ExportStatus {
    /// The package is ready to download.
    Ready(PackageInfo),
    /// KSeF reports the window starts after the HWM (status 420): nothing new yet.
    NothingNew,
}

#[derive(Deserialize)]
struct StatusResponse {
    status: StatusInfo,
    #[serde(default)]
    package: Option<PackageInfo>,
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
struct StartResponse {
    reference_number: String,
}

/// Decrypted package contents.
#[derive(Clone, Default)]
pub struct Package {
    /// `_metadata.json` exactly as delivered (`{"invoices": [InvoiceMetadata…]}`), so later steps
    /// can keep amounts as the original number text. KSeF sends no parts at all for an empty
    /// export (seen on TEST on 2026-12-05); then this is [`EMPTY_METADATA`].
    pub metadata_json: Vec<u8>,
    /// Invoice XML by KSeF number. Each matches its `invoiceHash` in the metadata.
    pub invoices: BTreeMap<String, Vec<u8>>,
}

impl fmt::Debug for Package {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Package")
            .field("metadata_bytes", &self.metadata_json.len())
            .field("invoices", &self.invoices.len())
            .finish()
    }
}

/// Outcome of [`run`].
#[derive(Debug)]
pub enum ExportOutcome {
    /// The package was downloaded and checked.
    Downloaded {
        /// Export reference number.
        reference_number: String,
        /// Package description, including the truncation flag and the HWM.
        info: PackageInfo,
        /// Contents.
        package: Package,
    },
    /// Nothing new since `from` (status 420).
    NothingNew {
        /// Export reference number.
        reference_number: String,
    },
}

/// Starts an export for `window` and returns its reference and key.
///
/// # Errors
/// Any [`ExportError`]. An unknown `publicKeyId` (21470) is retried once with fresh keys.
pub async fn start(
    api: &ApiClient,
    session: &Session,
    window: &ExportWindow,
) -> Result<PendingExport, ExportError> {
    let key = PackageKey::generate()?;
    let mut certs = auth::fetch_keys(api).await?;
    let mut retried = false;
    loop {
        let rsa = crypto::select_key(
            &certs,
            KeyUsage::SymmetricKeyEncryption,
            jiff::Timestamp::now(),
        )?;
        let body = json!({
            "encryption": key.encryption_info(&rsa)?,
            "onlyMetadata": false,
            "filters": window.request_filters(),
            "compressionType": "TarGz",
        });
        match api
            .post::<_, StartResponse>(
                Endpoint::InvoiceExportStart,
                Some(&body),
                Some(session.access_token()),
            )
            .await
        {
            Ok(r) => {
                tracing::info!(
                    reference = %r.reference_number,
                    role = window.role.api_subject_type(),
                    from = %window.from,
                    "export started"
                );
                return Ok(PendingExport {
                    reference_number: r.reference_number,
                    key,
                });
            }
            Err(e) if e.has_code(UNKNOWN_PUBLIC_KEY) && !retried => {
                tracing::info!("KSeF rejected the public key id (21470); refreshing keys");
                retried = true;
                certs = auth::fetch_keys(api).await?;
            }
            Err(e) => return Err(e.into()),
        }
    }
}

/// Polls the export status until the package is ready or the export fails. Refreshes the access
/// token when it is about to expire.
///
/// # Errors
/// [`ExportError::Failed`] for a failure status (550 means "try again"), [`ExportError::Timeout`],
/// or an API error.
pub async fn wait(
    api: &ApiClient,
    session: &mut Session,
    pending: &PendingExport,
) -> Result<ExportStatus, ExportError> {
    let reference = pending.reference_number.as_str();
    let started = std::time::Instant::now();
    let mut delay = POLL_FIRST;
    loop {
        session.refresh_if_expiring(api, TOKEN_MARGIN).await?;
        let s: StatusResponse = api
            .get(
                Endpoint::InvoiceExportStatus,
                &[reference],
                Some(session.access_token()),
            )
            .await?;
        match s.status.code {
            STATUS_OK => {
                return s.package.map(ExportStatus::Ready).ok_or_else(|| {
                    ExportError::Package("status 200 without a package description".into())
                });
            }
            STATUS_BEYOND_HWM => return Ok(ExportStatus::NothingNew),
            STATUS_IN_PROGRESS => {}
            code => {
                return Err(ExportError::Failed {
                    reference: reference.to_owned(),
                    code,
                    description: s.status.description,
                    details: s.status.details.unwrap_or_default(),
                });
            }
        }
        if started.elapsed() >= POLL_TIMEOUT {
            return Err(ExportError::Timeout {
                reference: reference.to_owned(),
                timeout: POLL_TIMEOUT,
            });
        }
        tokio::time::sleep(delay).await;
        delay = (delay * 2).min(POLL_MAX);
    }
}

/// Runs one export end to end: start, wait, download and check. A system cancellation (550) is
/// retried once with a new export, which costs one more export request.
///
/// # Errors
/// Any [`ExportError`].
pub async fn run(
    api: &ApiClient,
    session: &mut Session,
    parts: &PartDownloader,
    window: &ExportWindow,
) -> Result<ExportOutcome, ExportError> {
    let mut retried = false;
    loop {
        session.refresh_if_expiring(api, TOKEN_MARGIN).await?;
        let pending = start(api, session, window).await?;
        let reference_number = pending.reference_number.clone();
        match wait(api, session, &pending).await {
            Ok(ExportStatus::NothingNew) => {
                return Ok(ExportOutcome::NothingNew { reference_number });
            }
            Ok(ExportStatus::Ready(info)) => {
                let package = download(parts, &info, &pending).await?;
                return Ok(ExportOutcome::Downloaded {
                    reference_number,
                    info,
                    package,
                });
            }
            Err(ExportError::Failed {
                code: STATUS_CANCELLED,
                ..
            }) if !retried => {
                tracing::info!(reference = %reference_number, "export cancelled by KSeF (550); starting it again");
                retried = true;
            }
            Err(e) => return Err(e),
        }
    }
}

/// Downloads, checks and decrypts every part, then reads the package.
///
/// # Errors
/// Any [`ExportError`].
pub async fn download(
    downloader: &PartDownloader,
    info: &PackageInfo,
    pending: &PendingExport,
) -> Result<Package, ExportError> {
    if info.compression_type != "TarGz" {
        return Err(ExportError::Package(format!(
            "compression {:?}, expected TarGz",
            info.compression_type
        )));
    }
    if info.invoice_count > MAX_INVOICES {
        return Err(ExportError::Package(format!(
            "{} invoices, more than the documented {MAX_INVOICES}",
            info.invoice_count
        )));
    }
    if info.parts.is_empty() {
        // An empty export has no parts and no `_metadata.json` (seen on TEST on 2026-12-05).
        if info.invoice_count != 0 {
            return Err(ExportError::Package(format!(
                "{} invoices reported but no parts",
                info.invoice_count
            )));
        }
        return Ok(Package {
            metadata_json: EMPTY_METADATA.to_vec(),
            invoices: BTreeMap::new(),
        });
    }
    let total = info
        .parts
        .iter()
        .fold(0_u64, |t, p| t.saturating_add(p.part_size));
    if total != info.size {
        return Err(ExportError::Package(format!(
            "part sizes add up to {total} bytes, the package reports {}",
            info.size
        )));
    }
    let mut parts: Vec<&PartInfo> = info.parts.iter().collect();
    parts.sort_by_key(|p| p.ordinal_number);
    if parts.len() > MAX_PARTS {
        return Err(ExportError::Package(format!("{} parts", parts.len())));
    }
    if parts
        .iter()
        .zip(1_u32..)
        .any(|(p, n)| p.ordinal_number != n)
    {
        return Err(ExportError::Package(
            "part numbers are not 1..n without gaps".into(),
        ));
    }

    let mut archive = Vec::new();
    for part in parts {
        let mut data = downloader.fetch(part).await?;
        let fail = |message: String| ExportError::Part {
            ordinal: part.ordinal_number,
            message,
        };
        pending.key.decrypt(&mut data).map_err(|m| fail(m.into()))?;
        if u64::try_from(data.len()).ok() != Some(part.part_size) {
            return Err(fail(format!(
                "decrypted size {} differs from partSize {}",
                data.len(),
                part.part_size
            )));
        }
        if !hash_matches(&data, &part.part_hash) {
            return Err(fail("partHash does not match the decrypted part".into()));
        }
        archive.extend_from_slice(&data);
    }
    let expected = info.invoice_count;
    tokio::task::spawn_blocking(move || read_package(&archive, expected))
        .await
        .map_err(|e| ExportError::Package(format!("reader task failed: {e}")))?
}

/// Whether base64 `expected` is the SHA-256 of `data`.
fn hash_matches(data: &[u8], expected: &str) -> bool {
    B64.decode(expected.as_bytes())
        .is_ok_and(|e| e == digest::digest(&digest::SHA256, data).as_ref())
}

/// Downloads export parts. It is a separate HTTP client: it sends no `Authorization` header and
/// spends no rate budget (parts are not rate-limited), and it only fetches `https` URLs on the
/// hosts pinned for the environment.
#[derive(Debug, Clone)]
pub struct PartDownloader {
    http: reqwest::Client,
    allowed: HostPolicy,
}

#[derive(Debug, Clone, Copy)]
enum HostPolicy {
    Environment(Environment),
    #[cfg(test)]
    Loopback,
}

impl PartDownloader {
    /// A downloader for parts of `environment` exports.
    ///
    /// # Errors
    /// [`ExportError::Package`] if the HTTP client cannot be built.
    pub fn new(environment: Environment) -> Result<Self, ExportError> {
        Self::build(true, HostPolicy::Environment(environment))
    }

    /// A downloader that fetches plain HTTP from 127.0.0.1, for the mock server.
    #[cfg(test)]
    pub(crate) fn for_tests() -> Self {
        Self::build(false, HostPolicy::Loopback).expect("test downloader")
    }

    fn build(https_only: bool, allowed: HostPolicy) -> Result<Self, ExportError> {
        let http = reqwest::Client::builder()
            .user_agent(concat!("ksef-mcp/", env!("CARGO_PKG_VERSION")))
            .https_only(https_only)
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .connect_timeout(Duration::from_secs(10))
            .timeout(PART_TIMEOUT)
            .build()
            .map_err(|e| ExportError::Package(format!("cannot build the part client: {e}")))?;
        Ok(Self { http, allowed })
    }

    /// Checks the URL of `part` against the policy and returns it parsed.
    fn checked_url(&self, part: &PartInfo) -> Result<reqwest::Url, String> {
        let url = reqwest::Url::parse(&part.url).map_err(|_| "invalid part URL".to_owned())?;
        let host = url.host_str().unwrap_or_default();
        if !url.username().is_empty() || url.password().is_some() {
            return Err("part URL contains credentials".into());
        }
        let ok = match self.allowed {
            HostPolicy::Environment(env) => {
                url.scheme() == "https" && url.port().is_none() && part_hosts(env).contains(&host)
            }
            #[cfg(test)]
            HostPolicy::Loopback => url.scheme() == "http" && host == "127.0.0.1",
        };
        if ok {
            Ok(url)
        } else {
            Err(format!(
                "part URL {}://{host} is not an allowed download host",
                url.scheme()
            ))
        }
    }

    /// Downloads one part and checks its size and `encryptedPartHash`. Retries network errors and
    /// 5xx responses.
    async fn fetch(&self, part: &PartInfo) -> Result<Vec<u8>, ExportError> {
        let fail = |message: String| ExportError::Part {
            ordinal: part.ordinal_number,
            message,
        };
        if !part.method.eq_ignore_ascii_case("GET") {
            return Err(fail(format!("unsupported method {:?}", part.method)));
        }
        if part.encrypted_part_size > MAX_PART_BYTES {
            return Err(fail(format!(
                "encryptedPartSize {} is over the {MAX_PART_BYTES}-byte cap",
                part.encrypted_part_size
            )));
        }
        let url = self.checked_url(part).map_err(fail)?;
        let mut delay = PART_BACKOFF;
        let mut attempt = 1;
        let data = loop {
            match self.fetch_once(url.clone(), part).await {
                Ok(d) => break d,
                Err((retryable, message)) if retryable && attempt < PART_ATTEMPTS => {
                    tracing::info!(
                        part = part.ordinal_number,
                        attempt,
                        "part download failed, retrying: {message}"
                    );
                    tokio::time::sleep(delay + jitter(delay)).await;
                    delay *= 2;
                    attempt += 1;
                }
                Err((_, message)) => return Err(fail(message)),
            }
        };
        if !hash_matches(&data, &part.encrypted_part_hash) {
            return Err(fail("encryptedPartHash does not match the download".into()));
        }
        Ok(data)
    }

    /// One attempt. The error says whether it is worth retrying.
    async fn fetch_once(
        &self,
        url: reqwest::Url,
        part: &PartInfo,
    ) -> Result<Vec<u8>, (bool, String)> {
        let mut resp = self
            .http
            .get(url)
            .send()
            .await
            .map_err(|e| (true, e.without_url().to_string()))?;
        let status = resp.status();
        if !status.is_success() {
            return Err((
                status.is_server_error(),
                format!("HTTP {}", status.as_u16()),
            ));
        }
        // The storage repeats the encrypted hash in `x-ms-meta-hash`; check it when present.
        if let Some(h) = resp.headers().get("x-ms-meta-hash")
            && h.to_str().ok() != Some(part.encrypted_part_hash.as_str())
        {
            return Err((
                false,
                "x-ms-meta-hash differs from encryptedPartHash".into(),
            ));
        }
        let mut out = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| (true, e.without_url().to_string()))?
        {
            if u64::try_from(out.len() + chunk.len()).unwrap_or(u64::MAX) > part.encrypted_part_size
            {
                return Err((false, "download is larger than encryptedPartSize".into()));
            }
            out.extend_from_slice(&chunk);
        }
        if u64::try_from(out.len()).ok() != Some(part.encrypted_part_size) {
            return Err((
                true,
                format!(
                    "downloaded {} bytes, expected {}",
                    out.len(),
                    part.encrypted_part_size
                ),
            ));
        }
        Ok(out)
    }
}

/// Up to a quarter of `base`, from the system RNG (no jitter if it fails).
fn jitter(base: Duration) -> Duration {
    let mut b = [0_u8; 1];
    if SystemRandom::new().fill(&mut b).is_err() {
        return Duration::ZERO;
    }
    base / 4 * u32::from(b[0]) / 255
}

#[derive(Deserialize)]
struct MetadataFile {
    invoices: Vec<MetadataEntry>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MetadataEntry {
    ksef_number: String,
    invoice_hash: String,
}

/// Reads a decrypted TarGz package in memory and checks it against its `_metadata.json`.
///
/// Accepts only regular files named `<ksefNumber>.xml` or `_metadata.json` (optionally prefixed
/// with `./`) and skips directory entries. Anything else – links, devices, other names, paths,
/// duplicates, oversized entries – fails the whole package.
///
/// # Errors
/// [`ExportError::Package`] for any problem.
pub fn read_package(tar_gz: &[u8], expected_invoices: u64) -> Result<Package, ExportError> {
    let bad = |m: String| ExportError::Package(m);
    let io = |e: std::io::Error| ExportError::Package(format!("cannot read the archive: {e}"));
    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(tar_gz));
    let mut metadata: Option<Vec<u8>> = None;
    let mut invoices = BTreeMap::new();

    for entry in archive.entries().map_err(io)? {
        let mut entry = entry.map_err(io)?;
        let kind = entry.header().entry_type();
        let raw_name = entry.path_bytes().into_owned();
        let shown = printable(&raw_name);
        let name = std::str::from_utf8(&raw_name)
            .map_err(|_| bad(format!("entry name {shown} is not UTF-8")))?;
        let name = name.strip_prefix("./").unwrap_or(name);
        if kind.is_dir() {
            continue;
        }
        if !kind.is_file() {
            return Err(bad(format!("entry {shown} has unexpected type {kind:?}")));
        }
        let size = entry.size();
        let (cap, ksef_number) = if name == METADATA_FILE {
            if metadata.is_some() {
                return Err(bad(format!("duplicate {METADATA_FILE}")));
            }
            (MAX_METADATA_BYTES, None)
        } else if let Some(n) = name.strip_suffix(".xml")
            && ksef_number::is_valid(n)
        {
            if invoices.contains_key(n) {
                return Err(bad(format!("duplicate entry {shown}")));
            }
            if u64::try_from(invoices.len()).unwrap_or(u64::MAX) >= expected_invoices {
                return Err(bad(format!(
                    "more invoice files than the {expected_invoices} reported"
                )));
            }
            (MAX_INVOICE_BYTES, Some(n.to_owned()))
        } else {
            return Err(bad(format!("unexpected entry {shown}")));
        };
        if size > cap {
            return Err(bad(format!(
                "entry {shown} is {size} bytes, over the {cap}-byte cap"
            )));
        }
        let mut data = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
        (&mut entry)
            .take(cap + 1)
            .read_to_end(&mut data)
            .map_err(io)?;
        if u64::try_from(data.len()).ok() != Some(size) {
            return Err(bad(format!(
                "entry {shown} is shorter than its header says"
            )));
        }
        match ksef_number {
            Some(n) => {
                invoices.insert(n, data);
            }
            None => metadata = Some(data),
        }
    }

    let metadata_json = metadata.ok_or_else(|| bad(format!("no {METADATA_FILE}")))?;
    check_against_metadata(&metadata_json, &invoices, expected_invoices)?;
    Ok(Package {
        metadata_json,
        invoices,
    })
}

/// Every invoice file is listed in the metadata with a matching `invoiceHash`, and vice versa.
fn check_against_metadata(
    metadata_json: &[u8],
    invoices: &BTreeMap<String, Vec<u8>>,
    expected: u64,
) -> Result<(), ExportError> {
    let bad = |m: String| ExportError::Package(m);
    let meta: MetadataFile = serde_json::from_slice(metadata_json)
        .map_err(|e| bad(format!("{METADATA_FILE} does not parse: {e}")))?;
    let mut listed = BTreeSet::new();
    for m in &meta.invoices {
        if !ksef_number::is_valid(&m.ksef_number) {
            return Err(bad(format!(
                "{METADATA_FILE} lists an invalid KSeF number {}",
                printable(m.ksef_number.as_bytes())
            )));
        }
        if !listed.insert(m.ksef_number.as_str()) {
            return Err(bad(format!(
                "{METADATA_FILE} lists {} twice",
                m.ksef_number
            )));
        }
        let xml = invoices.get(&m.ksef_number).ok_or_else(|| {
            bad(format!(
                "{METADATA_FILE} lists {} but the package has no XML for it",
                m.ksef_number
            ))
        })?;
        if !hash_matches(xml, &m.invoice_hash) {
            return Err(bad(format!(
                "invoiceHash of {} does not match its XML",
                m.ksef_number
            )));
        }
    }
    if let Some(extra) = invoices.keys().find(|k| !listed.contains(k.as_str())) {
        return Err(bad(format!("{extra}.xml is not listed in {METADATA_FILE}")));
    }
    if u64::try_from(invoices.len()).ok() != Some(expected) {
        return Err(bad(format!(
            "the package has {} invoices, the export status reports {expected}",
            invoices.len()
        )));
    }
    Ok(())
}

/// An entry name for error messages: printable ASCII only, at most 80 characters.
fn printable(raw: &[u8]) -> String {
    let mut s: String = raw
        .iter()
        .take(80)
        .map(|&b| {
            if b.is_ascii_graphic() {
                char::from(b)
            } else {
                '?'
            }
        })
        .collect();
    if raw.len() > 80 {
        s.push('…');
    }
    format!("{s:?}")
}

#[cfg(test)]
pub(crate) mod tests;

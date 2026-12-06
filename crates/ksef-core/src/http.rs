//! HTTP access to the KSeF API (design §2.4). Only [`Endpoint`]s can be called (ADR-0004).
//!
//! Request and response bodies and `Authorization` headers are never logged.

use std::fmt;
use std::time::Duration;

use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue, RETRY_AFTER};
use serde::Serialize;
use serde::de::DeserializeOwned;
use zeroize::Zeroizing;

use crate::ratelimit::{DEFAULT_429_BLOCK_SECS, LimiterError, RateLimiter};
use crate::{Endpoint, Environment, Method, SecretString};

/// Largest JSON response body accepted from the API.
const MAX_JSON_BODY: usize = 4 * 1024 * 1024;

/// Errors from an API call.
#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    /// Network, TLS or timeout error.
    #[error("cannot reach KSeF ({endpoint}): {message}")]
    Transport {
        /// Path template of the endpoint.
        endpoint: &'static str,
        /// Error text.
        message: String,
    },
    /// HTTP 429.
    #[error("KSeF rate limit reached on {endpoint}{}: {detail}", retry_after_text(*.retry_after))]
    RateLimited {
        /// Path template of the endpoint.
        endpoint: &'static str,
        /// Seconds from `Retry-After`, if given.
        retry_after: Option<u64>,
        /// Server message.
        detail: String,
    },
    /// Any other non-success status.
    #[error("KSeF returned HTTP {status} for {endpoint}: {problem}")]
    Http {
        /// Path template of the endpoint.
        endpoint: &'static str,
        /// HTTP status code.
        status: u16,
        /// Parsed error body.
        problem: Problem,
    },
    /// The response could not be decoded.
    #[error("unexpected response from KSeF ({endpoint}): {message}")]
    Decode {
        /// Path template of the endpoint.
        endpoint: &'static str,
        /// What went wrong.
        message: String,
    },
    /// The client-side rate limiter refused the request or could not use its state file.
    #[error(transparent)]
    Limiter(#[from] LimiterError),
    /// A path parameter contained characters outside `[A-Za-z0-9-]`.
    #[error("invalid path parameter for {endpoint}")]
    BadParam {
        /// Path template of the endpoint.
        endpoint: &'static str,
    },
}

fn retry_after_text(s: Option<u64>) -> String {
    s.map(|s| format!(" (retry after {s} s)"))
        .unwrap_or_default()
}

impl ApiError {
    /// Whether the error body carries the KSeF error `code`.
    #[must_use]
    pub fn has_code(&self, code: i64) -> bool {
        matches!(self, Self::Http { problem, .. } if problem.errors.iter().any(|e| e.code == Some(code)))
    }

    /// Whether the error means the request budget is used up (a 429, or the local limiter refused).
    #[must_use]
    pub fn is_rate_limit(&self) -> bool {
        matches!(
            self,
            Self::RateLimited { .. } | Self::Limiter(LimiterError::Exhausted { .. })
        )
    }
}

/// A KSeF error body (Problem Details, or the legacy `exception` format), reduced to text.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Problem {
    /// Short title.
    pub title: Option<String>,
    /// Longer description.
    pub detail: Option<String>,
    /// Individual errors.
    pub errors: Vec<ProblemItem>,
    /// Trace identifier for MF support.
    pub trace_id: Option<String>,
}

/// One error inside a [`Problem`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProblemItem {
    /// Numeric KSeF error code.
    pub code: Option<i64>,
    /// Description.
    pub description: Option<String>,
    /// Extra details.
    pub details: Vec<String>,
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut parts = Vec::new();
        if let Some(t) = &self.title {
            parts.push(t.clone());
        }
        if let Some(d) = &self.detail {
            parts.push(d.clone());
        }
        for e in &self.errors {
            let mut s = String::new();
            if let Some(c) = e.code {
                s.push_str(&format!("[{c}] "));
            }
            s.push_str(e.description.as_deref().unwrap_or(""));
            if !e.details.is_empty() {
                s.push_str(&format!(" ({})", e.details.join("; ")));
            }
            parts.push(s);
        }
        if parts.is_empty() {
            parts.push("no error details".into());
        }
        if let Some(t) = &self.trace_id {
            parts.push(format!("traceId {t}"));
        }
        f.write_str(&parts.join(" – "))
    }
}

impl Problem {
    /// Parses an error body leniently. Unknown shapes yield an empty problem.
    #[must_use]
    pub fn parse(body: &[u8]) -> Self {
        let Ok(v) = serde_json::from_slice::<serde_json::Value>(body) else {
            return Self::default();
        };
        let text = |v: &serde_json::Value| v.as_str().map(|s| truncate(s, 500));
        let list = |v: &serde_json::Value| -> Vec<String> {
            v.as_array()
                .map(|a| a.iter().filter_map(text).collect())
                .unwrap_or_default()
        };
        let mut p = Self {
            title: text(&v["title"]),
            detail: text(&v["detail"]),
            trace_id: text(&v["traceId"]),
            errors: Vec::new(),
        };
        if let Some(errs) = v["errors"].as_array() {
            for e in errs {
                p.errors.push(ProblemItem {
                    code: e["code"].as_i64(),
                    description: text(&e["description"]),
                    details: list(&e["details"]),
                });
            }
        }
        // Legacy format: {"exception": {"exceptionDetailList": [...], "serviceCode": ...}}
        if let Some(errs) = v["exception"]["exceptionDetailList"].as_array() {
            for e in errs {
                p.errors.push(ProblemItem {
                    code: e["exceptionCode"].as_i64(),
                    description: text(&e["exceptionDescription"]),
                    details: list(&e["details"]),
                });
            }
            p.trace_id = p.trace_id.or_else(|| text(&v["exception"]["serviceCode"]));
        }
        // 429 legacy format: {"status": {"code": 429, "description": ..., "details": [...]}}
        if v["status"].is_object() {
            p.title = p.title.or_else(|| text(&v["status"]["description"]));
            let details = list(&v["status"]["details"]);
            if !details.is_empty() {
                p.detail = p.detail.or_else(|| Some(details.join("; ")));
            }
        }
        p
    }
}

fn truncate(s: &str, max: usize) -> String {
    let mut out: String = s.chars().filter(|c| !c.is_control()).take(max).collect();
    if s.chars().count() > max {
        out.push('…');
    }
    out
}

/// A client for one KSeF environment. Every request goes through the profile's [`RateLimiter`].
#[derive(Debug, Clone)]
pub struct ApiClient {
    base_url: String,
    http: reqwest::Client,
    limiter: RateLimiter,
}

/// A request body.
enum Body<'a, B: ?Sized> {
    Json(&'a B),
    Xml(&'a str),
}

/// Status, `Retry-After` seconds and body of one response.
struct RawResponse {
    status: reqwest::StatusCode,
    retry_after: Option<u64>,
    body: Vec<u8>,
}

impl ApiClient {
    /// Creates a client for `environment` (fixed base URL, HTTPS only) that spends the budget
    /// tracked by `limiter`.
    ///
    /// # Errors
    /// [`ApiError::Transport`] if the HTTP client cannot be built.
    pub fn new(environment: Environment, limiter: RateLimiter) -> Result<Self, ApiError> {
        Self::build(environment.base_url().to_owned(), true, limiter)
    }

    /// A client for the in-process mock server used by unit tests (plain HTTP on localhost).
    #[cfg(test)]
    pub(crate) fn for_tests(base_url: String, limiter: RateLimiter) -> Self {
        Self::build(base_url, false, limiter).expect("test client")
    }

    fn build(base_url: String, https_only: bool, limiter: RateLimiter) -> Result<Self, ApiError> {
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
        headers.insert(
            "X-Error-Format",
            HeaderValue::from_static("problem-details"),
        );
        let http = reqwest::Client::builder()
            .user_agent(concat!("ksef-mcp/", env!("CARGO_PKG_VERSION")))
            .default_headers(headers)
            .https_only(https_only)
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(60))
            .build()
            .map_err(|e| ApiError::Transport {
                endpoint: "client setup",
                message: e.to_string(),
            })?;
        Ok(Self {
            base_url,
            http,
            limiter,
        })
    }

    /// The rate limiter this client spends.
    #[must_use]
    pub fn limiter(&self) -> &RateLimiter {
        &self.limiter
    }

    /// Base URL of the environment.
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Calls a `GET` endpoint and decodes the JSON response.
    ///
    /// # Errors
    /// Any [`ApiError`].
    pub async fn get<R: DeserializeOwned>(
        &self,
        endpoint: Endpoint,
        params: &[&str],
        bearer: Option<&SecretString>,
    ) -> Result<R, ApiError> {
        self.call::<(), R>(endpoint, params, None, bearer).await
    }

    /// Calls a `POST` endpoint with an XML body (`application/xml`) and decodes the JSON response.
    /// Used only for the XAdES-signed authentication request.
    ///
    /// # Errors
    /// Any [`ApiError`].
    pub async fn post_xml<R: DeserializeOwned>(
        &self,
        endpoint: Endpoint,
        xml: &str,
    ) -> Result<R, ApiError> {
        self.call::<(), R>(endpoint, &[], Some(Body::Xml(xml)), None)
            .await
    }

    /// Calls a `POST` endpoint with an optional JSON body and decodes the JSON response.
    ///
    /// # Errors
    /// Any [`ApiError`].
    pub async fn post<B: Serialize + ?Sized, R: DeserializeOwned>(
        &self,
        endpoint: Endpoint,
        body: Option<&B>,
        bearer: Option<&SecretString>,
    ) -> Result<R, ApiError> {
        self.call(endpoint, &[], body.map(Body::Json), bearer).await
    }

    async fn call<B: Serialize + ?Sized, R: DeserializeOwned>(
        &self,
        endpoint: Endpoint,
        params: &[&str],
        body: Option<Body<'_, B>>,
        bearer: Option<&SecretString>,
    ) -> Result<R, ApiError> {
        let name = endpoint.path_template();
        let url = format!("{}{}", self.base_url, fill_path(endpoint, params)?);
        let mut retried = false;
        let resp = loop {
            self.limiter.acquire(endpoint).await?;
            let resp = self
                .send_once(endpoint, &url, body.as_ref(), bearer)
                .await?;
            if resp.status.as_u16() != 429 {
                break resp;
            }
            // KSeF refused the request, so retrying is safe, even for POST. The block is shared
            // with every process of the profile. Retry once if the wait is short (ADR-0013).
            let wait = resp.retry_after.unwrap_or(DEFAULT_429_BLOCK_SECS);
            self.limiter.block(endpoint, wait).await?;
            if retried || u128::from(wait) * 1000 > self.limiter.max_wait().as_millis() {
                return Err(ApiError::RateLimited {
                    endpoint: name,
                    retry_after: resp.retry_after,
                    detail: Problem::parse(&resp.body).to_string(),
                });
            }
            tracing::info!(
                endpoint = name,
                wait_s = wait,
                "KSeF returned 429; retrying once"
            );
            retried = true;
        };

        if resp.status.is_success() {
            return serde_json::from_slice(&resp.body).map_err(|e| ApiError::Decode {
                endpoint: name,
                message: e.to_string(),
            });
        }
        Err(ApiError::Http {
            endpoint: name,
            status: resp.status.as_u16(),
            problem: Problem::parse(&resp.body),
        })
    }

    async fn send_once<B: Serialize + ?Sized>(
        &self,
        endpoint: Endpoint,
        url: &str,
        body: Option<&Body<'_, B>>,
        bearer: Option<&SecretString>,
    ) -> Result<RawResponse, ApiError> {
        let name = endpoint.path_template();
        let mut req = match endpoint.method() {
            Method::Get => self.http.get(url),
            Method::Post => self.http.post(url),
        };
        match body {
            Some(Body::Json(b)) => req = req.json(b),
            Some(Body::Xml(xml)) => {
                req = req
                    .header(CONTENT_TYPE, HeaderValue::from_static("application/xml"))
                    .body((*xml).to_owned());
            }
            None => {}
        }
        if let Some(token) = bearer {
            let value = token.expose(|t| {
                let line = Zeroizing::new(format!("Bearer {t}"));
                HeaderValue::from_str(&line)
            });
            let mut value = value.map_err(|_| ApiError::Decode {
                endpoint: name,
                message: "access token contains invalid header characters".into(),
            })?;
            value.set_sensitive(true);
            req = req.header(AUTHORIZATION, value);
        }

        let resp = req.send().await.map_err(|e| ApiError::Transport {
            endpoint: name,
            message: e.without_url().to_string(),
        })?;
        let status = resp.status();
        // MF documents `Retry-After` in seconds; an HTTP date is treated as missing.
        let retry_after = resp
            .headers()
            .get(RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<u64>().ok());
        tracing::debug!(endpoint = name, status = status.as_u16(), "KSeF response");
        let body = read_limited(resp, name).await?;
        Ok(RawResponse {
            status,
            retry_after,
            body,
        })
    }
}

async fn read_limited(
    mut resp: reqwest::Response,
    name: &'static str,
) -> Result<Vec<u8>, ApiError> {
    let mut out = Vec::new();
    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                if out.len() + chunk.len() > MAX_JSON_BODY {
                    return Err(ApiError::Decode {
                        endpoint: name,
                        message: format!("response larger than {MAX_JSON_BODY} bytes"),
                    });
                }
                out.extend_from_slice(&chunk);
            }
            Ok(None) => return Ok(out),
            Err(e) => {
                return Err(ApiError::Transport {
                    endpoint: name,
                    message: e.without_url().to_string(),
                });
            }
        }
    }
}

/// Substitutes `{…}` placeholders in order. Parameters must match `[A-Za-z0-9-]{1,64}`.
fn fill_path(endpoint: Endpoint, params: &[&str]) -> Result<String, ApiError> {
    let template = endpoint.path_template();
    let bad = ApiError::BadParam { endpoint: template };
    let mut out = String::with_capacity(template.len() + 40);
    let mut rest = template;
    let mut params = params.iter();
    while let Some(start) = rest.find('{') {
        let end = rest[start..]
            .find('}')
            .map(|e| start + e)
            .ok_or(ApiError::BadParam { endpoint: template })?;
        let p = params
            .next()
            .ok_or(ApiError::BadParam { endpoint: template })?;
        let valid = !p.is_empty()
            && p.len() <= 64
            && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
        if !valid {
            return Err(bad);
        }
        out.push_str(&rest[..start]);
        out.push_str(p);
        rest = &rest[end + 1..];
    }
    if params.next().is_some() {
        return Err(bad);
    }
    out.push_str(rest);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_parameters_are_validated() {
        assert_eq!(
            fill_path(
                Endpoint::AuthStatusRev2,
                &["20250514-AU-2DFC46C000-3AC6D5877F-D4"]
            )
            .expect("valid"),
            "/auth/rev2/20250514-AU-2DFC46C000-3AC6D5877F-D4"
        );
        assert_eq!(
            fill_path(Endpoint::AuthChallenge, &[]).expect("no params"),
            "/auth/challenge"
        );
        for bad in ["", "../x", "a/b", "a?b", "a b", "%2e"] {
            assert!(
                fill_path(Endpoint::InvoiceDownload, &[bad]).is_err(),
                "{bad:?}"
            );
        }
        assert!(fill_path(Endpoint::InvoiceDownload, &[]).is_err());
        assert!(fill_path(Endpoint::AuthChallenge, &["x"]).is_err());
    }

    #[test]
    fn problem_formats_are_parsed() {
        let p = Problem::parse(br#"{"title":"Bad Request","status":400,"detail":"x","errors":[{"code":21470,"description":"Unknown key","details":["d1"]}],"traceId":"abc"}"#);
        assert_eq!(p.errors[0].code, Some(21470));
        assert_eq!(p.trace_id.as_deref(), Some("abc"));
        let shown = p.to_string();
        assert!(shown.contains("[21470] Unknown key (d1)"), "{shown}");

        let p = Problem::parse(br#"{"exception":{"exceptionDetailList":[{"exceptionCode":21405,"exceptionDescription":"Walidacja","details":["x"]}],"serviceCode":"svc"}}"#);
        assert_eq!(p.errors[0].code, Some(21405));
        assert_eq!(p.trace_id.as_deref(), Some("svc"));

        let p = Problem::parse(
            r#"{"status":{"code":429,"description":"Too Many Requests","details":["Spróbuj ponownie po 30 sekundach."]}}"#
                .as_bytes(),
        );
        assert_eq!(p.title.as_deref(), Some("Too Many Requests"));
        assert!(p.detail.as_deref().is_some_and(|d| d.contains("30")));

        assert_eq!(Problem::parse(b"<html>"), Problem::default());
    }
}

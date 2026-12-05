//! Effective API rate limits as reported by `GET /rate-limits` (ADR-0010).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::Endpoint;
use crate::auth::Session;
use crate::http::{ApiClient, ApiError};

/// Limits of one endpoint group. KSeF reports `-1` for a disabled limit (seen live for the
/// `global` group on 2026-12-05), so values are signed; negative means "no limit".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LimitValues {
    /// Requests per second.
    pub per_second: i32,
    /// Requests per minute.
    pub per_minute: i32,
    /// Requests per hour.
    pub per_hour: i32,
}

/// Limits by group name (e.g. `invoiceMetadata`, `invoiceExport`, `invoiceDownload`).
pub type RateLimits = BTreeMap<String, LimitValues>;

/// Groups this project uses for invoice reads.
pub const READ_GROUPS: [&str; 4] = [
    "invoiceMetadata",
    "invoiceExport",
    "invoiceExportStatus",
    "invoiceDownload",
];

/// Fetches the limits in effect for the session's context and hands them to the client's rate
/// limiter, which lowers its built-in limits where KSeF reports lower ones. Also proves the access
/// token works.
///
/// # Errors
/// Any [`ApiError`].
pub async fn fetch(api: &ApiClient, session: &Session) -> Result<RateLimits, ApiError> {
    let limits: RateLimits = api
        .get(Endpoint::RateLimits, &[], Some(session.access_token()))
        .await?;
    api.limiter().record_server_limits(limits.clone()).await?;
    Ok(limits)
}

/// Runs [`fetch`] if the last cross-check is more than a day old (ADR-0010). Call it after
/// authenticating, before spending the invoice budgets.
///
/// # Errors
/// Any [`ApiError`].
pub async fn cross_check_if_due(api: &ApiClient, session: &Session) -> Result<(), ApiError> {
    if api.limiter().server_check_due().await? {
        fetch(api, session).await?;
    }
    Ok(())
}

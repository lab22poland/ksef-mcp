//! The closed list of KSeF API endpoints this project may call (ADR-0004).
//!
//! The HTTP layer accepts only an [`Endpoint`], never a raw path. Adding a variant here needs a new
//! ADR. Write endpoints (sending invoices, permissions, tokens, certificates, session termination)
//! must never be added.

/// HTTP methods used by the allowed endpoints. There is deliberately no `PUT`, `PATCH` or `DELETE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    /// HTTP `GET`.
    Get,
    /// HTTP `POST`, used only for authentication, the metadata query and starting an export.
    Post,
}

impl Method {
    /// Lower-case name, as used for operation keys in the OpenAPI document.
    #[must_use]
    pub const fn as_openapi_key(self) -> &'static str {
        match self {
            Self::Get => "get",
            Self::Post => "post",
        }
    }
}

/// Every KSeF API operation this project is allowed to call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Endpoint {
    /// `POST /auth/challenge`
    AuthChallenge,
    /// `POST /auth/ksef-token`
    AuthKsefToken,
    /// `POST /auth/xades-signature` (ADR-0017)
    AuthXadesSignature,
    /// `GET /auth/rev2/{referenceNumber}`
    AuthStatusRev2,
    /// `POST /auth/token/redeem`
    AuthRedeem,
    /// `POST /auth/token/refresh`
    AuthRefresh,
    /// `GET /security/public-key-certificates`
    PublicKeyCertificates,
    /// `POST /invoices/query/metadata`
    InvoiceMetadataQuery,
    /// `GET /invoices/ksef/{ksefNumber}`
    InvoiceDownload,
    /// `POST /invoices/exports`
    InvoiceExportStart,
    /// `GET /invoices/exports/{referenceNumber}`
    InvoiceExportStatus,
    /// `GET /rate-limits`
    RateLimits,
}

impl Endpoint {
    /// All allowed endpoints.
    pub const ALL: [Self; 12] = [
        Self::AuthChallenge,
        Self::AuthKsefToken,
        Self::AuthXadesSignature,
        Self::AuthStatusRev2,
        Self::AuthRedeem,
        Self::AuthRefresh,
        Self::PublicKeyCertificates,
        Self::InvoiceMetadataQuery,
        Self::InvoiceDownload,
        Self::InvoiceExportStart,
        Self::InvoiceExportStatus,
        Self::RateLimits,
    ];

    /// HTTP method of the operation.
    #[must_use]
    pub const fn method(self) -> Method {
        match self {
            Self::AuthChallenge
            | Self::AuthKsefToken
            | Self::AuthXadesSignature
            | Self::AuthRedeem
            | Self::AuthRefresh
            | Self::InvoiceMetadataQuery
            | Self::InvoiceExportStart => Method::Post,
            Self::AuthStatusRev2
            | Self::PublicKeyCertificates
            | Self::InvoiceDownload
            | Self::InvoiceExportStatus
            | Self::RateLimits => Method::Get,
        }
    }

    /// Path template relative to the environment base URL, exactly as in the OpenAPI document.
    #[must_use]
    pub const fn path_template(self) -> &'static str {
        match self {
            Self::AuthChallenge => "/auth/challenge",
            Self::AuthKsefToken => "/auth/ksef-token",
            Self::AuthXadesSignature => "/auth/xades-signature",
            Self::AuthStatusRev2 => "/auth/rev2/{referenceNumber}",
            Self::AuthRedeem => "/auth/token/redeem",
            Self::AuthRefresh => "/auth/token/refresh",
            Self::PublicKeyCertificates => "/security/public-key-certificates",
            Self::InvoiceMetadataQuery => "/invoices/query/metadata",
            Self::InvoiceDownload => "/invoices/ksef/{ksefNumber}",
            Self::InvoiceExportStart => "/invoices/exports",
            Self::InvoiceExportStatus => "/invoices/exports/{referenceNumber}",
            Self::RateLimits => "/rate-limits",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    const SNAPSHOT: &str = include_str!("../../../docs/upstream/openapi-prod-2026-12-05.json");

    fn spec() -> Value {
        serde_json::from_str(SNAPSHOT).expect("OpenAPI snapshot is valid JSON")
    }

    fn operation(spec: &Value, endpoint: Endpoint) -> &Value {
        let op = &spec["paths"][endpoint.path_template()][endpoint.method().as_openapi_key()];
        assert!(
            op.is_object(),
            "{endpoint:?} is not in the OpenAPI snapshot"
        );
        op
    }

    #[test]
    fn every_endpoint_exists_in_the_snapshot_and_is_not_deprecated() {
        let spec = spec();
        for endpoint in Endpoint::ALL {
            let op = operation(&spec, endpoint);
            assert_ne!(
                op["deprecated"],
                Value::Bool(true),
                "{endpoint:?} is deprecated"
            );
        }
    }

    #[test]
    fn no_endpoint_requires_more_than_invoice_read() {
        let spec = spec();
        for endpoint in Endpoint::ALL {
            let op = operation(&spec, endpoint);
            match &op["x-required-permissions"] {
                Value::Null => {}
                Value::Array(perms) => {
                    assert!(
                        perms.iter().all(|p| p == "InvoiceRead"),
                        "{endpoint:?} requires {perms:?}"
                    );
                }
                other => panic!("{endpoint:?}: unexpected x-required-permissions {other}"),
            }
        }
    }

    #[test]
    fn all_lists_every_variant_once() {
        let mut seen = std::collections::HashSet::new();
        for endpoint in Endpoint::ALL {
            assert!(seen.insert(endpoint), "{endpoint:?} listed twice");
        }
        assert_eq!(seen.len(), Endpoint::ALL.len());
    }
}

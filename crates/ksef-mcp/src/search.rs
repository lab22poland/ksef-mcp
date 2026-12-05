//! `search_invoices`: filters over the local store (design §4). No network access.

use std::cmp::Ordering;

use ksef_core::decimal;
use ksef_core::store::StoredInvoice;
use ksef_core::text::clean;
use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize};

use crate::view::{InvoiceSummary, NAME_CHARS, RoleName};

/// Default page size.
pub(crate) const DEFAULT_LIMIT: usize = 50;
/// Largest page size.
pub(crate) const MAX_LIMIT: usize = 100;

/// Sort order of the results.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Order {
    /// Latest issue date first (default).
    #[default]
    NewestFirst,
    /// Earliest issue date first.
    OldestFirst,
}

/// Accepts a decimal as a JSON string (`"1230.10"`) or number (`1230.1`).
fn decimal_text<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Raw {
        Text(String),
        Number(serde_json::Number),
    }
    let text = match Option::<Raw>::deserialize(d)? {
        None => return Ok(None),
        Some(Raw::Text(s)) => s,
        Some(Raw::Number(n)) => n.to_string(),
    };
    if decimal::parse(&text).is_none() {
        return Err(serde::de::Error::custom(format!(
            "{text:?} is not a decimal number"
        )));
    }
    Ok(Some(text.trim().to_owned()))
}

/// Filters for `search_invoices`. All are optional and combined with AND.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct SearchParams {
    /// Profile to search. Required only when the server was started with several profiles.
    #[serde(default)]
    pub profile: Option<String>,
    /// Only invoices the profile received in this role.
    #[serde(default)]
    pub role: Option<RoleName>,
    /// Issued on or after this date (YYYY-MM-DD).
    #[serde(default)]
    #[schemars(with = "Option<String>")]
    pub issued_from: Option<jiff::civil::Date>,
    /// Issued on or before this date (YYYY-MM-DD).
    #[serde(default)]
    #[schemars(with = "Option<String>")]
    pub issued_to: Option<jiff::civil::Date>,
    /// Seller NIP (exact).
    #[serde(default)]
    pub seller_nip: Option<String>,
    /// Buyer NIP or other buyer identifier (exact).
    #[serde(default)]
    pub buyer_nip: Option<String>,
    /// Text the invoice number contains (case-insensitive).
    #[serde(default)]
    pub invoice_number: Option<String>,
    /// Text the seller or buyer name contains (case-insensitive).
    #[serde(default)]
    pub name: Option<String>,
    /// KSeF invoice type, e.g. `Vat`, `Kor`, `Zal` (case-insensitive).
    #[serde(default)]
    pub invoice_type: Option<String>,
    /// Currency code, e.g. `PLN`, `EUR` (case-insensitive).
    #[serde(default)]
    pub currency: Option<String>,
    /// Smallest gross amount (in the invoice currency), as a decimal string such as "1000.00".
    #[serde(default, deserialize_with = "decimal_text")]
    #[schemars(with = "Option<String>")]
    pub gross_min: Option<String>,
    /// Largest gross amount (in the invoice currency), as a decimal string such as "5000".
    #[serde(default, deserialize_with = "decimal_text")]
    #[schemars(with = "Option<String>")]
    pub gross_max: Option<String>,
    /// Sort order (default `newest_first`, then by KSeF number).
    #[serde(default)]
    pub order: Order,
    /// Results to skip (default 0).
    #[serde(default)]
    pub offset: Option<usize>,
    /// Page size (default 50, at most 100).
    #[serde(default)]
    pub limit: Option<usize>,
}

/// A page of matching invoices.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub(crate) struct SearchResult {
    /// Profile searched.
    pub profile: String,
    /// Whether the profile has been synced at least once. If false, run `sync` first.
    pub synced: bool,
    /// Number of matching invoices in total.
    pub total: usize,
    /// Results skipped.
    pub offset: usize,
    /// Page size used.
    pub limit: usize,
    /// Offset of the next page, if there are more results.
    pub next_offset: Option<usize>,
    /// Matching invoices on this page.
    pub invoices: Vec<InvoiceSummary>,
}

fn lower(s: &str) -> String {
    clean(s, NAME_CHARS).text.to_lowercase()
}

fn contains(hay: Option<&str>, needle: &str) -> bool {
    hay.is_some_and(|h| clean(h, NAME_CHARS).text.to_lowercase().contains(needle))
}

fn eq_ci(a: Option<&str>, b: &str) -> bool {
    a.is_some_and(|a| a.trim().eq_ignore_ascii_case(b.trim()))
}

fn in_range(amount: Option<&str>, min: Option<&str>, max: Option<&str>) -> bool {
    if min.is_none() && max.is_none() {
        return true;
    }
    let Some(amount) = amount else {
        return false;
    };
    let ok = |bound: Option<&str>, reject: Ordering| {
        bound.is_none_or(|b| decimal::compare(amount, b).is_some_and(|o| o != reject))
    };
    ok(min, Ordering::Less) && ok(max, Ordering::Greater)
}

/// Filters, sorts and pages `invoices`.
///
/// # Errors
/// A message for invalid parameters or unreadable stored metadata.
pub(crate) fn search(
    profile: &str,
    synced: bool,
    invoices: Vec<StoredInvoice>,
    p: &SearchParams,
) -> Result<SearchResult, String> {
    if let (Some(from), Some(to)) = (p.issued_from, p.issued_to)
        && from > to
    {
        return Err(format!("issued_from {from} is after issued_to {to}"));
    }
    if let (Some(min), Some(max)) = (&p.gross_min, &p.gross_max)
        && decimal::compare(min, max) == Some(Ordering::Greater)
    {
        return Err(format!("gross_min {min} is greater than gross_max {max}"));
    }
    let limit = p.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT);
    let offset = p.offset.unwrap_or(0);
    let number = p.invoice_number.as_deref().map(lower);
    let name = p.name.as_deref().map(lower);
    let role = p.role.map(ksef_core::Role::from);

    let mut rows = Vec::new();
    for inv in invoices {
        if p.issued_from.is_some_and(|d| inv.issue_date < d)
            || p.issued_to.is_some_and(|d| inv.issue_date > d)
            || role.is_some_and(|r| !inv.roles.contains(&r))
        {
            continue;
        }
        let s = inv.summary().map_err(|e| e.to_string())?;
        let keep = p
            .seller_nip
            .as_deref()
            .is_none_or(|n| s.seller_nip.as_deref().is_some_and(|v| v == n.trim()))
            && p.buyer_nip
                .as_deref()
                .is_none_or(|n| s.buyer_id.as_deref().is_some_and(|v| v == n.trim()))
            && number
                .as_deref()
                .is_none_or(|n| contains(s.invoice_number.as_deref(), n))
            && name.as_deref().is_none_or(|n| {
                contains(s.seller_name.as_deref(), n) || contains(s.buyer_name.as_deref(), n)
            })
            && p.invoice_type
                .as_deref()
                .is_none_or(|t| eq_ci(s.invoice_type.as_deref(), t))
            && p.currency
                .as_deref()
                .is_none_or(|c| eq_ci(s.currency.as_deref(), c))
            && in_range(
                s.gross_amount.as_deref(),
                p.gross_min.as_deref(),
                p.gross_max.as_deref(),
            );
        if keep {
            rows.push((s, inv.roles));
        }
    }
    rows.sort_by(|(a, _), (b, _)| {
        let o = (a.issue_date, &a.ksef_number).cmp(&(b.issue_date, &b.ksef_number));
        match p.order {
            Order::OldestFirst => o,
            Order::NewestFirst => o.reverse(),
        }
    });
    let total = rows.len();
    let invoices: Vec<InvoiceSummary> = rows
        .iter()
        .skip(offset)
        .take(limit)
        .map(|(s, r)| InvoiceSummary::new(s, r))
        .collect();
    let end = offset.saturating_add(invoices.len());
    Ok(SearchResult {
        profile: profile.to_owned(),
        synced,
        total,
        offset,
        limit,
        next_offset: (end < total).then_some(end),
        invoices,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn amount_range_compares_decimal_text() {
        assert!(in_range(Some("1230.10"), Some("1230.1"), Some("1230.10")));
        assert!(!in_range(Some("1230.09"), Some("1230.1"), None));
        assert!(!in_range(Some("5000.01"), None, Some("5000")));
        assert!(in_range(None, None, None));
        assert!(!in_range(None, Some("0"), None), "no amount, filter set");
        assert!(!in_range(Some("x"), Some("0"), None), "unparsable amount");
    }

    #[test]
    fn decimal_params_accept_strings_and_numbers() {
        let p: SearchParams = serde_json::from_value(
            serde_json::json!({"gross_min": 1230.1, "gross_max": "2000.00"}),
        )
        .expect("params");
        assert_eq!(p.gross_min.as_deref(), Some("1230.1"));
        assert_eq!(p.gross_max.as_deref(), Some("2000.00"));
        assert!(
            serde_json::from_value::<SearchParams>(serde_json::json!({"gross_min": "1,5"}))
                .is_err()
        );
        assert!(serde_json::from_value::<SearchParams>(serde_json::json!({"unknown": 1})).is_err());
    }
}

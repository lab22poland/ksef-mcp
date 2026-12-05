//! Summary of a stored `InvoiceMetadata` object, for listing and searching (design §3, §4).
//!
//! The store keeps each metadata object byte for byte. This module reads the handful of fields a
//! list shows. Amounts are returned as their original JSON number text (`1230.10` stays
//! `1230.10`), never as floats. Names are seller-controlled text.

use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;

/// Key fields of one invoice from the KSeF metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Summary {
    /// KSeF number.
    pub ksef_number: String,
    /// Invoice number given by the seller (`invoiceNumber`), untrusted text.
    pub invoice_number: Option<String>,
    /// Issue date.
    pub issue_date: jiff::civil::Date,
    /// KSeF invoice type (`Vat`, `Kor`, `Zal`, …).
    pub invoice_type: Option<String>,
    /// Form system code (`FA (3)`, `PEF (3)`, …).
    pub form: Option<String>,
    /// Seller NIP.
    pub seller_nip: Option<String>,
    /// Seller name, untrusted text.
    pub seller_name: Option<String>,
    /// Buyer identifier type (`Nip`, `VatUe`, `Other`, `None`).
    pub buyer_id_type: Option<String>,
    /// Buyer identifier.
    pub buyer_id: Option<String>,
    /// Buyer name, untrusted text.
    pub buyer_name: Option<String>,
    /// Currency code.
    pub currency: Option<String>,
    /// Net amount, original number text.
    pub net_amount: Option<String>,
    /// Gross amount, original number text.
    pub gross_amount: Option<String>,
    /// VAT amount in PLN, original number text.
    pub vat_amount: Option<String>,
    /// `PermanentStorage` date.
    pub permanent_storage_date: Option<jiff::Timestamp>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Raw<'a> {
    ksef_number: String,
    issue_date: jiff::civil::Date,
    #[serde(default)]
    invoice_number: Option<String>,
    #[serde(default)]
    invoice_type: Option<String>,
    #[serde(default)]
    form_code: Option<FormCode>,
    #[serde(default)]
    seller: Option<Seller>,
    #[serde(default)]
    buyer: Option<Buyer>,
    #[serde(default)]
    currency: Option<String>,
    #[serde(default, borrow)]
    net_amount: Option<&'a RawValue>,
    #[serde(default, borrow)]
    gross_amount: Option<&'a RawValue>,
    #[serde(default, borrow)]
    vat_amount: Option<&'a RawValue>,
    #[serde(default)]
    permanent_storage_date: Option<jiff::Timestamp>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FormCode {
    #[serde(default)]
    system_code: Option<String>,
}

#[derive(Deserialize)]
struct Seller {
    #[serde(default)]
    nip: Option<String>,
    #[serde(default)]
    name: Option<String>,
}

#[derive(Deserialize)]
struct Buyer {
    #[serde(default)]
    identifier: Option<BuyerId>,
    #[serde(default)]
    name: Option<String>,
}

#[derive(Deserialize)]
struct BuyerId {
    #[serde(default, rename = "type")]
    kind: Option<String>,
    #[serde(default)]
    value: Option<String>,
}

/// Number text of a JSON number; `None` for `null` or a non-number.
fn number_text(v: Option<&RawValue>) -> Option<String> {
    let t = v?.get().trim();
    t.starts_with(|c: char| c == '-' || c.is_ascii_digit())
        .then(|| t.to_owned())
}

/// Reads the summary of one `InvoiceMetadata` object.
///
/// # Errors
/// The JSON error if the object lacks `ksefNumber` or `issueDate`, or a field has the wrong type.
pub fn summarise(metadata: &RawValue) -> Result<Summary, serde_json::Error> {
    let r: Raw<'_> = serde_json::from_str(metadata.get())?;
    let (seller_nip, seller_name) = r.seller.map_or((None, None), |s| (s.nip, s.name));
    let (buyer_id_type, buyer_id, buyer_name) = r.buyer.map_or((None, None, None), |b| {
        let (t, v) = b.identifier.map_or((None, None), |i| (i.kind, i.value));
        (t, v, b.name)
    });
    Ok(Summary {
        ksef_number: r.ksef_number,
        invoice_number: r.invoice_number,
        issue_date: r.issue_date,
        invoice_type: r.invoice_type,
        form: r.form_code.and_then(|f| f.system_code),
        seller_nip,
        seller_name,
        buyer_id_type,
        buyer_id,
        buyer_name,
        currency: r.currency,
        net_amount: number_text(r.net_amount),
        gross_amount: number_text(r.gross_amount),
        vat_amount: number_text(r.vat_amount),
        permanent_storage_date: r.permanent_storage_date,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const META: &str = r#"{"ksefNumber":"5265877635-20261101-0100001AF629-AF","invoiceNumber":"FV/1/11","issueDate":"2026-11-01","invoicingDate":"2026-11-01T10:00:00+01:00","acquisitionDate":"2026-11-01T10:00:01+01:00","permanentStorageDate":"2026-11-01T10:00:02.123+01:00","seller":{"nip":"5265877635","name":"Seller"},"buyer":{"identifier":{"type":"Nip","value":"6772381519"},"name":"Buyer"},"netAmount":1000.10,"grossAmount":1230.1,"vatAmount":230.00,"currency":"PLN","invoicingMode":"Online","invoiceType":"Vat","formCode":{"systemCode":"FA (3)","schemaVersion":"1-0E","value":"FA"},"isSelfInvoicing":false,"hasAttachment":false,"invoiceHash":"x"}"#;

    #[test]
    fn summarises_with_amount_text_kept() {
        let raw: Box<RawValue> = serde_json::from_str(META).expect("raw");
        let s = summarise(&raw).expect("summary");
        assert_eq!(s.ksef_number, "5265877635-20261101-0100001AF629-AF");
        assert_eq!(s.invoice_number.as_deref(), Some("FV/1/11"));
        assert_eq!(s.issue_date, jiff::civil::date(2026, 11, 1));
        assert_eq!(s.invoice_type.as_deref(), Some("Vat"));
        assert_eq!(s.form.as_deref(), Some("FA (3)"));
        assert_eq!(s.seller_nip.as_deref(), Some("5265877635"));
        assert_eq!(s.buyer_id_type.as_deref(), Some("Nip"));
        assert_eq!(s.buyer_id.as_deref(), Some("6772381519"));
        assert_eq!(s.net_amount.as_deref(), Some("1000.10"));
        assert_eq!(s.gross_amount.as_deref(), Some("1230.1"));
        assert_eq!(s.vat_amount.as_deref(), Some("230.00"));
        assert!(s.permanent_storage_date.is_some());
    }

    #[test]
    fn tolerates_missing_optional_fields() {
        let raw: Box<RawValue> = serde_json::from_str(
            r#"{"ksefNumber":"5265877635-20261101-0100001AF629-AF","issueDate":"2026-11-01","grossAmount":null,"buyer":{"identifier":{"type":"None"}}}"#,
        )
        .expect("raw");
        let s = summarise(&raw).expect("summary");
        assert_eq!(s.gross_amount, None);
        assert_eq!(s.buyer_id_type.as_deref(), Some("None"));
        assert_eq!(s.buyer_id, None);
        assert_eq!(s.seller_nip, None);
    }
}

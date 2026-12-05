//! FA(2)/FA(3) key-field parser (design §2.9).
//!
//! Reads the few fields a person or an agent needs to recognise an invoice, from the XML stored
//! by the sync. `roxmltree` parses the document with DTDs refused (its default, set explicitly
//! here) and a node limit; the input is capped at [`MAX_XML`]. Element names are matched with
//! their namespace, so only the FA(2) and FA(3) namespaces are accepted. Amounts and dates stay
//! the original text: nothing is converted to a float or reformatted.
//!
//! Everything returned here is seller-controlled text. The MCP server groups, caps and sanitises
//! it before handing it to an agent (ADR-0011); this module returns it unchanged.

use roxmltree::{Document, Node, ParsingOptions};
use serde::Serialize;

/// Largest invoice XML accepted (KSeF accepts invoices of up to 3 MB).
pub const MAX_XML: usize = 4 * 1024 * 1024;
/// Most line items returned when lines are requested.
pub const MAX_LINES: usize = 100;
/// Node limit for the parser; a 4 MB invoice has far fewer nodes.
const NODES_LIMIT: u32 = 1_000_000;

/// Namespace of FA(2) (`KodFormularza kodSystemowy="FA (2)"`).
pub const NS_FA2: &str = "http://crd.gov.pl/wzor/2023/06/29/12648/";
/// Namespace of FA(3) (`KodFormularza kodSystemowy="FA (3)"`).
pub const NS_FA3: &str = "http://crd.gov.pl/wzor/2025/06/25/13775/";

/// Errors of the parser.
#[derive(Debug, thiserror::Error)]
pub enum FaError {
    /// The file is larger than [`MAX_XML`].
    #[error("invoice XML is {0} bytes, more than the {MAX_XML}-byte limit")]
    TooLarge(usize),
    /// The file is not UTF-8.
    #[error("invoice XML is not UTF-8")]
    NotUtf8,
    /// The XML is malformed or uses a DTD.
    #[error("invoice XML does not parse: {0}")]
    Xml(String),
    /// The root element is not an FA(2)/FA(3) `Faktura`.
    #[error("not an FA(2) or FA(3) invoice (root element {0})")]
    UnsupportedSchema(String),
    /// The KSeF metadata names a form this parser does not read (`PEF (3)`, `FA_RR (1)`, …).
    #[error("form {0} is not supported; only FA (2) and FA (3) invoices are parsed")]
    UnsupportedForm(String),
    /// The XML does not match the form code in the KSeF metadata.
    #[error("the invoice XML is {xml}, but the KSeF metadata says {metadata}")]
    FormMismatch {
        /// System code in the XML.
        xml: String,
        /// System code in the metadata.
        metadata: String,
    },
}

/// Schema of the parsed invoice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Schema {
    /// FA(2), the schema used until 2026-01-31.
    #[serde(rename = "FA (2)")]
    Fa2,
    /// FA(3), mandatory from 2026-02-01.
    #[serde(rename = "FA (3)")]
    Fa3,
}

impl Schema {
    /// The `kodSystemowy` value of the schema, as in the KSeF metadata `formCode.systemCode`.
    #[must_use]
    pub const fn system_code(self) -> &'static str {
        match self {
            Self::Fa2 => "FA (2)",
            Self::Fa3 => "FA (3)",
        }
    }

    fn namespace(self) -> &'static str {
        match self {
            Self::Fa2 => NS_FA2,
            Self::Fa3 => NS_FA3,
        }
    }
}

/// How a party is identified (`DaneIdentyfikacyjne`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case", tag = "type")]
pub enum PartyId {
    /// Polish NIP.
    Nip {
        /// The NIP as written.
        value: String,
    },
    /// Internal identifier (`IDWew`, NIP + 5 digits; `Podmiot3` only).
    InternalId {
        /// The identifier as written.
        value: String,
    },
    /// EU VAT number (`KodUE` + `NrVatUE`).
    VatUe {
        /// Country prefix.
        country_code: String,
        /// Number without the prefix.
        value: String,
    },
    /// Other identifier (`KodKraju` + `NrID`).
    Other {
        /// Country code, if given.
        country_code: Option<String>,
        /// The identifier.
        value: String,
    },
    /// No identifier (`BrakID`).
    None,
}

/// A party on the invoice (`Podmiot1`, `Podmiot2`, `Podmiot3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Party {
    /// Identifier, if the element has one.
    pub id: Option<PartyId>,
    /// Name (`Nazwa`), untrusted text.
    pub name: Option<String>,
    /// Country of the address (`Adres/KodKraju`).
    pub country: Option<String>,
}

/// A third party (`Podmiot3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ThirdParty {
    /// Identity.
    #[serde(flatten)]
    pub party: Party,
    /// Role code (`Rola`: 1 factor, 2 recipient, …), if given.
    pub role: Option<String>,
    /// Description of another role (`OpisRoli`, with `RolaInna`), untrusted text.
    pub role_description: Option<String>,
}

/// One amount field, such as `P_13_1` (net at the basic rate) or `P_14_1` (its VAT).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Amount {
    /// Element name.
    pub field: String,
    /// Decimal text as written in the XML.
    pub value: String,
}

/// Payment terms (`Platnosc`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Payment {
    /// Whether the invoice says it is paid (`Zaplacono` = 1).
    pub paid: bool,
    /// Date of payment (`DataZaplaty`).
    pub paid_on: Option<String>,
    /// Due dates (`TerminPlatnosci/Termin`).
    pub due_dates: Vec<String>,
    /// Payment form codes (`FormaPlatnosci`: 1 cash, 6 transfer, …).
    pub forms: Vec<String>,
    /// Bank account numbers (`RachunekBankowy/NrRB`), untrusted text.
    pub bank_accounts: Vec<String>,
    /// Factor's bank account numbers (`RachunekBankowyFaktora/NrRB`), untrusted text.
    pub factor_bank_accounts: Vec<String>,
}

/// An invoice that a correction refers to (`DaneFaKorygowanej`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CorrectedInvoice {
    /// Issue date of the corrected invoice (`DataWystFaKorygowanej`).
    pub issue_date: Option<String>,
    /// Its number (`NrFaKorygowanej`).
    pub number: Option<String>,
    /// Its KSeF number (`NrKSeFFaKorygowanej`), if it was issued in KSeF.
    pub ksef_number: Option<String>,
}

/// Correction data (for `RodzajFaktury` `KOR`, `KOR_ZAL`, `KOR_ROZ`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Correction {
    /// Reason (`PrzyczynaKorekty`), untrusted text.
    pub reason: Option<String>,
    /// Type code (`TypKorekty`).
    pub kind: Option<String>,
    /// Corrected invoices.
    pub corrected: Vec<CorrectedInvoice>,
}

/// One line item (`FaWiersz`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Line {
    /// Line number (`NrWierszaFa`).
    pub number: Option<String>,
    /// Name of the goods or service (`P_7`), untrusted text.
    pub name: Option<String>,
    /// Unit (`P_8A`), untrusted text.
    pub unit: Option<String>,
    /// Quantity (`P_8B`).
    pub quantity: Option<String>,
    /// Net unit price (`P_9A`).
    pub unit_net_price: Option<String>,
    /// Net value (`P_11`).
    pub net_value: Option<String>,
    /// Gross value (`P_11A`, invoices calculated from gross).
    pub gross_value: Option<String>,
    /// VAT rate (`P_12`, e.g. `23`, `zw`, `np I`).
    pub vat_rate: Option<String>,
    /// Row showing the state before the correction (`StanPrzed` = 1). Corrections that list
    /// the data before and after as separate rows mark the "before" rows this way.
    pub before_correction: bool,
}

/// Key fields of an FA(2)/FA(3) invoice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Invoice {
    /// Schema of the XML.
    pub schema: Schema,
    /// Issue date (`P_1`).
    pub issue_date: Option<String>,
    /// Invoice number (`P_2`), untrusted text.
    pub number: Option<String>,
    /// Invoice kind (`RodzajFaktury`: `VAT`, `KOR`, `ZAL`, `ROZ`, `UPR`, `KOR_ZAL`, `KOR_ROZ`).
    pub kind: Option<String>,
    /// Currency (`KodWaluty`).
    pub currency: Option<String>,
    /// Net and VAT amounts per rate (`P_13_*`, `P_14_*`), in document order.
    pub amounts: Vec<Amount>,
    /// Gross total (`P_15`).
    pub gross_total: Option<String>,
    /// Seller (`Podmiot1`).
    pub seller: Option<Party>,
    /// Buyer (`Podmiot2`).
    pub buyer: Option<Party>,
    /// Third parties (`Podmiot3`).
    pub third_parties: Vec<ThirdParty>,
    /// Payment terms.
    pub payment: Option<Payment>,
    /// Correction data, if the invoice is a correction.
    pub correction: Option<Correction>,
    /// Number of line items (`FaWiersz`).
    pub line_count: usize,
    /// Line items, only if requested; at most [`MAX_LINES`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lines: Option<Vec<Line>>,
    /// Whether `lines` was cut at [`MAX_LINES`].
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub lines_truncated: bool,
}

/// Element helpers bound to one namespace.
#[derive(Clone, Copy)]
struct Ns(&'static str);

impl Ns {
    fn is<'a>(self, n: &Node<'a, 'a>, name: &str) -> bool {
        n.is_element() && n.tag_name().name() == name && n.tag_name().namespace() == Some(self.0)
    }

    fn child<'a>(self, n: Node<'a, 'a>, name: &str) -> Option<Node<'a, 'a>> {
        n.children().find(|c| self.is(c, name))
    }

    fn children<'a>(self, n: Node<'a, 'a>, name: &'a str) -> impl Iterator<Item = Node<'a, 'a>> {
        n.children().filter(move |c| self.is(c, name))
    }

    /// Trimmed text of a child element; `None` if missing or empty.
    fn text(self, n: Node<'_, '_>, name: &str) -> Option<String> {
        self.child(n, name).and_then(text_of)
    }

    fn path<'a>(self, n: Node<'a, 'a>, names: &[&str]) -> Option<Node<'a, 'a>> {
        names.iter().try_fold(n, |n, name| self.child(n, name))
    }
}

fn text_of(n: Node<'_, '_>) -> Option<String> {
    let t = n.text()?.trim();
    (!t.is_empty()).then(|| t.to_owned())
}

/// Parses the key fields of an invoice. Line items are included only if `include_lines`.
///
/// # Errors
/// [`FaError`] if the input is too large, not UTF-8, malformed, uses a DTD, or is not FA(2)/FA(3).
pub fn parse(xml: &[u8], include_lines: bool) -> Result<Invoice, FaError> {
    if xml.len() > MAX_XML {
        return Err(FaError::TooLarge(xml.len()));
    }
    let text = std::str::from_utf8(xml).map_err(|_| FaError::NotUtf8)?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let doc = Document::parse_with_options(
        text,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: NODES_LIMIT,
            entity_resolver: None,
        },
    )
    .map_err(|e| FaError::Xml(e.to_string()))?;
    let root = doc.root_element();
    let schema = match (root.tag_name().name(), root.tag_name().namespace()) {
        ("Faktura", Some(NS_FA3)) => Schema::Fa3,
        ("Faktura", Some(NS_FA2)) => Schema::Fa2,
        (name, ns) => {
            return Err(FaError::UnsupportedSchema(match ns {
                Some(ns) => format!("{{{ns}}}{name}"),
                None => name.to_owned(),
            }));
        }
    };
    let ns = Ns(schema.namespace());
    let fa = ns.child(root, "Fa");

    let mut amounts = Vec::new();
    let mut line_count = 0;
    let mut lines = include_lines.then(Vec::new);
    let mut lines_truncated = false;
    if let Some(fa) = fa {
        for c in fa.children().filter(Node::is_element) {
            if c.tag_name().namespace() != Some(ns.0) {
                continue;
            }
            let name = c.tag_name().name();
            if name.starts_with("P_13_") || name.starts_with("P_14_") {
                if let Some(value) = text_of(c) {
                    amounts.push(Amount {
                        field: name.to_owned(),
                        value,
                    });
                }
            } else if name == "FaWiersz" {
                line_count += 1;
                if let Some(lines) = &mut lines {
                    if lines.len() < MAX_LINES {
                        lines.push(line(ns, c));
                    } else {
                        lines_truncated = true;
                    }
                }
            }
        }
    }

    Ok(Invoice {
        schema,
        issue_date: fa.and_then(|f| ns.text(f, "P_1")),
        number: fa.and_then(|f| ns.text(f, "P_2")),
        kind: fa.and_then(|f| ns.text(f, "RodzajFaktury")),
        currency: fa.and_then(|f| ns.text(f, "KodWaluty")),
        amounts,
        gross_total: fa.and_then(|f| ns.text(f, "P_15")),
        seller: ns.child(root, "Podmiot1").map(|p| party(ns, p)),
        buyer: ns.child(root, "Podmiot2").map(|p| party(ns, p)),
        third_parties: ns
            .children(root, "Podmiot3")
            .map(|p| ThirdParty {
                party: party(ns, p),
                role: ns.text(p, "Rola"),
                role_description: ns.text(p, "OpisRoli"),
            })
            .collect(),
        payment: fa
            .and_then(|f| ns.child(f, "Platnosc"))
            .map(|p| payment(ns, p)),
        correction: fa.and_then(|f| correction(ns, f)),
        line_count,
        lines,
        lines_truncated,
    })
}

/// Whether a KSeF metadata `formCode.systemCode` names a form this parser reads.
#[must_use]
pub fn is_supported_form(system_code: &str) -> bool {
    [Schema::Fa2, Schema::Fa3]
        .iter()
        .any(|s| norm_code(s.system_code()) == norm_code(system_code))
}

fn norm_code(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_ascii_uppercase()
}

/// Checks the parsed schema against the KSeF metadata `formCode.systemCode` (e.g. `FA (3)`).
///
/// # Errors
/// [`FaError::FormMismatch`] if they differ (whitespace and case are ignored).
pub fn check_form(invoice: &Invoice, metadata_system_code: &str) -> Result<(), FaError> {
    let xml = invoice.schema.system_code();
    if norm_code(xml) == norm_code(metadata_system_code) {
        Ok(())
    } else {
        Err(FaError::FormMismatch {
            xml: xml.to_owned(),
            metadata: metadata_system_code.to_owned(),
        })
    }
}

fn party(ns: Ns, p: Node<'_, '_>) -> Party {
    let data = ns.child(p, "DaneIdentyfikacyjne");
    let id = data.and_then(|d| {
        if let Some(v) = ns.text(d, "NIP") {
            Some(PartyId::Nip { value: v })
        } else if let Some(v) = ns.text(d, "IDWew") {
            Some(PartyId::InternalId { value: v })
        } else if let Some(v) = ns.text(d, "NrVatUE") {
            Some(PartyId::VatUe {
                country_code: ns.text(d, "KodUE").unwrap_or_default(),
                value: v,
            })
        } else if let Some(v) = ns.text(d, "NrID") {
            Some(PartyId::Other {
                country_code: ns.text(d, "KodKraju"),
                value: v,
            })
        } else if ns.child(d, "BrakID").is_some() {
            Some(PartyId::None)
        } else {
            None
        }
    });
    Party {
        id,
        name: data.and_then(|d| ns.text(d, "Nazwa")),
        country: ns.path(p, &["Adres", "KodKraju"]).and_then(text_of),
    }
}

fn payment(ns: Ns, p: Node<'_, '_>) -> Payment {
    let accounts = |name: &'static str| {
        ns.children(p, name)
            .filter_map(|a| ns.text(a, "NrRB"))
            .collect()
    };
    Payment {
        paid: ns.text(p, "Zaplacono").as_deref() == Some("1"),
        paid_on: ns.text(p, "DataZaplaty"),
        due_dates: ns
            .children(p, "TerminPlatnosci")
            .filter_map(|t| ns.text(t, "Termin"))
            .collect(),
        forms: ns
            .children(p, "FormaPlatnosci")
            .filter_map(text_of)
            .collect(),
        bank_accounts: accounts("RachunekBankowy"),
        factor_bank_accounts: accounts("RachunekBankowyFaktora"),
    }
}

fn correction(ns: Ns, fa: Node<'_, '_>) -> Option<Correction> {
    let corrected: Vec<CorrectedInvoice> = ns
        .children(fa, "DaneFaKorygowanej")
        .map(|d| CorrectedInvoice {
            issue_date: ns.text(d, "DataWystFaKorygowanej"),
            number: ns.text(d, "NrFaKorygowanej"),
            ksef_number: ns.text(d, "NrKSeFFaKorygowanej"),
        })
        .collect();
    let c = Correction {
        reason: ns.text(fa, "PrzyczynaKorekty"),
        kind: ns.text(fa, "TypKorekty"),
        corrected,
    };
    (c != Correction::default()).then_some(c)
}

fn line(ns: Ns, w: Node<'_, '_>) -> Line {
    Line {
        number: ns.text(w, "NrWierszaFa"),
        name: ns.text(w, "P_7"),
        unit: ns.text(w, "P_8A"),
        quantity: ns.text(w, "P_8B"),
        unit_net_price: ns.text(w, "P_9A"),
        net_value: ns.text(w, "P_11"),
        gross_value: ns.text(w, "P_11A"),
        vat_rate: ns.text(w, "P_12"),
        before_correction: ns.text(w, "StanPrzed").as_deref() == Some("1"),
    }
}

#[cfg(test)]
pub(crate) mod tests;

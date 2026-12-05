//! XAdES-signed `AuthTokenRequest` for authentication with a certificate (ADR-0017,
//! ksef-docs `uwierzytelnianie.md` and `auth/podpis-xades.md`).
//!
//! Cryptography comes from libraries: `pkcs8` decrypts the password-protected key file that
//! Aplikacja Podatnika saves, `x509-cert` reads the certificate and `aws-lc-rs` digests and signs.
//! Only the XML is ours: the request and its enveloped XAdES-BES signature have a fixed shape, so
//! they are built as a small tree and serialised directly in exclusive canonical form (exc-C14N,
//! no comments, no whitespace between elements). The bytes we digest are the bytes we send.

use std::fmt;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use aws_lc_rs::digest;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _, RSA_PKCS1_SHA256, RsaKeyPair,
};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use pkcs8::der::{Decode as _, DecodePem as _, Encode as _};
use zeroize::Zeroizing;

use crate::SecretString;

const NS_AUTH: &str = "http://ksef.mf.gov.pl/auth/token/2.0";
const NS_DS: &str = "http://www.w3.org/2000/09/xmldsig#";
const NS_XADES: &str = "http://uri.etsi.org/01903/v1.3.2#";
const ALG_EXC_C14N: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const ALG_ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const ALG_SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
const ALG_ECDSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";
const ALG_RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const TYPE_SIGNED_PROPERTIES: &str = "http://uri.etsi.org/01903#SignedProperties";

/// OID `id-ecPublicKey`.
const OID_EC: &str = "1.2.840.10045.2.1";
/// OID `prime256v1` (P-256).
const OID_P256: &str = "1.2.840.10045.3.1.7";
/// OID `rsaEncryption`.
const OID_RSA: &str = "1.2.840.113549.1.1.1";

/// How KSeF identifies the subject of the certificate (`SubjectIdentifierType`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubjectIdentifier {
    /// The NIP or PESEL in the certificate subject (KSeF certificates, qualified seals and
    /// signatures). The default.
    #[default]
    CertificateSubject,
    /// The SHA-256 fingerprint of the certificate, for certificates without an identifier that
    /// were granted permissions by fingerprint.
    CertificateFingerprint,
}

impl SubjectIdentifier {
    /// Value of `SubjectIdentifierType` in the request.
    #[must_use]
    pub const fn as_xml(self) -> &'static str {
        match self {
            Self::CertificateSubject => "certificateSubject",
            Self::CertificateFingerprint => "certificateFingerprint",
        }
    }
}

/// Errors while loading the certificate and key or signing. They never contain the password or
/// key material.
#[derive(Debug, thiserror::Error)]
pub enum XadesError {
    /// A file could not be read.
    #[error("cannot read the {what} {path}: {source}")]
    Io {
        /// "certificate" or "private key".
        what: &'static str,
        /// File path.
        path: PathBuf,
        /// Underlying error.
        source: std::io::Error,
    },
    /// The certificate file is not a PEM X.509 certificate.
    #[error("the certificate {path} is not a PEM X.509 certificate: {message}")]
    BadCertificate {
        /// File path.
        path: PathBuf,
        /// Why.
        message: String,
    },
    /// The key file is not an encrypted PKCS#8 key.
    #[error(
        "the private key {0} is not a password-protected PKCS#8 key (expected \"BEGIN ENCRYPTED PRIVATE KEY\", as saved by Aplikacja Podatnika)"
    )]
    NotEncryptedKey(PathBuf),
    /// Decryption failed: wrong password or an unsupported scheme.
    #[error(
        "cannot decrypt the private key {0}: wrong password, or an encryption scheme other than PBES2 with PBKDF2-SHA256 and AES-CBC"
    )]
    Decrypt(PathBuf),
    /// The key type is not one KSeF accepts.
    #[error(
        "the private key {path} is not supported: {message} (KSeF accepts RSA of at least 2048 bits and EC P-256)"
    )]
    UnsupportedKey {
        /// File path.
        path: PathBuf,
        /// Why.
        message: String,
    },
    /// The key does not belong to the certificate.
    #[error("the private key {key} does not belong to the certificate {cert}")]
    KeyMismatch {
        /// Key path.
        key: PathBuf,
        /// Certificate path.
        cert: PathBuf,
    },
    /// The signing primitive failed.
    #[error("signing the authentication request failed")]
    Sign,
}

enum SigningKey {
    Ec(EcdsaKeyPair),
    Rsa(RsaKeyPair),
}

/// A KSeF certificate with its decrypted private key, ready to sign. `Debug` shows only public
/// certificate data.
pub struct XadesCredential {
    cert_der: Vec<u8>,
    subject: String,
    issuer: String,
    serial: String,
    not_before: jiff::Timestamp,
    not_after: jiff::Timestamp,
    key: SigningKey,
}

impl fmt::Debug for XadesCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XadesCredential")
            .field("subject", &self.subject)
            .field("not_after", &self.not_after)
            .field("key", &self.key_algorithm())
            .finish_non_exhaustive()
    }
}

/// What the signed request says, apart from the signature.
#[derive(Debug, Clone, Copy)]
pub struct AuthTokenRequest<'a> {
    /// Challenge from `POST /auth/challenge`.
    pub challenge: &'a str,
    /// Context NIP.
    pub nip: &'a str,
    /// How KSeF identifies the certificate subject.
    pub subject_identifier: SubjectIdentifier,
    /// Bind the access token to this IPv4 address (`AuthorizationPolicy/AllowedIps`).
    pub allowed_ip: Option<Ipv4Addr>,
}

impl XadesCredential {
    /// Reads the PEM certificate and the encrypted PKCS#8 key, and decrypts the key.
    ///
    /// # Errors
    /// Any [`XadesError`].
    pub fn load(
        cert_path: &Path,
        key_path: &Path,
        password: &SecretString,
    ) -> Result<Self, XadesError> {
        let cert_pem = std::fs::read(cert_path).map_err(|source| XadesError::Io {
            what: "certificate",
            path: cert_path.to_owned(),
            source,
        })?;
        let key_pem = Zeroizing::new(std::fs::read(key_path).map_err(|source| XadesError::Io {
            what: "private key",
            path: key_path.to_owned(),
            source,
        })?);
        Self::from_pem(&cert_pem, cert_path, &key_pem, key_path, password)
    }

    /// Like [`Self::load`], with the file contents given. The paths are used in messages only.
    ///
    /// # Errors
    /// Any [`XadesError`].
    pub fn from_pem(
        cert_pem: &[u8],
        cert_path: &Path,
        key_pem: &[u8],
        key_path: &Path,
        password: &SecretString,
    ) -> Result<Self, XadesError> {
        let bad_cert = |message: String| XadesError::BadCertificate {
            path: cert_path.to_owned(),
            message,
        };
        let cert =
            x509_cert::Certificate::from_pem(cert_pem).map_err(|e| bad_cert(e.to_string()))?;
        let cert_der = cert.to_der().map_err(|e| bad_cert(e.to_string()))?;
        let tbs = cert.tbs_certificate();
        let validity = tbs.validity();
        let to_ts = |t: x509_cert::time::Time| {
            let secs = i64::try_from(t.to_unix_duration().as_secs()).unwrap_or(i64::MAX);
            jiff::Timestamp::from_second(secs).map_err(|e| bad_cert(e.to_string()))
        };
        let not_before = to_ts(validity.not_before)?;
        let not_after = to_ts(validity.not_after)?;
        let cert_public_key = tbs
            .subject_public_key_info()
            .subject_public_key
            .as_bytes()
            .ok_or_else(|| bad_cert("the public key is not a whole number of bytes".into()))?
            .to_vec();

        let key = decrypt_key(key_pem, key_path, password)?;
        let key_public: &[u8] = match &key {
            SigningKey::Ec(k) => k.public_key().as_ref(),
            SigningKey::Rsa(k) => k.public_key().as_ref(),
        };
        if key_public != cert_public_key.as_slice() {
            return Err(XadesError::KeyMismatch {
                key: key_path.to_owned(),
                cert: cert_path.to_owned(),
            });
        }

        Ok(Self {
            subject: tbs.subject().to_string(),
            issuer: tbs.issuer().to_string(),
            serial: decimal(tbs.serial_number().as_bytes()),
            not_before,
            not_after,
            cert_der,
            key,
        })
    }

    /// Certificate subject (RFC 4514).
    #[must_use]
    pub fn subject(&self) -> &str {
        &self.subject
    }

    /// Certificate issuer (RFC 4514).
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// Start of the certificate validity.
    #[must_use]
    pub fn not_before(&self) -> jiff::Timestamp {
        self.not_before
    }

    /// End of the certificate validity.
    #[must_use]
    pub fn not_after(&self) -> jiff::Timestamp {
        self.not_after
    }

    /// Key type, e.g. "EC P-256" or "RSA 2048".
    #[must_use]
    pub fn key_algorithm(&self) -> String {
        match &self.key {
            SigningKey::Ec(_) => "EC P-256".to_owned(),
            SigningKey::Rsa(k) => format!("RSA {}", k.public_modulus_len() * 8),
        }
    }

    /// SHA-256 fingerprint of the certificate (upper-case hex), as used for permissions granted
    /// by fingerprint.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        digest::digest(&digest::SHA256, &self.cert_der)
            .as_ref()
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect()
    }

    /// Builds the signed `AuthTokenRequest` document. `signing_time` goes into `SigningTime`.
    ///
    /// # Errors
    /// [`XadesError::Sign`] if the signing primitive fails.
    pub fn sign(
        &self,
        request: &AuthTokenRequest<'_>,
        signing_time: jiff::Timestamp,
    ) -> Result<String, XadesError> {
        let mut root = auth_element("AuthTokenRequest")
            .child(auth_element("Challenge").text(request.challenge))
            .child(auth_element("ContextIdentifier").child(auth_element("Nip").text(request.nip)))
            .child(auth_element("SubjectIdentifierType").text(request.subject_identifier.as_xml()));
        if let Some(ip) = request.allowed_ip {
            root = root.child(auth_element("AuthorizationPolicy").child(
                auth_element("AllowedIps").child(auth_element("Ip4Address").text(&ip.to_string())),
            ));
        }
        // Reference 1: the whole document with the enveloped-signature transform, i.e. the
        // document before the signature is added.
        let document_digest = sha256_b64(root.canonical().as_bytes());

        let signed_properties = ds_object_signed_properties(
            signing_time,
            &sha256_b64(&self.cert_der),
            &self.issuer,
            &self.serial,
        );
        let properties_digest = sha256_b64(signed_properties.canonical().as_bytes());

        let signature_method = match self.key {
            SigningKey::Ec(_) => ALG_ECDSA_SHA256,
            SigningKey::Rsa(_) => ALG_RSA_SHA256,
        };
        let signed_info = ds("SignedInfo")
            .child(ds("CanonicalizationMethod").attr("Algorithm", ALG_EXC_C14N))
            .child(ds("SignatureMethod").attr("Algorithm", signature_method))
            .child(
                ds("Reference")
                    .attr("URI", "")
                    .child(
                        ds("Transforms")
                            .child(ds("Transform").attr("Algorithm", ALG_ENVELOPED))
                            .child(ds("Transform").attr("Algorithm", ALG_EXC_C14N)),
                    )
                    .child(ds("DigestMethod").attr("Algorithm", ALG_SHA256))
                    .child(ds("DigestValue").text(&document_digest)),
            )
            .child(
                ds("Reference")
                    .attr("Type", TYPE_SIGNED_PROPERTIES)
                    .attr("URI", "#SignedProperties")
                    .child(ds("Transforms").child(ds("Transform").attr("Algorithm", ALG_EXC_C14N)))
                    .child(ds("DigestMethod").attr("Algorithm", ALG_SHA256))
                    .child(ds("DigestValue").text(&properties_digest)),
            );
        let signature_value = B64.encode(self.sign_bytes(signed_info.canonical().as_bytes())?);

        let signature = ds("Signature")
            .attr("Id", "Signature")
            .child(signed_info)
            .child(ds("SignatureValue").text(&signature_value))
            .child(ds("KeyInfo").child(
                ds("X509Data").child(ds("X509Certificate").text(&B64.encode(&self.cert_der))),
            ))
            .child(
                ds("Object").child(
                    xades("QualifyingProperties")
                        .attr("Target", "#Signature")
                        .child(signed_properties),
                ),
            );
        let document = root.child(signature);
        Ok(format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n{}",
            document.canonical()
        ))
    }

    fn sign_bytes(&self, message: &[u8]) -> Result<Vec<u8>, XadesError> {
        let rng = SystemRandom::new();
        match &self.key {
            SigningKey::Ec(k) => k
                .sign(&rng, message)
                .map(|s| s.as_ref().to_vec())
                .map_err(|_| XadesError::Sign),
            SigningKey::Rsa(k) => {
                let mut out = vec![0; k.public_modulus_len()];
                k.sign(&RSA_PKCS1_SHA256, &rng, message, &mut out)
                    .map_err(|_| XadesError::Sign)?;
                Ok(out)
            }
        }
    }
}

fn decrypt_key(
    key_pem: &[u8],
    key_path: &Path,
    password: &SecretString,
) -> Result<SigningKey, XadesError> {
    // Decode the PEM armour first, then the DER: `der` 0.8.3 fails to stream-decode the PBES2
    // parameters straight from PEM (`Reader` error), while decoding the same bytes as DER works.
    let not_encrypted = || XadesError::NotEncryptedKey(key_path.to_owned());
    let pem = std::str::from_utf8(key_pem).map_err(|_| not_encrypted())?;
    let (label, armoured) = pkcs8::der::Document::from_pem(pem).map_err(|_| not_encrypted())?;
    if label != "ENCRYPTED PRIVATE KEY" {
        return Err(not_encrypted());
    }
    let encrypted = pkcs8::EncryptedPrivateKeyInfoRef::from_der(armoured.as_bytes())
        .map_err(|_| not_encrypted())?;
    let document = password
        .expose(|p| encrypted.decrypt(p.as_bytes()))
        .map_err(|_| XadesError::Decrypt(key_path.to_owned()))?;
    let der = document.as_bytes();
    let unsupported = |message: String| XadesError::UnsupportedKey {
        path: key_path.to_owned(),
        message,
    };
    let info = pkcs8::PrivateKeyInfoRef::from_der(der).map_err(|e| unsupported(e.to_string()))?;
    let algorithm = info.algorithm.oid.to_string();
    match algorithm.as_str() {
        OID_EC => {
            let curve = info
                .algorithm
                .parameters_oid()
                .map(|o| o.to_string())
                .unwrap_or_default();
            if curve != OID_P256 {
                return Err(unsupported(format!("EC curve {curve}")));
            }
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, der)
                .map(SigningKey::Ec)
                .map_err(|e| unsupported(e.to_string()))
        }
        OID_RSA => {
            let key = RsaKeyPair::from_pkcs8(der).map_err(|e| unsupported(e.to_string()))?;
            if key.public_modulus_len() < 256 {
                return Err(unsupported(format!(
                    "RSA {} bits",
                    key.public_modulus_len() * 8
                )));
            }
            Ok(SigningKey::Rsa(key))
        }
        other => Err(unsupported(format!("key algorithm {other}"))),
    }
}

fn sha256_b64(data: &[u8]) -> String {
    B64.encode(digest::digest(&digest::SHA256, data))
}

/// Unsigned big-endian bytes as a decimal number (`X509SerialNumber` is an integer).
fn decimal(bytes: &[u8]) -> String {
    // Little-endian base-10 digits.
    let mut digits: Vec<u8> = vec![0];
    for &byte in bytes {
        let mut carry = u32::from(byte);
        for d in &mut digits {
            let v = u32::from(*d) * 256 + carry;
            *d = u8::try_from(v % 10).unwrap_or(0);
            carry = v / 10;
        }
        while carry > 0 {
            digits.push(u8::try_from(carry % 10).unwrap_or(0));
            carry /= 10;
        }
    }
    while digits.len() > 1 && digits.last() == Some(&0) {
        digits.pop();
    }
    digits.iter().rev().map(|d| char::from(b'0' + d)).collect()
}

fn ds_object_signed_properties(
    signing_time: jiff::Timestamp,
    cert_digest: &str,
    issuer: &str,
    serial: &str,
) -> Element {
    let time = signing_time.strftime("%Y-%m-%dT%H:%M:%SZ").to_string();
    xades("SignedProperties")
        .attr("Id", "SignedProperties")
        .child(
            xades("SignedSignatureProperties")
                .child(xades("SigningTime").text(&time))
                .child(
                    xades("SigningCertificate").child(
                        xades("Cert")
                            .child(
                                xades("CertDigest")
                                    .child(ds("DigestMethod").attr("Algorithm", ALG_SHA256))
                                    .child(ds("DigestValue").text(cert_digest)),
                            )
                            .child(
                                xades("IssuerSerial")
                                    .child(ds("X509IssuerName").text(issuer))
                                    .child(ds("X509SerialNumber").text(serial)),
                            ),
                    ),
                ),
        )
}

/// An element of the fixed request tree. Every element is in a namespace, bound either as the
/// default namespace (empty prefix) or with a prefix. Attributes are never namespaced.
#[derive(Debug, Clone)]
struct Element {
    prefix: &'static str,
    namespace: &'static str,
    name: &'static str,
    attributes: Vec<(&'static str, String)>,
    children: Vec<Node>,
}

#[derive(Debug, Clone)]
enum Node {
    Element(Element),
    Text(String),
}

fn auth_element(name: &'static str) -> Element {
    Element::new("", NS_AUTH, name)
}

fn ds(name: &'static str) -> Element {
    Element::new("ds", NS_DS, name)
}

fn xades(name: &'static str) -> Element {
    Element::new("xades", NS_XADES, name)
}

impl Element {
    const fn new(prefix: &'static str, namespace: &'static str, name: &'static str) -> Self {
        Self {
            prefix,
            namespace,
            name,
            attributes: Vec::new(),
            children: Vec::new(),
        }
    }

    fn attr(mut self, name: &'static str, value: &str) -> Self {
        self.attributes.push((name, value.to_owned()));
        self
    }

    fn child(mut self, child: Self) -> Self {
        self.children.push(Node::Element(child));
        self
    }

    fn text(mut self, text: &str) -> Self {
        self.children.push(Node::Text(text.to_owned()));
        self
    }

    /// Exclusive XML canonicalisation (without comments) of this element as the apex of the
    /// node set, i.e. with no namespace declarations rendered by output ancestors.
    fn canonical(&self) -> String {
        let mut out = String::new();
        self.write_canonical(&mut Vec::new(), &mut out);
        out
    }

    /// `rendered` holds the (prefix, namespace) bindings already output by ancestors. An element
    /// renders the binding of its own prefix when no ancestor rendered the same binding; this is
    /// the "visibly utilized" rule of exc-C14N, since only element names use namespaces here.
    fn write_canonical(&self, rendered: &mut Vec<(&'static str, &'static str)>, out: &mut String) {
        let qname = if self.prefix.is_empty() {
            self.name.to_owned()
        } else {
            format!("{}:{}", self.prefix, self.name)
        };
        out.push('<');
        out.push_str(&qname);
        let in_scope = rendered
            .iter()
            .rev()
            .find(|(p, _)| *p == self.prefix)
            .map(|(_, ns)| *ns);
        let declares = in_scope != Some(self.namespace);
        if declares {
            if self.prefix.is_empty() {
                out.push_str(" xmlns=\"");
            } else {
                out.push_str(" xmlns:");
                out.push_str(self.prefix);
                out.push_str("=\"");
            }
            escape_attribute(self.namespace, out);
            out.push('"');
        }
        let mut attributes: Vec<&(&'static str, String)> = self.attributes.iter().collect();
        attributes.sort_by_key(|(name, _)| *name);
        for (name, value) in attributes {
            out.push(' ');
            out.push_str(name);
            out.push_str("=\"");
            escape_attribute(value, out);
            out.push('"');
        }
        out.push('>');
        if declares {
            rendered.push((self.prefix, self.namespace));
        }
        for child in &self.children {
            match child {
                Node::Element(e) => e.write_canonical(rendered, out),
                Node::Text(t) => escape_text(t, out),
            }
        }
        if declares {
            rendered.pop();
        }
        out.push_str("</");
        out.push_str(&qname);
        out.push('>');
    }
}

/// Text node escaping of C14N 1.0 §2.3.
fn escape_text(s: &str, out: &mut String) {
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => out.push_str("&#xD;"),
            c => out.push(c),
        }
    }
}

/// Attribute value escaping of C14N 1.0 §2.3.
fn escape_attribute(s: &str, out: &mut String) {
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '"' => out.push_str("&quot;"),
            '\t' => out.push_str("&#x9;"),
            '\n' => out.push_str("&#xA;"),
            '\r' => out.push_str("&#xD;"),
            c => out.push(c),
        }
    }
}

#[cfg(test)]
mod tests;

//! Client-side encryption with the MF public keys (ADR-0005).
//!
//! Key selection follows `bezpieczenstwo/klucze-publiczne-do-szyfrowania.md`: matching usage,
//! valid now, latest `validFrom`. `publicKeyId` must equal base64(SHA-256(SubjectPublicKeyInfo DER)).
//! The certificate chain is not validated; trust comes from TLS to the fixed MF host.

use aws_lc_rs::digest;
use aws_lc_rs::rsa::{OAEP_SHA256_MGF1SHA256, OaepPublicEncryptingKey, PublicEncryptingKey};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde::Deserialize;

/// Minimum accepted RSA modulus size in bytes (2048 bits).
const MIN_RSA_BYTES: usize = 256;

/// Errors while selecting a key or encrypting.
#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    /// No published certificate matches the usage and is valid now.
    #[error("KSeF publishes no currently valid public key for {0}")]
    NoValidKey(&'static str),
    /// A certificate or key could not be decoded.
    #[error("invalid KSeF public key certificate: {0}")]
    BadCertificate(String),
    /// The published `publicKeyId` does not match the key in the certificate.
    #[error("publicKeyId mismatch for {usage}: published {published}, computed {computed}")]
    KeyIdMismatch {
        /// Key usage.
        usage: &'static str,
        /// Value from the API.
        published: String,
        /// Value computed from the certificate.
        computed: String,
    },
    /// The encryption primitive failed.
    #[error("encryption failed")]
    Encrypt,
}

/// One entry of `GET /security/public-key-certificates`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicKeyCertificate {
    /// DER certificate, base64.
    pub certificate: String,
    /// Key selector, base64(SHA-256(SPKI DER)).
    pub public_key_id: String,
    /// Start of validity.
    pub valid_from: jiff::Timestamp,
    /// End of validity.
    pub valid_to: jiff::Timestamp,
    /// Allowed usages, e.g. `KsefTokenEncryption`. Unknown values are kept and ignored.
    pub usage: Vec<String>,
}

/// What a key is used for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyUsage {
    /// Encrypting the KSeF token during authentication.
    KsefTokenEncryption,
    /// Encrypting the AES key for invoice exports.
    SymmetricKeyEncryption,
}

impl KeyUsage {
    /// Name used in the API.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::KsefTokenEncryption => "KsefTokenEncryption",
            Self::SymmetricKeyEncryption => "SymmetricKeyEncryption",
        }
    }
}

/// A selected MF public key, ready for RSA-OAEP (SHA-256, MGF1-SHA-256).
pub struct EncryptionKey {
    /// Selector to send as `publicKeyId`.
    pub public_key_id: String,
    key: OaepPublicEncryptingKey,
}

impl std::fmt::Debug for EncryptionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptionKey")
            .field("public_key_id", &self.public_key_id)
            .finish_non_exhaustive()
    }
}

impl EncryptionKey {
    /// Encrypts `plaintext` with RSA-OAEP-SHA256 and returns the ciphertext.
    ///
    /// # Errors
    /// [`CryptoError::Encrypt`] if the plaintext is too long for the key.
    pub fn encrypt_oaep(&self, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let mut out = vec![0_u8; self.key.ciphertext_size()];
        let len = self
            .key
            .encrypt(&OAEP_SHA256_MGF1SHA256, plaintext, &mut out, None)
            .map_err(|_| CryptoError::Encrypt)?
            .len();
        out.truncate(len);
        Ok(out)
    }
}

/// base64(SHA-256(`spki_der`)), the KSeF `publicKeyId` of a key.
#[must_use]
pub fn public_key_id(spki_der: &[u8]) -> String {
    B64.encode(digest::digest(&digest::SHA256, spki_der))
}

/// Extracts the SubjectPublicKeyInfo DER from an X.509 certificate DER without validating it.
///
/// # Errors
/// [`CryptoError::BadCertificate`] if the DER can't be parsed.
pub fn spki_from_certificate(cert_der: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let cert = rustls_pki_types::CertificateDer::from(cert_der);
    let anchor = webpki::anchor_from_trusted_cert(&cert)
        .map_err(|e| CryptoError::BadCertificate(format!("{e:?}")))?;
    Ok(webpki::spki_for_anchor(&anchor).as_ref().to_vec())
}

/// Selects the key for `usage` that is valid at `now`, preferring the latest `validFrom`, and
/// checks its `publicKeyId`.
///
/// # Errors
/// [`CryptoError`] if no key qualifies or the chosen one is inconsistent.
pub fn select_key(
    certs: &[PublicKeyCertificate],
    usage: KeyUsage,
    now: jiff::Timestamp,
) -> Result<EncryptionKey, CryptoError> {
    let chosen = certs
        .iter()
        .filter(|c| c.usage.iter().any(|u| u == usage.as_str()))
        .filter(|c| c.valid_from <= now && now < c.valid_to)
        .max_by_key(|c| c.valid_from)
        .ok_or(CryptoError::NoValidKey(usage.as_str()))?;

    let der = B64
        .decode(chosen.certificate.as_bytes())
        .map_err(|e| CryptoError::BadCertificate(format!("base64: {e}")))?;
    let spki = spki_from_certificate(&der)?;
    let computed = public_key_id(&spki);
    if computed != chosen.public_key_id {
        return Err(CryptoError::KeyIdMismatch {
            usage: usage.as_str(),
            published: chosen.public_key_id.clone(),
            computed,
        });
    }
    let public = PublicEncryptingKey::from_der(&spki)
        .map_err(|e| CryptoError::BadCertificate(format!("not an RSA public key: {e}")))?;
    if public.key_size_bytes() < MIN_RSA_BYTES {
        return Err(CryptoError::BadCertificate(format!(
            "RSA key too small: {} bits",
            public.key_size_bytes() * 8
        )));
    }
    let key = OaepPublicEncryptingKey::new(public)
        .map_err(|_| CryptoError::BadCertificate("unusable RSA key".into()))?;
    Ok(EncryptionKey {
        public_key_id: chosen.public_key_id.clone(),
        key,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use aws_lc_rs::encoding::AsDer;
    use aws_lc_rs::rsa::{KeySize, OaepPrivateDecryptingKey, PrivateDecryptingKey};

    const TEST_ENV_KEYS: &str =
        include_str!("../tests/fixtures/public-key-certificates-test-2026-12-05.json");

    fn ts(s: &str) -> jiff::Timestamp {
        s.parse().expect("valid timestamp")
    }

    /// Minimal DER helpers to wrap a public key in a v1 X.509 certificate for tests.
    pub(crate) fn der(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = content.len();
        if len < 0x80 {
            out.push(u8::try_from(len).expect("short length"));
        } else {
            let bytes = len.to_be_bytes();
            let skip = bytes.iter().take_while(|b| **b == 0).count();
            out.push(0x80 | u8::try_from(bytes.len() - skip).expect("length of length"));
            out.extend_from_slice(&bytes[skip..]);
        }
        out.extend_from_slice(content);
        out
    }

    /// A v1 certificate (no signature check is done by the code under test) around `spki`.
    pub(crate) fn fake_certificate(spki: &[u8]) -> Vec<u8> {
        let seq = |parts: &[&[u8]]| der(0x30, &parts.concat());
        let empty = seq(&[]);
        let serial = der(0x02, &[0x01]);
        let tbs = seq(&[&serial, &empty, &empty, &empty, &empty, spki]);
        let sig = der(0x03, &[0x00]);
        seq(&[&tbs, &empty, &sig])
    }

    /// Generates a test key pair and returns (private key, certificate entry for the API).
    pub(crate) fn test_key(usage: KeyUsage) -> (OaepPrivateDecryptingKey, PublicKeyCertificate) {
        let private = PrivateDecryptingKey::generate(KeySize::Rsa2048).expect("keygen");
        let spki = private
            .public_key()
            .as_der()
            .expect("public key DER")
            .as_ref()
            .to_vec();
        let entry = PublicKeyCertificate {
            certificate: B64.encode(fake_certificate(&spki)),
            public_key_id: public_key_id(&spki),
            valid_from: ts("2025-01-01T00:00:00Z"),
            valid_to: ts("2030-01-01T00:00:00Z"),
            usage: vec![usage.as_str().to_owned()],
        };
        (
            OaepPrivateDecryptingKey::new(private).expect("oaep key"),
            entry,
        )
    }

    #[test]
    fn real_test_environment_keys_are_selected_and_verified() {
        let certs: Vec<PublicKeyCertificate> =
            serde_json::from_str(TEST_ENV_KEYS).expect("fixture parses");
        let now = ts("2026-12-05T12:00:00Z");
        let k = select_key(&certs, KeyUsage::KsefTokenEncryption, now).expect("token key");
        assert_eq!(
            k.public_key_id,
            "IPbPM4CB49vtoR/x/3fEI+Y+Q6lK/bVVehQ7/NlPJoo="
        );
        let k = select_key(&certs, KeyUsage::SymmetricKeyEncryption, now).expect("aes key");
        assert_eq!(
            k.public_key_id,
            "tmtCidSRzR4fvNpLU5hMOM6FzamxJf0BBR8IkXIAwsY="
        );
        assert_eq!(k.encrypt_oaep(&[7; 32]).expect("encrypts").len(), 256);
        // Expired at that time.
        let later = ts("2027-09-30T00:00:00Z");
        assert!(matches!(
            select_key(&certs, KeyUsage::KsefTokenEncryption, later),
            Err(CryptoError::NoValidKey(_))
        ));
    }

    #[test]
    fn prefers_latest_valid_from_and_rejects_id_mismatch() {
        let (_, mut old) = test_key(KeyUsage::KsefTokenEncryption);
        let (_, new) = test_key(KeyUsage::KsefTokenEncryption);
        old.valid_from = ts("2024-01-01T00:00:00Z");
        let now = ts("2026-12-05T00:00:00Z");
        let k = select_key(
            &[old.clone(), new.clone()],
            KeyUsage::KsefTokenEncryption,
            now,
        )
        .expect("selects");
        assert_eq!(k.public_key_id, new.public_key_id);

        let mut forged = new;
        forged.public_key_id = old.public_key_id;
        assert!(matches!(
            select_key(&[forged], KeyUsage::KsefTokenEncryption, now),
            Err(CryptoError::KeyIdMismatch { .. })
        ));
    }

    #[test]
    fn oaep_round_trip() {
        let (private, entry) = test_key(KeyUsage::KsefTokenEncryption);
        let k = select_key(
            &[entry],
            KeyUsage::KsefTokenEncryption,
            ts("2026-12-05T00:00:00Z"),
        )
        .expect("selects");
        let ct = k.encrypt_oaep(b"token|1750000000000").expect("encrypts");
        let mut pt = vec![0; private.min_output_size()];
        let pt = private
            .decrypt(&OAEP_SHA256_MGF1SHA256, &ct, &mut pt, None)
            .expect("decrypts");
        assert_eq!(pt, b"token|1750000000000");
    }
}

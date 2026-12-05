# ADR-0005: Crypto through aws-lc-rs and rustls-webpki

- **Status:** Accepted (2026-12-05, with the approval of docs/design.md)
- **Date:** 2026-12-05

## Context
Auth needs RSA-OAEP (SHA-256, MGF1-SHA256) with the MF key from an X.509 certificate. Exports need
32-byte AES keys wrapped with RSA-OAEP, AES-256-CBC/PKCS#7 decryption and SHA-256 hash checks. rustls,
pulled in by reqwest, already ships aws-lc-rs and rustls-webpki.

## Decision
Use `aws-lc-rs` for RSA-OAEP (`OaepPublicEncryptingKey`, `OAEP_SHA256_MGF1SHA256`), AES-CBC
(`PaddedBlockDecryptingKey::cbc_pkcs7`), SHA-256 and the RNG. Extract the SPKI with `rustls-webpki`
(`EndEntityCert` -> `Cert::subject_public_key_info()`). Recompute `publicKeyId` = base64(SHA-256(SPKI))
and reject a mismatch (verified live on TEST, 2026-12-05). Pick the key by usage, validity now and
latest `validFrom`. On error 21470, re-fetch the keys and retry once.

## Consequences
No extra crypto crates. aws-lc-sys builds C code. The MF certificate chain is not validated: trust
comes from TLS to the fixed MF host plus the `publicKeyId` check.

## Alternatives considered
RustCrypto `rsa` 0.10.0 (Marvin fixed; we only do public-key ops) + `aes` + `cbc` + `sha2` +
`x509-cert`: five more direct crates duplicating what is already in the tree.

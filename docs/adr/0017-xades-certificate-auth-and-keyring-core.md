# ADR-0017: Certificate (XAdES) authentication; keyring-core for secrets

- **Status:** Accepted (2026-12-05, decided by the maintainer, issue #1)
- **Date:** 2026-12-05
- **Extends:** ADR-0004 (one more endpoint), ADR-0005 (extra crates for key and certificate
  formats), ADR-0007 (secret storage), ADR-0008 (second authentication method)

## Context
- Under the regulation in force (Dz.U. 2025 poz. 1815, § 13 ust. 1 pkt 1), KSeF tokens may be
  used for authentication only until 2026-12-31. The amendment (RCL no. 138/2026) was still not
  published on 2026-12-05. Even as drafted, it keeps existing tokens only until 2027-11-30
  (ksef-api#885). A second authentication method is needed in every scenario.
- KSeF accepts an `AuthTokenRequest` signed with XAdES (`POST /auth/xades-signature`), after which
  the flow is the same as with a token (rev2 status, redeem, refresh). Accepted: enveloped XAdES-BES,
  exc-C14N, SHA-256, RSA ≥ 2048 or ECDSA P-256 with an R‖S signature value (`auth/podpis-xades.md`).
- Users get a KSeF certificate in Aplikacja Podatnika: a PEM `.crt` and a password-protected `.key`.
  On the MF sample the key is PKCS#8 PBES2 with PBKDF2-HMAC-SHA256 (100,000 iterations) and
  AES-256-CBC, with an EC P-256 key. Getting a certificate needs a write endpoint, so it stays outside
  this project (ADR-0004).
- The maintainer asked for trusted, widely used libraries instead of our own security code, and
  for secret storage that will work on Linux later without much extra work.

## Decision
- **Configuration:** a profile has either `token_source` (default, unchanged) or a `[xades]` table
  with `certificate`, `private_key` (absolute paths, `~/` allowed), `key_password_source`
  (Keychain or command, like `token_source`; Keychain default: service `ksef`, account
  `<profile>-key`) and `subject_identifier` (`certificate_subject` by default, or
  `certificate_fingerprint`). Both together is an error.
- **Files stay as issued:** the encrypted `.key` stays on disk. Only its password goes into the
  secret store. The decrypted key lives in memory only, for one authentication.
- **Libraries:**
  - `pkcs8` (RustCrypto, feature `encryption`) decrypts the key. It accepts only PBES2 (PBKDF2 +
    AES-CBC/GCM, scrypt). PBES1 and 3DES are not enabled.
  - `x509-cert` (RustCrypto) reads the certificate: issuer DN in RFC 4514 form, serial number,
    validity, public key.
  - `aws-lc-rs` (already used) computes the digests and the signature. `ECDSA_P256_SHA256_FIXED`
    gives R‖S directly. RSA uses PKCS#1 v1.5 with SHA-256.
  - `keyring-core` with `apple-native-keyring-store` (`keychain` feature) replaces direct
    `security-framework` calls for both the token and the key password. Existing Keychain items
    (generic passwords, same service and account) keep working. Linux support later only needs a
    Secret Service store crate.
- **XML is ours:** the request and its signature have a fixed shape (two references: the document
  with the enveloped-signature and exc-C14N transforms, and `#SignedProperties`). They are built
  as a small tree and serialised directly in exc-C14N form, so the digested bytes are the sent
  bytes. There is no XML parser and no general canonicaliser on the signing path.
- **Allow-list:** add `POST /auth/xades-signature`. It is authentication, not a write operation.
  `verifyCertificateChain` is not sent (the server default applies).
- `SigningTime` is the current time minus one minute (the MF reference client does the same).
- The key must match the certificate, which is checked locally before signing. The key type must
  be EC P-256 or RSA ≥ 2048.

## Consequences
- The workspace grows from 172 to 202 third-party crates (macOS): the RustCrypto stack used by
  `pkcs8` (aes, cbc, pbkdf2, hmac, sha2, scrypt, aes-gcm, der, spki, …) and two small keyring
  crates. AES and PBKDF2 now exist in two implementations. The RustCrypto ones only decrypt a
  local file.
- `keyring-core` and its stores have one main maintainer. A thin wrapper (`token::read_secret`)
  keeps the switch back to `security-framework` small if needed.
- Verified on the TEST environment on 2026-12-05 with self-signed seal certificates
  (`organizationIdentifier = VATPL-<NIP>`), EC P-256 and RSA 2048: authentication, refresh, IP
  binding and a sync all work. KSeF accepts the RFC 4514 issuer name with the unregistered
  attribute written as `2.5.4.97=#…`. On 2026-12-06 `ksef auth check` also passed on **prod** with a
  real KSeF certificate from Aplikacja Podatnika (issuer `CN=CCK KSeF`, EC P-256, encrypted
  `.key` used as saved); KSeF reports the method as „Certyfikat KSeF”.
- Aplikacja Podatnika makes a certificate valid from 00:00 UTC of the chosen day, so KSeF refuses it
  with status 460 until 01:00/02:00 Polish time. The client checks the validity period locally first.
- A certificate carries no permissions of its own. KSeF applies those of its subject, so the
  certificate of the owner gets the `Owner` role, which is broader than a token with only „przeglądanie
  faktur”. The README explains this and the least-privilege options: another entity granted only
  `InvoiceRead` (it logs in to the owner's context with its own certificate, ksef-api#687) or
  another real person who uses the tool.
- Not supported: qualified signatures on smart cards or HSMs (PKCS#11), Keychain identities with
  non-extractable keys, unencrypted key files.

## Alternatives considered
- **A young XML-DSig crate** (`bergshamra`, `xml-sec`): under a year old, one maintainer each, and
  each brings its own XML parser and a second crypto stack. **libxmlsec1 bindings:** C libraries
  (libxml2, OpenSSL). Our own canonical emitter for a fixed document is less code to trust; KSeF
  TEST is the end-to-end check.
- **Decrypt PBES2 with aws-lc-rs primitives and parse with `pkcs5`:** fewer crates, but our own
  glue code around key decryption. The maintainer chose the library call.
- **Store the decrypted key in the Keychain, or a `key_command`:** the key would sit unencrypted
  in another store and need a conversion step with plaintext on disk.
- **Keychain identity (SecIdentity):** the key never enters the process. But it is macOS only, and
  the Linux equivalent (PKCS#11) is much more work.
- **Keep `security-framework` directly:** no new crates, but Linux would need a second, hand-written
  backend.

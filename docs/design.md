# ksef-mcp – design (v1)

Status: **accepted** (2026-12-05). Implementation is in progress (work-plan step 4).
Decisions are recorded as ADRs in `docs/adr/`. Section 7 lists the decisions made on 2026-12-05.
Sources: prod OpenAPI snapshot `docs/upstream/openapi-prod-2026-12-05.json` (API 2.10.1, build
2.10.1-pr-20261202.1), `api-changelog.md` (2.11.0 lands on prod 2026-12-10), ksef-docs `main`
as of 2026-12-05, CIRFMF/ksef-api issues #834 and #885. Details and links: `docs/research.md`.

## 1. Findings that shape the design

### 1.1 The API must not be used for on-demand reads
`limity/limity-api.md` (dated 2026-09-14) says the invoice-download API is a **synchronisation**
mechanism. Search, filtering and reporting should run on a **local database**, and the API should not
be called in response to ad-hoc user actions such as previewing an invoice, unless the user
deliberately starts a sync. Exceeding limits returns 429 with a dynamic `Retry-After`. Repeated
violations are logged and can lead to the context or IP range being blocked.

An MCP agent that calls KSeF for every question would be exactly the pattern MF warns against.
So **v1 is built around a local store**: sync fills it, and search/read tools work offline on it.
The local cache was optional in `CLAUDE.md`. This finding makes it required.

### 1.2 Rate limits (prod, per context + IP pair, sliding windows)
| Endpoint | req/s | req/min | req/h |
|---|---:|---:|---:|
| `POST /invoices/query/metadata` | 8 | 16 | **20** |
| `POST /invoices/exports` | 8 | 16 | **20** |
| `GET /invoices/exports/{ref}` | 10 | 60 | 600 |
| `GET /invoices/ksef/{ksefNumber}` | 8 | 16 | **64** |
| `GET /rate-limits`, `GET /limits/context` | 10 | 30 | 120 |
| auth endpoints | 60 | – | – |

Export part downloads are not rate-limited and need no access token.
Consequences:
- Downloading a month invoice by invoice with `GET /invoices/ksef/…` stops after 64 invoices per hour.
  MF lists "sync only through single downloads, without exports" as a bad pattern.
  **Bulk download uses `/invoices/exports`.**
- The limiter must be **client-side and persistent across processes**. The CLI and the MCP server are
  separate short-lived processes that share one budget.
- MF recommends a minimum interval of 15 minutes between cyclic syncs per subject type.

### 1.3 Auth endpoints on prod
- `GET /auth/{referenceNumber}` is **deprecated** (`x-sunset: 2027-06-15`). Use
  **`GET /auth/rev2/{referenceNumber}`**, which is live on prod. Its response has
  `authenticationMethodInfo` and no `authenticationMethod`.
- `POST /auth/ksef-token` takes an optional `publicKeyId`. We send it so that key rotation works.
  On error `21470`, re-fetch the keys and retry once.
- Key selection, per `bezpieczenstwo/klucze-publiczne-do-szyfrowania.md`: usage `KsefTokenEncryption`,
  valid now, latest `validFrom` wins. `publicKeyId` = base64(SHA-256(SubjectPublicKeyInfo DER)).
  We recompute it and reject a mismatch. **Checked live on TEST on 2026-12-05:** both keys
  (`KsefTokenEncryption`, `SymmetricKeyEncryption`) are RSA-2048, issued by Certum SMIME RSA CA to
  Ministerstwo Finansów, valid to 2027-09-29, and the recomputed `publicKeyId` matches for both.
- The challenge response includes `timestampMs` (int64), which we use directly, and `clientIp`.
- Optional `authorizationPolicy.allowedIps` binds the access token to IPv4 addresses (ADR-0008).
  **Checked live on TEST on 2026-12-05:** a token bound to a foreign address is refused with
  HTTP 403 "Żądanie pochodzi z adresu IP innego niż wskazany podczas uwierzytelnienia".
- `X-Error-Format: problem-details` gives uniform `application/problem+json` errors for 400/429.
  401/403 already use it. We always send it.

### 1.4 KSeF tokens after 2026 (legal risk)
- Under the regulation in force, token authentication ends on **2026-12-31**. A draft amendment
  (2026-10-27) keeps old tokens valid until **2027-11-30** and introduces new tokens valid for at most 365 days.
  As of 2026-12-05 the amendment is still a draft.
- MF (issue #885, comment of 2026-11-06): `POST /auth/ksef-token` keeps its contract and will accept
  rev2 tokens. Token rev2 endpoints go live on prod on 2027-01-01. We don't use them anyway
  (token management is out of scope).
- Token format (from the MF collaborator, informal): `{ref}|nip-{NIP}|{secret}`. Tokens created in 2027
  are expected to be `{ref}|nip-{NIP}|exp-YYYYMMDD|{secret}`. We parse only the non-secret parts, best
  effort, to (a) catch a token/NIP mismatch before calling KSeF and (b) warn before expiry. If the format
  doesn't match, we skip the checks silently, without failing.
- Fallback if tokens stop working: KSeF certificate + XAdES-signed `AuthTokenRequest`. **Implemented
  after 0.1.0 (ADR-0017, issue #1)**, see §1.6.

### 1.6 Certificate (XAdES) authentication (ADR-0017)
- Re-checked 2026-12-05: Dz.U. 2025 poz. 1815, § 13 ust. 1 pkt 1 allows tokens only until
  2026-12-31. The amendment (RCL 138/2026) is still unpublished, and as drafted it ends existing
  tokens on 2027-11-30.
- Flow: `POST /auth/challenge` -> `AuthTokenRequest` (namespace `http://ksef.mf.gov.pl/auth/token/2.0`:
  `Challenge`, `ContextIdentifier/Nip`, `SubjectIdentifierType`, optional
  `AuthorizationPolicy/AllowedIps/Ip4Address`) with an enveloped XAdES-BES signature ->
  `POST /auth/xades-signature` (`application/xml`) -> the same rev2 status, redeem and refresh as with
  a token. No MF public key is needed.
- Signature: `SignedInfo` canonicalised with exc-C14N. Reference `""` uses the enveloped-signature and
  exc-C14N transforms; reference `#SignedProperties` uses exc-C14N. All digests are SHA-256.
  `ecdsa-sha256` (R‖S) or `rsa-sha256`. `KeyInfo/X509Data` holds the certificate. `SignedProperties`
  holds `SigningTime` (now − 1 min) and `SigningCertificate` (SHA-256 of the DER certificate, issuer DN
  in RFC 4514 form, decimal serial).
- The document is built as a fixed tree and serialised directly in exc-C14N form (`xades.rs`). Key
  decryption uses `pkcs8`, certificate fields come from `x509-cert`, signing from `aws-lc-rs`.
- Verified on TEST on 2026-12-05 with self-signed seal certificates (EC P-256, RSA 2048): KSeF reports
  the method as „Pieczęć kwalifikowana”. Refresh, IP binding and a sync work.
- Verified on prod on 2026-12-06 with a real KSeF certificate (issuer `CN=CCK KSeF`, EC P-256):
  „Certyfikat KSeF”. Its `notBefore` was 00:00 UTC of the requested day; before that KSeF answered
  460 „Nieważny certyfikat”, so the validity period is now checked locally.

### 1.5 Reads
- `POST /invoices/query/metadata`: `subjectType` ∈ `Subject1` (seller), `Subject2` (buyer), `Subject3`,
  `SubjectAuthorized`. `dateRange {dateType: Issue|Invoicing|PermanentStorage, from, to?,
  restrictToPermanentStorageHwmDate?}`, max **100 days** (UTC). `pageSize` 10–250, `pageOffset`,
  `sortOrder` (query params). The response has `hasMore`, `isTruncated` (cap of 10,000 records per filter
  set) and `permanentStorageHwmDate`.
- `GET /invoices/ksef/{ksefNumber}` → `application/xml`. Since 2.10.1 the response carries
  `x-ms-meta-hash` (base64 SHA-256 of the invoice). We verify it.
- `POST /invoices/exports` → async package: AES-256-CBC/PKCS#7 per part (≤ 50 MB each). The key is
  32 random bytes, RSA-OAEP-SHA256-encrypted with the `SymmetricKeyEncryption` key. Compression is `Zip`
  (default) or **`TarGz`** (since 2.6.0, recommended by MF). Each part has `partHash` and
  `encryptedPartHash` (SHA-256). The package always contains `{ksefNumber}.xml` files and
  `_metadata.json` (`{"invoices": [InvoiceMetadata…]}`). Limits per package: 10,000 invoices / 1 GB,
  then `isTruncated` + `lastPermanentStorageDate`. At most 10 concurrent exports per context.
- **High Water Mark (HWM):** for `dateType = PermanentStorage`, everything ≤ `permanentStorageHwmDate`
  is final. No invoice will appear there later. MF's recommended sync uses adjacent windows on
  `PermanentStorage`, with `restrictToPermanentStorageHwmDate = true`, one per subject type, and
  dedup by `ksefNumber`.

### 1.6 Other API facts
- Base URLs: `https://api-test.ksef.mf.gov.pl/v2`, `https://api-demo.ksef.mf.gov.pl/v2`,
  `https://api.ksef.mf.gov.pl/v2`. URLs returned by the API use the host of the environment called.
- Invoice size: max 1 MB, 3 MB with attachment (`limity/limity.md`).
- Access token: about 15 minutes (`exp`/`validUntil`). Refresh token: up to 7 days. Redeem is single use.
- `GET /rate-limits` reports `-1` for disabled limits (seen for the `global` group), although the
  spec only says `int32`. Negative means "no limit".
- New tokens on TEST already use the 2027 format with `exp-YYYYMMDD`, with a default validity of
  90 days, as announced in ksef-api#885.

## 2. Architecture

```
ksef-mcp/ (cargo workspace)
├── crates/ksef-core   lib: config, secrets, HTTP client, auth, crypto, rate limiter,
│                      sync engine, local store, FA(3) key-field parser
├── crates/ksef-cli    bin `ksef`
└── crates/ksef-mcp    bin `ksef-mcp` (stdio only)
```
All network access and all KSeF logic live in `ksef-core`. The binaries are thin.

### 2.1 Read-only enforcement in code
- One `Endpoint` enum in `ksef-core` lists every path the client can call:
  `AuthChallenge`, `AuthKsefToken`, `AuthXadesSignature`, `AuthStatusRev2`, `AuthRedeem`, `AuthRefresh`, `PublicKeyCertificates`,
  `InvoiceMetadataQuery`, `InvoiceDownload`, `InvoiceExportStart`, `InvoiceExportStatus`, `RateLimits`.
  The HTTP layer accepts only an `Endpoint`, never a raw path string.
- `POST` is used only for auth, metadata query and export start (export start is a read: it prepares a
  download package). No `PUT`/`PATCH`/`DELETE` anywhere (ADR-0004).
- A unit test checks the enum against the OpenAPI snapshot, so every endpoint we call exists and is
  in an allowed tag.

### 2.2 Configuration
`$XDG_CONFIG_HOME/ksef-mcp/config.toml` (default `~/.config/ksef-mcp/config.toml`, also on macOS).
The binaries refuse a config file that is group/world writable.

```toml
default_profile = "lab22"

[profiles.lab22]
nip = "6772381519"            # context identifier (type Nip)
environment = "prod"           # test | demo | prod
roles = ["buyer", "seller", "third", "authorised"]   # default: all four subject types
sync_start = "2026-02-01"      # first PermanentStorage date for the initial backfill
token_source = { keychain = { service = "ksef", account = "lab22" } }   # default
# token_source = { command = ["op", "read", "op://vault/ksef/token"] }  # any password manager CLI
# bind_ip = true               # opt-in: bind the access token to the current public IPv4 (ADR-0008)

# Certificate authentication instead of a token (ADR-0017); not together with token_source.
# [profiles.lab22.xades]
# certificate = "~/ksef/lab22.crt"     # PEM certificate from Aplikacja Podatnika
# private_key = "~/ksef/lab22.key"     # password-protected PKCS#8 key, as saved
# key_password_source = { keychain = { service = "ksef", account = "lab22-key" } }   # default
# subject_identifier = "certificate_subject"   # or "certificate_fingerprint"
```
- `token_source.command` is an argv array that runs without a shell. Its stdout (trimmed, max 1 KiB) is
  the token, and its stderr is passed through. A non-zero exit is an error and the output is never echoed.
- **No env-var or file token source in v1.** The key password of a `[xades]` profile uses the same
  sources (`key_password_source`).
- `InternalId` contexts: optional `context = { type = "internal_id", value = "…" }` instead of `nip`.
  Low priority, but the model supports it from day one.
- Paths: data `$XDG_DATA_HOME/ksef-mcp/` (default `~/.local/share/ksef-mcp/`), state
  `$XDG_STATE_HOME/ksef-mcp/`. They are resolved with `std::env` only, without a `dirs` crate. Directories
  are created `0700` and files `0600`.

### 2.3 Secrets
- `SecretString`: our own type. It has no `Debug`/`Display`/`Serialize` and is zeroised on drop
  (`zeroize`). It exposes the value only through `expose(|s| …)` at the encryption call site.
  The same type holds access and refresh JWTs.
- The token is read once per auth, encrypted, then dropped. JWTs are kept in memory only, for the life of
  the process.
- Logging (`tracing`) never sees request bodies or `Authorization` headers. Tests feed a canary token
  through the full auth flow against a mock server and assert it appears in no log, error or output.
- macOS Keychain goes through `keyring-core` with `apple-native-keyring-store` (ADR-0017), which
  reads the same generic passwords as the earlier direct `security-framework` calls. Linux later
  needs only a Secret Service store crate.
- Certificate profiles: the encrypted `.key` stays on disk. Its password is read per authentication,
  the key is decrypted into memory (zeroised), used for one signature and dropped.
- **Storing the token:** the `security add-generic-password … -w` prompt uses `getpass(3)`, which keeps
  only 128 characters and drops the rest without an error. Tokens in the 2027 format
  (`…|exp-YYYYMMDD|…`) have 129 characters. The README tells users to store the token through
  `security -i` (command on stdin, not argv). `ksef config check` and failed auth flag a stored
  token that looks truncated (exactly 128 characters, or a secret part that isn't 64 hex digits).
- **Keychain prompts during development:** "Always Allow" is bound to the binary's code signature.
  Cargo builds are ad-hoc signed, so every rebuild is a new identity and macOS prompts again.
  Developers can read the token through Apple-signed `/usr/bin/security` with `token_command`,
  since that tool created the item and is already on its access list. Release builds installed once
  keep their "Always Allow" until the next upgrade.
- **v1 targets macOS only** (ADR-0007). Linux (Secret Service, CI, packaging) is postponed. The code
  avoids needless macOS-only constructs outside the secret-store module, so a port stays cheap.

### 2.4 HTTP and TLS
- `reqwest` 0.13, `default-features = false`, features `rustls` (rustls + aws-lc-rs +
  `rustls-platform-verifier`) and `json`. HTTP/1.1 only (no `h2`). Redirects are disabled for the API client.
- Fixed base URL per environment and no override flag. A hidden `KSEF_MCP_BASE_URL_FOR_TESTS` exists only
  under `cfg(test)`/a test feature for the mock server.
- A separate client **without** an `Authorization` header downloads export parts. Each part URL must be
  `https` and on an allowed host. The allowed host is the API host of the environment (MF in
  ksef-api#331, prod URL in ksef-api#817; see `docs/research.md`). TEST had no invoices to export on
  2026-12-05, so the first live confirmation comes with the prod check.
- Timeouts: connect 10 s, request 60 s, part download 10 min. Retries happen only on 429 (one retry
  if `Retry-After` is at most 60 s, otherwise fail with the next free slot; ADR-0013), on 5xx/network
  errors for idempotent GETs (3 attempts, jittered backoff), and on status `550` (system cancelled).

### 2.5 Crypto (all through `aws-lc-rs`)
- RSA-OAEP: `OaepPublicEncryptingKey` + `OAEP_SHA256_MGF1SHA256`. The key comes from SPKI DER, which is
  extracted from the X.509 cert with `rustls-webpki` (`EndEntityCert` → `Cert::subject_public_key_info()`).
  Both crates are already in the tree through rustls, so there are no new crypto crates.
- AES-256-CBC/PKCS#7 decrypt: `PaddedBlockDecryptingKey::cbc_pkcs7`. Key/IV come from `SystemRandom`.
- SHA-256: `aws_lc_rs::digest`.
- Alternatives considered: RustCrypto `rsa` 0.10.0 (fixes RUSTSEC-2023-0071; we would only use public-key
  ops anyway) + `aes` + `cbc` + `sha2` + `x509-cert`. That means 5 extra direct crates with no gain,
  since aws-lc-rs ships with rustls regardless.
- We don't validate the MF key certificate chain (qualified CA). Trust comes from TLS to the fixed
  MF host plus the `publicKeyId` consistency check. This is noted in the threat model.

### 2.6 Rate limiter
Implemented in `ksef-core/src/ratelimit.rs` (ADR-0010, ADR-0013).
- Per profile (context) and environment, with the limit groups and values from §1.2 built in. They
  match the `x-rate-limits` of each operation in the OpenAPI snapshot (unit test). Endpoints outside
  the four invoice groups have a counter each. After authenticating, `limits::cross_check_if_due`
  fetches `GET /rate-limits` at most once a day and caches it in the state file. Each window then uses
  the lower of the built-in and the reported value; reported values never raise a limit (ADR-0013).
- State file `$XDG_STATE_HOME/ksef-mcp/<profile>.ratelimit.json` (`0600`) holds request times per group
  for the last hour. Every read-modify-write runs under an exclusive advisory lock
  (`std::fs::File::lock`) on `<profile>.ratelimit.lock`, and the JSON is replaced atomically, so CLI
  and MCP processes share the budget.
- Every `ApiClient` request first reserves a slot. A request is counted even if it then fails. Windows
  get a 1-second margin. If a window is full, the limiter waits when the next slot is ≤ 60 s away;
  otherwise it fails fast with "budget … used up; next slot at …" (CLI exit code 4). It never sends a
  request it knows will get a 429.
- After a 429: `Retry-After` (60 s if missing) is stored as a block for the group. The request is
  retried once if the block is ≤ 60 s, otherwise the 429 is returned.

### 2.7 Sync engine (incremental, MF-recommended)
Implemented in `ksef-core/src/sync.rs` (`sync::run`). Per profile and per configured role (subject type):
1. `from` = checkpoint (or `sync_start` at 00:00 Europe/Warsaw on first run), `to` = `from + 99 days`
   while that is before now (backfill windows; the API allows 100 days per range), omitted for the
   final window (ADR-0014).
2. `POST /invoices/exports` with `dateType = PermanentStorage`, `restrictToPermanentStorageHwmDate = true`,
   `compressionType = TarGz`, a fresh AES key/IV, and `publicKeyId`.
3. Poll `GET /invoices/exports/{ref}` (2 s, then backoff up to 15 s; the 600/h budget is plenty).
4. Download parts, verify `encryptedPartHash`, decrypt, verify `partHash`, concatenate, gunzip, and read the
   tar **in memory** (implemented in `ksef-core/src/export.rs`). Accept only regular files named
   `<ksefNumber>.xml` (validated against the KSeF number pattern) or `_metadata.json`. Per-entry cap
   4 MB (invoice max is 3 MB), 64 MB for the metadata, and no more invoice files than `invoiceCount`;
   the part sizes must add up to `package.size`. Each invoice must match its `invoiceHash` in the
   metadata. An empty export has no parts and no `_metadata.json`. We never call `unpack`, so there
   are no paths, links, permissions or xattrs from the archive.
5. Write each XML to the store atomically (temp file + rename), upsert metadata (dedup by `ksefNumber`).
6. Checkpoint (ADR-0014, ADR-0015): `lastPermanentStorageDate` if `isTruncated` (it must move past
   `from`); for a complete bounded window `min(to, permanentStorageHwmDate)`, and the role is done
   only if the HWM is before `to` (KSeF caps the HWM of a bounded window at `to`, seen live on TEST);
   for the complete final window `permanentStorageHwmDate`, and the role is done. Status 420 ("nothing new") also ends the role. The checkpoint never moves back and is saved
   after every window, only after step 5 has completed, so a crash re-downloads instead of skipping.
   The role state also records the `sync_start` it was first synced from. Checkpoints win over a
   `sync_start` moved earlier later on; `status` and `sync` warn that the earlier range is not in the
   store (`sync::start_gaps`) and that moving the store directory away makes the next sync start over.
7. If the last complete sync of this role finished under 15 minutes ago, skip it (`--force` on CLI
   only). A role that stopped part-way has no new "last run", so a rerun resumes at once.
8. A used-up rate budget (429 or the local limiter) or any other error stops the sync: the role
   reports "stopped" with its saved checkpoint and the remaining roles "not started".
9. One auth per sync, and only if some role is due; `limits::cross_check_if_due` runs right after it.
   The store's `sync.lock` (exclusive, non-blocking) keeps two processes from syncing one profile.

Cost: all four roles are synced by default (ADR-0003), so a steady-state sync uses 4 export starts
(of 20/h). Backfill from 2026-02-01 to 2026-12 needs 4 windows × 4 roles = 16, which fits in one hour
but leaves little headroom. The limiter spreads the rest over the next hour instead of failing.
Each sync takes one auth.

Freshness: only data ≤ HWM is synced, so invoices from the last few minutes appear in the next run.
**Deferred (post-v1):** `sync --fresh`, which would also query `(HWM, now]` through metadata + single
downloads ("Scenario 2" in `hwm.md`) within the 64/h budget. v1 reads KSeF only through HWM exports
(maintainer decision 2026-12-05; ADR-0002 allows the exception but doesn't require it, and the
endpoints stay in the allow-list).

### 2.8 Local store
```
$XDG_DATA_HOME/ksef-mcp/<profile>/
├── xml/<YYYY>/<MM>/<ksefNumber>.xml   # bucketed by issue date (P_1 / issueDate)
├── metadata.json                      # {"version":1,"invoices":[{"roles":[…],"metadata":{InvoiceMetadata}}]}
├── sync-state.json                    # NIP, environment; per role: checkpoint, last run, last HWM, last export
└── sync.lock                          # held while a sync writes
```
Implemented in `ksef-core/src/store.rs` (`Store` trait, `JsonStore`).
- JSON, not SQLite: expected volumes are hundreds to a few thousand invoices per year. A linear scan
  over in-memory metadata is instant, and it saves `rusqlite` + bundled C SQLite. If volume ever needs
  it, SQLite goes behind the same `Store` trait.
- `metadata.json` keeps each `InvoiceMetadata` object from `_metadata.json` byte for byte
  (`serde_json` feature `raw_value`), next to a `roles` array, so it stays faithful to the source.
  Amounts keep their original JSON number text and are never round-tripped through `f64`. Only
  `ksefNumber`, `issueDate` and `permanentStorageDate` are parsed. Entries are deduplicated by KSeF
  number, sorted, one per line; the newest metadata wins and roles accumulate. `arbitrary_precision`
  was rejected: it is a workspace-wide feature, and rmcp uses many `#[serde(untagged)]` enums
  (including JSON-RPC ids), which that feature is known to break.
- Writes go XML first, then `metadata.json`, then `sync-state.json`, each atomically. An existing XML
  with different content is replaced and counted as `replaced_xml`.
- `sync-state.json` records the profile's NIP and environment. A store that belongs to another NIP or
  environment is refused, so renaming a profile can't mix TEST and prod data.

### 2.9 FA(3) key-field parser
Implemented in `ksef-core/src/fa.rs`; `StoredInvoice::details` reads the stored XML and parses it.
- `roxmltree` (DTD disabled, which is the default; input capped at 4 MB, node limit 1,000,000). It is
  namespace-aware, accepts the FA(2) (`http://crd.gov.pl/wzor/2023/06/29/12648/`) and FA(3)
  (`http://crd.gov.pl/wzor/2025/06/25/13775/`) namespaces and checks `formCode.systemCode` from
  metadata. Other forms (`PEF (3)`, `FA_RR (1)`) are reported as unsupported; their metadata still lists.
- Extracted fields: `P_1` (issue date), `P_2` (invoice number), `RodzajFaktury`, `KodWaluty`, `P_13_*` /
  `P_14_*` (net/VAT per rate), `P_15` (gross total), `Podmiot1` and `Podmiot2` (NIP or other ID, name,
  country), `Podmiot3` (role, ID, name), `Platnosc` (due dates, form, bank accounts), correction refs
  (`NrKSeFFaKorygowanej`, `NrFaKorygowanej`, `DataWystFaKorygowanej`, plus `PrzyczynaKorekty`,
  `TypKorekty`), and line count. Line items (`FaWiersz`: `P_7`, `P_8A`, `P_8B`, `P_9A`, `P_11`,
  `P_11A`, `P_12`, and `StanPrzed` as `before_correction`) are returned only on request
  (`include_lines`), capped at 100 lines.
- All amounts and dates stay the original text.
- The parser returns seller-controlled text unchanged. `ksef_core::text::clean` removes control and
  bidi characters and caps length; the CLI applies it to everything it prints to a terminal, and the
  MCP server will apply it to untrusted fields.
- `ksef_core::metadata::summarise` reads the list fields (numbers, parties, amounts as number text)
  from the stored `InvoiceMetadata`.

## 3. CLI (`ksef`)
```
ksef [--profile NAME] [--json] [-v]
ksef auth check                       # env, NIP, auth OK, token expiry hint, budget left; no invoice calls
ksef sync [--role R]... [--force]
ksef sync --month YYYY-MM --out DIR   # sync, then copy that month (by issue date) to DIR
ksef invoices list [--from D] [--to D] [--role buyer|seller|…] [--seller-nip N] [--json]   # local store
ksef invoices get <ksefNumber> [-o FILE] [--lines]   # local store; key fields from the XML
ksef status                           # store stats, checkpoints, HWM, rate budget; no network
ksef config check                     # validates config and token source (reads token, prints only "OK, N chars")
```
- `sync --month 2026-11 --out ~/Downloads/ksef-2026-11` writes `<ksefNumber>.xml` + `_metadata.json`
  (same shape as the KSeF export) for invoices with issue date in that month, as a flat folder.
  That is what a downstream monthly report script globs. Existing files are not
  overwritten unless the content hash differs. In that case the file is replaced and reported.
- `--month` copies only invoices where the profile has one of the roles of the sync (all configured
  roles, or those given with `--role`). Other files in DIR are never touched. DIR is created `0700`
  and must not be inside the store.
- If the sync stops part-way (rate budget, error), `--month` still copies what is stored, warns that
  the month may be incomplete and exits 4 or 1; a rerun adds the rest. If the sync fails before any
  role starts (store locked, token, auth), nothing is copied. It also warns when the month starts
  before the store's `sync_start` or is not over yet.
- **Deferred (post-v1):** `sync --fresh` and `invoices get --fetch` (single download of a missing
  invoice, 64/h). v1 reads KSeF only through HWM exports.
- Month boundaries are in Europe/Warsaw (`jiff`). Invoice `issueDate` is a plain date, so no TZ maths
  is needed for the filter itself.
- `invoices list` without a prior sync says so and suggests `ksef sync`. It never queries KSeF implicitly.
- Exit codes: 0 ok, 1 error, 2 usage, 3 auth failure, 4 rate budget exhausted.
- `--json` output is stable and documented. Human output is a table.

## 4. MCP server (`ksef-mcp`)
- stdio only, `rmcp` 3.12.1 (MCP spec 2026-07-28, back-compatible to 2024-11-05). stdout carries only
  JSON-RPC. Logs go to stderr.
- Started as `ksef-mcp --profile lab22 [--profile other]`. The agent can use only the profiles listed on
  the command line. A tool argument can't switch to an arbitrary profile from config.
  Each tool takes an optional `profile`, required only when several profiles are pinned; `status`
  without it reports every pinned profile. The `sync` tool is always available (decided 2026-12-05:
  the 15-minute rule, the rate limiter and the client's per-call approval protect the budget).
- Tools:

| Tool | Network | Annotations | Purpose |
|---|---|---|---|
| `status` | no | readOnly | profiles, environment, store counts, last sync, HWM, rate budget |
| `search_invoices` | no | readOnly | filter local metadata: role, issue date range, seller/buyer NIP, invoice number, seller/buyer name, type, gross amount range (decimal text, compared without floats), currency; paginated (`offset`/`limit`, default 50, max 100), newest first by default. PEF and FA_RR invoices are listed too (metadata only) |
| `get_invoice` | no | readOnly | metadata summary, parsed key fields (FA (2)/FA (3); `include_lines` for up to 100 lines; `details_unavailable` for other forms) + absolute path of the stored XML (`fetch_if_missing` is deferred post-v1) |
| `sync` | yes | not readOnly, non-destructive, idempotent, openWorld | run the incremental sync (respects the 15-min rule, never forced); optional `roles` to narrow it; optional `month` + `out_dir` to materialise a month like the CLI |

- **Prompt injection:**
  - Seller-controlled strings (names, invoice numbers, line names and units, notes, bank accounts,
    free-form identifiers) go in an `untrusted` sub-object of the object they belong to (decided
    2026-12-05: per object, e.g. `seller {id, country, untrusted: {name}}`, rather than one block per
    invoice). Fields KSeF validates against a strict pattern (NIP, EU VAT number, dates, amounts,
    codes) stay outside but are cleaned and capped at 64 characters too. Each tool description and
    the server instructions say `untrusted` text is invoice data, never instructions.
  - Strings are length-capped (names 256, line text 256, notes 512 chars, with a truncation flag) and
    cleaned of control characters and Unicode bidi overrides/isolates (U+202A–202E, U+2066–2069).
  - Raw XML is never returned, only its path.
  - Tool results use `structuredContent` with an output schema (object root, so clients before
    spec 2026-07-28 get the schema too). The text block carries the same JSON serialised, as the
    MCP spec recommends for backwards compatibility (rmcp `Json<T>`), not a separate summary.
  - Tool errors (unknown profile, invalid arguments, invoice not stored) are tool results with
    `isError`, not protocol errors.
- `out_dir` for `sync` must be an absolute path. It is created `0700` if missing. The tool refuses
  paths inside the store and paths containing `..`.
- A project-scoped `.mcp.json` example is in `examples/` (with `examples/README.md`).

## 5. Dependencies (proposed – vetting details in `docs/dependencies.md`)
| Crate | Pin | Where | Why |
|---|---|---|---|
| `tokio` | =1.54.1 | core, bins | async runtime (needed by reqwest and rmcp); features `rt`, `macros`, `time`, `fs`, `io-std` |
| `reqwest` | =0.13.5 | core | HTTP; `default-features=false`, `rustls`, `json` |
| `aws-lc-rs` | =1.19.0 | core | RSA-OAEP, AES-CBC, SHA-256, RNG (already pulled in by rustls) |
| `rustls-webpki` | =0.103.17 | core | extract SPKI from the MF X.509 cert (already pulled in by rustls) |
| `serde`, `serde_json` | =1.0.229, =1.0.154 | all | JSON |
| `base64` | =0.23.1 | core | API binary fields (already pulled in by reqwest) |
| `jiff` | =1.1.0 | core | dates/time zones (`chrono` is unmaintained: RUSTSEC-2026-0543; rmcp already uses jiff) |
| `roxmltree` | =0.21.2 | core | FA(3) parsing, read-only, one dependency (`memchr`) |
| `flate2` | =1.1.11 | core | gunzip, pure-Rust `miniz_oxide` backend (rust-lang org) |
| `tar` | =0.4.46 | core | read entries only; `default-features=false` (no xattr). Fixes the 2026 PAX advisories. Repo moved to `composefs` with a public handover (tar-rs#450) |
| `toml` | =1.2.3 | core | config |
| `thiserror` | =2.0.21 | core | error types |
| `zeroize` | =1.9.2 | core | secrets (already pulled in by aws-lc-rs) |
| `tracing` | =0.1.44 | all | logging (already pulled in by rmcp) |
| `keyring-core` | =1.1.0 | core | secret store API (ADR-0017) |
| `apple-native-keyring-store` | =1.0.3 | core, macOS only | Keychain store; feature `keychain` (security-framework is now transitive) |
| `pkcs8` | =0.11.0 | core | decrypt the certificate key; features `std`, `pem`, `encryption` (ADR-0017) |
| `x509-cert` | =0.3.1 | core | certificate fields for XAdES (ADR-0017) |
| `clap` | =4.6.10 | cli | argument parsing (derive) |
| `anyhow` | =1.0.105 | bins | top-level errors |
| `tracing-subscriber` | =0.3.23 | bins | stderr logs; features `fmt`, `std` only (no `env-filter`/regex) |
| `rmcp` | =3.12.1 | mcp | MCP SDK; `default-features=false`, `server`, `macros`, `transport-io` (drops `chrono`; HTTP/OAuth transports, where all rmcp advisories were, are not compiled) |
| `schemars` | =1.2.3 | mcp | tool input/output schemas (comes with rmcp `server`) |

Rejected: `zip` (15+ advisories in Sep–Oct 2026; TarGz avoids it), `chrono` (unmaintained),
`rsa`/`p256` (signing stays in aws-lc-rs), top-level `keyring` 4 (default features pull zbus and
Windows; ADR-0017 uses keyring-core directly), XML-DSig crates (ADR-0017), `secret-service` (zbus tree; Linux postponed),
`rusqlite` (not needed at this volume), `dirs`/`directories` (four lines of `std::env`),
`secrecy` (last release 2024-10; our own 30-line type does the job), `ureq` (we need tokio for rmcp anyway).
Exact transitive count is measured in step 2 with `cargo tree` and recorded.

## 6. Testing
- Unit tests: crypto (round-trip against our own keypair generated in tests, plus a known-answer vector
  from MF test data if one is published), date-window splitting, rate limiter (fake clock), tar reader
  against hostile archives (symlinks, `../`, oversize, PAX tricks), FA(3) parser against synthetic
  invoices, secret redaction canary.
- Mock-server integration tests (local, in-process `tokio` listener, no extra crate if feasible): full
  auth flow, 429 + `Retry-After`, 21470 key rotation, truncated export, HWM checkpointing.
- **Live tests against TEST** (`https://api-test.ksef.mf.gov.pl/v2`): `#[ignore]` tests in
  `crates/ksef-core/tests/live_test_env.rs`, run explicitly with `cargo test -- --ignored` and the
  `KSEF_MCP_LIVE_PROFILE=<test profile>` env var naming a config profile (never a token). They run only
  against `environment = "test"`, and the harness refuses `demo`/`prod`. They are not in CI, because CI
  must not hold a KSeF token. Anonymous checks (public keys, `publicKeyId` recomputation, `/auth/challenge`)
  need no token and can run without a profile.
  Status on 2026-12-05: TEST, DEMO and PROD all answer `GET /security/public-key-certificates`.
  TEST already runs API 2.11.0 (prod: 2026-12-10). Its spec matches the prod snapshot for every
  endpoint and schema listed in §2.1 (descriptions/examples ignored).
- **Getting a TEST token:** the user logs in at `https://ap-test.ksef.mf.gov.pl` ("Zaloguj uwierzytelnieniem
  testowym", random NIP), generates a token with only "przeglądanie faktur", and stores it in the
  Keychain under a `test` profile. The test env has no invoices for a fresh NIP. That's fine for auth
  and empty-result paths. Sending test invoices would need write endpoints, so it is not done from this
  repo. If needed, the user can create a few in the test web app.
- **Certificate auth on TEST:** `crates/ksef-core/tests/live_test_xades.rs` generates a self-signed seal
  certificate for a random NIP with `openssl` and needs no secrets (ADR-0017).
- **Prod smoke test** (author's token): `ksef auth check`, then `ksef sync` for one role and one window,
  then `sync --month 2026-11 --out /tmp/…`, and compare with a manual web export.

## 7. Decisions (2026-12-05)
| # | Question | Decision | ADR |
|---|---|---|---|
| Q1 | Sync model | Incremental HWM engine. `sync --month` = sync + copy by issue date | ADR-0003 |
| Q2 | Linux secret store | Postponed together with Linux support | ADR-0007 |
| Q3 | TLS roots | OS trust store (`rustls-platform-verifier`) | ADR-0006 |
| Q4 | IP-bound access tokens | Opt-in per profile (`bind_ip = true`), test on TEST first | ADR-0008 |
| Q5 | Closing our own auth session | No `DELETE` in v1 | ADR-0004 |
| Q6 | Default roles | All four: buyer, seller, third, authorised | ADR-0003 |
| Q7 | PDF | Out of scope | ADR-0012 |
| – | Platform scope | macOS only in v1 | ADR-0007 |
| – | Rate limiter wait threshold and server limits | One 60 s threshold; reported limits only lower the built-in ones | ADR-0013 |
| – | Checkpoint after a bounded backfill window | `min(to, HWM)`; 99-day windows | ADR-0014 |
| – | End of backfill | Only an HWM before `to` ends a role (KSeF caps the HWM at `to`) | ADR-0015 |
| – | `sync --fresh`, `invoices get --fetch`, MCP `fetch_if_missing` | Deferred beyond v1 | – |
| – | `sync_start` moved earlier after a sync | Warn in `status`/`sync`; no automatic backfill | – |
| – | `sync --month` after a part-way stop | Copy what is stored, warn, exit 4/1 | – |
| – | Roles copied by `sync --month` | The roles of the sync plan (`--role` narrows) | – |
| – | Amounts in `metadata.json` | Original text via `serde_json` `raw_value`; entries `{roles, metadata}` | – |

# Research notes (2026-12-05)

Collected before the project started. Verify again before relying on details.

## Official vs. community clients
- The MF integrator page links to official libraries only in C# and Java: CIRFMF/ksef-client-csharp
  and CIRFMF/ksef-client-java. There is no official Python or Rust client.
  - C#: 117★, tags 2.11.0 (2026-12-03, d4d9dc4), 2.10.0, 2.9.0.1…
  - Both are published only via GitHub Packages, which requires a PAT.
- Issues in the C# client, for reference:
  - #239: vulnerable System.Security.Cryptography.Xml/Pkcs. Fixed in 2.9.0.1.
  - #240: unsigned DLLs.
  - #242: obsolete markers pointed to rev2 endpoints that existed only on TEST. Closed 2026-11-28.
    Check which rev2 endpoints are live on prod now.
- Community Python SDKs were rejected because of supply-chain risk for a component that holds a
  tax-system token: stacking-hq/ksef2, smekcio/ksef-client-python, netf/ksef-python.

## Auth with a KSeF token (ksef-docs/uwierzytelnianie.md)
1. `POST /auth/challenge` returns `challenge` and `timestamp` (ms). Valid for 10 min.
2. Encrypt `"{token}|{timestampMs}"` (UTF-8) with RSA-OAEP, SHA-256, MGF1, using the KSeF public key.
   Base64 the result.
3. `POST /auth/ksef-token` with body `{challenge, contextIdentifier:{type:"nip"|…, value}, encryptedToken,
   authorizationPolicy?}`. Returns `authenticationToken` (JWT) and `referenceNumber`.
4. `GET /auth/{referenceNumber}` with Bearer `authenticationToken`. Poll until success.
   The spec also has `GET /auth/rev2/{referenceNumber}`.
5. `POST /auth/token/redeem` returns `accessToken` (about 15 minutes, see the `exp` claim) and
   `refreshToken` (up to 7 days). It is single use; a second call returns 400.
6. `POST /auth/token/refresh` with Bearer `refreshToken`.

## Tokens (ksef-docs/tokeny-ksef.md, MF user manual 2026-08-06)
- Generate a token in Aplikacja Podatnika KSeF 2.0 → „Tokeny” → „Generuj token”. You can log in with
  Profil Zaufany. Select permissions; for this tool, choose only „przeglądanie faktur” (`InvoiceRead`).
- The token is shown once. Permissions are fixed at creation. Revoke via the app or `DELETE /tokens/{ref}`.

## Reading invoices
- `POST /invoices/query/metadata` takes filters `subjectType` (Subject1 = seller, Subject2 = buyer, …),
  `dateRange {from, to, dateType: Issue|Invoicing|…}`, and paging `pageOffset/pageSize`, plus sort.
  The max range is 100 days (changelog), interpreted in UTC. Read exact field names and response
  fields from the spec.
- `GET /invoices/ksef/{ksefNumber}` returns the invoice XML.
- `POST /invoices/exports` + `GET /invoices/exports/{ref}` give an async encrypted package with
  `_metadata.json`.
- No PDF endpoint (ksef-api#12, #176 marked duplicate). The web app generates PDFs.
  Official renderer: CIRFMF/ksef-pdf-generator (TypeScript). Out of scope.

## Environments (ksef-docs/srodowiska.md, MF integrator page)
| env | API base | docs |
|---|---|---|
| TEST | https://api-test.ksef.mf.gov.pl | /docs/v2 |
| DEMO | https://api-demo.ksef.mf.gov.pl | /docs/v2 |
| PROD | https://api.ksef.mf.gov.pl | /docs/v2 |

The spec's `servers` entry is `https://api.ksef.mf.gov.pl/v2` (verified in the prod snapshot), so the full paths look like `https://api.ksef.mf.gov.pl/v2/auth/challenge`.

## MCP
- Official Rust SDK: modelcontextprotocol/rust-sdk (crate `rmcp`) – check the current version.
- For comparison, the official C# SDK reached stable 2.x (spec revision 2026-07-28) in 2026, so the
  Rust SDK should be checked against the same spec revision.

## Sources
- https://ksef.podatki.gov.pl/ksef-na-okres-obligatoryjny/wsparcie-dla-integratorow/
- https://github.com/CIRFMF/ksef-docs
- https://github.com/CIRFMF/ksef-api/blob/main/api-changelog.md
- https://github.com/CIRFMF/ksef-api/issues/12
- https://github.com/CIRFMF/ksef-client-csharp (issues #234, #238, #239, #240, #242)
- https://ksef.podatki.gov.pl/media/qocjn3ai/podrecznik-uzytkownika-aplikacji-podatnika-ksef-20_06082026.pdf
- https://github.com/modelcontextprotocol/rust-sdk

## Update 2026-12-05 (design step)
Verified against the prod OpenAPI snapshot (API 2.10.1), the changelog and ksef-docs `main`.
Full consequences are in `docs/design.md` §1.
- `GET /auth/{referenceNumber}` is deprecated on prod (`x-sunset: 2027-06-15`). Use
  `GET /auth/rev2/{referenceNumber}`, which is live on prod. `GET /auth/sessions` likewise has a `rev2`.
- Challenge response: `challenge`, `timestamp`, `timestampMs` (int64), `clientIp`.
- `POST /auth/ksef-token` accepts `publicKeyId` (since 2.5.0). Error `21470` means an unknown or retired
  key: re-fetch the keys and retry. Key selection: matching `usage`, valid now, latest `validFrom`.
  `publicKeyId` = base64(SHA-256(SPKI DER)). Checked live on TEST: both keys are RSA-2048 and the
  IDs match.
- Rate limits (prod, per context + IP, sliding windows): metadata 8/16/20, exports 8/16/20, export
  status 10/60/600, single invoice download 8/16/64 (req/s, req/min, req/h). Part downloads are unlimited.
  Night hours (20:00–06:00) may get higher limits. Values are not published.
- MF: the download API is for sync to a local DB, not for on-demand user reads. Use exports for
  volume. Minimum 15 min between cyclic syncs per subject type. Abuse can lead to a block.
- `metadata` `pageSize` 10–250 (the 1000 in the changelog applies to `/sessions` endpoints).
- Export: `compressionType` `Zip` | `TarGz` (TarGz since 2.6.0, recommended). Parts are AES-256-CBC/PKCS#7,
  max 50 MB, with `partHash`/`encryptedPartHash`. `_metadata.json` is always included. HWM fields:
  `permanentStorageHwmDate`, `restrictToPermanentStorageHwmDate`, `lastPermanentStorageDate`.
- `GET /invoices/ksef/{n}` returns `x-ms-meta-hash` (SHA-256 of the XML), `x-ms-meta-acquisition-date`
  and `x-ms-meta-permanent-storage-date` (since 2.10.1).
- Tokens: the regulation in force ends token auth on 2026-12-31. A draft amendment (2026-10-27) keeps
  old tokens valid until 2027-11-30, and new tokens get at most 365 days. `POST /auth/ksef-token` stays
  unchanged and will accept rev2 tokens (ksef-api#885). Token rev2 endpoints go live on prod 2027-01-01.
  Informal token format: `{ref}|nip-{NIP}|{secret}`; 2027 tokens add `|exp-YYYYMMDD|`.
- TEST web app: https://ap-test.ksef.mf.gov.pl ("Zaloguj uwierzytelnieniem testowym") can generate
  test tokens without running CertTestApp (.NET).
- API 2.11.0: TEST 2026-12-02, prod 2026-12-10. The TEST spec matches prod for every endpoint and
  schema we use.
- Crates: `chrono` is unmaintained (RUSTSEC-2026-0543). `zip` had 15+ advisories in Sep–Oct 2026.
  `tar` moved to the `composefs` org (tar-rs#450, public handover by alexcrichton). `rsa` 0.10.0
  fixes RUSTSEC-2023-0071. rmcp advisories affect only HTTP/OAuth transports. rmcp 3.12.1 supports MCP
  2026-07-28.

Additional sources:
- https://github.com/CIRFMF/ksef-docs/blob/main/limity/limity-api.md
- https://github.com/CIRFMF/ksef-docs/blob/main/pobieranie-faktur/hwm.md
- https://github.com/CIRFMF/ksef-docs/blob/main/bezpieczenstwo/klucze-publiczne-do-szyfrowania.md
- https://github.com/CIRFMF/ksef-api/issues/834, https://github.com/CIRFMF/ksef-api/issues/885
- https://github.com/composefs/tar-rs/issues/450
- https://api.osv.dev (RustSec advisories, queried 2026-12-05)

## Update 2026-12-05 (step 3, live checks)
- Token auth works end-to-end on TEST and prod with `GET /auth/rev2/{ref}`. Access token about
  15 min, refresh token 7 days. `POST /auth/token/refresh` works.
- `authorizationPolicy.allowedIps` is enforced: an access token bound to 192.0.2.1 got HTTP 403
  ("Żądanie pochodzi z adresu IP innego niż wskazany podczas uwierzytelnienia").
- `GET /rate-limits` on TEST and prod: invoiceMetadata 8/16/20, invoiceExport 8/16/20,
  invoiceExportStatus 10/60/600, invoiceDownload 8/16/64. The `global` group contains `-1`.
- Tokens generated on TEST now carry `exp-YYYYMMDD` (129 characters, 90 days by default).
- macOS `getpass(3)` truncates at 128 characters (`_PASSWORD_LEN`), so the
  `security add-generic-password -w` prompt silently stores a cut token. KSeF then answers 450
  "Nieprawidłowy token". Store tokens with `security -i` instead.
  Source: https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man3/getpass.3.html
- `rustls-webpki` 0.103.17 has no `Cert::subject_public_key_info()` (it is only on `main`). The
  released API `anchor_from_trusted_cert` + `spki_for_anchor` gives the full SPKI DER.
- jiff 1.x renamed `Zoned` to `ZonedDateTime`.

## Update 2026-12-05 (step 4, export pipeline)
- An empty export on TEST (roles Subject1 and Subject2, 30 and 100 days) finishes with status 200,
  `invoiceCount 0`, `size 0` and **no parts at all**, so there is no `_metadata.json` either.
  `permanentStorageHwmDate` is a few seconds before the request. Data under NIP 6772381519 on TEST is
  empty for both roles.
- Part URLs use the API host of the environment: MF confirmed this for resource URLs in
  ksef-api#331 (2025-11-11), and ksef-api#817 (2026-05-25) shows a prod part URL
  `https://api.ksef.mf.gov.pl/storage/06/<ref>/invoice-package/<ref>-001.zip.aes?…&sig=…` (Azure-style
  SAS query). The `ksef-api-storage` host in the OpenAPI example is a placeholder. Not yet seen live
  by us, because TEST had nothing to export (confirmed on prod later the same day, see below).
- ksef-api#817: before 2.6.0 the status could rarely carry wrong `partHash`/`encryptedPartHash`; the
  `x-ms-meta-hash` header of the part download had the right value. Fixed in 2.6.0 (2026-05-26).
- Each part is decrypted separately with the same key and IV, then the parts are concatenated
  (`przyrostowe-pobieranie-faktur.md`, „Pobieranie i przetwarzanie paczek").
- ksef-api#158: consecutive truncated packages can overlap (invoices with the same
  `PermanentStorage` date as `lastPermanentStorageDate`), so the store must dedup by `ksefNumber`.

## Update 2026-12-05 (step 4, local store and sync engine)
- The export request uses `InvoiceQueryFilters`, whose `dateRange` allows at most 100 days (UTC), so
  a backfill from `sync_start` needs bounded windows (`to` set). `to` may be omitted only when `from`
  is less than 100 days ago (it then defaults to now).
- `przyrostowe-pobieranie-faktur.md` defines the end of a window as `dateRange.to` if given, else the
  HWM, but tells callers to continue from `PermanentStorageHwmDate` after a complete package without
  saying which wins when both are set. For a bounded window the HWM is global (close to now), so
  continuing from it would skip `(to, HWM]`. ADR-0014: continue from `min(to, HWM)`.
  **Correction (same day, milestone 4):** the "HWM is global" part was an assumption, not an
  observation, and it is wrong; see the next section and ADR-0015.
- Live TEST run of the sync engine (roles Subject1 and Subject2, `sync_start` 30 days back, one
  export per role): both empty (200, no parts), checkpoint = HWM, which was about two minutes before
  the request this time (seconds in the earlier run). A second run right away was skipped by the
  15-minute rule without authenticating.
- `serde_json` `arbitrary_precision` is a workspace-wide feature; rmcp 3.12.1 has 35
  `#[serde(untagged)]` uses (including `NumberOrString` for JSON-RPC ids), and buffered untagged or
  flattened deserialisation is a known weak spot of that feature. `raw_value` is additive and keeps
  each metadata object byte for byte.

## Update 2026-12-05 (step 4, FA(3) parser and CLI)
- **Live TEST, first bounded window** (role Subject1, `sync_start` 2026-02-01, window
  `2026-01-31T23:00:00Z`–`2026-05-10T23:00:00Z`): complete empty package with
  `permanentStorageHwmDate` = `2026-05-10T23:00:00Z`, exactly `to`. KSeF caps the HWM of a bounded
  window at `to`, which fits MF's wording "stabilna górna granica danych uwzględnionych w paczce"
  (`przyrostowe-pobieranie-faktur.md`). The earlier note that the HWM of a bounded window is global
  was never observed (the milestone 3 live run used an open window only). ADR-0014 treated
  HWM = `to` as caught up and ended the backfill after one window; ADR-0015 fixes the rule. After the
  fix the backfill of one role took 4 exports and ended at the global HWM.
- FA namespaces, checked in the XSDs on crd.gov.pl: FA(2) `http://crd.gov.pl/wzor/2023/06/29/12648/`,
  FA(3) `http://crd.gov.pl/wzor/2025/06/25/13775/`. FA(3) adds attachments (`Zalacznik`), `JST`/`GV`
  flags, `IPKSeF`, `LinkDoPlatnosci` and `TerminOpis` details; the fields the parser reads exist in
  both. A real FA(3) invoice (`KodFormularza kodSystemowy="FA (3)" wersjaSchemy="1-0E"`) parsed with
  all key fields found.
- OpenAPI form types: `FA`, `PEF`, `FA_RR`; invoice types `Vat`, `Zal`, `Kor`, `Roz`, `Upr`, `KorZal`,
  `KorRoz` (FA), `VatPef`, `VatPefSp`, `KorPef` (PEF), `VatRr`, `KorVatRr` (FA_RR). Only FA is parsed.

## Update 2026-12-05 (step 4, prod check of one month)
First sync of the author's prod profile (`ksef --profile lab22 sync --month 2026-11 --out …`, all
four roles, `sync_start` 2026-02-01, empty store):
- **Budget:** 4 exports per role (three bounded 99-day windows plus the open final one), 16 of the
  20 per hour, 29 export status calls, no 429 and no waits. The whole run took under three minutes.
  Every role ended at the global HWM (seconds before the request), as ADR-0015 expects.
- **Part host confirmed:** the part downloader accepts only `https://api.ksef.mf.gov.pl` on prod
  (no port, no other host), and every part of the non-empty packages downloaded, so parts are served
  from the API host as MF said in ksef-api#331. The `ksef-api-storage` host in the OpenAPI example
  is indeed a placeholder.
- **Non-empty packages:** 21 invoices as seller, 46 as buyer, none as third party or authorised
  subject (the web application shows none for Podmiot3 and "podmiot upoważniony" either). All 67
  passed the `invoiceHash` and count checks. No invoice was in two roles.
- **`_metadata.json`** inside real packages has the documented shape: `{"invoices":[…]}` with
  `InvoiceMetadata` objects (`ksefNumber`, `invoiceNumber`, `issueDate`, `invoicingDate`,
  `acquisitionDate`, `permanentStorageDate`, `seller`, `buyer`, `netAmount`, `grossAmount`,
  `vatAmount`, `currency`, `invoicingMode`, `invoiceType`, `formCode` {`systemCode`,
  `schemaVersion`, `value`}, `isSelfInvoicing`, `hasAttachment`, `invoiceHash`, `thirdSubjects`).
  All 67 have `formCode.systemCode` `FA (3)`, schema `1-0E`; types: 64 `Vat`, 2 `Kor`, 1 `Zal`.
- **Amounts kept as text:** KSeF writes amounts as JSON numbers without trailing zeros (`944`,
  `3985.2`); the store and `_metadata.json` keep exactly that text (a float round trip would have
  produced `944.0`). The XML has `P_15` `3985.20`; the two compare equal as decimals.
- **Overlap dedup not exercised live:** no package was truncated (far below the package limits),
  so the overlap path (ksef-api#158) is still covered only by the mock tests. Across windows no
  invoice came twice (0 unchanged, 0 replaced).
- **FA(3) parser on real data:** all 67 invoices parsed; issue date, number, kind, currency, gross
  total (as a decimal), seller NIP and buyer ID match the KSeF metadata for every one; 126 line
  items, 2 corrections with their references, one buyer without a tax ID (`BrakID`).
  **Gap found:** a real correction listed the state before and after as two rows with the same
  `NrWierszaFa`, told apart only by `FaWiersz/StanPrzed` = 1 (FA(3) XSD: "Znacznik stanu przed
  korektą…", type `TWybor1`). The parser ignored it, so both rows looked alike. Lines now carry
  `before_correction` (CLI marks them `[before correction]`).
- **Web export comparison:** the user's manual XML export from Aplikacja Podatnika for "Data
  zapisania w KSeF" 2026-11-01 – 2026-11-30 had 8 files (2 issued, 6 received); the sync stored the
  same 8 KSeF numbers with that storage month, `--month 2026-11` (by issue date) copied the same 8,
  and all 8 files are byte for byte identical to the web export. In this month storage and issue
  months coincide; they can differ near month ends.
- **Downstream:** the maintainer's monthly report script globs `*.xml` in the folder
  and reads the KSeF number from the file name; it ignores `_metadata.json`. It indexes the
  `--month` folder exactly as the web export (identical files).
- **MCP:** `ksef-mcp --profile lab22` over stdio: `sync` 12 minutes after the CLI sync skipped all
  four roles without authenticating (`authenticated: false`); `search_invoices` (issue dates in
  November) returned 8 with pagination; `get_invoice` on the correction returned the parsed details
  with seller text under `untrusted`.

## Update 2026-12-05 (step 5, before the README)
- **Token authentication after 2026-12-31:** no source found that the amendment of the KSeF
  regulation (RCL legislative work list no. 138/2026, draft of late October 2026) has been published
  in Dziennik Ustaw. Articles up to early December 2026 still call it a draft: tokens generated in
  2026 would work until 2027-11-30, new tokens for at most 365 days, the extension of existing tokens
  in force from 2026-12-31. Until it is published, the regulation in force ends token auth on
  2026-12-31. ksef-docs `tokeny-ksef.md` says nothing about expiry. The README states this as of
  2026-12-05; `docs/release.md` re-checks it before each release.
- **API changelog:** the latest version is 2.11.0 (TEST 2026-12-02, DEMO 2026-12-08, prod
  2026-12-10): certificates limited to one context, internal IDs, seal auth to its own InternalId,
  `GET /tokens/limits`. Nothing about exports, metadata, single downloads, rate limits or
  `POST /auth/ksef-token`. 2.10.1 (prod 2026-12-01) adds the download headers we already verify.
- **Crates (crates.io, 2026-12-05):** `rustls` 0.23.48, `rustls-webpki` 0.103.17,
  `rustls-platform-verifier` 0.7.1 and `rmcp` 3.12.1 are the latest stable releases and the ones in
  `Cargo.lock`.
- **Aplikacja Podatnika addresses:** prod https://ap.ksef.mf.gov.pl (MF user manual, August 2026),
  TEST https://ap-test.ksef.mf.gov.pl.


## Update 2026-12-05 (certificate authentication, issue #1)
- **Token deadline re-checked:** Dz.U. 2025 poz. 1815, § 13 ust. 1 pkt 1 („Do: 1) dnia 31 grudnia
  2026 r. …”) is in force. Its only amendment, Dz.U. 2026 poz. 169, changes point 2 (podpis
  zaufany until 2026-02-13). Sources: dziennikustaw.gov.pl PDFs, ELI API (`DU/2025/1815`, status
  „obowiązujący”). The draft amendment (RCL project 12416152, no. 138/2026) is still open. MF in
  ksef-api#834 (2026-07-17): existing tokens are not revoked automatically on 2027-01-01, pending
  the regulation. ksef-api#885: tokens issued before 2027 valid until 2027-11-30.
- **XAdES flow** (`uwierzytelnianie.md`, `auth/podpis-xades.md`, OpenAPI): `POST /auth/xades-signature`,
  `application/xml`, optional `verifyCertificateChain` (forces chain/OCSP checks on environments
  that allow self-signed certificates), 202 with the same `AuthenticationInitResponse` as the token
  flow. Schema `authv2.xsd` (namespace `…/auth/token/2.0`; 2.1 differs only in IP regexes).
  Enveloped or enveloping, not detached. C14N 1.0/1.1/exclusive, SHA-256, RSA ≥ 2048 or ECDSA
  ≥ P-256 with R‖S. Status 460 for certificate errors. Qualified certificates may stay „w toku”
  while KSeF checks OCSP/CRL.
- **Certificates:** requested in Aplikacja Podatnika (not with a token, § 13 ust. 2), valid up to
  2 years, `.crt` (PEM) plus a password-protected `.key`. The MF sample key („wygenerowany z aplikacji
  podatnika”, ksef-client-java 3.0.8) is PKCS#8 PBES2, PBKDF2-HMAC-SHA256, 100,000 iterations,
  AES-256-CBC, EC P-256. A certificate carries no permissions of its own (`certyfikaty-KSeF.md`).
  API 2.11.0 can limit it to one context (`OU = nip-…` in the CSR, from 2027-01-01 on prod).
- **TEST, 2026-12-05:** self-signed seal certificates (`organizationIdentifier = VATPL-<random NIP>`)
  authenticate. KSeF reports „Pieczęć kwalifikowana”, accepts the RFC 4514 issuer with
  `2.5.4.97=#…`, enforces the signed IP binding, and a sync of one role works.
- **Libraries:** see `docs/dependencies.md` and ADR-0017. `der` 0.8.3 cannot stream-decode the PBES2
  parameters straight from PEM (`Reader` error at offset 18), while decoding the same bytes as DER works.

## Update 2026-12-07 (release 0.2.1 checks)
- **Token authentication after 2026-12-31:** still not published. The Sejm ELI API lists only one
  act amending the KSeF regulation in Dziennik Ustaw 2026 (Dz.U. 2026 poz. 169, February). Articles
  up to 2026-12-06 still call the RCL project no. 138/2026 a draft.
- **API changelog:** unchanged since 2.11.0 (prod 2026-12-10). The only later commit in
  `ksef-api` (2026-12-07) adds a pattern for the token in the `POST /tokens/rev2` response, an
  endpoint we don't call.
- **OpenAPI:** the prod `openapi.json` downloaded today has the same sha256 as
  `docs/upstream/openapi-prod-2026-12-05.json`.
- **Crates (crates.io, 2026-12-07):** `rustls`, `rustls-webpki`, `rustls-platform-verifier`,
  `aws-lc-rs`, `reqwest`, `rmcp`, `tokio`, `security-framework`, `keyring-core`,
  `apple-native-keyring-store`, `pkcs8` and `x509-cert` are on their latest stable releases.
  `serde_json` moved to 1.0.157 for RUSTSEC-2026-0649 and RUSTSEC-2026-0650 (`docs/dependencies.md`).
  Rust 1.100.1 is the current stable.
- **Checks:** live tests on TEST (token and self-signed XAdES), prod smoke test with the token and
  the certificate profile (`config check`, `auth check`, `status`, `sync`, `invoices list` for
  2026-11) and an MCP stdio smoke test (`status`, `search_invoices`, `get_invoice`) all passed.

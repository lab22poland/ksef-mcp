# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Issue reporting by e-mail to the maintainer (`README.md` and a new `SECURITY.md`): security
  problems by e-mail only, never in a public issue.
- User README: a short Polish summary first, then install from source on macOS, configuration
  with profiles, creating a read-only token in Aplikacja Podatnika and storing it with
  `security -i`, commands, exit codes, rate limits, the local store, MCP setup and tools, security
  notes and limitations (including the token authentication deadline of 2026-12-31).
- Release checklist (`docs/release.md`), ending at a local annotated tag.
- MCP server `ksef-mcp --profile NAME [--profile …]` (stdio, design §4, ADR-0011) with four tools:
  - `status`: store statistics, per-role checkpoints, next allowed sync and rate budget of the
    pinned profiles, without any network call;
  - `search_invoices`: filters over the local store (role, issue dates, seller/buyer NIP, invoice
    number, seller/buyer name, type, currency, gross amount range compared as exact decimals),
    paginated with at most 100 results per page; PEF and FA_RR invoices are listed too;
  - `get_invoice`: metadata summary, key fields parsed from the stored FA(2)/FA(3) XML (optionally
    up to 100 line items) and the absolute XML path; raw XML is never returned;
  - `sync`: the incremental sync (never forced past the 15-minute rule), optionally narrowed to
    roles, and an optional copy of one month to an absolute `out_dir` like `ksef sync --month`.
  Results carry `structuredContent` with output schemas. Seller-written text sits in `untrusted`
  sub-objects, cleaned of control and bidi characters and capped (names 256, line text 256, notes
  512 characters) with a truncation flag. Tools can only use the profiles pinned on the command line.
- `examples/.mcp.json` and `examples/README.md`: a project-scoped MCP configuration.
- `ksef_core::decimal`: exact comparison of decimal numbers written as text.
- `month::completeness_warnings` and `month::today` (moved from the CLI, shared with MCP `sync`),
  and `token::TRUNCATION_HINT`.
- `ksef sync [--role R]... [--force] [--month YYYY-MM --out DIR]`: runs the incremental sync and
  prints per-role results (`--json` gives a stable summary). With `--month`, copies the invoices
  issued in that month (for the synced roles) to DIR as flat `<ksefNumber>.xml` plus a
  `_metadata.json` in the KSeF export shape; identical files are left alone, changed ones replaced
  and reported. If the sync stops part-way, the month is still copied with a warning and a non-zero
  exit code. Exit codes: 3 for authentication failures, 4 when the rate budget is used up.
- `ksef invoices list [--from D] [--to D] [--role R] [--seller-nip N]` and
  `ksef invoices get <ksefNumber> [-o FILE] [--lines]`: read the local store only, never KSeF.
- `ksef status`: store statistics, per-role checkpoints, last sync and HWM, when the next sync is
  allowed, and the rate budget, without any network call.
- FA(2)/FA(3) key-field parser in `ksef-core` (`fa` module, design §2.9): `roxmltree` with DTDs
  refused, a 4 MB cap and a node limit; namespace-checked; issue date, number, kind, currency,
  amounts per rate, gross total, parties, payment, correction references and optional line items
  (at most 100), all as original text; checked against `formCode` from the metadata.
- `metadata::summarise` (list fields of a stored `InvoiceMetadata`, amounts as number text),
  `month::copy_month` and `text::clean` (removes control and bidi characters and caps length;
  applied to all seller-controlled text the CLI prints).
- The sync state records per role the `sync_start` it was first synced from; `status` and `sync`
  warn when the profile's `sync_start` has since moved earlier, because that range is not backfilled.
- ADR-0015: the HWM of a bounded window is capped at `to`; only an earlier HWM ends the role.
- Local invoice store in `ksef-core` (`store` module, ADR-0009) under
  `$XDG_DATA_HOME/ksef-mcp/<profile>/`: invoice XML bucketed by issue date
  (`xml/<YYYY>/<MM>/<ksefNumber>.xml`), `metadata.json` with each KSeF `InvoiceMetadata` kept byte for
  byte (amounts keep their original number text) plus the roles it was exported under, deduplicated
  by KSeF number, and `sync-state.json` with per-role checkpoints. Atomic writes, `0700`/`0600`.
  A store that belongs to another NIP or environment is refused, and a lock file stops two processes
  from syncing one profile at once.
- Incremental sync engine (`sync` module, ADR-0003, ADR-0014): per role, `PermanentStorage` exports
  restricted to the HWM, 99-day backfill windows from `sync_start` (00:00 Europe/Warsaw), checkpoint
  saved after every stored package, overlapping truncated packages deduplicated, roles synced less
  than 15 minutes ago skipped unless forced, and a clean stop with checkpoints kept when the rate
  budget runs out. It authenticates once, and only if some role is due.
- ADR-0014: checkpoint after bounded backfill windows; 99-day windows.
- Live TEST check of the sync engine into a temporary store (`sync_engine_into_a_temporary_store`).
- Invoice export pipeline in `ksef-core` (`export` module): starts a `PermanentStorage` export with
  `restrictToPermanentStorageHwmDate`, TarGz and a fresh AES-256 key wrapped with the MF
  `SymmetricKeyEncryption` key; polls the status (refreshing the access token when needed); treats
  status 420 as "nothing new" and retries a system cancellation (550) once; downloads the parts with a
  separate client that sends no `Authorization`, spends no rate budget and accepts only `https` URLs on
  the environment's API host; checks `encryptedPartHash`, `x-ms-meta-hash`, sizes and `partHash`;
  decrypts each part and reads the archive in memory only.
- Package reader that accepts only regular files named `<ksefNumber>.xml` or `_metadata.json`, caps
  entries at 4 MB (metadata 64 MB), rejects links, paths, duplicates and unknown names, and checks every
  invoice against its `invoiceHash` and the invoice count of the export status.
- KSeF number validation (`ksef_number::is_valid`).
- Live TEST check of one export window (`export_recent_window`, role and length set by environment
  variables).
- Persistent client-side rate limiter shared by all processes of a profile
  (`$XDG_STATE_HOME/ksef-mcp/<profile>.ratelimit.json`, file-locked): built-in KSeF limits per endpoint
  group, lowered by `GET /rate-limits` values checked at most once a day; waits up to 60 seconds for a
  free slot, otherwise stops with the time of the next one. A 429 blocks the group for `Retry-After`
  seconds in every process and is retried once if that is at most 60 seconds. `ksef` exits with
  code 4 in both cases.
- `ksef auth check` shows the request budget used in the last hour per invoice group.
- ADR-0013: one 60-second wait threshold; reported limits only lower the built-in ones.
- Research notes on the KSeF 2.0 API, environments, rate limits, token rules after 2026 and candidate
  crates (`docs/research.md`).
- Accepted v1 design (`docs/design.md`): read-only workspace of `ksef-core`, `ksef` CLI and stdio
  `ksef-mcp` server; macOS only; incremental HWM sync through encrypted TarGz exports into a local store.
- Architecture decision records ADR-0001 to ADR-0012 (`docs/adr/`).
- Draft threat model (`docs/security.md`) and dependency vetting log (`docs/dependencies.md`).
- Snapshot of the production OpenAPI specification, API 2.10.1
  (`docs/upstream/openapi-prod-2026-12-05.json`).
- MIT licence, README and pinned Rust toolchain 1.99.1.
- Cargo workspace with `ksef-core`, `ksef-cli` (binary `ksef`) and `ksef-mcp` (binary `ksef-mcp`), all
  dependencies pinned exactly and `Cargo.lock` committed.
- `ksef-core`: fixed per-environment API base URLs and the closed read-only endpoint list, checked
  against the OpenAPI snapshot (every endpoint exists, isn't deprecated and needs at most `InvoiceRead`).
- `ksef` CLI command tree from the design; commands report "not implemented yet".
- `ksef-mcp` stdio server identifying as `ksef-mcp` with a read-only `status` tool (no network).
- `deny.toml`: crates.io only, licence allow-list, RustSec advisories, bans on `zip`, `chrono`,
  OpenSSL/native-tls and `h2`.
- Configuration file `~/.config/ksef-mcp/config.toml` with named profiles, NIP checksum validation,
  default roles and sync start, and a check that the file isn't group or world writable.
- Token sources: macOS Keychain and `token_command` (argv without a shell, token through a pipe).
  Secrets are zeroised and never shown in `Debug` output, logs or errors.
- Detection of tokens cut short by the macOS `security … -w` prompt (128-character limit).
- Authentication with a KSeF token: MF key selection with `publicKeyId` verification, RSA-OAEP,
  `GET /auth/rev2/{referenceNumber}` polling, redeem and refresh, a retry after key rotation (21470),
  opt-in IP binding, and a local check that the token belongs to the profile's NIP.
- `ksef config check` and `ksef auth check` (reports session validity, token expiry and read limits).
- Unit tests with an in-process mock KSeF server, and ignored live tests against the TEST environment.
- GitHub Actions CI on macOS: fmt, clippy with `-D warnings`, tests, `cargo deny`, `cargo audit`,
  actions pinned to commit SHAs, weekly advisory run.

### Changed
- `examples/.mcp.json` points at `~/.cargo/bin/ksef-mcp` (written out in full), where
  `cargo install` puts the binary.
- Removed the `sync --fresh` and `invoices get --fetch` options before they were implemented; reading
  KSeF outside HWM exports (and MCP `get_invoice fetch_if_missing`) is deferred beyond v1.
- `SyncError::is_rate_limit` also covers rate limits hit while authenticating or refreshing the
  token; new `SyncError::is_auth_failure` and `SyncError::Token`.
- `serde_json` is built with its `raw_value` feature (no new crates).
- Export part downloads on prod are confirmed live to come from the API host; the pinned host
  list stays as it was. `docs/research.md` records the first prod sync (all roles, 16 exports),
  the checks against a manual web export and the MCP run.
- `docs/design.md` §2.7–2.8 describe the implemented store and sync engine; ADR-0003 is partly
  superseded by ADR-0014.

### Fixed
- The README no longer mentions the Linux Secret Service: v1 supports macOS only (ADR-0007).
- Line items of FA(2)/FA(3) corrections now carry `before_correction` (`FaWiersz/StanPrzed`), in
  the parser, `ksef invoices get --lines` (`[before correction]`) and MCP `get_invoice`. Corrections
  that list the state before and after as separate rows showed two identical-looking rows before
  (found on a real prod invoice).
- A backfill ended after its first 99-day window and reported the role as synced, because KSeF caps
  `permanentStorageHwmDate` at `to` for a bounded window (seen live on TEST). No invoices were lost,
  since the checkpoint stopped at `to`, but the rest of the range waited for the next sync (ADR-0015).


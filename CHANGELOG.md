# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.1] - 2026-12-07

A security fix in a dependency and a newer Rust toolchain. Commands, configuration and MCP tools
are unchanged.

### Changed
- Rust toolchain 1.100.1 (was 1.99.1); the minimum supported Rust version is now 1.100 (issue #3).

### Security
- serde_json 1.0.157 (was 1.0.154), which fixes RUSTSEC-2026-0649 and RUSTSEC-2026-0650: invoice
  metadata is kept as `RawValue`, and a crafted JSON document could skip validation or overflow
  the stack.

## [0.2.0] - 2026-12-06

Authentication with a KSeF certificate, for when KSeF tokens stop working: under the regulation
in force they may be used only until 2026-12-31.

### Added
- Authentication with a KSeF certificate (XAdES signature) as an alternative to a KSeF token
  (issue #1, ADR-0017). A profile's `[xades]` table points to the `.crt` and the
  password-protected `.key` from Aplikacja Podatnika, used as issued; the key password comes from
  the Keychain or a command. EC P-256 and RSA ≥ 2048 keys work. Verified on the TEST environment
  and on prod with a real KSeF certificate. The README explains the permissions a certificate
  carries and the read-only options.
- `ksef config check` decrypts the certificate key and shows the certificate subject, issuer,
  validity and SHA-256 fingerprint. It warns when the key file is readable by others.
- `ksef auth check` shows the certificate expiry and warns 30 days before it. A certificate outside
  its validity is refused locally with its dates, before contacting KSeF (Aplikacja Podatnika
  makes certificates valid from 00:00 UTC, i.e. 01:00 or 02:00 in Poland).
- Agent skills in the open Agent Skills format (`skills/`, ADR-0016): `ksef-invoices` teaches an
  agent to search, read, sum and export invoices within the rate limits and the untrusted-content
  rules; `ksef-setup` guides a user through installation and configuration without secrets
  entering the agent's context. `docs/agent-skills.md` shows how to build your own skills.
- `AGENTS.md` for coding agents.

### Changed
- The Keychain is read through `keyring-core` with `apple-native-keyring-store` instead of direct
  `security-framework` calls (ADR-0017). Existing Keychain items keep working.
- `ksef config check --json` adds `auth`, `xades`, `certificate` and `warnings`; `token_source` is
  `null` for certificate profiles. `ksef auth check --json` adds `certificate_not_after` and
  `certificate_days_left`.
- Error messages about secret sources say "secret command" instead of "token command", because
  they also cover the key password.
- The README install section clones from https://github.com/lab22poland/ksef-mcp.

## [0.1.0] - 2026-12-05

First release. Read-only access to KSeF 2.0 for any taxpayer (NIP) and environment (`test`, `demo`,
`prod`), on macOS. Install from source only. Development details are in the git history and
`docs/`.

Known limitations: macOS only, no PDF, authentication with a KSeF token only. Under the
regulation in force, token authentication ends on 2026-12-31; a draft amendment that would extend
it had not been published as of 2026-12-05. `--month` selects invoices by issue date, while KSeF
syncs by storage date.

### Added
- `ksef` command-line client:
  - `ksef config check` and `ksef auth check`: validate the configuration, read the token (only its
    length is shown), log in and show session validity, token expiry, read limits and the request
    budget;
  - `ksef sync [--role R]…`: incremental sync of new invoices into the local store;
  - `ksef sync --month YYYY-MM --out DIR`: copies the invoices issued in a month as flat
    `<ksefNumber>.xml` plus `_metadata.json`, in the same shape as the XML export from Aplikacja
    Podatnika;
  - `ksef invoices list` and `ksef invoices get [--lines] [-o FILE]`: search and read the local
    store without contacting KSeF;
  - `ksef status`: store statistics, per-role checkpoints, next allowed sync, rate budget;
  - `--json` output and exit codes 3 (authentication failed) and 4 (rate budget used up).
- `ksef-mcp` stdio MCP server with the tools `status`, `search_invoices`, `get_invoice` and `sync`,
  limited to the profiles given on its command line, plus an example `.mcp.json` for Claude Code.
- Sync the way the Ministry of Finance recommends: per-role `PermanentStorage` exports bounded by
  the high-water mark, back-fill in 99-day windows from `sync_start`, checkpoints after every
  package, the 15-minute minimum interval between syncs.
- Local store under `~/.local/share/ksef-mcp/<profile>/`: invoice XML as received, KSeF metadata
  and checkpoints, private file modes, one NIP and environment per store.
- Key fields of FA(2) and FA(3) invoices (parties, dates, amounts per rate, payment, correction
  references, line items, including the state before a correction).
- Configuration file with named profiles; the KSeF token comes from the macOS Keychain or from a
  program such as a password manager CLI.
- User README with a Polish summary, the release checklist and `SECURITY.md` with an e-mail
  contact for reporting issues.

### Security
- Read-only by design: a closed list of read endpoints, no `PUT`, `PATCH` or `DELETE`; the README
  asks for a token with „przeglądanie faktur” only.
- The token never appears in logs, errors, MCP responses or command-line arguments and is wiped
  from memory after use; access and refresh tokens live in memory only. Tokens cut short by the
  macOS `security … -w` prompt are detected.
- Persistent client-side rate limiter shared by all processes of a profile, so KSeF limits are
  never knowingly exceeded.
- TLS with the macOS trust store, fixed API addresses, no redirects; encrypted export packages
  checked against their hashes and read in memory only, with strict archive checks.
- Seller-written text returned over MCP is marked untrusted, cleaned and capped; raw XML is never
  returned.
- Few dependencies, vetted and pinned exactly, checked with `cargo deny` and `cargo audit`.

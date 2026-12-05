# ksef-mcp – development guide for Claude Code

A Rust CLI and MCP server (stdio) that gives **read-only** access to the Polish National e-Invoice
System (KSeF 2.0 API). It is meant for public release on GitHub under the MIT licence, so it must
work for any taxpayer (any NIP, any environment), not just its author.

Chat with the user in Polish. Write everything in the repo in **British English** (spelling,
e.g. "behaviour", "licence" as a noun, "synchronise", "-ise" verbs): code, comments, docs, commit
messages, changelog. Exceptions: identifiers and names fixed by others (crate names and APIs such as
`zeroize`, KSeF field names, the MIT "LICENSE" file name), Polish text quoted from MF sources,
and the Polish summary at the top of `README.md` (the user asked for it first, since the tool is for
Polish taxpayers; keep it in line with the English text).

## Hard rules
- **Read-only.** v1 implements only authentication plus invoice reads: metadata query, single invoice
  download and export (ADR-0004: closed endpoint allow-list, no `PUT`/`PATCH`/`DELETE` at all). Don't put any endpoint that sends invoices, manages permissions,
  tokens or certificates, or terminates sessions of other users into the code at all – no feature flag either.
  Any write capability is a separate, explicit decision by the user later.
- **No C#/.NET or Java/JVM** on the user's machines – don't build them, run them or propose them,
  not even in a container. The official MF clients ([ksef-client-csharp](https://github.com/CIRFMF/ksef-client-csharp),
  [ksef-client-java](https://github.com/CIRFMF/ksef-client-java)) may be read **only** as reference for a
  clean-room implementation: understand the flow and formats, then write independent Rust code.
  Don't translate them line by line.
- **Secrets.** The KSeF token never goes to logs, error messages, MCP responses, the repo or command-line
  arguments, and it never enters the agent's context. Don't print it, `echo` it or read it in tool
  calls during development – test only through the binary, which reads it itself.
- **Dependencies.** Keep them minimal. Before adding a crate, vet it (see `docs/dependencies.md`):
  who maintains it, adoption, RustSec advisories, open security issues, last release, transitive tree.
  Record the decision there. Pin versions exactly (`=x.y.z`) and commit `Cargo.lock`. Run `cargo deny check` and
  `cargo audit` in CI and before each release. Toolchain is pinned in `rust-toolchain.toml`.
- **Research before you decide.** Check facts (crate versions, API fields, KSeF changelog) against
  current sources and put the current month/year in search queries. The API changes often – the
  source of truth is the official `openapi.json` and the changelog, not memory.
- Nothing runs in the background. No daemons, no listening ports (stdio MCP only in v1), no autostart.
- Don't commit or push unless the user asks.

## Official sources (verified 2026-12-05)
- Integrator page (MF): https://ksef.podatki.gov.pl/ksef-na-okres-obligatoryjny/wsparcie-dla-integratorow/
- Integrator guide: https://github.com/CIRFMF/ksef-docs (`uwierzytelnianie.md`, `tokeny-ksef.md`,
  `pobieranie-faktur/pobieranie-faktur.md`, `pobieranie-faktur/przyrostowe-pobieranie-faktur.md`,
  `srodowiska.md`, `certyfikaty-KSeF.md`, `kody-qr.md`)
- API changelog: https://github.com/CIRFMF/ksef-api/blob/main/api-changelog.md
- OpenAPI: `https://api{,-test,-demo}.ksef.mf.gov.pl/docs/v2/openapi.json`. Prod snapshot:
  `docs/upstream/openapi-prod-2026-12-05.json` (sha256 `c5cb2db04c9cd8740c9d7e53c026248bcefc10b73b3c1d3fe9d1ee729ad15481`).
- FA(3) invoice schema discussions: https://github.com/CIRFMF/ksef-schematy
- Research notes so far: `docs/research.md`. Threat model: `docs/security.md`.

## Design (accepted 2026-12-05)
The source of truth is `docs/design.md`, with decisions in `docs/adr/` (index: `docs/adr/README.md`).
Read them before changing anything structural. A changed decision needs a new ADR (ADR-0001).
Key points:
- Cargo workspace: `ksef-core` (lib: config, secrets, HTTP, auth, crypto, rate limiter, sync engine,
  local store, FA(3) key-field parser), `ksef-cli` (bin `ksef`), `ksef-mcp` (bin `ksef-mcp`, stdio).
- **Platform: macOS only in v1** (ADR-0007). Linux support (Secret Service, CI, packaging) is
  postponed. Keep platform specifics inside the secret-store module.
- **Configuration:** `~/.config/ksef-mcp/config.toml` (honours `XDG_CONFIG_HOME`). Named profiles with
  `nip`, `environment` (`test` | `demo` | `prod`), `roles` (default all four subject types),
  `sync_start`, `token_source` or `[xades]`, optional `bind_ip`.
- **Token sources:** macOS Keychain via `keyring-core` + `apple-native-keyring-store` (ADR-0017;
  default service `ksef`, account = profile name) and `token_command` (argv array, no shell). No
  env-var or file token. The XAdES key password uses the same sources (default account `<profile>-key`).
  Development setup: Keychain items with service `ksef`, one account per profile (for example a
  prod profile and `test` for TEST). **Never store a token through the `security … -w` prompt**: macOS `getpass` keeps only
  128 characters and 2027-format tokens have 129. Use
  `printf 'add-generic-password -U -s ksef -a <account> -w "%s"\n' "$(pbpaste)" | security -i; pbcopy < /dev/null`.
  During development the profiles read the token through `token_source = { command =
  ["/usr/bin/security", "find-generic-password", "-s", "ksef", "-a", "<account>", "-w"] }`, because
  rebuilt ad-hoc-signed binaries get a new Keychain identity and re-prompt on every build.
- **Auth (ADR-0008):** challenge -> RSA-OAEP-SHA256(`token|timestampMs`) with `publicKeyId` ->
  `POST /auth/ksef-token` -> poll **`GET /auth/rev2/{ref}`** (the non-rev2 one is deprecated on prod) ->
  redeem -> refresh. Tokens in memory only. IP binding is opt-in per profile.
  Main risk: token auth is legally limited to 2026-12-31 unless the draft amendment is published.
- **Certificate auth (ADR-0017):** challenge -> `AuthTokenRequest` with an enveloped XAdES-BES
  signature (our own exc-C14N emitter in `xades.rs`; `pkcs8` decrypts the `.key` from Aplikacja
  Podatnika, `x509-cert` reads the `.crt`, `aws-lc-rs` signs) -> `POST /auth/xades-signature` ->
  the same rev2/redeem/refresh. Live test on TEST with a self-signed seal certificate:
  `cargo test -p ksef-core --test live_test_xades -- --ignored` (needs `openssl`, no secrets).
- **No on-demand KSeF reads (ADR-0002).** MF says the download API is for syncing to a local store.
  Search and read tools work on the local store. Only an explicit sync talks to KSeF in bulk.
- **Sync (ADR-0003, ADR-0014, ADR-0015):** incremental exports by `PermanentStorage` date with HWM
  checkpoints, TarGz, per role, 99-day backfill windows. KSeF caps the HWM of a bounded window at
  `to`, so only an HWM before `to` ends a role. `sync --fresh` / `--fetch` are deferred post-v1.
  `ksef sync --month YYYY-MM --out DIR` copies that month (by issue date) as flat
  `<ksefNumber>.xml` + `_metadata.json`.
- **Rate limits (ADR-0010):** prod metadata 20/h, export 20/h, single download 64/h. Persistent
  client-side limiter shared by all processes. Never knowingly exceed a limit.
- **Local store (ADR-0009):** JSON + XML files under `~/.local/share/ksef-mcp/<profile>/`, `0600`/`0700`.
- **Crypto (ADR-0005):** `aws-lc-rs` + `rustls-webpki`, no extra crypto crates. TLS uses the OS trust
  store (ADR-0006).
- **MCP (ADR-0011):** tools `status`, `search_invoices`, `get_invoice`, `sync`. Profiles pinned on the
  command line. Seller-controlled text marked untrusted, capped and sanitised. Raw XML is never returned.
- **PDF is out of scope (ADR-0012).**

## Work plan
1. ~~Research and design~~ – done 2026-12-05 (`docs/design.md`, `docs/adr/`, `docs/research.md`,
   `docs/dependencies.md`).
2. ~~Workspace skeleton, `deny.toml`, CI~~ – done 2026-12-05. Original scope: CI on **macOS runners** (GitHub Actions: fmt, clippy `-D warnings`,
   test, deny, audit) with action versions pinned to commit SHAs. Move each crate in
   `docs/dependencies.md` from `proposed` to `added` with the measured `cargo tree` size.
3. `ksef-core` auth against the **TEST** environment first (`https://api-test.ksef.mf.gov.pl/v2`). The user
   creates a test token in https://ap-test.ksef.mf.gov.pl ("Zaloguj uwierzytelnieniem testowym") and
   stores it in the Keychain under a `test` profile. Live tests are `#[ignore]`d and run only against
   `environment = "test"`. Then a read-only smoke test on prod with the author's token:
   `ksef auth check`, then a sync of one month.
   Status 2026-12-05: auth, refresh and IP binding verified on TEST; `ksef auth check` passes on
   prod. The one-month sync moves to step 4 together with the sync engine.
4. Sync engine and local store, CLI commands, then the MCP server and a project-scoped `.mcp.json` example.
   Status 2026-12-05: milestones 1–5 done (rate limiter, export pipeline, store + sync engine, FA(3)
   parser + CLI, MCP tools + `examples/.mcp.json`) and milestone 6 (prod sync of 2026-11 matches the
   manual web export byte for byte) done. Step 4 is complete.
5. README for users: install (macOS), config, token creation in Aplikacja Podatnika („Tokeny” →
   „Generuj token” → only „przeglądanie faktur”), security notes, limitations. Then the release checklist.
   Status 2026-12-05: `README.md` (Polish summary first, install from source only) and
   `docs/release.md` (first version 0.1.0, ends at a local annotated tag) written. Step 5 is complete.

## Git, commits and changelog
- Commit identity for this repo: the maintainer's address from the local git config. The repository
  is https://github.com/lab22poland/ksef-mcp (remote `origin`) – don't push unless the user asks.
- **Commit at each milestone** (a completed work-plan step or a self-contained part of one), after
  fmt/clippy/tests pass. Not in between unless the user asks.
- `CHANGELOG.md` follows [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/): an
  `[Unreleased]` section, groups `Added`, `Changed`, `Deprecated`, `Removed`, `Fixed`, `Security`,
  ISO dates, versions per SemVer. Update it in the same commit as the change.
- Commit messages use the same vocabulary: a short imperative subject line, then a body with
  the Keep a Changelog groups that apply (`Added:`, `Changed:`, …) listing the user-visible changes.

## Downstream user
The maintainer's monthly invoice report (a separate, private repository) uses `ksef sync --month`
in place of the manual KSeF web export. Its scripts
read `<ksefNumber>.xml` (FA(3)) with the fields `P_1`, `P_2`, `P_15`, `Podmiot1/2`, `RodzajFaktury`.

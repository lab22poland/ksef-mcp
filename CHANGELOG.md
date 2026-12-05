# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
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
- GitHub Actions CI on macOS: fmt, clippy with `-D warnings`, tests, `cargo deny`, `cargo audit`,
  actions pinned to commit SHAs, weekly advisory run.

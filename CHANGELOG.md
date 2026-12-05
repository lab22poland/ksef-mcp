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

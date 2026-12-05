# ADR-0009: JSON files for the local store, not SQLite

- **Status:** Accepted (2026-12-05, with the approval of docs/design.md)
- **Date:** 2026-12-05

## Context
Expected volume is hundreds to a few thousand invoices per year per taxpayer. SQLite in Rust means
`rusqlite` + bundled C SQLite (libsqlite3-sys had RUSTSEC-2026-0459).

## Decision
Store per profile: `xml/<YYYY>/<MM>/<ksefNumber>.xml` (by issue date), `metadata.json` (API
`InvoiceMetadata` + roles, amounts kept as original number text) and `sync-state.json`. Writes are
atomic (temp + rename). Behind a `Store` trait.

## Consequences
Searches load metadata into memory and scan linearly, which is instant at this volume. Fewer
dependencies. Switching to SQLite later means a new `Store` implementation, not an API change.

## Alternatives considered
SQLite now: better at large volumes, heavier dependency, not needed yet.

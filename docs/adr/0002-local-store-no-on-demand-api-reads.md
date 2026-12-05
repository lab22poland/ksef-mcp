# ADR-0002: Local store; no on-demand KSeF reads

- **Status:** Accepted (2026-12-05, with the approval of docs/design.md)
- **Date:** 2026-12-05

## Context
MF's `limity/limity-api.md` (2026-09-14) states that the invoice download API is a synchronisation
mechanism. Search, filtering and reporting should run on a local database. The API should not be called
in reaction to ad-hoc user actions such as previewing an invoice, except when the user deliberately
starts a sync. Limits are low (metadata 20/h, single download 64/h), 429s carry a dynamic `Retry-After`,
and repeated violations can get the context or IP blocked. An MCP agent calling KSeF for every question
would match the pattern MF warns against.

## Decision
Keep a local store per profile. Only an explicit sync (CLI `ksef sync`, MCP tool `sync`) talks to
KSeF for bulk data. `search_invoices`, `get_invoice`, `invoices list` and `status` work on the local
store without network. The single exception is an explicit `--fetch` / `fetch_if_missing=true` for one
missing invoice, within the 64/h budget.

## Consequences
The local cache, optional in the original plan, is now required. Results are only as fresh as the
last sync, so tools report the last sync time and HWM. The store holds sensitive data, so files are
`0600` and directories `0700` under the XDG data dir, never in the repo.

## Alternatives considered
Live API queries per tool call: simplest, but violates MF guidance and burns the 20/h budget in minutes.

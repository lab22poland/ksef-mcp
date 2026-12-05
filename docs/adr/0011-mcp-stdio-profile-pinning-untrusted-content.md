# ADR-0011: MCP: stdio, pinned profiles, untrusted invoice text

- **Status:** Accepted (2026-12-05, with the approval of docs/design.md)
- **Date:** 2026-12-05

## Context
Invoice text fields are filled by sellers and may contain prompt injection. An agent must not hop
between companies configured on the machine.

## Decision
- `rmcp` 3.12.1, stdio only, `default-features = false` (`server`, `macros`, `transport-io`).
- Profiles are fixed on the command line (`ksef-mcp --profile X`). Tools can't select other profiles.
- Tools: `status`, `search_invoices`, `get_invoice` (local, readOnly) and `sync` (network,
  non-destructive, idempotent).
- Seller-controlled strings sit under `untrusted`, length-capped, with control and bidi characters
  stripped. Tool descriptions say they are data. Raw XML is never returned, only its path.
- `sync` `out_dir` must be absolute, outside the store, without `..`.

## Consequences
Agents get structured, bounded data. Showing an invoice's full text means opening the file outside MCP.

## Alternatives considered
Returning raw XML: easiest, but hands attacker-controlled text to the agent unfiltered.

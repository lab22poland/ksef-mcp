# ADR-0010: Persistent client-side rate limiter

- **Status:** Accepted (2026-12-05, with the approval of docs/design.md); partly superseded by
  [ADR-0013](0013-rate-limiter-wait-threshold-and-server-limits.md) (429 wait threshold, server limits)
- **Date:** 2026-12-05

## Context
Limits apply per context + IP in sliding windows (per second, minute and hour). The CLI and MCP server
are separate processes sharing one budget. MF logs violations and can block abusers.

## Decision
Built-in limit table per endpoint group, cross-checked with `GET /rate-limits` at most daily. Request
timestamps per group are kept in `$XDG_STATE_HOME/ksef-mcp/<profile>.ratelimit.json` under an advisory
file lock. Wait if the next slot is <= 60 s away, otherwise fail fast with the next available time.
A 429 stores `Retry-After` as block-until (waits are capped at 15 min).

## Consequences
We never knowingly send a request over the limit. No extra crate (std file locking).

## Alternatives considered
In-memory limiter only: each process would think it has the full budget.

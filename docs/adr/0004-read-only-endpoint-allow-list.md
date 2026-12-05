# ADR-0004: Read-only endpoint allow-list; no DELETE in v1

- **Status:** Accepted (2026-12-05, decided by the maintainer)
- **Date:** 2026-12-05

## Context
`CLAUDE.md` forbids any endpoint that sends invoices, manages permissions, tokens or certificates, or
terminates other users' sessions. Each run creates an auth session listed in Aplikacja Podatnika until
its refresh token expires (up to 7 days). `DELETE /auth/sessions/current` would close only our own
session.

## Decision
The HTTP layer accepts only a closed `Endpoint` enum: auth challenge, ksef-token, auth status rev2,
redeem, refresh, public key certificates, invoice metadata query, invoice download, export start,
export status, rate limits. `POST` is used only for auth, the metadata query and export start. There is
no `PUT`, `PATCH` or `DELETE`, including for our own session. A unit test checks the enum against the
OpenAPI snapshot.

## Consequences
Our own auth sessions stay listed until they expire. The JWTs exist only in process memory, so this is
cosmetic, not a security gap. Adding any endpoint needs a new ADR.

## Alternatives considered
Close our own session on exit: tidier session list, but it adds the only DELETE to the code.

# ADR-0006: TLS with the OS trust store

- **Status:** Accepted (2026-12-05, decided by the maintainer)
- **Date:** 2026-12-05

## Context
The client talks only to the fixed MF hosts. Options: `rustls-platform-verifier` (reqwest's `rustls`
default: OS CA store and revocation checks, follows OS updates) or the static `webpki-roots` Mozilla
bundle compiled in.

## Decision
Use reqwest 0.13 with the `rustls` feature, which uses `rustls-platform-verifier`. HTTP/1.1 only,
redirects disabled for the API client, no option to disable verification or add CAs.

## Consequences
CA updates and revocation follow macOS. Locally installed CAs (for example a corporate TLS proxy) are
trusted, which is the OS's trust decision. `docs/security.md` is updated accordingly.

## Alternatives considered
`webpki-roots`: ignores local CAs, but the bundle only updates when we release.

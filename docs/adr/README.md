# Architecture decision records

Format and rules: [ADR-0001](0001-record-architecture-decisions.md).

| ADR | Title | Status |
|---|---|---|
| [0001](0001-record-architecture-decisions.md) | Record architecture decisions | Accepted |
| [0002](0002-local-store-no-on-demand-api-reads.md) | Local store; no on-demand KSeF reads | Accepted |
| [0003](0003-incremental-hwm-sync-via-exports.md) | Incremental HWM sync through exports, TarGz, all four roles | Accepted, partly superseded by 0014 |
| [0004](0004-read-only-endpoint-allow-list.md) | Read-only endpoint allow-list; no DELETE in v1 | Accepted, extended by 0017 |
| [0005](0005-crypto-aws-lc-rs.md) | Crypto through aws-lc-rs and rustls-webpki | Accepted, extended by 0017 |
| [0006](0006-tls-os-trust-store.md) | TLS with the OS trust store | Accepted |
| [0007](0007-macos-only-v1-and-token-sources.md) | macOS-only v1; Keychain and token_command | Accepted, extended by 0017 |
| [0008](0008-auth-ksef-token-rev2-ip-binding.md) | Auth with KSeF token, rev2 status, opt-in IP binding | Accepted, extended by 0017 |
| [0009](0009-json-store-not-sqlite.md) | JSON files for the local store, not SQLite | Accepted |
| [0010](0010-persistent-client-side-rate-limiter.md) | Persistent client-side rate limiter | Accepted, partly superseded by 0013 |
| [0011](0011-mcp-stdio-profile-pinning-untrusted-content.md) | MCP: stdio, pinned profiles, untrusted invoice text | Accepted |
| [0012](0012-pdf-out-of-scope.md) | PDF rendering out of scope | Accepted |
| [0013](0013-rate-limiter-wait-threshold-and-server-limits.md) | One 60-second wait threshold; server limits only lower the built-in ones | Accepted |
| [0014](0014-checkpoint-after-bounded-backfill-windows.md) | Checkpoint after bounded backfill windows; 99-day windows | Accepted, partly superseded by 0015 |
| [0015](0015-bounded-window-hwm-is-capped-at-to.md) | The HWM of a bounded window is capped at `to`; only an earlier HWM ends the role | Accepted |
| [0016](0016-agent-skills-and-agents-md.md) | Ship agent instructions as Agent Skills and AGENTS.md | Accepted |
| [0017](0017-xades-certificate-auth-and-keyring-core.md) | Certificate (XAdES) authentication; keyring-core for secrets | Accepted |

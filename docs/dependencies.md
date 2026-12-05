# Dependency vetting log

Every direct dependency needs an entry before it is added. Criteria:
- maintainer and organisation
- downloads and reverse dependencies
- last release
- RustSec advisories (`cargo audit`, https://rustsec.org)
- open security issues
- size of the transitive tree
- licence (must be compatible with MIT)
- alternatives considered

Vetted from crates.io, OSV/RustSec and the upstream repositories on 2026-12-05. Status `added` = in
`Cargo.toml` with an exact pin, `cargo deny check` passing. "Tree" = number of unique crates the
dependency pulls in on macOS (normal edges, `cargo tree -p <crate>`, shared crates counted for each).
Downloads are all-time / last 90 days.

Whole workspace on 2026-12-05: **172 unique third-party crates** (macOS, normal + build edges).
Known duplicates: `syn` 2 and 3 (proc-macro ecosystem transition, build time only).

| Crate | Version (exact pin) | Purpose | Maintainer | Vetted on | Status | Tree | Notes |
|---|---|---|---|---|---|---|---|
| tokio | =1.54.1 | async runtime | tokio-rs | 2026-12-05 | added | 10 | 1.29B/352M dl. RUSTSEC-2026-0384 (Interval race in 1.54.0) is fixed in 1.54.1. MIT |
| reqwest | =0.13.5 | HTTP client | seanmonstar | 2026-12-05 | added | 92 | 998M dl, no advisories. `default-features=false`, features `rustls`, `json`. HTTP/1.1 only (avoids `h2`). MIT/Apache-2.0 |
| aws-lc-rs | =1.19.0 | RSA-OAEP, AES-256-CBC, SHA-256, RNG | AWS | 2026-12-05 | added | 2 | Already the rustls default provider. aws-lc-sys advisories (2026-03) fixed in ≥0.39; the version used by 1.19.0 is 0.47. ISC/Apache-2.0. Builds C code (cc). `default-features = false`, features `aws-lc-sys`, `alloc` (the default `ring-io` pulled in a second `untrusted`) |
| rustls-pki-types | =1.16.0 | `CertificateDer` for webpki | rustls (ctz, djc) | 2026-12-05 | added | 0 | Transitive via rustls and webpki anyway; no advisories. `default-features=false`, `std`. MIT/Apache-2.0 |
| rustls-webpki | =0.103.17 | SPKI from MF X.509 cert | rustls (ctz) | 2026-12-05 | added | 5 | Transitive via rustls anyway. Pin must track the latest 0.103.x: an older pin (0.103.10) held rustls back at 0.23.43, which is affected by RUSTSEC-2026-0346 to -0349. 0.103.17 has all webpki advisories fixed (latest RUSTSEC-2026-0382, fixed in 0.103.16). The released 0.103.17 has no `Cert::subject_public_key_info()` (only on `main`); we use `anchor_from_trusted_cert` + `spki_for_anchor`. ISC |
| serde / serde_json | =1.0.229 / =1.0.154 (serde_json feature `raw_value`) | JSON | dtolnay | 2026-12-05 | added | 6 / 5 | No advisories. `raw_value` (added 2026-12-05, step 4) keeps each invoice's metadata byte for byte so amounts keep their original text; it adds no crates. `arbitrary_precision` was rejected: workspace-wide, and it is known to break untagged/flattened enums, which rmcp uses for JSON-RPC. MIT/Apache-2.0 |
| base64 | =0.23.1 | binary fields | marshallpierce | 2026-12-05 | added | 0 | Transitive via reqwest. MIT/Apache-2.0 |
| jiff | =1.1.0 (feature `serde`) | dates, Europe/Warsaw | BurntSushi | 2026-12-05 | added | 1 | No advisories, already used by rmcp. Replaces chrono (RUSTSEC-2026-0543, unmaintained). Unlicense/MIT |
| roxmltree | =0.21.2 | FA(3) XML read | RazrFalcon / adamreichold | 2026-12-05 | added | 1 | No advisories, one dependency (memchr), DTD off by default. quick-xml (2 DoS advisories in 2026, fixed in 0.41) is the rejected alternative. MIT/Apache-2.0 |
| flate2 | =1.1.11 | gunzip | rust-lang | 2026-12-05 | added | 5 | No advisories. Default pure-Rust miniz_oxide backend. MIT/Apache-2.0 |
| tar | =0.4.46 | read export package | composefs (cgwalters, xzfc) | 2026-12-05 | added | 3 | Repo/crate handed over by alexcrichton in May 2026, done in public (tar-rs#450). All advisories, including the 2026 PAX/unpack issues, are fixed in 0.4.45/0.4.46. We read entries only, never `unpack`. `default-features=false` (drops xattr). MIT/Apache-2.0 |
| toml | =1.2.3 | config | toml-rs (epage) | 2026-12-05 | added | 6 | No advisories. MIT/Apache-2.0 |
| thiserror | =2.0.21 | errors | dtolnay | 2026-12-05 | added | 5 | MIT/Apache-2.0 |
| zeroize | =1.9.2 | secret wiping | RustCrypto | 2026-12-05 | added | 0 | Transitive via aws-lc-rs. MIT/Apache-2.0 |
| tracing | =0.1.44 | logging | tokio-rs | 2026-12-05 | added | 8 | Transitive via rmcp. MIT |
| security-framework | =3.7.0 | macOS Keychain | kornelski | 2026-12-05 | added | 5 | macOS only. Transitive via rustls-platform-verifier. Only 2017/2021 advisories (fixed in 0.1.12). MIT/Apache-2.0 |
| clap | =4.6.10 | CLI | clap-rs | 2026-12-05 | added | 16 | No advisories. MIT/Apache-2.0 |
| anyhow | =1.0.105 | top-level errors | dtolnay | 2026-12-05 | added | 0 | MIT/Apache-2.0 |
| tracing-subscriber | =0.3.23 | stderr logs | tokio-rs | 2026-12-05 | added | 6 | RUSTSEC-2025-0055 fixed in 0.3.20. Features `fmt`, `std` only. MIT |
| rmcp | =3.12.1 | MCP SDK | modelcontextprotocol | 2026-12-05 | added | 68 | All advisories (RUSTSEC-2026-0189/0457/0461/0462, GHSA-…) are in HTTP/OAuth transports, fixed by ≤3.9.0, and not compiled with our features: `default-features=false`, `server`, `macros`, `transport-io`. The default `chrono` feature is dropped. Apache-2.0 |
| schemars | =1.2.3 | tool schemas | GREsau | 2026-12-05 | added | 16 | Pulled in by rmcp `server`. MIT |
| tokio-stream | 0.1.19 (transitive, dev only) | rmcp `client` feature for the in-process MCP end-to-end test | tokio-rs | 2026-12-05 | added (dev) | 3 | Not a direct dependency: `ksef-mcp` enables rmcp's `client` feature in `[dev-dependencies]` only, so release binaries don't contain it (resolver 3 keeps dev features out of normal builds). No advisories. MIT |

## Rejected
| Crate | Reason |
|---|---|
| zip | 15+ advisories in Sep–Oct 2026 (path traversal, AES HMAC bypass, parser differential). Export supports TarGz instead |
| chrono | RUSTSEC-2026-0543, unmaintained |
| rsa, aes, cbc, sha2, x509-cert | duplicate what aws-lc-rs + rustls-webpki already provide |
| keyring 4 | split into keyring-core + per-platform store crates. Direct security-framework is smaller (v1 is macOS only, ADR-0007) |
| secret-service | zbus/D-Bus transitive tree. Linux support is postponed (ADR-0007); `secret-tool` is the preferred option when it returns |
| rusqlite | not needed at expected volume (JSON store) and bundles C SQLite (RUSTSEC-2026-0459 in libsqlite3-sys < 0.39) |
| dirs, directories, etcetera | replaced by a few lines of `std::env` |
| secrecy | last release 2024-10. Our own small `SecretString` on `zeroize` does the job |
| ureq | rmcp needs tokio anyway. One HTTP stack is enough |

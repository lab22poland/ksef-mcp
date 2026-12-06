# Threat model (draft)

## Assets
- The KSeF token. With „przeglądanie faktur” only, it lets the holder read every invoice of the taxpayer.
- The KSeF certificate key (`.key`) and its password (ADR-0017). The certificate carries no
  permissions of its own: KSeF applies those of its subject, so the owner's certificate means the
  `Owner` role (all invoice and administrative permissions), which is broader than a read-only token.
- Access and refresh JWTs, kept in memory.
- Invoice data: business partners, amounts, bank accounts.

## Threats and mitigations
| Threat | Mitigation |
|---|---|
| Token leak via logs, errors, CLI args, shell history | Token comes only from a secret store or `token_command`. A redacting `Secret` type with no `Debug`/`Display`. Never passed as an argument. |
| Malicious or compromised dependency (supply chain) | Minimal, vetted dependencies (`docs/dependencies.md`), exact pins, committed `Cargo.lock`, `cargo deny` (sources: crates.io only; licences; advisories; bans), `cargo audit`, CI actions pinned to commit SHAs. |
| Write operations performed by an agent | Write endpoints are not implemented. The HTTP layer accepts only a closed `Endpoint` enum, with no PUT/PATCH/DELETE (ADR-0004). Users are told to create read-only tokens, so KSeF itself rejects writes. |
| Prompt injection from invoice text fields | MCP returns structured fields, labels free text as untrusted, caps lengths, returns raw XML only as a file path. |
| MITM | TLS via rustls with the OS trust store (`rustls-platform-verifier`, ADR-0006), no CA bypass flags, fixed per-environment base URLs, redirects disabled. Export part URLs must be https on an allowed host and get no `Authorization` header. |
| Leaked access JWT | Kept in memory only, about 15 min lifetime. Optional binding to the current public IPv4 via `authorizationPolicy` (ADR-0008). |
| API abuse leading to an MF block | Persistent client-side rate limiter shared by all processes, honours `Retry-After`, never sends a request it knows will exceed a limit, waits at most 60 s and never raises a limit from server-reported values (ADR-0010, ADR-0013). |
| Token stored cut short by the macOS `security -w` prompt (128-character `getpass` limit) | README recommends `security -i`. `ksef config check` and failed auth flag a token that looks truncated, without showing it. |
| Certificate key theft | The `.key` stays on disk encrypted as issued (PBES2, AES-256-CBC); README asks for `chmod 600`, and `ksef config check` warns about a key file readable by others. Its password comes only from a secret store or a command. The decrypted key exists in memory only during one authentication and is zeroised (`pkcs8` `SecretDocument`). `Debug` of the credential shows only public certificate data. |
| Over-privileged certificate | README explains that a certificate acts with its subject's permissions and, for least privilege, recommends a certificate of another entity (or of another real person who uses the tool) granted only `InvoiceRead`; MF forbids sharing a person's certificate. From 2027-01-01 a certificate can also be limited to one context (API 2.11.0). Write endpoints are not implemented either way (ADR-0004). |
| Forged or replayed signed request | Each request signs a fresh 10-minute KSeF challenge and the context NIP. Optional IP binding is inside the signed `AuthorizationPolicy`. |
| Token exposure when read through a command | `token_command` runs without a shell, the token travels through a pipe (never argv), output is capped at 1 KiB, never echoed, and zeroised. |
| Leaked export part URL | Part URLs carry a storage signature (SAS query) and are valid for about an hour. They are never logged or shown in errors or `Debug` output; only scheme and host are. The package itself is AES-256 encrypted with a key that never leaves the process. |
| Hostile or corrupted export package | Hashes from the TLS-protected status (`encryptedPartHash`, `partHash`) and the storage's `x-ms-meta-hash` are checked, then every invoice against its `invoiceHash`. The archive is read in memory, never unpacked: only regular files named `<ksefNumber>.xml` or `_metadata.json`, capped at 4 MB (64 MB for metadata) and at most `invoiceCount` invoices. Links, paths, duplicates and other names fail the package. |
| Wrong environment (prod vs test) | Environment is explicit in the profile and shown in `ksef auth check` output. |
| Local data exposure | Downloaded XML and caches go only where the user asks (`--out`) or to the XDG data dir, never to the repo. |

## Out of scope for v1
Sending invoices, permissions, requesting or revoking certificates, token management, offline mode, PDF rendering, HTTP/SSE MCP transport.

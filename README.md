# ksef-mcp

Read-only command-line client and MCP server for the Polish National e-Invoice System
(KSeF, Krajowy System e-Faktur), API 2.0. Written in Rust.

> **Status:** early development, not usable yet.

## Goals
- Read your invoices from KSeF: search metadata, download FA XML, sync a month to a folder.
- Let AI agents (any MCP client) search and read invoices through a local stdio MCP server.
- Read-only by design: no endpoint that sends invoices or changes permissions is implemented.
- Works for any taxpayer (NIP) and any KSeF environment (test, demo, prod).
- The token stays in your OS secret store (macOS Keychain, Linux Secret Service) or comes from a
  command you configure, e.g. `pass`. It is never stored in plain text.

## Token
In Aplikacja Podatnika KSeF 2.0, open „Tokeny” → „Generuj token” and grant **only** „przeglądanie faktur”
(invoice read). KSeF itself will reject any write attempt made with such a token.

## Not affiliated
This is an independent, clean-room implementation based on the public KSeF API documentation
published by the Polish Ministry of Finance. It is not endorsed by the Ministry of Finance.

## Licence
MIT – see [LICENSE](LICENSE).

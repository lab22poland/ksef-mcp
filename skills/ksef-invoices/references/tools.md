# ksef-mcp tool and command reference (0.1.0)

## MCP tools

The server is started as `ksef-mcp --profile NAME [--profile …]`. `profile` is needed in a call
only when the server has several profiles.

### `status` (offline)
- Input: `profile` (optional).
- Output: `server_version`, `profiles[]` with `profile`, `environment`, `nip`, `invoices`,
  `first_issue_date`, `last_issue_date`, `roles[]` (`role`, `invoices`, `checkpoint`,
  `last_run`, `next_sync_allowed`, `synced_from`, `configured`) and `rate_budget[]` (`group`,
  `used_last_hour`, `per_hour`, `next_slot`).

### `search_invoices` (offline)
- Filters (all optional): `role` (`seller` | `buyer` | `third` | `authorised`),
  `issued_from` / `issued_to` (`YYYY-MM-DD`, inclusive), `seller_nip`, `buyer_nip` (exact),
  `invoice_number`, `name` (case-insensitive substring of the seller or buyer name),
  `invoice_type` (`Vat`, `Kor`, `Zal`, …), `currency`, `gross_min` / `gross_max` (decimal
  strings, compared exactly).
- Paging: `limit` (default 50, at most 100), `offset`, `order` (`newest_first` default,
  `oldest_first`).
- Output: `invoices[]`, `total`, `offset`, `limit`, `next_offset` (null on the last page),
  `synced`, `profile`. Each invoice has `ksef_number`, `issue_date`, `invoice_type`, amounts
  (`gross_amount` …) as decimal strings, `currency`, roles, and seller-written text under
  `untrusted`.

### `get_invoice` (offline)
- Input: `ksef_number` (required), `include_lines` (default false, at most 100 lines).
- Output: `invoice` (metadata summary), `details` (key fields parsed from FA(2)/FA(3):
  parties, amounts per VAT rate, `gross_total`, payment, correction references, `lines[]` with
  `before_correction`), `details_unavailable` (reason, for example PEF or FA_RR forms) and
  `xml_path` (absolute path of the stored XML). Raw XML is never returned.

### `sync` (network)
- Input: `roles` (optional list), `month` (`YYYY-MM`) with `out_dir` (absolute path, not inside
  the store, no `..`).
- Output: `authenticated`, `complete`, `rate_limited`, `error`, `new`, `replaced`, `roles[]`,
  `start_gaps`, `month` (copy result), `environment`, `nip`, `profile`.
- Never forced past the 15-minute rule. If `complete` is false, report `error` /
  `rate_limited` and stop.

## CLI

Global options: `--profile NAME`, `--json`, `-v`.

| Command | Network | Notes |
|---|---|---|
| `ksef status` | no | Same data as MCP `status`. |
| `ksef invoices list [--from D] [--to D] [--role R] [--seller-nip N]` | no | `--json` gives a list of objects: `ksef_number`, `invoice_number`, `issue_date`, `invoice_type`, `form`, `seller_nip`, `seller_name`, `buyer_id_type`, `buyer_id`, `buyer_name`, `currency`, `net_amount`, `gross_amount`, `vat_amount`, `permanent_storage_date`, `roles`, `xml_path`. |
| `ksef invoices get KSEF_NUMBER [--lines] [-o FILE]` | no | `-o` copies the XML to a file. |
| `ksef sync [--role R]…` | yes | Incremental. Never add `--force`. |
| `ksef sync --month YYYY-MM --out DIR` | yes | Syncs, then copies the month (by issue date) as `<ksefNumber>.xml` + `_metadata.json`. Identical files are left alone, changed ones replaced and reported, other files never touched. |
| `ksef config check` | no | Validates the config; prints only the token length. |
| `ksef auth check` | yes (auth only) | Logs in; reads no invoices. |

Exit codes: 0 success, 1 error, 2 usage, 3 authentication failed, 4 rate budget used up (the
message names the next free slot).

## Files

- Local store: `~/.local/share/ksef-mcp/<profile>/` – `xml/<YYYY>/<MM>/<ksefNumber>.xml`,
  `metadata.json`, `sync-state.json`. Read-only for agents.
- Configuration: `~/.config/ksef-mcp/config.toml`.
- Rate limiter state: `~/.local/state/ksef-mcp/<profile>.ratelimit.json`.

## FA(3) fields often needed

`P_1` issue date, `P_2` invoice number, `P_15` gross total, `Podmiot1` seller, `Podmiot2`
buyer, `RodzajFaktury` invoice kind, `FaWiersz` line items (`StanPrzed` = state before a
correction).

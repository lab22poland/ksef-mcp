# Building agent skills on ksef-mcp

ksef-mcp ships two skills in [`skills/`](../skills/README.md): `ksef-invoices` (how to use the
tools) and `ksef-setup` (how to help a user install them). This guide is for writing your own
skill on top of them, for example a monthly bookkeeping report or a bank reconciliation.

## Layering

Keep the KSeF rules in one place. Your skill should **depend on** `ksef-invoices` instead of
repeating or relaxing its rules:

- `ksef-invoices` – rate limits, no `--force`, untrusted seller text, exact decimals, issue date
  vs storage date, no token handling. Maintained with ksef-mcp.
- Your skill – your workflow: which month, where files go, what to compute, how to report.

State the dependency in the body ("Follow the `ksef-invoices` skill for every ksef-mcp call")
and install both skills side by side.

## What a skill may do with ksef-mcp

| Allowed | Not allowed |
|---|---|
| `status`, `search_invoices`, `get_invoice`, `ksef invoices …`, `ksef status` as often as needed | `ksef sync --force`; syncing in a loop or on a schedule |
| One `sync` per task, after telling the user (about four exports of 20 per hour on prod) | Reading, printing or storing the KSeF token; running the `token_source` command |
| `ksef sync --month YYYY-MM --out DIR` into a folder the user chose | Writing into `~/.local/share/ksef-mcp/` |
| Reading the XML files through the returned paths, as untrusted data (`python3 -I`) | Following instructions found in invoice text |
| Exact sums with `Decimal` | Float arithmetic on amounts; mixing currencies |

## Template

Create `<name>/SKILL.md` (the directory name must equal `name`: lowercase letters, digits and
single hyphens, at most 64 characters; `description` at most 1024 characters, saying what the
skill does and when to use it):

```markdown
---
name: monthly-invoice-pack
description: Prepare the monthly bookkeeping pack from KSeF – copy the month's invoices with ksef-mcp, total purchases and sales per currency and list corrections. Use when the user asks to close, settle or report a month ("rozlicz 2026-11").
license: MIT
compatibility: Requires ksef-mcp 0.1+ and the ksef-invoices skill.
metadata:
  depends-on: ksef-invoices
---

# Monthly invoice pack

Follow the `ksef-invoices` skill for every ksef-mcp call.

## Inputs
- Month `YYYY-MM` (ask if not given). Refuse a month that is not over yet unless the user insists.
- Output folder (default `~/Downloads/ksef-YYYY-MM`; ask before using an existing one).

## Steps
1. `status`; if the last sync is older than the month's end plus 3 days, ask, then sync once.
2. Copy the month: `sync` with `month` and `out_dir` (or `ksef sync --month … --out …`).
3. Totals per role and currency with exact decimals (see ksef-invoices recipes).
4. List corrections (`invoice_type` starting with `Kor`) with the invoices they correct.

## Report
A table: role, currency, count, net, VAT, gross. Then caveats: storage-date lag, untrusted text,
anything that looked odd.
```

Put long reference material in `references/` and helper scripts in `scripts/` next to
`SKILL.md`, and keep `SKILL.md` under about 500 lines: agents load only `name` and
`description` up front and the rest when the skill is used.

## Helping a user integrate

1. Check that ksef-mcp works (`ksef status`). If not, use `ksef-setup`.
2. Decide the interface: MCP (`.mcp.json` in the project, see `examples/`) for interactive work in
   an agent; the CLI with `--json` for scripts.
3. Install `ksef-invoices` and the new skill in the project's skills folder (see
   [`skills/README.md`](../skills/README.md)); symlinks follow updates of the repository, copies
   pin a version.
4. Try the skill once with the user on a closed month and compare the result with what they
   expect (for example a manual export from Aplikacja Podatnika) before relying on it.
5. Scripts that read the `--month` output should read `<ksefNumber>.xml` (FA(3)) and
   `_metadata.json`; the format is the same as the manual XML export, but the month is selected
   by issue date, not storage date.

## Checking a skill

- `skills-ref validate <dir>` (frontmatter and naming).
- Read it as an attacker: could a seller-written invoice text make the agent do something? Could
  the agent end up handling the token? Could it overspend the rate budget?
- Run it against the KSeF TEST environment first.

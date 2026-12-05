# ADR-0003: Incremental HWM sync through exports, TarGz, all four roles

- **Status:** Accepted (2026-12-05, decided by the maintainer); partly superseded by
  [ADR-0014](0014-checkpoint-after-bounded-backfill-windows.md) (checkpoint after a complete package)
- **Date:** 2026-12-05

## Context
Bulk download through `GET /invoices/ksef/{n}` stops at 64 invoices per hour, and MF lists
single-download-only sync as a bad pattern. `POST /invoices/exports` prepares an encrypted package
(20/h to start, part downloads unlimited). MF recommends incremental sync on `PermanentStorage` dates in
adjacent windows, with `restrictToPermanentStorageHwmDate = true`, separately per subject type, dedup by
KSeF number. It also says `Issue`/`Invoicing` dates are unsuitable for incremental sync. The downstream
monthly report groups invoices by issue date (`P_1`). Exports come as `Zip` or `TarGz`. The `zip` crate
had 15+ advisories in Sep-Oct 2026, and MF recommends TarGz.

## Decision
- One sync engine: per role, export by `PermanentStorage` from the saved checkpoint, HWM-restricted.
  The checkpoint advances to `lastPermanentStorageDate` (truncated) or `permanentStorageHwmDate`, and is
  saved only after the package is stored.
- `ksef sync --month YYYY-MM --out DIR` = incremental sync, then copy the invoices whose issue date falls
  in that month into a flat DIR as `<ksefNumber>.xml` + `_metadata.json`.
- Request `compressionType = TarGz`. Read tar entries in memory, accept only regular files named like a
  KSeF number + `.xml`, or `_metadata.json`. Never unpack to disk from the archive.
- Default roles: all four subject types (Subject1 seller, Subject2 buyer, Subject3, SubjectAuthorized).
  Configurable per profile.
- Minimum 15 minutes between syncs per role (MF recommendation). CLI `--force` overrides it, MCP can't.

## Consequences
Steady-state sync costs 4 export starts of 20/h. Initial backfill from 2026-02-01 costs about 16, which
fits in an hour with little headroom. The rate limiter defers the rest instead of failing. Invoices newer
than HWM appear on the next run, or immediately with CLI `sync --fresh` (metadata + single downloads).
Late offline invoices issued in an already-copied month show up on the next `sync --month` run.
No `zip` dependency.

## Alternatives considered
Per-month export filtered by `dateType = Issue`, no checkpoints: simpler, but late-registered invoices
are found only by re-running, and it goes against MF's guidance. Zip packages: needs the `zip` crate.

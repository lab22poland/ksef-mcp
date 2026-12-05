# ADR-0014: Checkpoint after bounded backfill windows; 99-day windows

- **Status:** Accepted (2026-12-05, correction found while implementing the sync engine; approved by the maintainer), partly superseded by [ADR-0015](0015-bounded-window-hwm-is-capped-at-to.md)
- **Date:** 2026-12-05
- **Supersedes in part:** [ADR-0003](0003-incremental-hwm-sync-via-exports.md) (the checkpoint rule
  for a complete package)

## Context
ADR-0003 says the checkpoint advances to `lastPermanentStorageDate` for a truncated package and to
`permanentStorageHwmDate` otherwise. The API accepts at most 100 days per `dateRange` (UTC; the
`InvoiceQueryFilters.dateRange` description in the OpenAPI snapshot, which the export request uses
too), so a backfill from `sync_start` (2026-02-01) runs in bounded windows with `to` set. For such a
window `permanentStorageHwmDate` is the global HWM, close to "now", not the end of the window.
Advancing to it would skip every invoice stored between `to` and the HWM.

MF's `pobieranie-faktur/przyrostowe-pobieranie-faktur.md` defines the end of a window as
`dateRange.to` when given, otherwise the HWM, but its rule for complete packages names only the HWM
and does not say which one wins when both are set. Its examples use open windows only.

## Decision
- After a **truncated** package: next `from` = `lastPermanentStorageDate` (unchanged). It must be
  later than the window start, otherwise the sync stops with an error instead of looping.
- After a **complete** package of a **bounded** window: next `from` = `min(to, permanentStorageHwmDate)`.
  If the HWM is at or before `to`, the role has caught up and the sync of that role ends.
  Without an HWM, next `from` = `to`.
- After a **complete** package of the **open** final window: next `from` = `permanentStorageHwmDate`;
  the role is done. A missing HWM is an error and the checkpoint is kept.
- The checkpoint never moves backwards.
- Backfill windows are **99 days** long, one day under the API limit, so rounding or clock skew can't
  push a window over 100 days. A window is open (`to` omitted) once `from + 99 days` is not before now.

## Consequences
No gap between backfill windows. A first backfill from 2026-02-01 to December still takes four exports
per role. The rule is unit-tested and covered by mock-server tests (bounded window, truncated
package, overlap, HWM inside a bounded window).

## Alternatives considered
- Always advance to the HWM (ADR-0003 as written): loses invoices during backfill.
- Always omit `to`: not allowed for windows starting more than 100 days ago.

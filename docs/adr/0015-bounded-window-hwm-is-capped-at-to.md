# ADR-0015: The HWM of a bounded window is capped at `to`; only an earlier HWM ends the role

- **Status:** Accepted (2026-12-05, found in a live sync on the TEST environment; approved by the maintainer)
- **Date:** 2026-12-05
- **Supersedes in part:** [ADR-0014](0014-checkpoint-after-bounded-backfill-windows.md) (the rule
  for when a complete package of a bounded window ends the role)

## Context
ADR-0014 assumed that `permanentStorageHwmDate` in the export status is the global HWM, close to
"now", even for a bounded window (`dateRange.to` set). It decided: after a complete package of a
bounded window, next `from` = `min(to, HWM)`, and "if the HWM is at or before `to`, the role has
caught up".

The first live backfill on TEST (2026-12-05, role seller, `sync_start` 2026-02-01) showed otherwise.
The first window was `2026-01-31T23:00:00Z` to `2026-05-10T23:00:00Z` (99 days). The export came
back complete and empty, with `permanentStorageHwmDate` = `2026-05-10T23:00:00Z`, exactly `to`.
The global HWM was about two minutes before "now" at the time. Under ADR-0014 the HWM was "at
`to`", so the role was reported as caught up after one window. Its checkpoint was `to`, so no data
was lost (the next sync would have gone on from there), but the report said "synced" and a
`--month` copy got no warning that the store was incomplete.

This matches MF's description in `pobieranie-faktur/przyrostowe-pobieranie-faktur.md`:
`PermanentStorageHwmDate` is "the stable upper bound of the data included in the package" – for a
bounded window that bound is at most `to`.

## Decision
- After a **complete** package of a **bounded** window: next `from` = `min(to, HWM)` (unchanged).
  The role has caught up **only if the HWM is before `to`**. An HWM equal to `to` (or later)
  means the next window follows.
- All other rules of ADR-0014 stay: truncated packages continue from `lastPermanentStorageDate`;
  the open final window ends the role at its HWM; no HWM in a bounded window → next `from` = `to`;
  the checkpoint never moves back; windows are 99 days.
- The mock KSeF server in the unit tests caps the HWM of a bounded window at `to`, as observed.

## Consequences
A first backfill from 2026-02-01 takes the four exports per role that the design already budgets
(confirmed live: 4 exports for one role on TEST). If the global HWM happens to equal `to`
exactly, one extra export is made; it returns "nothing new" or an empty package.

## Alternatives considered
- Keep ADR-0014's rule: a backfill stops after the first window and reports success while most of
  the range is still missing.
- Treat every bounded window as "not caught up" and always go on to the open final window: also
  correct, since the next window would start at `min(to, HWM)`, but an HWM before `to` already
  shows KSeF has nothing newer, so the extra export would only spend budget (20/h) on an empty
  result.

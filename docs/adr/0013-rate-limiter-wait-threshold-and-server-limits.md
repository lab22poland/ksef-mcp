# ADR-0013: One 60-second wait threshold; server limits only lower the built-in ones

- **Status:** Accepted (2026-12-05, decided by the maintainer)
- **Date:** 2026-12-05
- **Supersedes in part:** [ADR-0010](0010-persistent-client-side-rate-limiter.md) (the 15-minute cap
  on waits after a 429, and how values from `GET /rate-limits` are applied)

## Context
ADR-0010 says the limiter waits when the next slot is at most 60 s away and otherwise fails fast, but
also that waits after a 429 are capped at 15 minutes. Design §2.4 said the same about 429 retries.
That leaves two thresholds, and a CLI or MCP call could hang for 15 minutes; MCP clients time out
much sooner.

ADR-0010 also says the built-in limits are cross-checked with `GET /rate-limits` daily, without saying
which value wins. `limity-api.md` (2026-09-14) says night-time limits (20:00–06:00) may be higher than
daytime ones and that MF may lower limits temporarily. A value cached at night could be too high by day.

## Decision
- **One threshold, 60 s,** for every wait: a full local window and a 429 alike. After a 429, the
  `Retry-After` seconds (60 s if the header is missing or not a number) are stored in the state file as
  a block for the endpoint's group, which every process of the profile honours. The request is retried
  once if the block is at most 60 s. Otherwise the call fails at once and names the next free slot.
- **Effective limit = the lower of the built-in and the reported value,** per window. Negative
  reported values mean "no limit" and are ignored. A reported value lower than the built-in one is
  logged as a warning. Reported values never raise a limit.
- Built-in limits match the `x-rate-limits` of each operation in the OpenAPI snapshot (unit test).
  Endpoints outside the four invoice groups have a counter each, as `limity-api.md` describes for the
  default group.
- Each window gets a 1-second margin, because our send time is taken before the request reaches KSeF.

## Consequences
CLI and MCP calls never block for more than about a minute. A long sync that runs out of budget stops
with a clear "next slot at HH:MM:SS" instead of waiting; the sync engine has to be resumable anyway
(ADR-0003). Higher night-time limits are not used. The budget is per profile, as in ADR-0010, so two
profiles with the same context and IP address would not share it; that is not a supported setup.

## Alternatives considered
- Wait up to 15 minutes after a 429: a sync could finish unattended, but MCP clients time out first
  and the user sees a hung CLI.
- Use the reported values as they are: faster syncs at night, but a cached night value could exceed
  the daytime limit.

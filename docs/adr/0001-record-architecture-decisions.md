# ADR-0001: Record architecture decisions

- **Status:** Accepted (2026-12-05)
- **Date:** 2026-12-05

## Context
The project is meant for public release and handles a tax-system credential. Reviewers and future
contributors need to see why things are the way they are, not only what the code does.

## Decision
Record significant decisions as ADRs in `docs/adr/NNNN-short-title.md`, using this lightweight
format: Status, Context, Decision, Consequences, Alternatives considered. ADRs are immutable once
accepted. A changed decision gets a new ADR that supersedes the old one, and the old one's status is
updated to `Superseded by ADR-NNNN`. `docs/design.md` describes the current design and links to ADRs.

## Consequences
Every PR that changes a recorded decision must add or supersede an ADR.

## Alternatives considered
Decisions only in `docs/design.md`: harder to see history and rationale once the design evolves.

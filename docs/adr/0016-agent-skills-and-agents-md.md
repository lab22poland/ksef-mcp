# ADR-0016: Ship agent instructions as Agent Skills and AGENTS.md

- **Status:** Accepted (2026-12-05, requested and approved by the maintainer)
- **Date:** 2026-12-05

## Context
ksef-mcp is used through agents (MCP) as much as by people. The safety rules that matter most for
an agent – one sync per task and never `--force`, seller-written text is untrusted, the token
never enters the agent's context, issue date vs storage date, exact decimal sums – live in the
README, the MCP tool descriptions and the ADRs. An agent sees only the tool descriptions, and
users who want to build their own workflows (monthly reports, reconciliations) have no template.

Two open formats cover this as of December 2026:
- **Agent Skills** (`SKILL.md`, <https://agentskills.io/specification>): a directory with YAML
  frontmatter (`name`, `description`, optional `license`, `compatibility`, `metadata`,
  `allowed-tools`) and Markdown instructions, loaded progressively. Read by Claude Code
  (`~/.claude/skills/`, `.claude/skills/`) and by many other agents.
- **AGENTS.md** (<https://agents.md>, stewarded by the Agentic AI Foundation): plain Markdown
  instructions for coding agents working on a repository.

## Decision
- Ship two skills in `skills/`: `ksef-invoices` (using the tools) and `ksef-setup` (helping a user
  install and configure, with the token handled only by the user). Use only the standard
  frontmatter fields, so the skills are portable; no client-specific extensions.
- Add `docs/agent-skills.md`: how to build skills on top of `ksef-invoices` (layering, what a
  skill may and may not do, a template, integration steps).
- Add `AGENTS.md` that points to `CLAUDE.md` as the authoritative development guide and repeats
  only the hard rules, so agents other than Claude Code find them.
- Skills are documentation: they add no code, no dependency and no capability. Every rule in them
  is also enforced in the binaries where it can be (rate limiter, read-only allow-list, token
  handling, untrusted marking); the skills must never ask for less than the code enforces.

## Consequences
- The skills must follow changes of CLI flags, MCP tool schemas and limits. The release checklist
  gets a check that `skills/` matches the code.
- Repeating the hard rules in `AGENTS.md` risks drift from `CLAUDE.md`; it is kept short and
  defers to `CLAUDE.md`.

## Alternatives considered
- **Longer MCP tool descriptions only.** They reach every MCP client, but cannot carry setup
  steps, recipes or a template, and they cost context on every call.
- **Rename `CLAUDE.md` to `AGENTS.md` with a symlink.** Rejected for now: `CLAUDE.md` holds the
  maintainer's local setup notes and is referenced throughout the docs.
- **Client-specific skill fields** (for example Claude Code's `disable-model-invocation`).
  Rejected: other agents ignore them and claude.ai rejects non-standard fields on upload.

# AGENTS.md

Instructions for AI coding agents working on this repository ([agents.md](https://agents.md)
format).

**The development guide is [`CLAUDE.md`](CLAUDE.md). It applies to every agent, not only
Claude Code. Read it in full before changing anything.** The design is in
[`docs/design.md`](docs/design.md) and [`docs/adr/`](docs/adr/README.md).

The hard rules in brief (`CLAUDE.md` is authoritative):

- **Read-only.** No endpoint that sends invoices, manages permissions, tokens or certificates or
  ends sessions – not even behind a feature flag (ADR-0004).
- **Secrets.** Never read, print or log the KSeF token; test only through the binaries.
- **No C#/.NET or Java/JVM** on the maintainer's machines; the official MF clients are reference
  material for a clean-room implementation only.
- **Dependencies** are vetted in `docs/dependencies.md` before they are added and pinned exactly.
- **British English** in the repository; Keep a Changelog in `CHANGELOG.md`.
- Nothing runs in the background; don't commit or push unless asked.

Checks before a commit:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo deny --locked check
cargo audit --deny warnings
```

To **use** ksef-mcp (rather than develop it), see the agent skills in [`skills/`](skills/README.md).

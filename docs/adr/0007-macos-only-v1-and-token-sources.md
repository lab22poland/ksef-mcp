# ADR-0007: macOS-only v1; Keychain and token_command

- **Status:** Accepted (2026-12-05, decided by the maintainer)
- **Date:** 2026-12-05

## Context
The KSeF token must never be in plain-text files, env vars, argv, logs or the agent's context. The
maintainer works on macOS and postponed Linux support.

## Decision
- v1 supports and is tested on macOS only. CI runs on macOS runners.
- Token sources: macOS Keychain through `security-framework` (default service `ksef`, account = profile
  name), and `token_command` (argv array, no shell, token on stdout, capped at 1 KiB, output never echoed).
- No env-var or file token source.
- Linux (Secret Service, CI, packaging) is a later decision. When it comes back, the preferred option is
  `secret-tool` (libsecret-tools) as a built-in command, without the zbus crate tree.

## Consequences
Smaller scope and dependency tree for v1. The code keeps platform specifics inside the secret-store
module, so a Linux port stays cheap. The README states the macOS-only scope.

## Alternatives considered
Portable build with `token_command` only on Linux: more CI and support surface now, for no user yet.

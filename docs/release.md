# Release checklist

For the maintainer. A release ends at a **local annotated tag**. Pushing to GitHub, the first CI
run and a GitHub Release are separate steps, done only after the maintainer's own review
(see [After the tag](#after-the-tag)). Nothing is published to crates.io (`publish = false`).

Work through the list top to bottom on a clean `main`. Write down anything that fails, fix it in a
normal commit and start again from the top.

## 1. Facts that change without us

Check each against current sources, with the current month and year in search queries.

- [ ] **Token authentication deadline.** Is the amendment of the KSeF regulation (RCL legislative
      work list no. 138/2026) published in Dziennik Ustaw? Check the
      [MF integrator page](https://ksef.podatki.gov.pl/ksef-na-okres-obligatoryjny/wsparcie-dla-integratorow/),
      the RCL project page and Dziennik Ustaw. Update the README section
      "Token authentication deadline", `docs/design.md` §1.4, ADR-0008 consequences and
      `docs/research.md`. After 2026-12-31 without the amendment, token auth no longer works:
      run the live and prod checks below with certificate profiles (ADR-0017) only, and say so in
      the README.
- [ ] **KSeF API changelog** ([api-changelog.md](https://github.com/CIRFMF/ksef-api/blob/main/api-changelog.md))
      since the last release: anything about auth, `/invoices/exports`, `/invoices/query/metadata`,
      `/invoices/ksef/{ksefNumber}`, rate limits, deprecations or sunsets of endpoints we call.
- [ ] **OpenAPI snapshot.** Download the current prod `openapi.json`, compare it with
      `docs/upstream/openapi-prod-*.json`. If it changed, add the new snapshot with its sha256 in
      `CLAUDE.md` and run the endpoint allow-list and rate-limit tests against it.
- [ ] **Security-relevant crates on their latest patch release:** `rustls`, `rustls-webpki`,
      `rustls-platform-verifier`, `aws-lc-rs`, `reqwest`, `rmcp`, `tokio`, `security-framework`,
      `keyring-core`, `apple-native-keyring-store`, `pkcs8`, `x509-cert`
      (`cargo update --dry-run -p <crate>` plus crates.io). Bump within the pinned minor versions
      as needed; any new or major version goes through `docs/dependencies.md` first.
- [ ] **Toolchain.** If a newer stable Rust is out, decide whether to move `rust-toolchain.toml`
      (and `rust-version` in `Cargo.toml`); not required for a patch release.

## 2. Local checks

All must pass with no warnings:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo deny --locked check
cargo audit --deny warnings
```

- [ ] All five commands above are green.
- [ ] Live tests against the KSeF **TEST** environment (never prod), with a valid test token in
      the Keychain under the `test` profile. They spend a few TEST export requests:

      ```sh
      KSEF_MCP_LIVE_PROFILE=test cargo test -p ksef-core --test live_test_env -- --ignored
      cargo test -p ksef-core --test live_test_xades -- --ignored   # certificate auth, no secrets
      ```

- [ ] Release build and install from a clean clone, as a user would:

      ```sh
      git clone <path-to-repo> "$(mktemp -d)/ksef-mcp" && cd "$_"
      cargo install --locked --path crates/ksef-cli
      cargo install --locked --path crates/ksef-mcp
      ksef --version && ksef-mcp --version
      ```

- [ ] Smoke test on prod with the maintainer's profiles (token and certificate), read-only and within the budget:
      `ksef config check`, `ksef auth check`, `ksef status`, one `ksef sync` (never `--force`),
      `ksef invoices list` for the last month.
- [ ] MCP smoke test: start `ksef-mcp --profile <name>` from an MCP client, call `status`,
      `search_invoices` and `get_invoice`.

## 3. Documentation

- [ ] `README.md` matches the code: commands, flags, exit codes, configuration keys, MCP tools,
      limitations, the status line and the token deadline. The Polish section says the same as
      the English text.
- [ ] `skills/` (`ksef-invoices`, `ksef-setup`) and `docs/agent-skills.md` match the code:
      CLI flags, MCP tool parameters, limits, exit codes and paths (ADR-0016).
- [ ] `docs/design.md`, the ADR index and `docs/security.md` reflect every decision since the last
      release.
- [ ] `docs/dependencies.md` lists every direct dependency as `added`, with its pinned version.
- [ ] Scan for links and dependencies that must never be there (for example Telegram:
      `t.me`, `telegram`, `tg://`) and for any secret or real invoice data in tracked files:
      `git grep -n -i -E 'telegram|t\.me/|tg://'` and `git status --ignored` (`tmp/` stays ignored).

## 4. Version and changelog

- [ ] Choose the version per [SemVer](https://semver.org/spec/v2.0.0.html). The first release is
      `0.1.0`. While below 1.0.0, a change to CLI flags, `--json` output or MCP tool schemas bumps
      the minor version.
- [ ] Set `version` in `[workspace.package]` in `Cargo.toml`, then run `cargo check --workspace`
      so `Cargo.lock` follows.
- [ ] `CHANGELOG.md`: rename `[Unreleased]` to `[X.Y.Z] - YYYY-MM-DD`, add an empty
      `[Unreleased]` above it, and tidy the entries for users (group them, drop internal noise).
- [ ] Update the status line at the top of `README.md`.
- [ ] Commit: `Release X.Y.Z` (body: the changelog groups of this release).

## 5. Tag

```sh
git tag -a vX.Y.Z -m "ksef-mcp X.Y.Z"
git show vX.Y.Z --stat
```

- [ ] Annotated tag `vX.Y.Z` on the release commit. Do not push it yet.

## After the tag

Only after the maintainer has reviewed the repository and decided to publish it:

1. Create the GitHub repository and add the remote; push `main` and the tag.
2. Watch the **first CI run**: it has never run, because the repository was not on GitHub
   before. Fix anything that fails on the macOS runner in a follow-up commit (and a new patch tag
   if the tagged code is wrong).
3. Enable Dependabot or equivalent alerts and branch protection for `main`. `SECURITY.md`
   already names the e-mail contact; GitHub private vulnerability reporting is optional.
4. If wanted, a GitHub Release with the changelog section of the version. Prebuilt binaries are not
   offered: they would need Developer ID signing and notarisation.

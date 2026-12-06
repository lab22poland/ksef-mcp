---
name: ksef-setup
description: Guide a user step by step through installing and configuring ksef-mcp, the read-only KSeF (Polish National e-Invoice System) CLI and MCP server for macOS – install from source, profile in config.toml, a read-only KSeF token stored in the macOS Keychain by the user, checks, first sync and connecting the MCP server to an agent. Use when the user wants to set up, connect or troubleshoot ksef-mcp, `ksef` or KSeF access (token, Keychain, authentication errors, exit code 3).
license: MIT
compatibility: macOS only. Needs rustup and the Xcode command-line tools to build from source, and network access to KSeF.
metadata:
  project: ksef-mcp
  version: "0.1.0"
---

# Setting up ksef-mcp with the user

Work through the steps in order. Check the current state first and skip what is done. Explain
each step briefly in the user's language and let the user do the parts marked **user**.

## The one rule: you never touch the token

The KSeF token gives access to every invoice of the company. It must never enter your context.

- Never ask the user to paste the token into the chat. If they do, tell them to revoke it in
  Aplikacja Podatnika and create a new one.
- Never run commands that print, store or read the token: `security … -w`, `pbpaste`, the
  profile's `token_source` command. The user stores it in **their own terminal window**.
- Never put the token in a file, an environment variable, a command-line argument, `.mcp.json`
  or `config.toml`.
- Never suggest a token with more than the „przeglądanie faktur” permission.

`ksef config check` and `ksef auth check` are safe for you to run: they print only the token
length and the login result.

## Steps

### 1. Check what is there
```sh
sw_vers -productVersion; command -v ksef ksef-mcp rustup; ksef --version
test -f ~/.config/ksef-mcp/config.toml && echo "config exists"
```
macOS is required (Linux and Windows are not supported in 0.1). If `ksef` works and a config
exists, go to step 5.

### 2. Install from source
Needs `rustup` (<https://rustup.rs>) and `xcode-select --install`. In a clone of the repository:
```sh
cargo install --locked --path crates/ksef-cli   # ksef
cargo install --locked --path crates/ksef-mcp   # ksef-mcp (only if an agent should use MCP)
```
Both go to `~/.cargo/bin`. The pinned toolchain is installed automatically on the first build.
There are no prebuilt binaries.

### 3. Write the configuration
Ask for the company NIP (not a secret) and the environment (`prod` for real invoices, `test` to
try it out). Choose a profile name (letters, digits, `-`, `_`), for example the company's short
name. Create the file with private permissions from
[assets/config.toml](assets/config.toml):
```sh
mkdir -p ~/.config/ksef-mcp && touch ~/.config/ksef-mcp/config.toml && chmod 600 ~/.config/ksef-mcp/config.toml
```
then write the profile. If the file already has profiles, add one; don't overwrite it.
`sync_start` defaults to 2026-02-01 (start of mandatory KSeF); set it later only if the user
wants less history.

### 4. Token (user)
1. **User:** sign in to Aplikacja Podatnika – <https://ap.ksef.mf.gov.pl> (prod) or
   <https://ap-test.ksef.mf.gov.pl> (TEST, „Zaloguj uwierzytelnieniem testowym”) – then
   „Tokeny” → „Generuj token”, tick **only** „przeglądanie faktur”, copy the token (shown once).
2. **User, in their own terminal** (not through you), with the token on the clipboard and
   `PROFILE` replaced by the profile name:
   ```sh
   printf 'add-generic-password -U -s ksef -a PROFILE -w "%s"\n' "$(pbpaste)" | security -i; pbcopy < /dev/null
   ```
   Warn: **do not** use the interactive prompt of `security add-generic-password … -w`; it keeps
   only 128 characters and newer tokens have 129.

**Alternative: a KSeF certificate** (since 0.2.0; needed once tokens stop working, see
the README section „Use a KSeF certificate instead of a token”). The same rule applies to the
key password and the `.key` file: you never read, print or store them.
1. **User:** in Aplikacja Podatnika (signed in through login.gov.pl or with a qualified signature
   or seal) request a
   certificate for „Uwierzytelnienie w systemie KSeF”, save the `.key` and the `.crt` in a
   private directory and run `chmod 600` on the `.key`.
2. **User, in their own terminal:** `security add-generic-password -s ksef -a PROFILE-key -w`
   (the prompt is fine here: key passwords are at most 32 characters).
3. **You:** add a `[profiles.PROFILE.xades]` table with `certificate` and `private_key` (absolute
   paths or `~/…`) instead of `token_source`. Explain that the certificate acts with all the
   permissions of the person or company it was issued to; for read-only access the README
   suggests a certificate of a person who has only „przeglądanie faktur”.

### 5. Check
```sh
ksef --profile PROFILE config check   # config valid, token found, length only
ksef --profile PROFILE auth check     # logs in to KSeF; reads no invoices
```
macOS may show a Keychain dialog the first time: the **user** clicks „Allow” / „Always Allow”.
It comes back after every rebuild, because local builds are ad-hoc signed. If that is a
nuisance, or an MCP client cannot show dialogs, switch the profile to
`token_source = { command = ["/usr/bin/security", "find-generic-password", "-s", "ksef", "-a", "PROFILE", "-w"] }`.

### 6. First sync (ask first)
`ksef --profile PROFILE sync`. With the default `sync_start` the first run uses about 16 of the
20 exports per hour on prod (four per role) and takes a few minutes; later syncs use about four.
Then `ksef --profile PROFILE status`. If it stops with exit code 4, run it again after the time
it names. Never add `--force`.

### 7. Connect an agent (MCP)
For Claude Code, write `.mcp.json` in the root of the project that should see the invoices, from
[assets/mcp.json](assets/mcp.json), with the **absolute** binary path (`command -v ksef-mcp`;
MCP clients don't expand `~`) and one `--profile` per profile the agent may use. Other clients
take the same command and arguments in their own MCP configuration. The user restarts the client
and approves the server. Test with the `status` tool.

### 8. Offer the usage skill
Suggest installing the `ksef-invoices` skill next to this one so the agent follows the rate
limits and the untrusted-content rules when working with invoices.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `config … is writable by group or others` | `chmod 600 ~/.config/ksef-mcp/config.toml`. |
| Token looks cut short (128 characters) | Stored through the interactive prompt; store it again with step 4.2. |
| `the token belongs to NIP …, but the profile uses NIP …` | The token was generated for another company; fix `nip` or create a token in the right context. |
| Exit code 3, token rejected | Wrong environment (TEST token on prod or vice versa), wrong NIP in the profile, token revoked or expired. Check in Aplikacja Podatnika. Never ask for the token. |
| `cannot decrypt the private key …` | Wrong key password in the Keychain, or a key file not saved by Aplikacja Podatnika. The user stores the password again; never ask for it. |
| `the private key … does not belong to the certificate …` | The `.key` and `.crt` come from different requests; pair them correctly. |
| Keychain dialog after every rebuild | Expected for ad-hoc signed builds; use the `command` token source (step 5). |
| Exit code 4 | Rate budget used up; wait until the time printed. Not an error in the setup. |
| `local store … holds data for NIP … on …, but the profile is …` | The profile name was reused for another company or environment; use a new profile name. |
| `another ksef process is syncing this profile` | A sync (CLI or MCP) is running; wait for it. |
| MCP server not visible | Relative or `~` path in `.mcp.json`, client not restarted, or server not approved. |

## Limits to mention

- Token authentication is legally limited to 2026-12-31 unless the pending amendment of the KSeF
  regulation is published; see the project README for the current state.
- Read-only by design; no PDF (download it from Aplikacja Podatnika); macOS only.

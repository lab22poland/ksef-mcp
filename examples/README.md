# Examples

## `.mcp.json`

A project-scoped MCP configuration (Claude Code reads `.mcp.json` from the project root). Copy it
to the project that should see the invoices and adjust:

- `command`: the absolute path of the installed `ksef-mcp` binary (`command -v ksef-mcp`;
  `cargo install` puts it in `~/.cargo/bin`). MCP clients do not expand `~`.
- `args`: one `--profile NAME` per profile from `~/.config/ksef-mcp/config.toml` that the agent
  may use. Tools can only choose among these; other profiles in the config stay invisible.

The server reads the token itself (Keychain or `token_command`), only when the `sync` tool needs
to authenticate. Never put a token in `.mcp.json`, in `env` or in `args`.

Tools: `status`, `search_invoices` and `get_invoice` read the local store only; `sync` downloads
new invoices from KSeF (rate-limited, never more often than every 15 minutes per role) and can copy
one month to a folder. Seller-written text in results is grouped under `untrusted` keys.

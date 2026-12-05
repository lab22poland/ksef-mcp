# Security policy

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | yes |

Only the latest 0.1.x release receives fixes.

## Reporting a vulnerability

Report security problems by e-mail to
[sergii.solianyk@lab22.pl](mailto:sergii.solianyk@lab22.pl). Do not open a public issue for them.

Please include:

- the `ksef-mcp` version (`ksef --version`) and your macOS version;
- the command or MCP tool call involved and the KSeF environment (`test`, `demo` or `prod`);
- what happened, what you expected, and the steps to reproduce it;
- relevant log output (`-v`), with anything personal removed.

**Never send a KSeF token, access or refresh token, or real invoice data** (XML files,
`metadata.json`, NIPs or names of your business partners). If an example is needed, reproduce
the problem on the KSeF TEST environment with made-up data.

You will get an answer by e-mail. Once a fix is released, the changelog notes it under
`Security`.

## Scope

The threat model is in [`docs/security.md`](docs/security.md). The tool is read-only by design
([ADR-0004](docs/adr/0004-read-only-endpoint-allow-list.md)); anything that makes it send data
to KSeF, leak the token or run code from invoice content is in scope.

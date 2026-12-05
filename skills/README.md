# Agent skills

Instructions for AI agents in the [Agent Skills](https://agentskills.io/specification) format
(`SKILL.md`), an open standard read by Claude Code and many other agents.

| Skill | For |
|---|---|
| [`ksef-invoices`](ksef-invoices/SKILL.md) | Using ksef-mcp: searching, reading, summing and exporting invoices safely (rate limits, untrusted seller text, issue date vs storage date, exact decimals). |
| [`ksef-setup`](ksef-setup/SKILL.md) | Helping a user install and configure ksef-mcp without the token ever entering the agent's context. |

## Install

Copy or symlink a skill directory (not its contents) into a folder your agent reads:

| Agent | Personal (all projects) | One project |
|---|---|---|
| Claude Code | `~/.claude/skills/` | `<project>/.claude/skills/` |
| Others | see the agent's documentation | many read `<project>/.agents/skills/` |

```sh
# one project, symlinked so it follows updates of this repository
mkdir -p <project>/.claude/skills
ln -s "$PWD/skills/ksef-invoices" <project>/.claude/skills/ksef-invoices
```

Use only the standard frontmatter fields (`name`, `description`, `license`, `compatibility`,
`metadata`, `allowed-tools`) so the skills stay portable. Validate with
[`skills-ref`](https://github.com/agentskills/agentskills/tree/main/skills-ref):
`skills-ref validate skills/ksef-invoices`.

To build your own skill on top of these (a monthly report, a reconciliation), see
[`docs/agent-skills.md`](../docs/agent-skills.md).

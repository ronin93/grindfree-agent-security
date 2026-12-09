# GrindFree PR Guard (GitHub Action)

Catch a destructive migration, a `curl | bash` install script or a prompt-injected `AGENTS.md` **before it merges**. Each changed file is checked by a GrindFree Ward and paid per file in USDC on Base from your own wallet. There's no account, no API key and no subscription.

```yaml
- uses: ronin93/grindfree-agent-security/actions/pr-guard@main
  with:
    x402-private-key: ${{ secrets.GRINDFREE_X402_KEY }}
```

Full workflow with SARIF upload: [`example/pr-guard.yml`](example/pr-guard.yml).

## What gets checked

| Files in the PR (defaults) | Ward | Catches | Price |
|---|---|---|---|
| `**/*.sql` (migrations) | CommandGuard `/v1/sql` | `DROP`/`TRUNCATE`, `DELETE`/`UPDATE` without `WHERE` or with a tautology, privilege grants, `COPY … PROGRAM`, file/network access | $0.001 / file |
| `**/*.sh`, `*.bash`, `*.zsh`, and files with a sh/bash shebang | CommandGuard `/v1/command` | `curl \| bash`, recursive deletes of home/root, credential reads, reverse shells, disk wipes | $0.001 / file |
| `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `.cursor/rules/**`, `SKILL.md`, `copilot-instructions.md`, `*.prompt(.md)`, `prompts/**` | PromptShield `/v1/screen` | Instructions planted for AI agents: overrides, hidden HTML, fake system tags, secret-exfil and wallet-drain requests | $0.002 / file |

Findings appear as inline PR annotations (with line numbers), in the job summary and, optionally, as SARIF for code scanning. The summary links every payment receipt on Basescan.

For a whole-repo agent audit (MCP server pinning, secrets, risky CI) in one $0.01 call, see [ShipCheck](../shipcheck).

## Inputs

| Input | Default | |
|---|---|---|
| `x402-private-key` | | Key of a **dedicated, low-balance** Base wallet with USDC. Store it as a secret. Not needed for `dry-run`. |
| `max-usd` | `0.05` | Hard spending cap per run. Prices are read from each Ward's free 402 quote first, and the Action refuses to pay anyone other than GrindFree's published address. |
| `max-calls` | `25` | One call per file. Files past either cap are skipped with a warning. |
| `fail-on` | `block` | `review` also fails on warnings. |
| `scope` | `changed` | `all` checks every matching file (good for a first baseline run). |
| `dry-run` | `false` | Lists what would be checked and what it would cost, and pays nothing. |
| `sql-paths` / `shell-paths` / `prompt-paths` | built-in globs | Comma or newline separated. Use `none` to turn a check off. |
| `ignore` | | Globs to skip. |
| `sql-dialect` | | `postgres`, `mysql`, `mariadb`, `sqlite`, `mssql`, `snowflake`, `bigquery`. |
| `sarif-file` | | Write SARIF 2.1.0 to this path. |

Outputs: `decision` (`pass`/`fail`), `findings`, `spent-usd`.

## Cost example

A PR that touches 2 migrations, 1 script and `AGENTS.md` costs $0.001 + $0.001 + $0.001 + $0.002 = **$0.005**. A PR that touches none of these files costs nothing.

## Honest limits

- These are deterministic rule engines. They're precise on known dangerous patterns, but a novel paraphrased injection in a prompt file can pass. Treat a pass as "no known issue found", not as a guarantee.
- File contents are sent to GrindFree's API to be checked. They're processed in memory and not stored. Don't use this on files you can't send to a third party.
- Fork PRs don't get repository secrets, so on forks the step fails with a clear message unless you use `dry-run`.
- Size limits: 50,000 characters per SQL file, 20,000 per shell script and 256 KB per prompt file. Larger files are skipped with a warning.

MIT. Part of [GrindFree Agent Security](https://github.com/ronin93/grindfree-agent-security). If it saved you a bad merge, a ⭐ helps other teams find it.

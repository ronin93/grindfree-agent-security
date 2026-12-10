# @grindfree/agent-security-mcp

stdio MCP server for **PromptShield**, **CrawlSafe**, **ToolGuard**, **CommandGuard**, **MemoryGuard**, **WireShield**, **DocShield**, **SafeRead**, **DocRead**, **AskHuman**, **TrifectaGate**, **ShipCheck**, **WalletWatch** and **AddressCheck** (28 tools).

> **What it does:** an MCP server that gives AI agents pay-per-call security checks and crypto wallet screening: prompt-injection screening, shell and SQL command safety before execution, safe web and PDF reading (hidden-text and injection removal), data-exfiltration gates, human-in-the-loop approval, multichain wallet balances, and EVM address screening (OFAC SDN sanctions, USDC/USDT freezes, sourced labels). No API keys; each call settles in USDC on Base via x402.

**Version 0.14.0** (security hardening release, see [CHANGELOG](CHANGELOG.md) and [Security](#security-defaults-014)) — on npm (`@grindfree/agent-security-mcp`) and the MCP Registry (`io.github.ronin93/grindfree-agent-security`).

Paid tool calls settle x402 (USDC on Base, $0.001–$0.03 per call) using **the caller's** wallet via `X402_PRIVATE_KEY` (use a dedicated wallet holding only a few dollars of USDC), or a prepaid [Ward Pass](#ward-pass-prepay-once-no-wallet-signing-per-call) via `WARD_PASS`. GrindFree keys are never used or accepted.

## Run (npx / local)

Pin the version (each `npx` run otherwise picks up whatever is newest). The package ships an `npm-shrinkwrap.json`, so its whole dependency tree is locked too.

```bash
WARD_PASS=wp_YOUR_PASS npx -y @grindfree/agent-security-mcp@0.14.0          # prepaid pass, no private key (recommended)
# or a DEDICATED low-balance Base wallet:
X402_PRIVATE_KEY=0xYOUR_BASE_USDC_KEY npx -y @grindfree/agent-security-mcp@0.14.0
# or, from this package directory after npm ci
node src/index.js
```

Claude Desktop / Cursor MCP config example:

```json
{
  "mcpServers": {
    "grindfree-agent-security": {
      "command": "npx",
      "args": ["-y", "@grindfree/agent-security-mcp@0.14.0"],
      "env": { "WARD_PASS": "wp_YOUR_PASS" }
    }
  }
}
```

## Tools

| Tool | Endpoint | Notes |
|---|---|---|
| `promptshield_screen` | POST https://promptshield.grindfree.net/v1/screen | risk + findings + sanitized · $0.002 |
| `promptshield_clean` | POST https://promptshield.grindfree.net/v1/clean | HTML → LLM text |
| `crawlsafe_check` | POST https://crawlsafe.grindfree.net/v1/check | robots / X-Robots-Tag; not malware · $0.001 |
| `toolguard_evaluate` | POST https://toolguard.grindfree.net/v1/evaluate | allow\|review\|deny; **caller must enforce** · $0.002 |
| `commandguard_command` | POST https://commandguard.grindfree.net/v1/command | shell command check before execution · $0.001 |
| `commandguard_sql` | POST https://commandguard.grindfree.net/v1/sql | SQL check before execution (read_only, protected tables) · $0.001 |
| `memoryguard_screen` | POST https://memoryguard.grindfree.net/v1/screen | screen before writing to agent memory · $0.002 |
| `wireshield_scan` | POST https://wireshield.grindfree.net/v1/scan | outbound leak check on agent output · $0.002 |
| `docshield_scan` | POST https://docshield.grindfree.net/v1/scan | hidden instructions in PDF/Office/HTML/MD; `path` reads a local file inside `GRINDFREE_FILE_ROOTS` · $0.004 |
| `saferead_read` | POST https://saferead.grindfree.net/v1/read | fetch a URL as clean Markdown with hidden text + prompt injections removed/flagged; honours robots.txt; SSRF-guarded · $0.002 (only successful reads charged) |
| `saferead_fetch` | POST https://saferead.grindfree.net/v1/fetch | plain read: URL as clean Markdown, no injection screening (use `saferead_read` for untrusted pages); honours robots.txt · $0.001 |
| `saferead_read_batch` | POST https://saferead.grindfree.net/v1/read-batch | up to 10 URLs as clean Markdown in one call; all-or-nothing (any failure → 424, not charged) · $0.002 per URL |
| `docread_convert` | POST https://docread.grindfree.net/v1/convert | convert PDF to Markdown (also DOCX/XLSX/PPTX/HTML/TXT; url, base64, or a local path inside `GRINDFREE_FILE_ROOTS`), hidden text + injections removed; `include_findings` adds DocShield's full scan · $0.003 |
| `docread_tables` | POST https://docread.grindfree.net/v1/tables | tables in PDF/DOCX/XLSX/PPTX/HTML → typed JSON (columns, column types, rows); injected cells replaced · $0.004 |
| `askhuman_request` | POST https://askhuman.grindfree.net/v1/request | ask the human owner to approve/deny/edit one action (ntfy, Slack, Discord, webhook or link) · $0.03 |
| `askhuman_status` | GET https://askhuman.grindfree.net/status/{id} | decision for a request; long-poll with wait · free |
| `commandguard_check_and_approve` | POST https://commandguard.grindfree.net/v1/check-and-approve | optional add-on: CommandGuard check plus a one-tap human approve/deny link (via AskHuman) when the command or SQL is warned or blocked · $0.03 |
| `saferead_search` | POST https://saferead.grindfree.net/v1/search | web search without prompt injection: ranked sources plus the top 3 pages read as clean Markdown, per-page injection flag; search results by You.com · $0.02/search |
| `saferead_watch` | POST https://saferead.grindfree.net/v1/watch | daily change detection: pages read safely, returned as new / changed / unchanged with only added sections; page text never stored · $0.002/URL |
| `shipcheck_scan` | POST https://shipcheck.grindfree.net/v1/check | agent-repo security check for CI: secrets, instruction-file injection, MCP config risks, risky commands, SARIF · $0.01/run |
| `walletwatch_balances` | POST https://walletwatch.grindfree.net/v1/wallet | multi-chain crypto wallet balances with USD values (7 EVM chains, live on-chain, price source per holding, snapshot_id; since=last adds changes) · $0.01 |
| `walletwatch_changes` | POST https://walletwatch.grindfree.net/v1/wallet/changes | what changed in a wallet since the last check: added/removed/changed tokens with USD deltas · $0.01 |
| `addresscheck_profile` | POST https://addresscheck.grindfree.net/v1/address | who is this EVM address: sourced labels, OFAC SDN + USDC/USDT freeze checks, first-seen window and sent-tx activity (7 chains) · $0.02 |
| `grindfree_quote` | POST https://<service>.grindfree.net/quote | free: exact price and budget fit for planned calls · $0 |
| `trifectagate_check` | POST https://trifectagate.grindfree.net/v1/check | session exfiltration gate before any outbound action: allow/review/block · $0.002 |
| `grindfree_discovery` | (local unpaid probes) | well-known / 402 challenge summary |

## Ward Pass: prepay once, no wallet signing per call

Tired of signing every call? Buy a [Ward Pass](https://wardpass.grindfree.net): **one $1.00 x402 payment = $1.00 of calls on every Ward, at list price (zero markup)**. Calls are debited only on HTTP 200 and refunded automatically on any error; a retry is never charged twice. Only a SHA-256 of your token is stored.

```bash
# 1) buy once with the wardpass_buy tool (needs X402_PRIVATE_KEY once), or with any x402 client:
curl -i -X POST https://wardpass.grindfree.net/v1/pass -H "Idempotency-Key: $(uuidgen)"   # 402 -> pay -> {"pass":"wp_..."}  (shown once, store it)
# 2) from then on, no wallet key is needed:
WARD_PASS=wp_... npx -y @grindfree/agent-security-mcp@0.14.0
```

Claude Desktop / Cursor config:

```json
{ "mcpServers": { "grindfree-agent-security": {
  "command": "npx", "args": ["-y", "@grindfree/agent-security-mcp@0.14.0"],
  "env": { "WARD_PASS": "wp_..." } } } }
```

- With `WARD_PASS` set, every paid tool sends `X-Ward-Pass` instead of a payment signature. If the pass is empty or invalid, the call fails with the pass error. To let it fall back to a wallet payment instead, set `GRINDFREE_PASS_FALLBACK=x402` together with `X402_PRIVATE_KEY` (the result then says so in `notice`, and the server logs it to stderr).
- `wardpass_buy` saves a new token to `~/.grindfree/ward_pass` (mode 0600; override with `GRINDFREE_WARD_PASS_FILE`) and returns only `wp_…last4` to the model. The other tools use that file automatically when `WARD_PASS` is not set.
- Every tool call sends a fresh `Idempotency-Key`, so retries are replayed free (x402 #4367). Every paid 200 carries a delivery receipt (x402 #4392) that the tool result exposes as `receipt`.
- `wardpass_balance` (free) shows the balance, call count and recent receipt IDs. `wardpass_buy` buys a pass or tops up the configured one (`top_up: true`).
- Check the price of any call first with the free `grindfree_quote` tool.

## Security defaults (0.14+)

This server holds a payment credential and has tools that read local files, fetch URLs and post to webhooks, so it is locked down by default:

| Env var | Default | What it does |
|---|---|---|
| `GRINDFREE_FILE_ROOTS` | unset = **local `path` input disabled** | Folders (`:`-separated; `;` on Windows) that `docshield_scan`, `docread_convert` and `docread_tables` may read. Paths are resolved with `realpath` and must stay inside a root (symlinks can't escape). Secret, hidden and key files (`.ssh`, `.aws`, `.gnupg`, `.env*`, `.npmrc`, `.netrc`, `id_*`, `*.pem`, `*.key`, wallets, keychains…) are refused even inside a root. The uploaded filename is always the real file's name. Without roots, pass `content_base64` or `content`. |
| `GRINDFREE_ALLOW_DOTFILES` | off | `1` allows hidden path segments inside roots (known secret names stay blocked). |
| `GRINDFREE_TOOLS` | all tools | Comma allowlist of tools to register, `*` wildcards (e.g. `promptshield_*,commandguard_*`). `GRINDFREE_DISABLE_TOOLS` is the denylist. |
| `GRINDFREE_WEBHOOK_HOSTS` | unset = only ntfy, Slack, Discord or link_only | Hosts allowed for AskHuman / CommandGuard `notify.webhook_url` and `callback_url` (`hooks.example.com`, `*.example.com`, or `*` for any public https host). Always https, never private/local IPs. |
| `GRINDFREE_MAX_USD_PER_CALL` | each route's list price | Lowers the per-call payment cap, or sets one for routes this version doesn't know. |
| `GRINDFREE_MAX_USD_SESSION` | unlimited | Total x402 spend cap for the server process. |
| `GRINDFREE_PASS_FALLBACK` | off | `x402` lets an empty/invalid Ward Pass fall back to wallet payment. |
| `GRINDFREE_TIMEOUT_MS` | 30000 | Per-request timeout. |

**Payment policy.** The x402 client only signs payments to GrindFree's `payTo` `0xe4b5827994B7B3Cd38F9830d9ECF58b51B77721b`, on Base (`eip155:8453`), in USDC, for no more than the route's published list price. Anything else is refused locally and nothing is signed.

**Outbound channels.** `saferead_*`, `docread_convert` with `url`, AskHuman/CommandGuard webhooks and `callback_url` send data to hosts the model chooses. If the agent also handles private data, call `trifectagate_check` before those tools, or drop them with `GRINDFREE_TOOLS`.

**Keys.** Prefer `WARD_PASS`. If you use `X402_PRIVATE_KEY`, make it a dedicated wallet holding only a few dollars of USDC. The generic `PRIVATE_KEY` env is ignored unless `GRINDFREE_USE_PRIVATE_KEY=1` (deprecated).

## Daily safe digest recipe

Ask your agent (with this MCP) once a day: *"Call saferead_watch with watch_id 'news-digest' on these 10 URLs and summarize only the changes."*
That is $0.02/day ($0.60/month); unchanged pages return no text, new hidden or injected blocks are removed and counted.
A cron / GitHub Actions version without MCP: https://github.com/ronin93/grindfree-agent-security/tree/main/examples/daily-safe-digest

## Budgets

`grindfree_quote` (free) returns the exact USDC cost of planned calls and how many runs a budget buys. Every 402 carries `X-Price-USD`; only HTTP 2xx is charged.

## Honesty

- Funded settlement + HTTP 200 delivery confirmed by GrindFree self-funded Base USDC tests on every endpoint (not customer usage).
- Decisions are advisory: your agent/adapter must enforce block/deny.
- Missing owner policy on ToolGuard → `review`.

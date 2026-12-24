# GrindFree Agent Security

[![ronin93/grindfree-agent-security MCP server](https://glama.ai/mcp/servers/ronin93/grindfree-agent-security/badges/score.svg)](https://glama.ai/mcp/servers/ronin93/grindfree-agent-security)

**Stop your AI agent from obeying hidden instructions, leaking secrets, or running `rm -rf ~` and `DROP TABLE`.** You drop in a security check and pay per call ($0.001–$0.002) in USDC. There's no account, no API key and no model to host.

**Two ways to pay, neither needs a signup:** a prepaid **Ward Pass** bought from any wallet (Coinbase, Exodus, MetaMask) at [wardpass.grindfree.net/pay](https://wardpass.grindfree.net/pay), so no private key ever goes in your app (`WARD_PASS=wp_...`), or per-call x402 from a dedicated Base wallet (`X402_PRIVATE_KEY`).

```bash
npx -y @grindfree/agent-security-mcp@0.14.0   # MCP server (Claude, Cursor, any MCP host): 28 tools
npm i @grindfree/ai-sdk-guard                 # or a framework adapter (below)
```

```ts
import { wrapLanguageModel } from "ai";
import { grindfreeMiddleware } from "@grindfree/ai-sdk-guard";

// WARD_PASS=wp_... (prepaid, from wardpass.grindfree.net/pay) or X402_PRIVATE_KEY = a dedicated Base wallet
const model = wrapLanguageModel({ model: yourModel, middleware: grindfreeMiddleware() });
// prompts + tool results → PromptShield (injection) · answers → WireShield (secrets, exfil links)
```

## Use it where you already build

| | Install | Checks |
|---|---|---|
| **Vercel AI SDK** | [`npm i @grindfree/ai-sdk-guard`](integrations/ai-sdk) | Middleware: input injection, output leaks, tool gating |
| **LangChain.js v1** | [`npm i @grindfree/langchain-guard`](integrations/langchain) | `createAgent` middleware: before/after model, wrap tool call |
| **OpenAI Agents SDK** (JS) | [`npm i @grindfree/openai-agents-guard`](integrations/openai-agents) | Input, output and **tool** guardrails |
| **CrewAI · LangChain (Py) · OpenAI Agents (Py)** | [`grindfree-integrations`](integrations/python) | Tool hooks, task guardrails, agent middleware |
| **GitHub pull requests** | [`actions/pr-guard`](actions/pr-guard) | SQL migrations, shell scripts, `AGENTS.md` / prompt files: $0.001–$0.002 per file |
| **CI agent-repo audit** | [`actions/shipcheck`](actions/shipcheck) | Secrets, MCP config pinning, instruction-file injection: $0.01 per run |
| **Any MCP host** | `npx -y @grindfree/agent-security-mcp@0.14.0` | All Wards as MCP tools ([setup](#install--run-the-mcp-server-stdio)) |
| **Plain HTTP** | [snippets](#http-snippets-no-mcp) | Any x402 client |

## What this is (and isn't)

- **Hosted, deterministic checks.** Rule engines that answer in milliseconds on the server and return a decision (`allow` / `review` / `deny`) with the reasons and rule codes. The adapters **enforce** that decision in your process and fail closed if the network or payment fails.
- **Strong on known attack shapes:** destructive shell and SQL, exfiltration URLs, vendor-format secrets, hidden HTML and Unicode, instruction overrides.
- **Not an ML classifier.** Paraphrased or non-English prompt injections can get past PromptShield. Use it as one layer, together with least-privilege tools.
- **Your content goes to the API** to be checked. It's processed in memory and not stored. If you can't send a given piece of text to a third party, don't check it here.
- **Pay as you go:** every call is paid from your Ward Pass balance or as an [x402](https://x402.org) payment from your wallet, and only successful calls are charged.

⭐ **If this saved you from a bad tool call, please star the repo.** It's how other builders find it.


## Services and prices

Pay-per-call agent security APIs on **Base**:

| Service | Endpoint | Price | What it does |
|---|---|---|---|
| **PromptShield** | `POST https://promptshield.grindfree.net/v1/screen` · `/v1/clean` | $0.002 | Prompt-injection screen + HTML→LLM clean text |
| **CrawlSafe** | `POST https://crawlsafe.grindfree.net/v1/check` | $0.001 | robots.txt / X-Robots-Tag crawl gate (SSRF-guarded; **not** malware scanning) |
| **ToolGuard** | `POST https://toolguard.grindfree.net/v1/evaluate` | $0.002 | Pre-tool-call `allow \| review \| deny` policy gate |
| **CommandGuard** | `POST https://commandguard.grindfree.net/v1/command` · `/v1/sql` | $0.001 | Shell command + SQL check before execution: `allow \| warn \| block` |
| **MemoryGuard** | `POST https://memoryguard.grindfree.net/v1/screen` | $0.002 | Screen content before it is written to agent memory (planted instructions, persistence, secrets/PII) |
| **WireShield** | `POST https://wireshield.grindfree.net/v1/scan` | $0.002 | Outbound leak check on agent output (zero-click image exfil, URL smuggling, canaries, prompt leakage) |
| **DocShield** | `POST https://docshield.grindfree.net/v1/scan` | $0.004 | Hidden instructions in PDF / DOCX / XLSX / PPTX / HTML / Markdown before the agent reads them |
| **SafeRead** | `POST https://saferead.grindfree.net/v1/read` | $0.002 | Fetch a URL as clean Markdown with hidden text and prompt injections removed or flagged (SSRF-guarded; HTML, text, JSON, PDF). [Benchmark](benchmarks/hidden-injection/) |
| SafeRead plain | `POST https://saferead.grindfree.net/v1/fetch` | $0.001 | Plain read: URL as clean Markdown, no injection screening |
| SafeRead Watch | `POST https://saferead.grindfree.net/v1/watch` | $0.002 / URL | Daily change detection: each page read safely and returned as new / changed / unchanged with only the added sections. Page text never stored. [Daily safe digest recipe](examples/daily-safe-digest/) |
| **DocRead** | `POST https://docread.grindfree.net/v1/convert` (also `GET ?url=`) | $0.003 | Convert any document (PDF, DOCX, XLSX, PPTX, HTML, text; URL or upload) to clean Markdown for AI, with hidden text and prompt injections stripped and a removal report |
| **AskHuman** | `POST https://askhuman.grindfree.net/v1/request` | $0.03 | Human-in-the-loop approval: one-tap approve/deny/edit link (ntfy, Slack, Discord, webhook); decision by poll, long-poll or signed callback; fails closed |
| **ShipCheck** | `POST https://shipcheck.grindfree.net/v1/check` | $0.01 / run | One CI call for an agent repo: secrets, prompt injection in agent instructions, unpinned/poisoned MCP servers, risky commands; SARIF. [GitHub Action](actions/shipcheck/) |
| **AddressCheck** | `GET/POST https://addresscheck.grindfree.net/v1/address` | $0.02 | Who is this EVM address? Entity type and sourced labels, OFAC SDN and USDC/USDT freeze checks, first-seen window and sent-tx activity, across 7 EVM chains; unknown fields stay unknown |
| **WalletWatch** | `GET/POST https://walletwatch.grindfree.net/v1/wallet` (and `/v1/wallet/changes`) | $0.01 | Multi-chain crypto wallet balances with USD values across Ethereum, Base, Arbitrum, Optimism, Polygon, BNB Chain and Avalanche, read live on-chain; price source per holding; `since=last` shows what changed |
| **TrifectaGate** | `POST https://trifectagate.grindfree.net/v1/check` | $0.002 | Session exfiltration gate: private data + untrusted content + outbound action → allow / review / block (sticky per-session taint, URL smuggling, secrets in payload) |

**Price:** per call in USDC (table above) on **Base** (`eip155:8453`) via [x402](https://x402.org) v2.  
**Wallet:** the **caller’s** Base USDC wallet pays. This repo never ships GrindFree keys.

### Spending a budget on GrindFree

- **Know the price before paying:** every service has a free `/pricing.json` and a free `/quote` (`POST {"calls":[{"path":"/v1/watch","count":30,"body":{"urls":[...]}}],"budget_usd":1}` → exact total, whether it fits, runs affordable). Every 402 carries `X-Price-USD` and `X-Max-Charge-USD`; paid 200s carry `X-Charged-USD`.
- **Price guarantee:** prices will not increase without at least 30 days' notice, published in each service's `/pricing.json` (`price_guarantee: {no_increase_without_notice_days: 30, since: "2026-11-20"}`) and `llms.txt`.
- **Only success is charged:** 4xx/5xx responses are never settled. All prices are fixed per call or per URL, far below the common $1-per-payment client cap.
- **What $1 buys:** 500 safe page reads, 1,000 plain fetches, 500 watched pages, 100 ShipCheck CI runs, 1,000 shell-command checks, 250 document scans, 33 human approvals.
- **Proof:** all 16 previously listed GrindFree routes are graded A by [SettleWatch](https://settlewatch.com) (independent settlement and uptime monitor, Nov 19 2026); SafeRead removed 129/129 hidden injections with 0/23 false positives in the [open benchmark](benchmarks/hidden-injection/) (rules were tuned on that corpus; 65% and 72% on untuned hold-out sets). More: [WireShield leak/exfil benchmark vs LLM Guard](docs/wireshield-benchmark.md) and [Ward output examples](docs/ward-proof.md).

### Recipes

- [Daily safe digest](examples/daily-safe-digest/) — watch 10 pages a day for ~$0.60/month; only changes, injections removed.
- [ShipCheck on every PR](actions/shipcheck/) — $0.01 per pull request; annotations + SARIF.
- [PR Guard](actions/pr-guard/) — check changed SQL migrations, shell scripts and agent prompt files, $0.001–$0.002 per file, hard `max-usd` cap.
- [Framework integrations](integrations/) — Vercel AI SDK, LangChain (JS/Python), OpenAI Agents SDK (JS/Python), CrewAI.

Contact: [rob@grindfree.net](mailto:rob@grindfree.net) · [@grindfreelabs](https://x.com/grindfreelabs)

---

## Install / run the MCP server (stdio)

**MCP 0.14.0 (28 tools)** is on npm and the MCP Registry (`io.github.ronin93/grindfree-agent-security`). 0.14.0 is a security-hardening release: payee- and price-pinned payments, opt-in sandboxed file reads, opt-in webhook hosts, a published shrinkwrap. See [mcp-server/CHANGELOG.md](mcp-server/CHANGELOG.md) for breaking changes and [the security defaults](mcp-server/README.md#security-defaults-014). Pin the version:

```bash
WARD_PASS=wp_YOUR_PASS npx -y @grindfree/agent-security-mcp@0.14.0      # prepaid pass, no private key
# or a dedicated low-balance wallet: X402_PRIVATE_KEY=0xYOUR_BASE_USDC_PRIVATE_KEY npx -y @grindfree/agent-security-mcp@0.14.0
```

No x402 wallet set up? Buy a Ward Pass ($1 to $100) at **https://wardpass.grindfree.net/pay**: you send USDC on Base from any wallet app and get a `wp_` token once it confirms. Credit equals what you paid (zero markup).

From source:

```bash
git clone https://github.com/ronin93/grindfree-agent-security.git
cd grindfree-agent-security/mcp-server
npm ci --workspaces=false
```

Set the **caller’s** funded Base USDC key (a dedicated wallet holding only a few dollars) in the MCP host env (never commit it):

```bash
export X402_PRIVATE_KEY=0xYOUR_BASE_USDC_PRIVATE_KEY
# (the generic PRIVATE_KEY env is ignored since 0.14.0)
node src/index.js
```

Claude Desktop / Cursor-style config:

```json
{
  "mcpServers": {
    "grindfree-agent-security": {
      "command": "npx",
      "args": ["-y", "@grindfree/agent-security-mcp@0.14.0"],
      "env": {
        "WARD_PASS": "wp_YOUR_PASS"
      }
    }
  }
}
```

### MCP tools

- `promptshield_screen` / `promptshield_clean`
- `crawlsafe_check`
- `toolguard_evaluate` — **your agent must enforce** allow/review/deny before executing the tool; this API cannot stop a bypass
- `commandguard_command` / `commandguard_sql` — check shell commands and SQL before running them
- `memoryguard_screen` — check content before saving it to long-term memory
- `wireshield_scan` — check agent output before rendering/sending it
- `docshield_scan` — check a local file (`path`, only inside `GRINDFREE_FILE_ROOTS`), base64 bytes, or HTML/Markdown for hidden instructions (max 3 MB)
- `saferead_read` — fetch a web page as clean Markdown with hidden text and prompt injections removed (honours robots.txt)
- `saferead_fetch` — plain read: a web page as clean Markdown for $0.001, no injection screening (use `saferead_read` for untrusted pages)
- `saferead_read_batch` — up to 10 web pages as clean Markdown in one call ($0.002 per URL, all-or-nothing)
- `commandguard_check_and_approve` — optional add-on: check a command or SQL and, if warned or blocked, get a human approve/deny link via AskHuman ($0.03)
- `saferead_search` — search the web without prompt injection ($0.02 per search): ranked sources plus the top 3 pages as clean Markdown, per-page injection flag (search results by You.com)
- `saferead_watch` — check pages for changes on a schedule ($0.002 per URL): new / changed / unchanged, only added sections, injections removed
- `shipcheck_scan` — agent-repo security check for CI ($0.01 per run): secrets, instruction-file injection, MCP config risks, risky commands; SARIF
- `walletwatch_balances` — multi-chain wallet balances with USD values on 7 EVM chains ($0.01); `since=last` adds what changed
- `addresscheck_profile` — who is this EVM address: sourced labels, OFAC SDN + issuer freezes, activity ($0.02)
- `walletwatch_changes` — what changed in a wallet since the last check, with USD deltas ($0.01)
- `grindfree_quote` — free price quote and budget fit for planned calls (no wallet needed)
- `docread_convert` — convert PDF to Markdown (also DOCX/XLSX/PPTX/HTML; `url`, base64, inline content, or a local `path` inside `GRINDFREE_FILE_ROOTS`), injections stripped, with a removal report (max 3 MB)
- `docread_tables` — extract tables from PDF/DOCX/XLSX/PPTX/HTML to typed JSON ($0.004)
- `trifectagate_check` / `askhuman_request` / `askhuman_status` — exfiltration gate and human approval
- `grindfree_discovery` — unpaid 402 / discovery probe (no spend)

---

## Ward Pass (prepaid, optional) and delivery receipts

Prefer not to sign every call? Buy a [Ward Pass](https://wardpass.grindfree.net): one $1.00 x402 payment = $1 of calls on every Ward at list price (zero markup), debited only on HTTP 200.

```bash
# buy once with the wardpass_buy tool (caller wallet), or any x402 client:
curl -i -X POST https://wardpass.grindfree.net/v1/pass -H "Idempotency-Key: $(uuidgen)"   # → 402, pay, retry → {"pass":"wp_…"}
# then run the MCP server (0.11.0+) with the pass instead of a wallet key
WARD_PASS=wp_… npx -y @grindfree/agent-security-mcp@0.14.0
```

- Every paid 200 carries a delivery receipt (x402 #4392): the tool result includes `receipt.delivery_receipt_sha256`, `delivery_body_sha256` and a free `receipt_url`.
- Every tool call sends an `Idempotency-Key`, so a retry after a paid 200 is replayed and never charged twice (x402 #4367).
- `wardpass_balance` (free) shows balance, calls and recent receipt IDs. Since 0.14.0 an empty pass returns an error instead of silently paying from the wallet; set `GRINDFREE_PASS_FALLBACK=x402` to opt in to the fallback.

## Docker

A root `Dockerfile` builds the stdio MCP server. The wallet is supplied at runtime, never baked in:

```bash
docker build -t grindfree-agent-security .
docker run --rm -i -e X402_PRIVATE_KEY=0xYOUR_BASE_USDC_PRIVATE_KEY grindfree-agent-security
```

`glama.json` lists `ronin93` as maintainer so the [Glama listing](https://glama.ai/mcp/servers/ronin93/grindfree-agent-security) can be claimed (requires a one-time GitHub sign-in on glama.ai).

## HTTP snippets (no MCP)


- `examples/typescript-x402-fetch.ts` — official `@x402/fetch` + `@x402/evm`
- `examples/python-x402.py` — unpaid probes + paid hook
- `examples/langchain-tool.py` — LangChain-style wrappers

Unpaid challenge (no wallet):

```bash
curl -sS -D - -o /tmp/ps402.json -X POST https://promptshield.grindfree.net/v1/screen \
  -H 'content-type: application/json' \
  -d '{"content":"hi","format":"text"}'
# Expect HTTP 402 + PAYMENT-REQUIRED
```

---

## Honest limits

- Heuristic / policy layers — not a full security program.
- CrawlSafe is **not** malware, phishing, or legal/ToS advice.
- All guards are deterministic rule packs (no LLM), so they are fast and cheap but can miss novel phrasing; decisions are advisory and **your code must enforce block/deny**.
- DocShield parses structure and text; it does not OCR images or render pages, and legacy .doc/.xls/.ppt return 415 (not charged).
- SafeRead does not run JavaScript or OCR images; pages that discuss prompt injection may have example blocks removed (use `mode:"flag"`). Blocked URLs, failed fetches and unsupported types are not charged.
- AskHuman asks; it does not enforce: run the action only when status is `approved` (or `edited`, using `edited_args`). Invalid requests and failed notifications are not charged.
- ToolGuard returns a decision; **the caller/adapter must enforce it** before tool execution. Missing policy → `review`. Not an exfiltration guarantee.
- ToolGuard: always enforce allow|review|deny in your adapter before tool execution (the API cannot stop a bypass). GrindFree has confirmed funded settlement + HTTP 200 delivery on `/v1/evaluate` via a self-funded Base USDC test; still verify with your own wallet in production.

---

## License

MIT — see [LICENSE](./LICENSE).

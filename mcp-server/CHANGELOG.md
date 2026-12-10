# Changelog

## 0.14.0 (2026-12-10): security hardening

Fixes every finding in GrindFree's own security review of 0.13.2.

### Breaking changes (with how to keep the old behaviour)
- **Local file reads are opt-in.** `docshield_scan`, `docread_convert` and `docread_tables` ignore `path` unless `GRINDFREE_FILE_ROOTS` is set; paths are realpath-confined to those roots and secret/hidden/key files are refused. `content_base64` / `content` / `url` are unchanged. A model-supplied `filename` no longer overrides a local file's name. *Keep:* set `GRINDFREE_FILE_ROOTS` to the folders the agent should read.
- **Arbitrary webhook / callback hosts are opt-in.** AskHuman `notify.webhook_url` and `callback_url` (also on `commandguard_check_and_approve`) need the host in `GRINDFREE_WEBHOOK_HOSTS`; https only, no private/local hosts. `slack_webhook_url` must be `hooks.slack.com`, `discord_webhook_url` must be discord.com. ntfy and link_only are unchanged.
- **Ward Pass → wallet fallback is opt-in.** An empty/invalid pass now returns the pass error. *Keep:* `GRINDFREE_PASS_FALLBACK=x402`.
- **Generic `PRIVATE_KEY` is ignored.** Use `X402_PRIVATE_KEY` (or `GRINDFREE_PRIVATE_KEY`). *Keep (deprecated):* `GRINDFREE_USE_PRIVATE_KEY=1`.
- **`wardpass_buy` no longer returns the full `wp_` token.** It saves it to `~/.grindfree/ward_pass` (0600, `GRINDFREE_WARD_PASS_FILE` to change) and returns `wp_…last4`; tools read that file when `WARD_PASS` is unset. All tool output masks `wp_` tokens. New `top_up: true`; `existing_pass` / `wardpass_balance.pass` still work but are deprecated.

### Added
- x402 payment policy: pays only GrindFree's payTo `0xe4b5827994B7B3Cd38F9830d9ECF58b51B77721b` on Base USDC, at no more than the route's list price (`spendControls` set to the same cap). `GRINDFREE_MAX_USD_PER_CALL` and `GRINDFREE_MAX_USD_SESSION` caps.
- `GRINDFREE_TOOLS` allowlist / `GRINDFREE_DISABLE_TOOLS` denylist.
- Request timeouts on every fetch (`GRINDFREE_TIMEOUT_MS`, default 30 s; AskHuman long-poll adds its wait).
- `npm-shrinkwrap.json` is published, locking the full dependency tree for `npx` installs.
- Test suite (`npm test`, 23 tests incl. symlink escape, secret-path denial and payTo/price refusal) and CI.
- `mcp-publish.yml` workflow for npm provenance (needs trusted publishing configured on npmjs.com).

### Changed
- zod 3 → 4 (GHSA-mrhx-c7xc-m3w5); `npm audit fix` (cross-spawn, ws). `npm audit`: 0 vulnerabilities.
- Minimums: `@modelcontextprotocol/sdk` ^1.32.2, `@x402/*` ^2.30.0.
- Docker base pinned by digest; image installs from the shrinkwrap.

### Known / not changed
- The AskHuman poll token is still sent as `?token=` because the AskHuman Ward reads it only from the query string; it moves to a header once the Ward accepts one.

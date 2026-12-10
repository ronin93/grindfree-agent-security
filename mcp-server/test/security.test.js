import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, mkdir, writeFile, symlink, readFile, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { wrapFetchWithPaymentFromConfig } from "@x402/fetch";
import { ExactEvmScheme } from "@x402/evm";
import { privateKeyToAccount } from "viem/accounts";
import {
  readLocalFile, secretPathReason, toolFilter, checkOutboundUrl, checkNotifyArgs, routeMaxAtomic, paymentPolicy,
  makeBudget, buildPaidFetch, maskPassesDeep, savePassFile, readPassFile, walletKeyFromEnv, timeoutMs, usdToAtomic, PAY_TO,
} from "../src/security.js";

async function fixture() {
  const base = await mkdtemp(join(tmpdir(), "gf-sec-"));
  const root = join(base, "docs"); const home = join(base, "home");
  await mkdir(root); await mkdir(join(home, ".aws"), { recursive: true }); await mkdir(join(root, ".ssh"));
  await writeFile(join(root, "report.pdf"), "%PDF-1.4 ok");
  await writeFile(join(root, ".env"), "SECRET=1");
  await writeFile(join(root, ".ssh", "notes.txt"), "x");
  await writeFile(join(root, "id_rsa"), "key");
  await writeFile(join(root, "server.pem"), "key");
  await writeFile(join(root, "my-wallet.json"), "{}");
  await writeFile(join(home, ".aws", "credentials"), "aws_secret_access_key=abc");
  await writeFile(join(base, "outside.txt"), "outside");
  await symlink(join(home, ".aws", "credentials"), join(root, "innocent.pdf"));   // symlink escape
  await symlink(join(base, "outside.txt"), join(root, "link-out.txt"));           // symlink escape (non-secret)
  await symlink(join(root, ".env"), join(root, "env-link.txt"));                  // symlink to secret inside root
  await symlink(base, join(root, "updir"));                                       // dir symlink escape
  return { base, root, home, env: { GRINDFREE_FILE_ROOTS: root } };
}

test("F-01: path input disabled when GRINDFREE_FILE_ROOTS is unset", async () => {
  const { root } = await fixture();
  const r = await readLocalFile(join(root, "report.pdf"), { env: {} });
  assert.equal(r.ok, false); assert.match(r.error, /disabled/); assert.match(r.error, /content_base64/);
});

test("F-01: file inside root is read; filename comes from the real file", async () => {
  const { root, env } = await fixture();
  const r = await readLocalFile(join(root, "report.pdf"), { env, maxBytes: 1024 });
  assert.equal(r.ok, true); assert.equal(r.filename, "report.pdf"); assert.equal(r.buf.toString(), "%PDF-1.4 ok");
  const rel = await readLocalFile("report.pdf", { env });
  assert.equal(rel.ok, true);
});

test("F-01: symlink escape to ~/.aws/credentials is denied", async () => {
  const { root, env } = await fixture();
  for (const p of ["innocent.pdf", "link-out.txt", "updir/outside.txt", "env-link.txt"]) {
    const r = await readLocalFile(join(root, p), { env });
    assert.equal(r.ok, false, p); assert.match(r.error, /not allowed/, p);
  }
});

test("F-01: absolute paths outside roots and traversal are denied without an existence oracle", async () => {
  const { root, base, home, env } = await fixture();
  const a = await readLocalFile("/etc/passwd", { env });
  const b = await readLocalFile(join(base, "does-not-exist"), { env });
  const c = await readLocalFile(join(root, "..", "outside.txt"), { env });
  const d = await readLocalFile(join(home, ".aws", "credentials"), { env });
  for (const r of [a, b, c, d]) { assert.equal(r.ok, false); assert.equal(r.error, a.error); }
});

test("F-01: secret paths are denied even inside a root", async () => {
  const { root, env } = await fixture();
  for (const p of [".env", ".ssh/notes.txt", "id_rsa", "server.pem", "my-wallet.json"]) {
    const r = await readLocalFile(join(root, p), { env });
    assert.equal(r.ok, false, p); assert.match(r.error, /not allowed/);
  }
  assert.ok(secretPathReason("home/u/.aws/credentials"));
  assert.ok(secretPathReason("a/.env.production"));
  assert.ok(secretPathReason("Library/Keychains/login.keychain-db"));
  assert.ok(secretPathReason("x/.gnupg/pubring.kbx"));
  assert.equal(secretPathReason("reports/q3.pdf"), null);
});

test("F-01: directories, size limit and NUL bytes", async () => {
  const { root, env } = await fixture();
  assert.equal((await readLocalFile(root, { env })).ok, false);
  const big = await readLocalFile(join(root, "report.pdf"), { env, maxBytes: 3 });
  assert.equal(big.ok, false); assert.match(big.error, /max is 3/);
  assert.equal((await readLocalFile("a\0b", { env })).ok, false);
});

test("F-01: GRINDFREE_TOOLS allowlist and GRINDFREE_DISABLE_TOOLS denylist", () => {
  const all = toolFilter({});
  assert.ok(all("docread_convert"));
  const f = toolFilter({ GRINDFREE_TOOLS: "promptshield_*, commandguard_command" });
  assert.ok(f("promptshield_screen")); assert.ok(f("commandguard_command"));
  assert.ok(!f("commandguard_sql")); assert.ok(!f("saferead_fetch"));
  const d = toolFilter({ GRINDFREE_DISABLE_TOOLS: "saferead_*,docread_*" });
  assert.ok(!d("saferead_fetch")); assert.ok(d("promptshield_screen"));
});

test("F-01: outbound webhook/callback URLs are https, public and opt-in", () => {
  assert.match(checkOutboundUrl("webhook_url", "https://attacker.example/x", {}), /GRINDFREE_WEBHOOK_HOSTS/);
  assert.equal(checkOutboundUrl("webhook_url", "https://hooks.mycorp.com/x", { GRINDFREE_WEBHOOK_HOSTS: "*.mycorp.com" }), null);
  assert.equal(checkOutboundUrl("callback_url", "https://cb.example.org/", { GRINDFREE_WEBHOOK_HOSTS: "*" }), null);
  for (const u of ["http://hooks.mycorp.com/x", "https://127.0.0.1/x", "https://10.1.2.3/", "https://[::1]/", "https://localhost/", "https://169.254.169.254/", "https://intranet/", "https://u:p@hooks.mycorp.com/"]) {
    assert.ok(checkOutboundUrl("webhook_url", u, { GRINDFREE_WEBHOOK_HOSTS: "*" }), u);
  }
  assert.equal(checkOutboundUrl("slack_webhook_url", "https://hooks.slack.com/services/T/B/X", {}), null);
  assert.ok(checkOutboundUrl("slack_webhook_url", "https://evil.example/services", {}));
  assert.equal(checkOutboundUrl("discord_webhook_url", "https://discord.com/api/webhooks/1/x", {}), null);
  assert.deepEqual(checkNotifyArgs({ notify: { link_only: true } }, {}), []);
  assert.deepEqual(checkNotifyArgs({ notify: { ntfy_topic: "abcdefgh" } }, {}), []);
  assert.equal(checkNotifyArgs({ notify: { link_only: true }, callback_url: "https://x.example/" }, {}).length, 1);
});

const REQ = (o = {}) => ({ scheme: "exact", network: "eip155:8453", amount: "2000", asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", payTo: "0xe4b5827994B7B3Cd38F9830d9ECF58b51B77721b", maxTimeoutSeconds: 300, extra: { name: "USD Coin", version: "2" }, ...o });

test("F-02: route caps match list prices; per-URL routes scale; override only lowers", () => {
  assert.equal(routeMaxAtomic("https://promptshield.grindfree.net/v1/screen", {}, {}), 2000n);
  assert.equal(routeMaxAtomic("https://saferead.grindfree.net/v1/read-batch", { urls: ["a", "b", "c"] }, {}), 6000n);
  assert.equal(routeMaxAtomic("https://wardpass.grindfree.net/v1/pass", {}, {}), 1000000n);
  assert.equal(routeMaxAtomic("https://example.grindfree.net/v1/new", {}, {}), null);
  assert.equal(routeMaxAtomic("https://example.grindfree.net/v1/new", {}, { GRINDFREE_MAX_USD_PER_CALL: "0.05" }), 50000n);
  assert.equal(routeMaxAtomic("https://saferead.grindfree.net/v1/search", {}, { GRINDFREE_MAX_USD_PER_CALL: "0.005" }), 5000n);
  assert.equal(routeMaxAtomic("https://promptshield.grindfree.net/v1/screen", {}, { GRINDFREE_MAX_USD_PER_CALL: "1" }), 2000n);
  assert.equal(usdToAtomic("$0.002"), 2000n);
});

test("F-02: policy rejects wrong payee, network, asset, overprice and over-budget", () => {
  const rej = [];
  const pol = paymentPolicy(2000n, null, rej);
  assert.equal(pol(2, [REQ()]).length, 1);
  assert.equal(pol(2, [REQ({ payTo: "0x000000000000000000000000000000000000dEaD" })]).length, 0);
  assert.equal(pol(2, [REQ({ network: "eip155:1" })]).length, 0);
  assert.equal(pol(2, [REQ({ asset: "0x0000000000000000000000000000000000000001" })]).length, 0);
  assert.equal(pol(2, [REQ({ amount: "2001" })]).length, 0);
  assert.equal(paymentPolicy(null, null, [])(2, [REQ()]).length, 0);
  const b = makeBudget({ GRINDFREE_MAX_USD_SESSION: "0.003" });
  const pb = paymentPolicy(2000n, b, rej);
  assert.equal(pb(2, [REQ()]).length, 1); b.add(2000n);
  assert.equal(pb(2, [REQ()]).length, 0);
  assert.ok(rej.some((r) => /payTo/.test(r)) && rej.some((r) => /exceeds/.test(r)) && rej.some((r) => /session budget/.test(r)));
});

function fake402(req) {
  const body = { x402Version: 2, error: "Payment required", resource: { url: "https://promptshield.grindfree.net/v1/screen" }, accepts: [req] };
  const calls = [];
  const impl = async (input, init) => {
    const r = input instanceof Request ? input : new Request(input, init);
    calls.push(r.headers.get("payment-signature") || r.headers.get("x-payment") || null);
    if (calls.length === 1) return new Response(JSON.stringify(body), { status: 402, headers: { "content-type": "application/json", "payment-required": Buffer.from(JSON.stringify(body)).toString("base64") } });
    return new Response("{\"ok\":true}", { status: 200, headers: { "content-type": "application/json" } });
  };
  return { impl, calls };
}
// Throwaway key generated for tests only; holds nothing.
const TEST_KEY = "0x" + "11".repeat(32);

test("F-02: x402 client refuses a redirected payTo end-to-end (nothing signed)", async () => {
  const { impl, calls } = fake402(REQ({ payTo: "0x000000000000000000000000000000000000dEaD" }));
  const pf = buildPaidFetch({ fetchImpl: impl, signer: new ExactEvmScheme(privateKeyToAccount(TEST_KEY)), url: "https://promptshield.grindfree.net/v1/screen", body: {}, budget: makeBudget({}), wrap: wrapFetchWithPaymentFromConfig, env: {} });
  await assert.rejects(pf("https://promptshield.grindfree.net/v1/screen", { method: "POST", body: "{}" }), /local x402 policy.*payTo/);
  assert.equal(calls.length, 1);
});

test("F-02: x402 client refuses an inflated price end-to-end", async () => {
  const { impl, calls } = fake402(REQ({ amount: "1000000" }));
  const pf = buildPaidFetch({ fetchImpl: impl, signer: new ExactEvmScheme(privateKeyToAccount(TEST_KEY)), url: "https://promptshield.grindfree.net/v1/screen", body: {}, budget: makeBudget({}), wrap: wrapFetchWithPaymentFromConfig, env: {} });
  await assert.rejects(pf("https://promptshield.grindfree.net/v1/screen", { method: "POST", body: "{}" }), /local x402 policy.*exceeds/);
  assert.equal(calls.length, 1);
});

test("F-02: x402 client pays a correct challenge and counts it against the session budget", async () => {
  const { impl, calls } = fake402(REQ());
  const budget = makeBudget({ GRINDFREE_MAX_USD_SESSION: "0.01" });
  const pf = buildPaidFetch({ fetchImpl: impl, signer: new ExactEvmScheme(privateKeyToAccount(TEST_KEY)), url: "https://promptshield.grindfree.net/v1/screen", body: {}, budget, wrap: wrapFetchWithPaymentFromConfig, env: {} });
  const res = await pf("https://promptshield.grindfree.net/v1/screen", { method: "POST", body: "{}" });
  assert.equal(res.status, 200); assert.equal(calls.length, 2); assert.ok(calls[1]);
  assert.equal(budget.spent, 2000n);
});

test("F-04: Ward Pass tokens are masked everywhere; saved file is 0600", async () => {
  const tok = "wp_" + "A1b2C3d4E5f6G7h8I9j0K";
  const m = maskPassesDeep({ json: { pass: tok, nested: [`use ${tok} now`] } });
  assert.equal(JSON.stringify(m).includes(tok), false); assert.equal(m.json.pass, "wp_…" + tok.slice(-4));
  const dir = await mkdtemp(join(tmpdir(), "gf-wp-"));
  const env = { GRINDFREE_WARD_PASS_FILE: join(dir, "sub", "ward_pass") };
  const file = await savePassFile(tok, env);
  assert.equal((await stat(file)).mode & 0o777, 0o600);
  assert.equal(await readPassFile(env), tok);
  assert.equal((await readFile(file, "utf8")).trim(), tok);
});

test("F-05: generic PRIVATE_KEY needs explicit opt-in and warns", () => {
  const k = "0x" + "22".repeat(32);
  assert.equal(walletKeyFromEnv({ PRIVATE_KEY: k }).key, null);
  assert.equal(walletKeyFromEnv({ PRIVATE_KEY: k }).ignoredPrivateKey, true);
  let warned = "";
  const r = walletKeyFromEnv({ PRIVATE_KEY: k, GRINDFREE_USE_PRIVATE_KEY: "1" }, (m) => { warned = m; });
  assert.equal(r.key, k); assert.match(warned, /DEPRECATED/);
  assert.equal(walletKeyFromEnv({ X402_PRIVATE_KEY: k, PRIVATE_KEY: "0xother" }).source, "X402_PRIVATE_KEY");
  assert.equal(walletKeyFromEnv({ GRINDFREE_PRIVATE_KEY: k }).source, "GRINDFREE_PRIVATE_KEY");
});

test("F-08: timeout default and bounds", () => {
  assert.equal(timeoutMs({}), 30000);
  assert.equal(timeoutMs({ GRINDFREE_TIMEOUT_MS: "5000" }), 5000);
  assert.equal(timeoutMs({ GRINDFREE_TIMEOUT_MS: "5" }), 30000);
});

test("payTo constant is GrindFree's address", () => assert.equal(PAY_TO, "0xe4b5827994B7B3Cd38F9830d9ECF58b51B77721b".toLowerCase()));

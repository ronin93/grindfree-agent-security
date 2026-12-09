// GrindFree PR Guard: check SQL migrations, shell scripts and agent prompts/configs changed in a PR
// with GrindFree Wards. Pays per call in USDC on Base from the caller's wallet (x402). Never prints the key.
import { execSync } from "node:child_process";
import { readFileSync, writeFileSync, appendFileSync, existsSync, statSync } from "node:fs";
import { KINDS, makeClassifier, sniffShebang, parseQuote, toFindings, sarif, esc, escProp } from "./lib.mjs";

const env = process.env;
const out = (k, v) => env.GITHUB_OUTPUT && appendFileSync(env.GITHUB_OUTPUT, `${k}=${v}\n`);
const summary = (s) => env.GITHUB_STEP_SUMMARY && appendFileSync(env.GITHUB_STEP_SUMMARY, s + "\n");
const sh = (c) => { try { return execSync(c, { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).split("\n").filter(Boolean); } catch { return []; } };
const fetchImpl = globalThis.__PRG_FETCH__ || fetch; // tests inject a mock

const scope = env.PRG_SCOPE || "changed";
const dryRun = /^(1|true|yes)$/i.test(env.PRG_DRY_RUN || "");
const maxCalls = Number(env.PRG_MAX_CALLS || 25);
const maxUsd = Number(env.PRG_MAX_USD || 0.05);
const failOn = env.PRG_FAIL_ON || "block";
const classify = makeClassifier({ sql: env.PRG_SQL_PATHS, shell: env.PRG_SHELL_PATHS, prompt: env.PRG_PROMPT_PATHS, ignore: env.PRG_IGNORE });

let paths;
if (env.PRG_FILES) paths = env.PRG_FILES.split(/\n|,/).map((s) => s.trim()).filter(Boolean);
else if (scope === "all") paths = sh("git ls-files");
else {
  const base = env.PRG_BASE;
  if (!base) { console.log("::notice::GrindFree PR Guard: no pull_request base SHA (not a PR event?); use scope: all to scan the whole repo. Nothing charged."); out("decision", "pass"); out("findings", 0); out("spent-usd", "0"); process.exit(0); }
  sh(`git fetch --no-tags --depth=1 origin ${base}`);
  paths = sh(`git diff --name-only --diff-filter=ACMR ${base} HEAD`);
}

const jobs = [];
for (const p of paths) {
  if (!existsSync(p) || !statSync(p).isFile()) continue;
  const content = readFileSync(p, "utf8");
  if (!content.trim() || content.includes("\u0000")) continue;
  const kind = classify(p) || (env.PRG_SHELL_PATHS !== "none" && sniffShebang(content) ? "shell" : null);
  if (!kind) continue;
  if (content.length > KINDS[kind].maxChars) { console.log(`::warning file=${escProp(p)}::GrindFree PR Guard skipped ${p}: ${content.length} chars is over the ${KINDS[kind].ward} limit of ${KINDS[kind].maxChars}`); continue; }
  jobs.push({ path: p, kind, content });
}

if (!jobs.length) {
  console.log("GrindFree PR Guard: no SQL, shell or agent-prompt files to check. Nothing charged.");
  summary("### GrindFree PR Guard: ✅ nothing to check\n\nNo SQL migrations, shell scripts or agent prompt/config files in scope. Nothing charged.");
  out("decision", "pass"); out("findings", 0); out("spent-usd", "0"); process.exit(0);
}

// Free quotes from the unpaid 402 responses; refuse to pay anything not sent to GrindFree in Base USDC.
const quoteCache = {};
async function quote(kind) {
  if (quoteCache[kind] !== undefined) return quoteCache[kind];
  const r = await fetchImpl(KINDS[kind].url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(KINDS[kind].body("SELECT 1", {}, "q.txt")) });
  if (r.status !== 402) throw new Error(`${KINDS[kind].ward} quote: expected 402, got ${r.status}`);
  return (quoteCache[kind] = parseQuote(r.headers.get("payment-required")));
}

let planned = 0, planUsd = 0;
const plan = [];
for (const j of jobs) {
  const price = await quote(j.kind);
  if (plan.length >= maxCalls || planUsd + price > maxUsd + 1e-9) { console.log(`::warning file=${escProp(j.path)}::GrindFree PR Guard budget reached (max-calls ${maxCalls}, max-usd ${maxUsd}); ${j.path} not checked`); continue; }
  plan.push({ ...j, price }); planned++; planUsd += price;
}

if (dryRun) {
  summary(`### GrindFree PR Guard: dry run\n\n${plan.length} file(s) would be checked for $${planUsd.toFixed(3)} USDC. Nothing charged.\n`);
  for (const j of plan) { summary(`- \`${j.path}\` → ${KINDS[j.kind].ward} ($${j.price.toFixed(3)})`); console.log(`would check ${j.path} with ${KINDS[j.kind].ward} ($${j.price.toFixed(3)})`); }
  out("decision", "pass"); out("findings", 0); out("spent-usd", "0"); out("planned-usd", planUsd.toFixed(3)); process.exit(0);
}

let pay = globalThis.__PRG_PAY__;
if (!pay) {
  const pk = env.X402_PRIVATE_KEY || "";
  if (!/^0x[0-9a-fA-F]{64}$/.test(pk)) { console.log("::error::GrindFree PR Guard: x402-private-key must be 0x + 64 hex (a dedicated Base wallet holding a little USDC). Set dry-run: true to preview without a key."); process.exit(1); }
  const [{ wrapFetchWithPaymentFromConfig }, { ExactEvmScheme }, { privateKeyToAccount }] = await Promise.all([import("@x402/fetch"), import("@x402/evm"), import("viem/accounts")]);
  pay = wrapFetchWithPaymentFromConfig(fetch, { schemes: [{ network: "eip155:8453", client: new ExactEvmScheme(privateKeyToAccount(pk)) }] });
}

const findings = [];
let spent = 0, errors = 0;
const receipts = [];
for (const j of plan) {
  const res = await pay(KINDS[j.kind].url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(KINDS[j.kind].body(j.content, { dialect: env.PRG_SQL_DIALECT }, j.path)) });
  const r = await res.json().catch(() => ({}));
  if (!res.ok) { errors++; console.log(`::error file=${escProp(j.path)}::${KINDS[j.kind].ward} HTTP ${res.status} (not charged): ${esc(JSON.stringify(r).slice(0, 300))}`); continue; }
  spent += j.price;
  const pr = res.headers.get("payment-response");
  try { const tx = JSON.parse(Buffer.from(pr, "base64").toString()).transaction; if (tx) receipts.push(tx); } catch {}
  findings.push(...toFindings(j.kind, j.path, j.content, r));
}

for (const f of findings) console.log(`::${f.severity === "block" ? "error" : "warning"} file=${escProp(f.file)}${f.line ? `,line=${f.line}` : ""},title=${escProp(f.rule)}::${esc(f.reason)}`);
if (env.PRG_SARIF) writeFileSync(env.PRG_SARIF, JSON.stringify(sarif(findings), null, 2));

const nBlock = findings.filter((f) => f.severity === "block").length, nReview = findings.length - nBlock;
const failed = errors > 0 || nBlock > 0 || (failOn === "review" && nReview > 0);
summary(`### GrindFree PR Guard: ${failed ? "❌ fail" : "✅ pass"}\n\n${plan.length} file(s) checked · block ${nBlock} · review ${nReview}${errors ? ` · errors ${errors}` : ""} · paid $${spent.toFixed(3)} USDC on Base${receipts.length ? ` (${receipts.length} receipt${receipts.length > 1 ? "s" : ""})` : ""}\n`);
summary("| File | Ward | Result |\n|---|---|---|");
for (const j of plan) { const fs = findings.filter((f) => f.file === j.path); summary(`| \`${j.path}\` | ${KINDS[j.kind].ward} | ${fs.length ? fs.map((f) => `**${f.severity}** \`${f.rule}\`${f.line ? ` (line ${f.line})` : ""}`).join("<br>") : "ok"} |`); }
for (const tx of receipts) summary(`- receipt: [${tx.slice(0, 10)}…](https://basescan.org/tx/${tx})`);
out("decision", failed ? "fail" : "pass"); out("findings", findings.length); out("spent-usd", spent.toFixed(3));
console.log(`GrindFree PR Guard: ${failed ? "fail" : "pass"} — ${plan.length} checked, ${nBlock} block, ${nReview} review, $${spent.toFixed(3)} USDC`);
process.exitCode = failed ? 1 : 0;

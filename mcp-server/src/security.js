/**
 * Security helpers for @grindfree/agent-security-mcp (0.14.0+).
 * Pure functions + small fs helpers so they can be unit tested without the MCP transport.
 */
import { open, realpath, mkdir, writeFile, chmod, readFile } from "node:fs/promises";
import { constants as FS } from "node:fs";
import { resolve, relative, isAbsolute, sep, delimiter, basename, join, dirname } from "node:path";
import { homedir } from "node:os";
import { isIP } from "node:net";

// ---------------------------------------------------------------------------
// F-01: local file reads are opt-in, realpath-confined, secret paths denied
// ---------------------------------------------------------------------------

/** Parse GRINDFREE_FILE_ROOTS (path.delimiter separated: ':' on POSIX, ';' on Windows). */
export function parseFileRoots(env = process.env) {
  const raw = (env.GRINDFREE_FILE_ROOTS || "").trim();
  if (!raw) return [];
  return raw.split(delimiter).map((s) => s.trim()).filter(Boolean).map((p) => resolve(p.replace(/^~(?=$|[\\/])/, homedir())));
}

const SECRET_DIRS = new Set([
  ".ssh", ".aws", ".gnupg", ".gpg", ".docker", ".kube", ".azure", ".gcloud", ".password-store", ".git",
  ".config", ".local", ".npm", ".cargo", ".ethereum", ".bitcoin", ".foundry", ".brownie", ".solana",
  "keychains", "keychain", ".1password", "wallets", "keystore", "keystores",
]);
const SECRET_FILE_RES = [
  /^\.env(\..*)?$/i, /^\.npmrc$/i, /^\.pypirc$/i, /^\.netrc$/i, /^_netrc$/i, /^\.git-credentials$/i, /^\.pgpass$/i,
  /^\.bash_history$/i, /^\.zsh_history$/i, /^\.histfile$/i,
  /^id_(rsa|dsa|ecdsa|ed25519)(_sk)?(\.pub)?$/i, /^authorized_keys$/i, /^known_hosts$/i,
  /\.(pem|key|p12|pfx|jks|keystore|kdbx|kdb|asc|gpg|ppk|ovpn|age)$/i,
  /^credentials(\.json|\.csv|\.txt)?$/i, /^.*secrets?\.(json|ya?ml|toml|env|txt)$/i,
  /wallet/i, /keystore/i, /mnemonic/i, /seed[-_ ]?phrase/i, /private[-_ ]?key/i,
  /^shadow$/i, /^gshadow$/i, /^master\.key$/i, /^login\.keychain(-db)?$/i, /^utc--/i,
];

/** Returns a reason string when any segment of p looks like a secret location, else null. */
export function secretPathReason(p, { allowDotfiles = false } = {}) {
  const segs = p.split(/[\\/]+/).filter(Boolean);
  for (let i = 0; i < segs.length; i++) {
    const s = segs[i];
    const lower = s.toLowerCase();
    const isLast = i === segs.length - 1;
    if (!isLast && SECRET_DIRS.has(lower)) return `secret directory '${s}'`;
    if (SECRET_FILE_RES.some((re) => re.test(s))) return `secret file name '${s}'`;
    if (!allowDotfiles && s.startsWith(".") && s !== "." && s !== "..") return `hidden path segment '${s}'`;
  }
  if (/^\/(proc|sys|dev)(\/|$)/.test(p)) return "system pseudo-filesystem";
  return null;
}

function inside(child, root) {
  const rel = relative(root, child);
  return rel === "" || (!!rel && !rel.startsWith("..") && !isAbsolute(rel));
}

/**
 * Read a model-supplied local path safely.
 * Returns { ok:true, buf, filename, realPath } or { ok:false, error }.
 * Never reveals whether a file outside the roots exists.
 */
export async function readLocalFile(p, { env = process.env, maxBytes, tool = "this tool" } = {}) {
  const roots = parseFileRoots(env);
  if (!roots.length) {
    return { ok: false, error: `Local path input is disabled. Pass the file as content_base64 (or content) instead, or ask the user to set GRINDFREE_FILE_ROOTS=/dir/one${delimiter}/dir/two in the MCP server env to allow ${tool} to read files under those folders.` };
  }
  if (typeof p !== "string" || !p.trim() || p.includes("\0")) return { ok: false, error: "Invalid path." };
  const denied = { ok: false, error: `Path not allowed: it must be a regular file inside GRINDFREE_FILE_ROOTS and not a secret, hidden or key file. Nothing was read or sent.` };
  const allowDotfiles = env.GRINDFREE_ALLOW_DOTFILES === "1";
  const expanded = p.trim().replace(/^~(?=$|[\\/])/, homedir());
  const requested = isAbsolute(expanded) ? resolve(expanded) : resolve(roots[0], expanded);
  // Lexical check on the part of the path below its root (so an explicitly listed root like ~/.work still works).
  const lexRoot = roots.find((r) => inside(requested, r));
  if (secretPathReason(lexRoot ? relative(lexRoot, requested) : requested, { allowDotfiles })) return denied;
  let real;
  try { real = await realpath(requested); } catch { return denied; }
  const realRoots = [];
  for (const r of roots) { try { realRoots.push(await realpath(r)); } catch { /* missing root: ignore */ } }
  const root = realRoots.find((r) => inside(real, r));
  if (!root) return denied;
  // Same check on the resolved target, so a symlink can't point at a secret file inside a root.
  if (secretPathReason(relative(root, real), { allowDotfiles })) return denied;
  if (/^\/(proc|sys|dev)(\/|$)/.test(real)) return denied;
  let fh;
  try {
    fh = await open(real, FS.O_RDONLY | (FS.O_NOFOLLOW || 0));
  } catch { return denied; }
  try {
    const st = await fh.stat();
    if (!st.isFile()) return denied;
    if (maxBytes && st.size > maxBytes) return { ok: false, error: `File is ${st.size} bytes; max is ${maxBytes}. Not sent, not charged.` };
    const buf = await fh.readFile();
    return { ok: true, buf, filename: basename(real), realPath: real };
  } finally { await fh.close().catch(() => {}); }
}

// ---------------------------------------------------------------------------
// F-01: GRINDFREE_TOOLS allowlist (and GRINDFREE_DISABLE_TOOLS denylist)
// ---------------------------------------------------------------------------
function globList(raw) {
  return (raw || "").split(/[\s,]+/).map((s) => s.trim()).filter(Boolean)
    .map((g) => new RegExp("^" + g.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*") + "$"));
}
export function toolFilter(env = process.env) {
  const allow = globList(env.GRINDFREE_TOOLS);
  const deny = globList(env.GRINDFREE_DISABLE_TOOLS);
  return (name) => (!allow.length || allow.some((re) => re.test(name))) && !deny.some((re) => re.test(name));
}

// ---------------------------------------------------------------------------
// F-01: outbound webhook / callback URLs (AskHuman, CommandGuard approvals)
// ---------------------------------------------------------------------------
function privateIPv4(h) {
  const m = h.match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/); if (!m) return false;
  const [a, b] = [Number(m[1]), Number(m[2])];
  return a === 0 || a === 10 || a === 127 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127) || a >= 224;
}
function privateHost(host) {
  const h = host.replace(/^\[|\]$/g, "").toLowerCase();
  if (h === "localhost" || h.endsWith(".localhost") || h.endsWith(".local") || h.endsWith(".internal") || h.endsWith(".lan") || h.endsWith(".home.arpa")) return true;
  const v = isIP(h);
  if (v === 4) return privateIPv4(h);
  if (v === 6) {
    if (h === "::" || h === "::1") return true;
    if (/^(fc|fd|fe8|fe9|fea|feb)/.test(h)) return true;
    const mapped = h.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/); if (mapped) return privateIPv4(mapped[1]);
    return false;
  }
  if (!h.includes(".")) return true; // single-label hosts resolve on the local network
  return false;
}
function hostAllowed(host, list) {
  const h = host.toLowerCase();
  return list.some((e) => e === "*" || h === e || (e.startsWith("*.") && h.endsWith(e.slice(1))));
}
const FIXED_HOSTS = { slack_webhook_url: (h) => h === "hooks.slack.com", discord_webhook_url: (h) => /^(?:(?:ptb|canary)\.)?discord(?:app)?\.com$/.test(h) };

/**
 * Validate an outbound URL the model wants a Ward to POST to.
 * slack/discord fields must point at their real hosts; webhook_url / callback_url need the host listed in
 * GRINDFREE_WEBHOOK_HOSTS (comma list, '*.example.com' or '*' for any public https host).
 */
export function checkOutboundUrl(field, value, env = process.env) {
  if (value === undefined || value === null) return null;
  let u; try { u = new URL(String(value)); } catch { return `${field}: not a valid URL`; }
  if (u.protocol !== "https:") return `${field}: https is required`;
  if (u.username || u.password) return `${field}: credentials in URLs are not allowed`;
  const host = u.hostname.toLowerCase();
  if (privateHost(host)) return `${field}: private, local or internal hosts are not allowed`;
  if (FIXED_HOSTS[field]) return FIXED_HOSTS[field](host) ? null : `${field}: must be a ${field === "slack_webhook_url" ? "hooks.slack.com" : "discord.com"} webhook URL`;
  const list = (env.GRINDFREE_WEBHOOK_HOSTS || "").split(/[\s,]+/).map((s) => s.trim().toLowerCase()).filter(Boolean);
  if (!hostAllowed(host, list)) return `${field}: host '${host}' is not in GRINDFREE_WEBHOOK_HOSTS. Arbitrary webhook/callback hosts are an exfiltration channel, so they are opt-in: ask the user to add the host to GRINDFREE_WEBHOOK_HOSTS in the MCP server env, or use ntfy_topic, slack_webhook_url, discord_webhook_url or link_only.`;
  return null;
}
export function checkNotifyArgs(a, env = process.env) {
  const errs = [];
  const n = a?.notify || {};
  for (const f of ["webhook_url", "slack_webhook_url", "discord_webhook_url"]) { const e = checkOutboundUrl(f, n[f], env); if (e) errs.push(e); }
  const e = checkOutboundUrl("callback_url", a?.callback_url, env); if (e) errs.push(e);
  return errs;
}

// ---------------------------------------------------------------------------
// F-02: x402 payment policy (payee, network, asset, per-route list price, session budget)
// ---------------------------------------------------------------------------
export const PAY_TO = "0xe4b5827994b7b3cd38f9830d9ecf58b51b77721b";
export const BASE = "eip155:8453";
export const USDC_BASE = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
// Atomic USDC (6 decimals) list prices, verified against live 402 challenges on 2026-12-10.
export const ROUTE_PRICES = {
  "promptshield.grindfree.net/v1/screen": 2000,
  "promptshield.grindfree.net/v1/clean": 2000,
  "crawlsafe.grindfree.net/v1/check": 1000,
  "toolguard.grindfree.net/v1/evaluate": 2000,
  "commandguard.grindfree.net/v1/command": 1000,
  "commandguard.grindfree.net/v1/sql": 1000,
  "commandguard.grindfree.net/v1/check-and-approve": 30000,
  "memoryguard.grindfree.net/v1/screen": 2000,
  "wireshield.grindfree.net/v1/scan": 2000,
  "docshield.grindfree.net/v1/scan": 4000,
  "saferead.grindfree.net/v1/read": 2000,
  "saferead.grindfree.net/v1/fetch": 1000,
  "saferead.grindfree.net/v1/read-batch": { perUrl: 2000 },
  "saferead.grindfree.net/v1/watch": { perUrl: 2000 },
  "saferead.grindfree.net/v1/search": 20000,
  "shipcheck.grindfree.net/v1/check": 10000,
  "docread.grindfree.net/v1/convert": 3000,
  "docread.grindfree.net/v1/tables": 4000,
  "askhuman.grindfree.net/v1/request": 30000,
  "trifectagate.grindfree.net/v1/check": 2000,
  "walletwatch.grindfree.net/v1/wallet": 10000,
  "walletwatch.grindfree.net/v1/wallet/changes": 10000,
  "addresscheck.grindfree.net/v1/address": 20000,
  "wardpass.grindfree.net/v1/pass": 1000000,
};
export function usdToAtomic(v) {
  const s = String(v).trim().replace(/^\$/, "");
  if (!/^\d+(\.\d{1,6})?$/.test(s)) return null;
  const [i, f = ""] = s.split(".");
  return BigInt(i) * 1000000n + BigInt((f + "000000").slice(0, 6));
}
export const atomicToUsd = (a) => (Number(a) / 1e6).toFixed(6).replace(/0+$/, "").replace(/\.$/, ".0");

/** Max atomic amount this client will sign for one call to url with body. null = unknown route. */
export function routeMaxAtomic(url, body, env = process.env) {
  const u = new URL(url);
  const entry = ROUTE_PRICES[u.hostname + u.pathname];
  let list = null;
  if (typeof entry === "number") list = BigInt(entry);
  else if (entry?.perUrl) {
    const n = Array.isArray(body?.urls) ? new Set(body.urls).size : 1;
    list = BigInt(entry.perUrl) * BigInt(Math.max(1, Math.min(10, n)));
  }
  const override = env.GRINDFREE_MAX_USD_PER_CALL ? usdToAtomic(env.GRINDFREE_MAX_USD_PER_CALL) : null;
  if (override !== null) return list === null ? override : (override < list ? override : list);
  return list;
}

/** Session spend tracker (GRINDFREE_MAX_USD_SESSION). */
export function makeBudget(env = process.env) {
  const cap = env.GRINDFREE_MAX_USD_SESSION ? usdToAtomic(env.GRINDFREE_MAX_USD_SESSION) : null;
  let spent = 0n;
  return {
    cap, get spent() { return spent; },
    fits: (amt) => cap === null || spent + BigInt(amt) <= cap,
    add: (amt) => { spent += BigInt(amt); },
  };
}

/** Build the x402 PaymentPolicy for one call. Records why requirements were rejected in `rejections`. */
export function paymentPolicy(maxAtomic, budget, rejections = []) {
  return (_version, reqs) => reqs.filter((r) => {
    const payTo = String(r.payTo || "").toLowerCase();
    const asset = String(r.asset || "").toLowerCase();
    let amt; try { amt = BigInt(r.amount ?? r.maxAmountRequired ?? -1); } catch { amt = -1n; }
    let why = null;
    if (payTo !== PAY_TO) why = `payTo ${r.payTo} is not GrindFree's ${PAY_TO}`;
    else if (r.network !== BASE) why = `network ${r.network} is not Base (${BASE})`;
    else if (asset !== USDC_BASE) why = `asset ${r.asset} is not USDC on Base`;
    else if (amt < 0n) why = "missing amount";
    else if (maxAtomic === null || maxAtomic === undefined) why = "unknown route (no list price); set GRINDFREE_MAX_USD_PER_CALL to allow";
    else if (amt > maxAtomic) why = `amount $${atomicToUsd(amt)} exceeds this route's max $${atomicToUsd(maxAtomic)}`;
    else if (budget && !budget.fits(amt)) why = `session budget GRINDFREE_MAX_USD_SESSION ($${atomicToUsd(budget.cap)}) would be exceeded (spent $${atomicToUsd(budget.spent)})`;
    if (why) { rejections.push(why); return false; }
    return true;
  });
}

/** Wrap fetch with x402 for ONE call, under paymentPolicy + spendControls. */
export function buildPaidFetch({ fetchImpl, signer, url, body, budget, wrap, env = process.env }) {
  const maxAtomic = routeMaxAtomic(url, body, env);
  const rejections = [];
  let selected = null;
  const policy = paymentPolicy(maxAtomic, budget, rejections);
  const inner = wrap(fetchImpl, {
    schemes: [{ network: BASE, client: signer }],
    policies: [(v, reqs) => { const ok = policy(v, reqs); selected = ok[0] || null; return ok; }],
    ...(maxAtomic !== null ? { spendControls: { maxAmountPerPayment: `$${atomicToUsd(maxAtomic)}` } } : {}),
  });
  return async (u, init) => {
    try {
      const res = await inner(u, init);
      if (res.ok && selected && budget) budget.add(BigInt(selected.amount ?? selected.maxAmountRequired ?? 0));
      return res;
    } catch (e) {
      if (!rejections.length && /spendControls/.test(String(e?.message))) rejections.push(`amount exceeds this route's max $${maxAtomic === null ? "?" : atomicToUsd(maxAtomic)}`);
      if (rejections.length) {
        const err = new Error(`Payment refused by the local x402 policy: ${rejections.join("; ")}. Nothing was signed or paid.`);
        err.policy = true;
        throw err;
      }
      throw e;
    }
  };
}

// ---------------------------------------------------------------------------
// F-04: Ward Pass tokens never go to the model in full
// ---------------------------------------------------------------------------
export const WP_RE = /wp_[A-Za-z0-9_-]{16,}/g;
export const maskPass = (t) => `wp_…${String(t).slice(-4)}`;
export function maskPassesDeep(v) {
  if (typeof v === "string") return v.replace(WP_RE, (m) => maskPass(m));
  if (Array.isArray(v)) return v.map(maskPassesDeep);
  if (v && typeof v === "object") return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, maskPassesDeep(x)]));
  return v;
}
export const defaultPassFile = (env = process.env) => env.GRINDFREE_WARD_PASS_FILE || join(homedir(), ".grindfree", "ward_pass");
export async function savePassFile(token, env = process.env) {
  const file = defaultPassFile(env);
  await mkdir(dirname(file), { recursive: true, mode: 0o700 });
  await writeFile(file, token + "\n", { mode: 0o600 });
  await chmod(file, 0o600).catch(() => {});
  return file;
}
export async function readPassFile(env = process.env) {
  try { const t = (await readFile(defaultPassFile(env), "utf8")).trim(); return /^wp_[A-Za-z0-9_-]{16,}$/.test(t) ? t : null; } catch { return null; }
}

// ---------------------------------------------------------------------------
// F-05: wallet key env resolution
// ---------------------------------------------------------------------------
export function walletKeyFromEnv(env = process.env, warn = () => {}) {
  if (env.X402_PRIVATE_KEY) return { key: env.X402_PRIVATE_KEY, source: "X402_PRIVATE_KEY" };
  if (env.GRINDFREE_PRIVATE_KEY) return { key: env.GRINDFREE_PRIVATE_KEY, source: "GRINDFREE_PRIVATE_KEY" };
  if (env.PRIVATE_KEY) {
    if (env.GRINDFREE_USE_PRIVATE_KEY === "1") {
      warn("[grindfree] DEPRECATED: paying from the generic PRIVATE_KEY env (GRINDFREE_USE_PRIVATE_KEY=1). Rename it to X402_PRIVATE_KEY; this fallback will be removed in 1.0.");
      return { key: env.PRIVATE_KEY, source: "PRIVATE_KEY" };
    }
    return { key: null, source: null, ignoredPrivateKey: true };
  }
  return { key: null, source: null };
}

// ---------------------------------------------------------------------------
// F-08: timeouts
// ---------------------------------------------------------------------------
export function timeoutMs(env = process.env) {
  const n = Number(env.GRINDFREE_TIMEOUT_MS);
  return Number.isFinite(n) && n >= 1000 && n <= 600000 ? n : 30000;
}

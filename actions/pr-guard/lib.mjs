// GrindFree PR Guard — pure helpers (no network, no wallet). Imported by scan.mjs and the tests.
export const PAY_TO = "0xe4b5827994B7B3Cd38F9830d9ECF58b51B77721b";
export const USDC_BASE = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";

export const KINDS = {
  sql: { url: "https://commandguard.grindfree.net/v1/sql", ward: "CommandGuard /v1/sql", maxChars: 50_000, body: (c, o) => ({ sql: c, ...(o.dialect ? { dialect: o.dialect } : {}) }) },
  shell: { url: "https://commandguard.grindfree.net/v1/command", ward: "CommandGuard /v1/command", maxChars: 20_000, body: (c) => ({ command: c, shell: "bash" }) },
  prompt: { url: "https://promptshield.grindfree.net/v1/screen", ward: "PromptShield /v1/screen", maxChars: 262_144, body: (c, o, p) => ({ content: c, format: /\.html?$/i.test(p) ? "html" : "text" }) },
};

const DEFAULT_GLOBS = {
  sql: ["**/*.sql", "**/migrations/**/*.sql", "**/migrate/**/*.sql"],
  shell: ["**/*.sh", "**/*.bash", "**/*.zsh", "**/bin/*.sh", "**/scripts/**/*.sh"],
  prompt: [
    "**/AGENTS.md", "**/CLAUDE.md", "**/GEMINI.md", "**/.cursorrules", "**/.windsurfrules", "**/.cursor/rules/**", "**/.claude/**/*.md",
    "**/SKILL.md", "**/.github/copilot-instructions.md", "**/.github/instructions/**", "**/*.prompt", "**/*.prompt.md", "**/*.prompty",
    "**/prompts/**/*.{md,txt,yaml,yml,json,j2,jinja,hbs}", "**/system-prompt*.{md,txt}", "**/*.mdc",
  ],
};

/** Minimal glob → RegExp: ** (any dirs), * (within a segment), ? and {a,b}. Matches against repo-relative POSIX paths. */
export function globToRegExp(glob) {
  let re = "", i = 0;
  while (i < glob.length) {
    const c = glob[i];
    if (c === "*") {
      if (glob[i + 1] === "*") {
        const slash = glob[i + 2] === "/";
        re += slash ? "(?:.*/)?" : ".*";
        i += slash ? 3 : 2;
        continue;
      }
      re += "[^/]*";
    } else if (c === "?") re += "[^/]";
    else if (c === "{") {
      const end = glob.indexOf("}", i);
      re += "(?:" + glob.slice(i + 1, end).split(",").map((s) => s.replace(/[.+^$()|[\]\\]/g, "\\$&")).join("|") + ")";
      i = end;
    } else re += c.replace(/[.+^$()|[\]\\/]/g, "\\$&");
    i++;
  }
  return new RegExp("^" + re + "$");
}

export function parseList(s) {
  return String(s || "").split(/[\n,]/).map((x) => x.trim()).filter(Boolean);
}

/** Classify a path as sql | shell | prompt | null, using user globs when given (empty string = use defaults, "none" = disable kind). */
export function makeClassifier(inputs = {}) {
  const res = {};
  for (const k of Object.keys(DEFAULT_GLOBS)) {
    const user = inputs[k];
    const globs = user === "none" ? [] : user && parseList(user).length ? parseList(user) : DEFAULT_GLOBS[k];
    res[k] = globs.map(globToRegExp);
  }
  const ignore = parseList(inputs.ignore).map(globToRegExp);
  const SKIP = /(^|\/)(node_modules|vendor|dist|build|\.git)\//;
  return (path) => {
    if (SKIP.test(path) || ignore.some((r) => r.test(path))) return null;
    for (const k of ["sql", "shell", "prompt"]) if (res[k].some((r) => r.test(path))) return k;
    return null;
  };
}

/** Shell scripts are also detected by shebang when the extension is missing. */
export function sniffShebang(content) {
  return /^#!\s*\/(?:usr\/)?bin\/(?:env\s+)?(?:ba|z|da)?sh\b/.test(content);
}

/** Parse the x402 v2 PAYMENT-REQUIRED header and return the USD price, refusing anything not paid to GrindFree in USDC on Base. */
export function parseQuote(headerB64) {
  if (!headerB64) throw new Error("no PAYMENT-REQUIRED header");
  const j = JSON.parse(Buffer.from(headerB64, "base64").toString("utf8"));
  const a = (j.accepts || []).find((x) => x.network === "eip155:8453" && String(x.asset).toLowerCase() === USDC_BASE.toLowerCase());
  if (!a) throw new Error("no Base USDC payment option");
  if (String(a.payTo).toLowerCase() !== PAY_TO.toLowerCase()) throw new Error(`unexpected payTo ${a.payTo}`);
  return Number(a.amount) / 1e6;
}

/** Best-effort 1-based line for a finding snippet (statement / segment / match) inside the file. */
export function lineOf(content, snippet) {
  if (!snippet) return undefined;
  const norm = (s) => s.replace(/\s+/g, " ").trim().toLowerCase();
  const snip = norm(snippet);
  if (!snip) return undefined;
  const lines = content.split("\n").map(norm);
  // 1) The Ward may merge several script lines into one segment (e.g. shebang + set -e + the risky command):
  //    pick the LAST meaningful line that is contained in the snippet.
  let hit;
  for (let i = 0; i < lines.length; i++) {
    const l = lines[i];
    if (l.length >= 4 && !l.startsWith("#!") && snip.includes(l)) hit = i + 1;
  }
  if (hit) return hit;
  // 2) Otherwise the first line that contains the start of the snippet.
  const key = snip.slice(0, 24);
  for (let i = 0; i < lines.length; i++) if (lines[i].includes(key)) return i + 1;
  return undefined;
}

/** Normalize a Ward response into findings with severity block | review. */
export function toFindings(kind, path, content, r) {
  const out = [];
  if (kind === "prompt") {
    const sev = r.risk === "high" ? "block" : r.risk === "medium" ? "review" : null;
    if (sev) for (const f of r.findings || [{ rule: "prompt_injection" }]) out.push({ file: path, severity: sev, rule: f.rule, reason: `Prompt-injection pattern (${f.rule})${f.match ? `: "${String(f.match).slice(0, 80)}"` : ""}`, line: lineOf(content, f.match) });
    return out;
  }
  for (const f of r.findings || []) {
    const sev = f.severity === "block" ? "block" : f.severity === "warn" || f.severity === "review" ? "review" : null;
    if (!sev) continue;
    out.push({ file: path, severity: sev, rule: f.rule, reason: f.reason + (f.fix ? ` Fix: ${f.fix}` : ""), line: lineOf(content, f.statement || f.segment) });
  }
  return out;
}

export function sarif(findings) {
  const rules = [...new Set(findings.map((f) => f.rule))];
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: { driver: { name: "GrindFree PR Guard", informationUri: "https://github.com/ronin93/grindfree-agent-security/tree/main/actions/pr-guard", rules: rules.map((id) => ({ id })) } },
      results: findings.map((f) => ({
        ruleId: f.rule, level: f.severity === "block" ? "error" : "warning", message: { text: f.reason },
        locations: [{ physicalLocation: { artifactLocation: { uri: f.file }, ...(f.line ? { region: { startLine: f.line } } : {}) } }],
      })),
    }],
  };
}

/** Escape for GitHub workflow commands. */
export const esc = (s) => String(s).replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
export const escProp = (s) => esc(s).replace(/:/g, "%3A").replace(/,/g, "%2C");

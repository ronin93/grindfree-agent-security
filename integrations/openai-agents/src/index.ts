/**
 * @grindfree/openai-agents-guard — GrindFree checks as OpenAI Agents SDK (JS) guardrails.
 *
 *   new Agent({
 *     inputGuardrails:  [promptShieldGuardrail()],      // prompt injection in user input
 *     outputGuardrails: [wireShieldGuardrail()],        // leaks / exfil links in the final answer
 *     tools: [tool({ ..., inputGuardrails: [toolCallGuardrail()], outputGuardrails: [untrustedOutputGuardrail()] })],
 *   })
 *
 * Each check is a paid x402 call from YOUR Base USDC wallet (X402_PRIVATE_KEY). Transport failures fail closed.
 */
import { createGuard, GuardDenied, GuardReviewRequired, type GrindFreeGuard, type GuardOptions, type NormalizedDecision, type ToolCallInput } from "@grindfree/guard";

export { GuardDenied, GuardReviewRequired } from "@grindfree/guard";

type Base = { guard?: GrindFreeGuard; guardOptions?: GuardOptions };
/** Which verdicts trip the guardrail. Default: "review" (medium or high risk trips). Use "deny" to trip on high risk only. */
type TripOn = "review" | "deny";

const trips = (d: NormalizedDecision, on: TripOn) => d.verdict === "deny" || (on === "review" && d.verdict === "review");

export function asText(input: unknown): string {
  if (typeof input === "string") return input;
  if (Array.isArray(input)) {
    return input
      .map((item: any) => {
        if (typeof item === "string") return item;
        if (item?.role && item.role !== "user") return ""; // only user-authored items count as input
        const c = item?.content;
        if (typeof c === "string") return c;
        if (Array.isArray(c)) return c.map((p: any) => (typeof p === "string" ? p : p?.text ?? "")).join("\n");
        return typeof item?.text === "string" ? item.text : "";
      })
      .filter(Boolean)
      .join("\n");
  }
  if (input && typeof input === "object") return JSON.stringify(input);
  return String(input ?? "");
}

const guardOf = (o: Base) => o.guard ?? createGuard(o.guardOptions);
const info = (d: NormalizedDecision) => ({ verdict: d.verdict, risk: d.risk, reasons: d.reasons, findings: d.findings, sanitized: d.sanitized });

/** Input guardrail: PromptShield ($0.002) on the user's input. Trips on review/deny. */
export function promptShieldGuardrail(opts: Base & { tripOn?: TripOn; name?: string } = {}) {
  const guard = guardOf(opts);
  return {
    name: opts.name ?? "GrindFree PromptShield",
    execute: async ({ input }: { input: unknown }) => {
      const content = asText(input);
      if (!content.trim()) return { outputInfo: { verdict: "allow", skipped: "empty input" }, tripwireTriggered: false };
      const d = await guard.screenPrompt({ content, format: "text" });
      return { outputInfo: info(d), tripwireTriggered: trips(d, opts.tripOn ?? "review") };
    },
  };
}

/** Output guardrail: WireShield ($0.002) on the final answer (secrets, image exfil, URL smuggling, canaries). */
export function wireShieldGuardrail(opts: Base & { tripOn?: TripOn; allowedDomains?: string[]; canaries?: string[]; name?: string } = {}) {
  const guard = guardOf(opts);
  return {
    name: opts.name ?? "GrindFree WireShield",
    execute: async ({ agentOutput }: { agentOutput: unknown }) => {
      const content = typeof agentOutput === "string" ? agentOutput : JSON.stringify(agentOutput ?? "");
      if (!content.trim()) return { outputInfo: { verdict: "allow", skipped: "empty output" }, tripwireTriggered: false };
      const d = await guard.scanOutput({ content, format: "markdown", allowed_domains: opts.allowedDomains, canaries: opts.canaries });
      return { outputInfo: info(d), tripwireTriggered: trips(d, opts.tripOn ?? "review") };
    },
  };
}

type ToolCallItem = { name: string; arguments: string; callId?: string };
const parseArgs = (s: string): Record<string, unknown> => {
  try {
    const v = JSON.parse(s || "{}");
    return v && typeof v === "object" ? v : { value: v };
  } catch {
    return { raw: s };
  }
};

/**
 * Tool input guardrail: ToolGuard ($0.002), or CommandGuard ($0.001) for tools listed in commandTools / sqlTools,
 * before the tool runs. Blocked calls are rejected with a message the model can read (or throw, if behavior="throw").
 */
export function toolCallGuardrail(
  opts: Base & {
    classify?: (name: string, args: Record<string, unknown>) => ToolCallInput;
    commandTools?: Record<string, (args: any) => string>;
    sqlTools?: Record<string, (args: any) => string>;
    behavior?: "reject" | "throw";
    name?: string;
  } = {},
) {
  const guard = guardOf(opts);
  return {
    type: "tool_input" as const,
    name: opts.name ?? "GrindFree ToolGuard",
    run: async ({ toolCall }: { toolCall: ToolCallItem }) => {
      const args = parseArgs(toolCall.arguments);
      let d: NormalizedDecision;
      if (opts.commandTools?.[toolCall.name]) d = await guard.checkCommand({ command: opts.commandTools[toolCall.name](args) });
      else if (opts.sqlTools?.[toolCall.name]) d = await guard.checkSql({ sql: opts.sqlTools[toolCall.name](args) });
      else {
        const input = opts.classify ? opts.classify(toolCall.name, args) : { tool: toolCall.name, arg_classes: Object.keys(args) };
        d = await guard.evaluateTool({ ...input, tool: input.tool ?? toolCall.name });
      }
      return verdictToBehavior(d, opts.behavior, opts.guard?.options.onReview ?? opts.guardOptions?.onReview, `Tool call ${toolCall.name}`);
    },
  };
}

/** Tool output guardrail: PromptShield on what a tool returned (web pages, emails, files) before the model reads it. */
export function untrustedOutputGuardrail(opts: Base & { behavior?: "reject" | "throw"; name?: string } = {}) {
  const guard = guardOf(opts);
  return {
    type: "tool_output" as const,
    name: opts.name ?? "GrindFree PromptShield (tool output)",
    run: async ({ output }: { output: unknown }) => {
      const content = typeof output === "string" ? output : JSON.stringify(output ?? "");
      if (!content.trim()) return { behavior: { type: "allow" as const } };
      const d = await guard.screenPrompt({ content, format: /<[a-z][\s\S]*>/i.test(content) ? "html" : "text" });
      return verdictToBehavior(d, opts.behavior, opts.guard?.options.onReview ?? opts.guardOptions?.onReview, "Tool output");
    },
  };
}

function verdictToBehavior(d: NormalizedDecision, behavior: "reject" | "throw" | undefined, onReview: unknown, what: string) {
  const blocked = d.verdict === "deny" || (d.verdict === "review" && onReview !== "allow");
  if (!blocked) return { outputInfo: info(d), behavior: { type: "allow" as const } };
  if (behavior === "throw") return { outputInfo: info(d), behavior: { type: "throwException" as const } };
  const kind = d.verdict === "deny" ? "blocked" : "held for human review";
  return { outputInfo: info(d), behavior: { type: "rejectContent" as const, message: `${what} ${kind} by GrindFree: ${d.reasons.join("; ") || d.verdict}` } };
}

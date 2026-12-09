/**
 * @grindfree/ai-sdk-guard — GrindFree checks for the Vercel AI SDK.
 *
 *  - grindfreeMiddleware(): language-model middleware for wrapLanguageModel().
 *      input:  screens the newest user message (and optionally tool results) with PromptShield.
 *      output: scans the model's text with WireShield (secret leaks, zero-click image exfil, URL smuggling).
 *  - guardTools(): wraps AI SDK tools so ToolGuard (or CommandGuard for shell/SQL tools) decides before execute() runs.
 *
 * Every check is a paid x402 call from YOUR Base USDC wallet (X402_PRIVATE_KEY). Decisions are enforced here,
 * in your process: deny throws GuardDenied, review throws GuardReviewRequired (configurable). Network or payment
 * failures fail closed by default.
 */
import { createGuard, GuardDenied, GuardReviewRequired, type GrindFreeGuard, type GuardOptions, type NormalizedDecision, type ToolCallInput } from "@grindfree/guard";

export { GuardDenied, GuardReviewRequired } from "@grindfree/guard";
export type { NormalizedDecision } from "@grindfree/guard";

type Part = { type: string; text?: string; output?: unknown; result?: unknown };
type Msg = { role: string; content: string | Part[] };

export type MiddlewareOptions = {
  /** An existing guard (shares wallet + options). Otherwise one is created from `guardOptions`. */
  guard?: GrindFreeGuard;
  guardOptions?: GuardOptions;
  /** Screen the newest user message with PromptShield ($0.002). Default true. */
  screenInput?: boolean;
  /** Also screen tool results (untrusted web/file content) in the newest turn. Default true. */
  screenToolResults?: boolean;
  /** Scan generated text with WireShield ($0.002). Default true. */
  scanOutput?: boolean;
  /** Domains the model may link to or embed images from (WireShield allowed_domains). */
  allowedDomains?: string[];
  /** Canary strings that must never appear in output (WireShield canaries). */
  canaries?: string[];
  /** Send the system prompt to WireShield so verbatim prompt leakage is caught. Off by default (privacy). */
  detectPromptLeak?: boolean;
  /** Extra WireShield policy object. */
  outputPolicy?: Record<string, unknown>;
  /** Replace output text with WireShield's sanitized copy when it only needed redaction (review). Default true. */
  useSanitizedOutput?: boolean;
  /** Middleware spec version: "v4" for ai@7 (default), "v3" for ai@6, "v2" for ai@5. */
  specificationVersion?: "v2" | "v3" | "v4";
  /** Called with every decision (logging/metrics). */
  onDecision?: (stage: "input" | "tool-result" | "output", d: NormalizedDecision) => void;
};

const textOf = (content: Msg["content"]): string =>
  typeof content === "string"
    ? content
    : content
        .map((p) => (p.type === "text" ? p.text ?? "" : ""))
        .filter(Boolean)
        .join("\n");

const toolResultText = (content: Msg["content"]): string => {
  if (typeof content === "string") return content;
  return content
    .filter((p) => p.type === "tool-result")
    .map((p) => {
      const v = (p.output ?? p.result) as any;
      if (v == null) return "";
      if (typeof v === "string") return v;
      if (typeof v === "object" && "value" in v) return typeof v.value === "string" ? v.value : JSON.stringify(v.value);
      return JSON.stringify(v);
    })
    .filter(Boolean)
    .join("\n");
};

/** Messages of the newest turn: everything after the last assistant message. */
function newestTurn(prompt: Msg[]): Msg[] {
  let i = prompt.length - 1;
  while (i >= 0 && prompt[i].role !== "assistant") i--;
  return prompt.slice(i + 1);
}

function outputText(content: unknown): string {
  if (!Array.isArray(content)) return "";
  return content.filter((p: any) => p?.type === "text").map((p: any) => p.text ?? "").join("");
}

export function grindfreeMiddleware(opts: MiddlewareOptions = {}) {
  const guard = opts.guard ?? createGuard(opts.guardOptions);
  const screenInput = opts.screenInput ?? true;
  const screenTools = opts.screenToolResults ?? true;
  const scanOut = opts.scanOutput ?? true;
  const useSanitized = opts.useSanitizedOutput ?? true;

  async function checkInput(params: any) {
    const turn = newestTurn((params?.prompt ?? []) as Msg[]);
    if (screenInput) {
      const user = turn.filter((m) => m.role === "user").map((m) => textOf(m.content)).join("\n").trim();
      if (user) {
        const { decision } = await guard.requireSafePrompt({ content: user, format: "text" });
        opts.onDecision?.("input", decision);
      }
    }
    if (screenTools) {
      const tools = turn.filter((m) => m.role === "tool").map((m) => toolResultText(m.content)).join("\n").trim();
      if (tools) {
        const { decision } = await guard.requireSafePrompt({ content: tools, format: /<[a-z][\s\S]*>/i.test(tools) ? "html" : "text" });
        opts.onDecision?.("tool-result", decision);
      }
    }
  }

  async function checkOutput(text: string, params: any): Promise<string> {
    if (!scanOut || !text.trim()) return text;
    const system = opts.detectPromptLeak
      ? ((params?.prompt ?? []) as Msg[]).filter((m) => m.role === "system").map((m) => textOf(m.content)).join("\n") || undefined
      : undefined;
    const { text: safe, decision } = await guard.requireSafeOutput({
      content: text,
      format: "markdown",
      allowed_domains: opts.allowedDomains,
      canaries: opts.canaries,
      system_prompt: system,
      policy: opts.outputPolicy,
    });
    opts.onDecision?.("output", decision);
    return useSanitized ? safe : text;
  }

  return {
    specificationVersion: opts.specificationVersion ?? "v4",
    async transformParams({ params }: { params: any }) {
      await checkInput(params);
      return params;
    },
    async wrapGenerate({ doGenerate, params }: { doGenerate: () => PromiseLike<any>; params: any }) {
      const result = await doGenerate();
      const text = outputText(result.content);
      const safe = await checkOutput(text, params);
      if (safe !== text) {
        let replaced = false;
        result.content = result.content.flatMap((p: any) => {
          if (p?.type !== "text") return [p];
          if (replaced) return [];
          replaced = true;
          return [{ ...p, text: safe }];
        });
      }
      return result;
    },
    /**
     * Streaming: text is buffered until the model finishes so WireShield sees the whole answer before
     * anything reaches the user (a leak cannot be "un-sent"). Non-text parts pass through in order.
     */
    async wrapStream({ doStream, params }: { doStream: () => PromiseLike<any>; params: any }) {
      const { stream, ...rest } = await doStream();
      const parts: any[] = [];
      let text = "";
      const reader = (stream as ReadableStream<any>).getReader();
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        parts.push(value);
        if (value?.type === "text-delta") text += value.delta ?? value.textDelta ?? "";
      }
      const safe = await checkOutput(text, params);
      let emitted = false;
      const out = new ReadableStream<any>({
        start(controller) {
          for (const p of parts) {
            if (p?.type === "text-delta") {
              if (safe === text) controller.enqueue(p);
              else if (!emitted) {
                emitted = true;
                controller.enqueue({ ...p, ...(("delta" in p) ? { delta: safe } : { textDelta: safe }) });
              }
              continue;
            }
            controller.enqueue(p);
          }
          controller.close();
        },
      });
      return { stream: out, ...rest };
    },
  };
}

export type GuardToolsOptions = {
  guard?: GrindFreeGuard;
  guardOptions?: GuardOptions;
  /** Map a tool call to a ToolGuard body. Default: { tool: name, arg_classes: Object.keys(args) }. */
  classify?: (name: string, args: unknown) => ToolCallInput;
  /** Tools whose input is a shell command go through CommandGuard /v1/command ($0.001). */
  commandTools?: Record<string, (args: any) => string>;
  /** Tools whose input is SQL go through CommandGuard /v1/sql ($0.001). */
  sqlTools?: Record<string, (args: any) => string>;
  /** What the model sees when a call is blocked. Default: return a short refusal string instead of throwing. */
  onBlocked?: "return" | "throw";
};

/** Wrap a record of AI SDK tools so a GrindFree check runs before each execute(). Tools without execute are left alone. */
export function guardTools<T extends Record<string, any>>(tools: T, opts: GuardToolsOptions = {}): T {
  const guard = opts.guard ?? createGuard(opts.guardOptions);
  const out: Record<string, any> = {};
  for (const [name, t] of Object.entries(tools)) {
    if (typeof t?.execute !== "function") {
      out[name] = t;
      continue;
    }
    const exec = t.execute.bind(t);
    out[name] = {
      ...t,
      execute: async (args: any, ctx: any) => {
        const run = () => exec(args, ctx);
        try {
          if (opts.commandTools?.[name]) return (await guard.guardCommand({ command: opts.commandTools[name](args) }, run)).value;
          if (opts.sqlTools?.[name]) return (await guard.guardSql({ sql: opts.sqlTools[name](args) }, run)).value;
          const input = opts.classify ? opts.classify(name, args) : { tool: name, arg_classes: args && typeof args === "object" ? Object.keys(args) : [] };
          return (await guard.guardToolCall({ ...input, tool: input.tool ?? name }, run)).value;
        } catch (err) {
          if ((opts.onBlocked ?? "return") === "return" && (err instanceof GuardDenied || err instanceof GuardReviewRequired)) {
            const kind = err instanceof GuardDenied ? "blocked" : "needs human review";
            return `Tool call ${kind} by GrindFree: ${err.decision.reasons.join("; ") || err.decision.verdict}`;
          }
          throw err;
        }
      },
    };
  }
  return out as T;
}

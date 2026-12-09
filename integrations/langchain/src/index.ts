/**
 * @grindfree/langchain-guard — GrindFree checks as LangChain.js v1 agent middleware.
 *
 *   const agent = createAgent({ model, tools, middleware: [grindfreeMiddleware()] });
 *
 *  beforeModel   PromptShield screens the newest user message and any tool results since the last AI turn.
 *  afterModel    WireShield scans the AI answer for secrets, zero-click image exfil and URL smuggling.
 *  wrapToolCall  ToolGuard (or CommandGuard for shell/SQL tools) decides before the tool runs.
 *
 * Each check is a paid x402 call from YOUR Base USDC wallet (X402_PRIVATE_KEY). Decisions are enforced here.
 */
import { createMiddleware, AIMessage, ToolMessage } from "langchain";
import { createGuard, GuardDenied, GuardReviewRequired, type GrindFreeGuard, type GuardOptions, type ToolCallInput, type NormalizedDecision } from "@grindfree/guard";

export { GuardDenied, GuardReviewRequired } from "@grindfree/guard";

export type GrindFreeMiddlewareOptions = {
  guard?: GrindFreeGuard;
  guardOptions?: GuardOptions;
  /** Screen the newest user message with PromptShield ($0.002). Default true. */
  screenInput?: boolean;
  /** Screen tool results since the last AI message ($0.002). Default true. */
  screenToolResults?: boolean;
  /** Scan the AI answer with WireShield ($0.002). Default true. */
  scanOutput?: boolean;
  /** Gate tool calls with ToolGuard / CommandGuard. Default true. */
  guardToolCalls?: boolean;
  /** Tools whose args hold a shell command (→ CommandGuard /v1/command, $0.001). */
  commandTools?: Record<string, (args: any) => string>;
  /** Tools whose args hold SQL (→ CommandGuard /v1/sql, $0.001). */
  sqlTools?: Record<string, (args: any) => string>;
  /** Map a tool call to a ToolGuard body. Default { tool: name, arg_classes: Object.keys(args) }. */
  classifyTool?: (name: string, args: Record<string, unknown>) => ToolCallInput;
  allowedDomains?: string[];
  canaries?: string[];
  /**
   * What happens when input or output is blocked:
   *  "end"   (default) the agent stops and replies with `blockedMessage`;
   *  "throw" the GuardDenied / GuardReviewRequired error propagates to your code.
   */
  onBlocked?: "end" | "throw";
  blockedMessage?: (stage: "input" | "output", err: GuardDenied | GuardReviewRequired) => string;
  onDecision?: (stage: "input" | "tool-result" | "output" | "tool-call", d: NormalizedDecision) => void;
};

const text = (c: unknown): string =>
  typeof c === "string" ? c : Array.isArray(c) ? c.map((p: any) => (typeof p === "string" ? p : p?.type === "text" ? p.text ?? "" : "")).join("\n") : "";

const typeOf = (m: any): string => (typeof m?._getType === "function" ? m._getType() : m?.type ?? m?.role ?? "");

const isGuardErr = (e: unknown): e is GuardDenied | GuardReviewRequired => e instanceof GuardDenied || e instanceof GuardReviewRequired;

export function grindfreeMiddleware(opts: GrindFreeMiddlewareOptions = {}) {
  const guard = opts.guard ?? createGuard(opts.guardOptions);
  const onBlocked = opts.onBlocked ?? "end";
  const blockedMessage =
    opts.blockedMessage ??
    ((stage, err) =>
      stage === "input"
        ? `I can't act on that: GrindFree PromptShield flagged it (${err.decision.reasons.join("; ") || err.decision.verdict}).`
        : `The answer was withheld: GrindFree WireShield flagged it (${err.decision.reasons.join("; ") || err.decision.verdict}).`);

  return createMiddleware({
    name: "GrindFreeGuard",
    beforeModel: {
      canJumpTo: ["end"],
      hook: async (state: any) => {
        const msgs: any[] = state.messages ?? [];
        let i = msgs.length - 1;
        while (i >= 0 && typeOf(msgs[i]) !== "ai") i--;
        const turn = msgs.slice(i + 1);
        try {
          if (opts.screenInput ?? true) {
            const user = turn.filter((m) => typeOf(m) === "human").map((m) => text(m.content)).join("\n").trim();
            if (user) {
              // evaluate the check first: `onDecision?.(await ...)` would skip the call when onDecision is unset
              const { decision } = await guard.requireSafePrompt({ content: user, format: "text" });
              opts.onDecision?.("input", decision);
            }
          }
          if (opts.screenToolResults ?? true) {
            const tools = turn.filter((m) => typeOf(m) === "tool").map((m) => text(m.content)).join("\n").trim();
            if (tools) {
              const { decision } = await guard.requireSafePrompt({ content: tools, format: /<[a-z][\s\S]*>/i.test(tools) ? "html" : "text" });
              opts.onDecision?.("tool-result", decision);
            }
          }
        } catch (err) {
          if (onBlocked === "end" && isGuardErr(err)) return { messages: [new AIMessage(blockedMessage("input", err))], jumpTo: "end" } as any;
          throw err;
        }
        return undefined;
      },
    },
    afterModel: {
      canJumpTo: ["end"],
      hook: async (state: any) => {
        if (!(opts.scanOutput ?? true)) return undefined;
        const msgs: any[] = state.messages ?? [];
        const last = msgs[msgs.length - 1];
        if (!last || typeOf(last) !== "ai") return undefined;
        const content = text(last.content);
        if (!content.trim()) return undefined;
        try {
          const { text: safe, decision } = await guard.requireSafeOutput({ content, format: "markdown", allowed_domains: opts.allowedDomains, canaries: opts.canaries });
          opts.onDecision?.("output", decision);
          if (safe !== content) return { messages: [new AIMessage({ id: last.id, content: safe, tool_calls: last.tool_calls ?? [] })] } as any;
        } catch (err) {
          if (onBlocked === "end" && isGuardErr(err)) return { messages: [new AIMessage({ id: last.id, content: blockedMessage("output", err), tool_calls: [] })], jumpTo: "end" } as any;
          throw err;
        }
        return undefined;
      },
    },
    wrapToolCall: async (request: any, handler: any) => {
      if (!(opts.guardToolCalls ?? true)) return handler(request);
      const call = request.toolCall;
      const name: string = call.name;
      const args: Record<string, unknown> = call.args ?? {};
      try {
        let decision: NormalizedDecision;
        if (opts.commandTools?.[name]) decision = (await guard.guardCommand({ command: opts.commandTools[name](args) }, () => null)).decision;
        else if (opts.sqlTools?.[name]) decision = (await guard.guardSql({ sql: opts.sqlTools[name](args) }, () => null)).decision;
        else {
          const input = opts.classifyTool ? opts.classifyTool(name, args) : { tool: name, arg_classes: Object.keys(args) };
          decision = (await guard.guardToolCall({ ...input, tool: input.tool ?? name }, () => null)).decision;
        }
        opts.onDecision?.("tool-call", decision);
      } catch (err) {
        if (isGuardErr(err)) {
          const kind = err instanceof GuardDenied ? "blocked" : "needs human review";
          return new ToolMessage({ content: `Tool call ${kind} by GrindFree: ${err.decision.reasons.join("; ") || err.decision.verdict}`, tool_call_id: call.id, name, status: "error" });
        }
        throw err;
      }
      return handler(request);
    },
  });
}

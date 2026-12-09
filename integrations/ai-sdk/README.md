# @grindfree/ai-sdk-guard

Guardrails for the [Vercel AI SDK](https://ai-sdk.dev): screen prompts and tool results for prompt injection, scan answers for leaked secrets and zero-click exfiltration links, and gate tool calls before they run. One middleware, no model to host.

```bash
npm i @grindfree/ai-sdk-guard
```

```ts
import { generateText, wrapLanguageModel, tool } from "ai";
import { openai } from "@ai-sdk/openai";
import { z } from "zod";
import { grindfreeMiddleware, guardTools } from "@grindfree/ai-sdk-guard";

// export X402_PRIVATE_KEY=0x...  (a dedicated Base wallet with a little USDC; it pays per check)
const model = wrapLanguageModel({ model: openai("gpt-4.1-mini"), middleware: grindfreeMiddleware() });

const tools = guardTools(
  {
    runShell: tool({
      description: "Run a shell command",
      inputSchema: z.object({ cmd: z.string() }),
      execute: async ({ cmd }) => exec(cmd),
    }),
  },
  { commandTools: { runShell: (a) => a.cmd } }, // CommandGuard checks the exact command first
);

const { text } = await generateText({ model, tools, prompt: userInput });
```

## What runs where

| Hook | Check | Price per call |
|---|---|---|
| `transformParams` | **PromptShield** on the newest user message, and on tool results (web pages, files) in the newest turn | $0.002 |
| `wrapGenerate` / `wrapStream` | **WireShield** on the answer: secrets, PII, markdown-image and link exfiltration, canaries, optional system-prompt leakage | $0.002 |
| `guardTools()` | **ToolGuard** policy check per tool call, or **CommandGuard** for shell / SQL tools | $0.002 / $0.001 |

- `deny` throws `GuardDenied` (the model or tool never runs). `review` throws `GuardReviewRequired` unless you create the guard with `onReview: "allow"`, in which case WireShield's redacted copy replaces the answer.
- Streaming answers are held until WireShield passes, because a leak can't be taken back after it's sent.
- Network or payment failure fails closed (`onError: "deny"`).
- Options: `screenInput`, `screenToolResults`, `scanOutput`, `allowedDomains`, `canaries`, `detectPromptLeak` (sends the system prompt to WireShield; off by default), `specificationVersion` (`"v4"` for ai@7, `"v3"` for ai@6, `"v2"` for ai@5), `onDecision` for logging.

## How payment works

Each check is an [x402](https://x402.org) call paid in USDC on Base from **your** wallet (`X402_PRIVATE_KEY`). There's no account, no API key and no subscription. Use a dedicated low-balance wallet. Pass `guardOptions: { fetch }` to use your own pre-wrapped x402 fetch, or a mock in tests.

## Honest limits

PromptShield and WireShield are fast deterministic rule engines, not ML classifiers. They are precise on the patterns they know (instruction overrides, hidden HTML, exfil URLs, vendor-format secrets) but will miss novel paraphrased or non-English injections. Use them as one layer, together with least-privilege tools. The checks run on GrindFree's servers, so the content you check is sent to them (it isn't stored).

Part of [GrindFree Agent Security](https://github.com/ronin93/grindfree-agent-security). MIT. If it helped, a ⭐ on the repo helps other builders find it.

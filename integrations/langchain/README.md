# @grindfree/langchain-guard

Agent middleware for [LangChain.js v1](https://docs.langchain.com/oss/javascript/langchain/middleware) `createAgent`: screen user input and tool results for prompt injection, scan answers for leaks and exfiltration links, and gate every tool call before it runs.

```bash
npm i @grindfree/langchain-guard
```

```ts
import { createAgent } from "langchain";
import { grindfreeMiddleware } from "@grindfree/langchain-guard";

// export WARD_PASS=wp_...  (prepaid from any wallet at https://wardpass.grindfree.net/pay, no private key)
// or export X402_PRIVATE_KEY=0x...  (a dedicated Base wallet with a little USDC; it pays per check)
const agent = createAgent({
  model: "openai:gpt-4.1-mini",
  tools: [searchTool, shellTool, sqlTool],
  middleware: [
    grindfreeMiddleware({
      commandTools: { shell: (args) => args.cmd },   // CommandGuard /v1/command
      sqlTools: { run_sql: (args) => args.query },   // CommandGuard /v1/sql
    }),
  ],
});

await agent.invoke({ messages: [{ role: "user", content: userInput }] });
```

| Hook | Check | Price |
|---|---|---|
| `beforeModel` | **PromptShield** on the newest user message and on tool results since the last AI message | $0.002 |
| `afterModel` | **WireShield** on the AI answer (secrets, PII, image/link exfiltration, canaries) | $0.002 |
| `wrapToolCall` | **ToolGuard**, or **CommandGuard** for shell / SQL tools, before the tool runs | $0.002 / $0.001 |

- Blocked input ends the run with a short refusal (`onBlocked: "end"`, the default) or throws (`onBlocked: "throw"`).
- A blocked tool call returns an error `ToolMessage` so the model can recover; the tool never runs.
- A leaky answer is withheld, or replaced by WireShield's redacted copy when the guard uses `onReview: "allow"`.
- Network or payment failures fail closed.

Payment is per call over [x402](https://x402.org), in USDC on Base, from **your** wallet. There's no account and no API key.

**Honest limits:** these are deterministic rule engines, so they're precise on known patterns but miss novel paraphrased or non-English injections. Use them as one layer. The content you check is sent to GrindFree's servers (it isn't stored).

Python version: [`grindfree-integrations`](../python) (`GrindFreeMiddleware`). Part of [GrindFree Agent Security](https://github.com/ronin93/grindfree-agent-security). MIT. If it helped, a ⭐ on the repo helps other builders find it.

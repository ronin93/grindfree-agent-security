# @grindfree/openai-agents-guard

Guardrails for the [OpenAI Agents SDK (JS)](https://openai.github.io/openai-agents-js/): an input guardrail for prompt injection, an output guardrail for leaks and exfiltration links, and **tool guardrails** that check a call before it runs and screen untrusted tool output before the model reads it.

```bash
npm i @grindfree/openai-agents-guard
```

```ts
import { Agent, run, tool } from "@openai/agents";
import { z } from "zod";
import { promptShieldGuardrail, wireShieldGuardrail, toolCallGuardrail, untrustedOutputGuardrail } from "@grindfree/openai-agents-guard";

// export WARD_PASS=wp_...  (prepaid from any wallet at https://wardpass.grindfree.net/pay, no private key)
// or export X402_PRIVATE_KEY=0x...  (a dedicated Base wallet with a little USDC; it pays per check)
const fetchPage = tool({
  name: "fetch_page",
  description: "Fetch a web page",
  parameters: z.object({ url: z.string() }),
  execute: async ({ url }) => (await fetch(url)).text(),
  inputGuardrails: [toolCallGuardrail()],          // ToolGuard before the call
  outputGuardrails: [untrustedOutputGuardrail()],  // PromptShield on what came back
});

const agent = new Agent({
  name: "Assistant",
  tools: [fetchPage],
  inputGuardrails: [promptShieldGuardrail()],
  outputGuardrails: [wireShieldGuardrail({ canaries: ["CANARY-7f3a"] })],
});

await run(agent, userInput);
```

| Guardrail | Check | Price |
|---|---|---|
| `promptShieldGuardrail()` | **PromptShield** on user input; trips on medium/high risk (`tripOn: "deny"` = high only) | $0.002 |
| `wireShieldGuardrail()` | **WireShield** on the final output | $0.002 |
| `toolCallGuardrail()` | **ToolGuard**, or **CommandGuard** for `commandTools` / `sqlTools` | $0.002 / $0.001 |
| `untrustedOutputGuardrail()` | **PromptShield** on tool output; a flagged result is replaced with a refusal message | $0.002 |

Tool guardrails reject with a message the model can read (`behavior: "reject"`), or halt the run (`behavior: "throw"`). Network or payment failures fail closed.

Payment is per call over [x402](https://x402.org), in USDC on Base, from **your** wallet. There's no account and no API key.

**Honest limits:** these are deterministic rule engines, so they're precise on known patterns but miss novel paraphrased or non-English injections. Use them as one layer. The content you check is sent to GrindFree's servers (it isn't stored).

Python version: [`grindfree-integrations`](../python). Part of [GrindFree Agent Security](https://github.com/ronin93/grindfree-agent-security). MIT. If it helped, a ⭐ on the repo helps other builders find it.

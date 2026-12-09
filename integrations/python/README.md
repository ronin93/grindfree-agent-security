# grindfree-integrations (Python)

GrindFree agent-security checks for **CrewAI**, **LangChain v1** (agent middleware) and the **OpenAI Agents SDK**: prompt-injection screening, output leak scanning and tool-call gating.

```bash
pip install "grindfree-integrations[crewai] @ git+https://github.com/ronin93/grindfree-agent-security#subdirectory=integrations/python"
# extras: [crewai] [langchain] [openai-agents]
export X402_PRIVATE_KEY=0x...   # a dedicated Base wallet with a little USDC; it pays per check
```

### CrewAI

```python
from crewai import Agent, Task, Crew
from grindfree_integrations.crewai import install_tool_guard, install_tool_output_screen, leak_guardrail

install_tool_guard(command_tools={"run_shell": lambda a: a["command"]})  # every tool call: ToolGuard / CommandGuard
install_tool_output_screen()                                            # PromptShield on what tools return

report = Task(description="Summarize the vendor's docs", expected_output="A summary",
              agent=analyst, guardrail=leak_guardrail())                 # WireShield; CrewAI retries on a block
```

### LangChain v1

```python
from langchain.agents import create_agent
from grindfree_integrations.langchain import GrindFreeMiddleware

agent = create_agent("openai:gpt-4.1-mini", tools=[search, shell],
                     middleware=[GrindFreeMiddleware(command_tools={"shell": lambda a: a["cmd"]})])
```

### OpenAI Agents SDK

```python
from agents import Agent, function_tool
from grindfree_integrations.openai_agents import (
    prompt_shield_guardrail, wire_shield_guardrail, tool_call_guardrail, untrusted_output_guardrail)

@function_tool(tool_input_guardrails=[tool_call_guardrail()], tool_output_guardrails=[untrusted_output_guardrail()])
def fetch_page(url: str) -> str: ...

agent = Agent(name="assistant", tools=[fetch_page],
              input_guardrails=[prompt_shield_guardrail()], output_guardrails=[wire_shield_guardrail()])
```

| Check | Ward | Price per call |
|---|---|---|
| Prompt injection in input, tool output or task output | PromptShield | $0.002 |
| Secrets, PII, image/link exfiltration in output | WireShield | $0.002 |
| Tool call policy | ToolGuard | $0.002 |
| Shell / SQL before it runs | CommandGuard | $0.001 |

Payment is per call over [x402](https://x402.org), in USDC on Base, from **your** wallet. There's no account and no API key. Network or payment failures fail closed. Tests inject a fake `post` and never pay: `create_guard(post=fake)`.

**Honest limits:** these are deterministic rule engines, so they're precise on known patterns but miss novel paraphrased or non-English injections. Use them as one layer. The content you check is sent to GrindFree's servers (it isn't stored).

Built on [`grindfree-guard`](https://github.com/ronin93/grindfree-guard/tree/main/python). Part of [GrindFree Agent Security](https://github.com/ronin93/grindfree-agent-security). MIT. If it helped, a ⭐ on the repo helps other builders find it.

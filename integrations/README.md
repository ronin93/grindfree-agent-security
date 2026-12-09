# Framework integrations

| Framework | Package | Install |
|---|---|---|
| Vercel AI SDK | [`@grindfree/ai-sdk-guard`](ai-sdk) | `npm i @grindfree/ai-sdk-guard` |
| LangChain.js v1 | [`@grindfree/langchain-guard`](langchain) | `npm i @grindfree/langchain-guard` |
| OpenAI Agents SDK (JS) | [`@grindfree/openai-agents-guard`](openai-agents) | `npm i @grindfree/openai-agents-guard` |
| CrewAI · LangChain (Python) · OpenAI Agents SDK (Python) | [`grindfree-integrations`](python) | `pip install "grindfree-integrations[crewai] @ git+https://github.com/ronin93/grindfree-agent-security#subdirectory=integrations/python"` |

Every package ships tests that run against the real framework with a mocked network, and none of them makes a paid call.

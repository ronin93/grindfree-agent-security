"""LangChain v1 agent middleware.

    from langchain.agents import create_agent
    from grindfree_integrations.langchain import GrindFreeMiddleware

    agent = create_agent(model, tools, middleware=[GrindFreeMiddleware(command_tools={"shell": lambda a: a["cmd"]})])

before_model : PromptShield screens the newest user message and tool results since the last AI message.
after_model  : WireShield scans the AI answer (secrets, zero-click image exfil, URL smuggling).
wrap_tool_call: ToolGuard / CommandGuard decide before a tool runs; blocked calls return an error ToolMessage.
Each check is a paid x402 call from YOUR Base USDC wallet (X402_PRIVATE_KEY).
"""
from __future__ import annotations

import asyncio
from typing import Any, Callable

from langchain.agents.middleware import AgentMiddleware, hook_config
from langchain_core.messages import AIMessage, ToolMessage

from grindfree_guard import GrindFreeGuard, GuardDenied, GuardReviewRequired

from ._common import as_text, blocked, check_tool, fmt, get_guard, reason


def _kind(m: Any) -> str:
    return getattr(m, "type", "")


class GrindFreeMiddleware(AgentMiddleware):
    def __init__(
        self,
        guard: GrindFreeGuard | None = None,
        *,
        screen_input: bool = True,
        screen_tool_results: bool = True,
        scan_output: bool = True,
        guard_tool_calls: bool = True,
        command_tools: dict[str, Callable[[dict[str, Any]], str]] | None = None,
        sql_tools: dict[str, Callable[[dict[str, Any]], str]] | None = None,
        classify_tool: Callable[[str, dict[str, Any]], dict[str, Any]] | None = None,
        allowed_domains: list[str] | None = None,
        canaries: list[str] | None = None,
        on_blocked: str = "end",
        **guard_kwargs: Any,
    ) -> None:
        super().__init__()
        self.guard = get_guard(guard, **guard_kwargs)
        self.screen_input, self.screen_tool_results, self.scan_output, self.guard_tool_calls = screen_input, screen_tool_results, scan_output, guard_tool_calls
        self.command_tools, self.sql_tools, self.classify_tool = command_tools, sql_tools, classify_tool
        self.allowed_domains, self.canaries, self.on_blocked = allowed_domains, canaries, on_blocked

    # ---- before_model -------------------------------------------------------------------------
    @hook_config(can_jump_to=["end"])
    def before_model(self, state: Any, runtime: Any) -> dict[str, Any] | None:
        msgs = list(state["messages"])
        i = len(msgs) - 1
        while i >= 0 and _kind(msgs[i]) != "ai":
            i -= 1
        turn = msgs[i + 1 :]
        try:
            if self.screen_input:
                user = "\n".join(as_text(m.content) for m in turn if _kind(m) == "human").strip()
                if user:
                    self.guard.require_safe_prompt({"content": user, "format": "text"})
            if self.screen_tool_results:
                tools = "\n".join(as_text(m.content) for m in turn if _kind(m) == "tool").strip()
                if tools:
                    self.guard.require_safe_prompt({"content": tools, "format": fmt(tools)})
        except (GuardDenied, GuardReviewRequired) as err:
            if self.on_blocked != "end":
                raise
            return {"messages": [AIMessage(content=f"I can't act on that: GrindFree PromptShield flagged it ({reason(err.decision)}).")], "jump_to": "end"}
        return None

    @hook_config(can_jump_to=["end"])
    async def abefore_model(self, state: Any, runtime: Any) -> dict[str, Any] | None:
        return await asyncio.to_thread(self.before_model, state, runtime)

    # ---- after_model --------------------------------------------------------------------------
    @hook_config(can_jump_to=["end"])
    def after_model(self, state: Any, runtime: Any) -> dict[str, Any] | None:
        if not self.scan_output:
            return None
        last = state["messages"][-1]
        if _kind(last) != "ai":
            return None
        text = as_text(last.content)
        if not text.strip():
            return None
        body: dict[str, Any] = {"content": text, "format": "markdown"}
        if self.allowed_domains:
            body["allowed_domains"] = self.allowed_domains
        if self.canaries:
            body["canaries"] = self.canaries
        try:
            safe, _ = self.guard.require_safe_output(body)
        except (GuardDenied, GuardReviewRequired) as err:
            if self.on_blocked != "end":
                raise
            return {"messages": [AIMessage(id=last.id, content=f"The answer was withheld: GrindFree WireShield flagged it ({reason(err.decision)}).")], "jump_to": "end"}
        if safe != text:
            return {"messages": [AIMessage(id=last.id, content=safe, tool_calls=getattr(last, "tool_calls", []) or [])]}
        return None

    @hook_config(can_jump_to=["end"])
    async def aafter_model(self, state: Any, runtime: Any) -> dict[str, Any] | None:
        return await asyncio.to_thread(self.after_model, state, runtime)

    # ---- wrap_tool_call -----------------------------------------------------------------------
    def _tool_block(self, request: Any) -> ToolMessage | None:
        if not self.guard_tool_calls:
            return None
        call = request.tool_call
        d = check_tool(self.guard, call["name"], dict(call.get("args") or {}), self.command_tools, self.sql_tools, self.classify_tool)
        if blocked(d, self.guard.on_review):
            kind = "blocked" if d.verdict == "deny" else "needs human review"
            return ToolMessage(content=f"Tool call {kind} by GrindFree: {reason(d)}", tool_call_id=call["id"], name=call["name"], status="error")
        return None

    def wrap_tool_call(self, request: Any, handler: Callable[[Any], Any]) -> Any:
        return self._tool_block(request) or handler(request)

    async def awrap_tool_call(self, request: Any, handler: Callable[[Any], Any]) -> Any:
        msg = await asyncio.to_thread(self._tool_block, request)
        return msg or await handler(request)


__all__ = ["GrindFreeMiddleware", "GuardDenied", "GuardReviewRequired"]

"""OpenAI Agents SDK (Python) guardrails.

    from agents import Agent, function_tool
    from grindfree_integrations.openai_agents import (
        prompt_shield_guardrail, wire_shield_guardrail, tool_call_guardrail, untrusted_output_guardrail)

    agent = Agent(name="assistant",
                  input_guardrails=[prompt_shield_guardrail()],
                  output_guardrails=[wire_shield_guardrail()])

    @function_tool(tool_input_guardrails=[tool_call_guardrail()], tool_output_guardrails=[untrusted_output_guardrail()])
    def fetch_page(url: str) -> str: ...

Each check is a paid x402 call from YOUR Base USDC wallet (X402_PRIVATE_KEY). Calls run in a worker thread.
"""
from __future__ import annotations

import asyncio
from typing import Any, Callable

from agents import (
    GuardrailFunctionOutput,
    InputGuardrail,
    OutputGuardrail,
    ToolGuardrailFunctionOutput,
    ToolInputGuardrail,
    ToolOutputGuardrail,
)

from grindfree_guard import GrindFreeGuard, NormalizedDecision

from ._common import as_text, blocked, check_tool, fmt, get_guard, parse_args, reason


def _user_text(inp: Any) -> str:
    if isinstance(inp, str):
        return inp
    if isinstance(inp, list):
        parts = []
        for item in inp:
            if isinstance(item, dict) and item.get("role", "user") == "user":
                parts.append(as_text(item.get("content")))
        return "\n".join(p for p in parts if p)
    return as_text(inp)


def _info(d: NormalizedDecision) -> dict[str, Any]:
    return {"verdict": d.verdict, "risk": d.risk, "reasons": d.reasons, "sanitized": d.sanitized}


def _trips(d: NormalizedDecision, trip_on: str) -> bool:
    return d.verdict == "deny" or (trip_on == "review" and d.verdict == "review")


def prompt_shield_guardrail(guard: GrindFreeGuard | None = None, *, trip_on: str = "review", name: str = "GrindFree PromptShield", **guard_kwargs: Any) -> InputGuardrail:
    g = get_guard(guard, **guard_kwargs)

    async def fn(ctx: Any, agent: Any, inp: Any) -> GuardrailFunctionOutput:
        text = _user_text(inp)
        if not text.strip():
            return GuardrailFunctionOutput(output_info={"verdict": "allow", "skipped": "empty"}, tripwire_triggered=False)
        d = await asyncio.to_thread(g.screen_prompt, {"content": text, "format": "text"})
        return GuardrailFunctionOutput(output_info=_info(d), tripwire_triggered=_trips(d, trip_on))

    return InputGuardrail(guardrail_function=fn, name=name)


def wire_shield_guardrail(
    guard: GrindFreeGuard | None = None,
    *,
    trip_on: str = "review",
    allowed_domains: list[str] | None = None,
    canaries: list[str] | None = None,
    name: str = "GrindFree WireShield",
    **guard_kwargs: Any,
) -> OutputGuardrail:
    g = get_guard(guard, **guard_kwargs)

    async def fn(ctx: Any, agent: Any, output: Any) -> GuardrailFunctionOutput:
        text = as_text(output)
        if not text.strip():
            return GuardrailFunctionOutput(output_info={"verdict": "allow", "skipped": "empty"}, tripwire_triggered=False)
        body: dict[str, Any] = {"content": text, "format": "markdown"}
        if allowed_domains:
            body["allowed_domains"] = allowed_domains
        if canaries:
            body["canaries"] = canaries
        d = await asyncio.to_thread(g.scan_output, body)
        return GuardrailFunctionOutput(output_info=_info(d), tripwire_triggered=_trips(d, trip_on))

    return OutputGuardrail(guardrail_function=fn, name=name)


def _behavior(d: NormalizedDecision, on_review: str, behavior: str, what: str) -> ToolGuardrailFunctionOutput:
    if not blocked(d, on_review):
        return ToolGuardrailFunctionOutput.allow(output_info=_info(d))
    if behavior == "raise":
        return ToolGuardrailFunctionOutput.raise_exception(output_info=_info(d))
    kind = "blocked" if d.verdict == "deny" else "held for human review"
    return ToolGuardrailFunctionOutput.reject_content(f"{what} {kind} by GrindFree: {reason(d)}", output_info=_info(d))


def tool_call_guardrail(
    guard: GrindFreeGuard | None = None,
    *,
    command_tools: dict[str, Callable[[dict[str, Any]], str]] | None = None,
    sql_tools: dict[str, Callable[[dict[str, Any]], str]] | None = None,
    classify: Callable[[str, dict[str, Any]], dict[str, Any]] | None = None,
    behavior: str = "reject",
    name: str = "GrindFree ToolGuard",
    **guard_kwargs: Any,
) -> ToolInputGuardrail:
    g = get_guard(guard, **guard_kwargs)

    async def fn(data: Any) -> ToolGuardrailFunctionOutput:
        tname = data.context.tool_name
        args = parse_args(data.context.tool_arguments)
        d = await asyncio.to_thread(check_tool, g, tname, args, command_tools, sql_tools, classify)
        return _behavior(d, g.on_review, behavior, f"Tool call {tname}")

    return ToolInputGuardrail(guardrail_function=fn, name=name)


def untrusted_output_guardrail(guard: GrindFreeGuard | None = None, *, behavior: str = "reject", name: str = "GrindFree PromptShield (tool output)", **guard_kwargs: Any) -> ToolOutputGuardrail:
    g = get_guard(guard, **guard_kwargs)

    async def fn(data: Any) -> ToolGuardrailFunctionOutput:
        text = as_text(data.output)
        if not text.strip():
            return ToolGuardrailFunctionOutput.allow()
        d = await asyncio.to_thread(g.screen_prompt, {"content": text, "format": fmt(text)})
        return _behavior(d, g.on_review, behavior, "Tool output")

    return ToolOutputGuardrail(guardrail_function=fn, name=name)


__all__ = ["prompt_shield_guardrail", "tool_call_guardrail", "untrusted_output_guardrail", "wire_shield_guardrail"]

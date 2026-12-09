from __future__ import annotations

import json
import re
from typing import Any, Callable

from grindfree_guard import GrindFreeGuard, GuardDenied, GuardReviewRequired, NormalizedDecision, create_guard

HTML_RE = re.compile(r"<[a-z][\s\S]*>", re.I)


def get_guard(guard: GrindFreeGuard | None, **guard_kwargs: Any) -> GrindFreeGuard:
    return guard if guard is not None else create_guard(**guard_kwargs)


def fmt(value: Any) -> str:
    return "html" if isinstance(value, str) and HTML_RE.search(value) else "text"


def as_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    raw = getattr(value, "raw", None)
    if isinstance(raw, str):
        return raw
    content = getattr(value, "content", None)
    if content is not None:
        return as_text(content)
    if isinstance(value, list):
        out = []
        for p in value:
            if isinstance(p, str):
                out.append(p)
            elif isinstance(p, dict):
                out.append(str(p.get("text") or (p.get("content") if isinstance(p.get("content"), str) else "") or ""))
        return "\n".join(x for x in out if x)
    try:
        return json.dumps(value)
    except TypeError:
        return str(value)


def parse_args(args: Any) -> dict[str, Any]:
    if isinstance(args, dict):
        return args
    if isinstance(args, str):
        try:
            v = json.loads(args or "{}")
            return v if isinstance(v, dict) else {"value": v}
        except ValueError:
            return {"raw": args}
    return {}


def check_tool(
    guard: GrindFreeGuard,
    name: str,
    args: dict[str, Any],
    command_tools: dict[str, Callable[[dict[str, Any]], str]] | None,
    sql_tools: dict[str, Callable[[dict[str, Any]], str]] | None,
    classify: Callable[[str, dict[str, Any]], dict[str, Any]] | None,
) -> NormalizedDecision:
    """Inspect-only check (no enforcement): CommandGuard for shell/SQL tools, ToolGuard otherwise."""
    if command_tools and name in command_tools:
        return guard.check_command({"command": command_tools[name](args)})
    if sql_tools and name in sql_tools:
        return guard.check_sql({"sql": sql_tools[name](args)})
    body = classify(name, args) if classify else {"tool": name, "arg_classes": list(args.keys())}
    body.setdefault("tool", name)
    return guard.evaluate_tool(body)


def blocked(d: NormalizedDecision, on_review: str) -> bool:
    return d.verdict == "deny" or (d.verdict == "review" and on_review != "allow")


def reason(d: NormalizedDecision) -> str:
    return "; ".join(d.reasons) or d.verdict


__all__ = ["GrindFreeGuard", "GuardDenied", "GuardReviewRequired", "NormalizedDecision"]

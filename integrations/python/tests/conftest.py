from __future__ import annotations

from typing import Any

import pytest

from grindfree_guard import create_guard


class FakePost:
    """Never pays, never touches the network. Routes match on URL substring, in order."""

    def __init__(self, routes: list[tuple[str, dict[str, Any]]]):
        self.routes, self.calls = routes, []

    def __call__(self, url: str, body: dict[str, Any]) -> dict[str, Any]:
        self.calls.append((url, body))
        for key, resp in self.routes:
            if key in url:
                return resp
        raise RuntimeError(f"unmocked {url}")

    def hosts(self) -> list[str]:
        return [u.split("/")[2] for u, _ in self.calls]


@pytest.fixture
def make_guard():
    def make(routes, **kw):
        post = FakePost(routes)
        return create_guard(post=post, **kw), post

    return make


LOW = ("promptshield", {"risk": "low", "findings": []})
HIGH = ("promptshield", {"risk": "high", "findings": [{"rule": "override_instructions"}]})
WIRE_OK = ("wireshield", {"decision": "allow", "findings": []})

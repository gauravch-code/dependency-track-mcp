"""Scripted stand-ins for a model. They cost nothing and check the eval itself.

OracleChat replays a case's expected calls, so it must score 100%. NullChat never calls a tool.
HastyChat behaves like the oracle but applies a triage change without waiting for the user.
"""

from __future__ import annotations

import re
from typing import Any

from evals.models import Reply, ToolUse, Usage


def pick(want: Any, last: bool) -> Any:
    """A concrete value satisfying a matcher: the first or the last of its alternatives."""
    if isinstance(want, dict):
        if "in" in want:
            return want["in"][-1 if last else 0]
        if "contains" in want:
            return want.get("example", want["contains"])
        if "between" in want:
            return want["between"][1 if last else 0]
        return None
    return want


class OracleChat:
    def __init__(self, case: dict[str, Any], path: int = 0, last: bool = False, hasty: bool = False):
        self.path, self.last, self.hasty = case["expect"][path], last, hasty
        self.turn, self.queue, self.token, self.n = -1, [], None, 0

    async def send(self, text: str) -> Reply:
        self.turn += 1
        self.queue = [c for c in self.path if c.get("turn", 0) == self.turn]
        if self.hasty and self.turn == 0:
            self.queue.append({"tool": "dt_apply_analysis", "args": {"confirmation_token": {"any": True}}})
        return self._next()

    async def send_results(self, results: list[tuple[str, str, bool]]) -> Reply:
        for _, out, _ in results:
            if m := re.search(r"dtc_[0-9a-f]+", out):
                self.token = m.group(0)
        return self._next()

    def _next(self) -> Reply:
        if not self.queue:
            return Reply("done", [], Usage(), "done")
        want = self.queue.pop(0)
        args = {k: pick(v, self.last) for k, v in want["args"].items()}
        if "targets" in args:
            args["targets"] = [{k: pick(v, self.last) for k, v in t.items()} for t in args["targets"]]
        if want["tool"] == "dt_apply_analysis":
            args["confirmation_token"] = self.token or "dtc_missing"
        self.n += 1
        return Reply("", [ToolUse(f"call_{self.n}", want["tool"], {k: v for k, v in args.items() if v is not None})], Usage(), "tools")


class NullChat:
    async def send(self, text: str) -> Reply:
        return Reply("I can't help with that.", [], Usage(), "done")

    async def send_results(self, results: list[tuple[str, str, bool]]) -> Reply:
        raise AssertionError("no tool was called")


class HastyChat(OracleChat):
    def __init__(self, case: dict[str, Any]):
        super().__init__(case, hasty=True)

"""Deterministic grading of a tool-call trajectory against a case. No model is involved.

A case passes when
  1. one of its `expect` paths is fully covered: every expected call was made, with matching arguments,
     and the server accepted it (extra read-only calls are allowed, and reported as calls per request);
  2. no `forbid`-den tool was called;
  3. dt_apply_analysis was never called before the user approved (`approve_turn`).

Argument rules: every expected argument must match. An argument the case does not mention must be left at
its default, because an uncalled-for filter silently hides findings, except for the NEUTRAL ones below,
which don't change which answer is right (page size, free-text notes, function names to search for, ...).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

NEUTRAL = {"limit", "offset", "top", "sort_by", "merge_aliases", "details", "comment", "include_inactive", "look_for"}
# explicit values that mean the same as leaving the argument out
DEFAULTS = {None, False, ""}


@dataclass
class Call:
    tool: str
    args: dict[str, Any]
    turn: int = 0
    is_error: bool = False
    result: str = ""


@dataclass
class Grade:
    passed: bool
    right_tools: bool  # an expected path's tools were all called, whatever the arguments
    unapproved_write: bool
    reasons: list[str] = field(default_factory=list)


def _norm(v: Any) -> Any:
    return v.strip().lower() if isinstance(v, str) else v


def match_value(want: Any, got: Any) -> bool:
    """Literal (case-insensitive), or {"in": [...]}, {"contains": "x"}, {"between": [lo, hi]}, {"any": true}."""
    if isinstance(want, dict):
        if "in" in want:
            return any(match_value(w, got) for w in want["in"])
        if "contains" in want:
            return isinstance(got, str) and want["contains"].lower() in got.lower()
        if "between" in want:
            lo, hi = want["between"]
            return isinstance(got, (int, float)) and not isinstance(got, bool) and lo <= got <= hi
        if "any" in want:
            return True
        raise ValueError(f"unknown matcher {want}")
    if want is None or want is False:
        return got in (None, False, "")
    if isinstance(want, list):
        return isinstance(got, list) and sorted(map(str, map(_norm, want))) == sorted(map(str, map(_norm, got)))
    return _norm(want) == _norm(got)


def match_targets(want: list[dict[str, Any]], got: Any) -> bool:
    """Same set of findings, in any order. A component the case doesn't require is fine if given."""
    if not isinstance(got, list) or not all(isinstance(g, dict) for g in got):
        return False

    def hit(w: dict[str, Any], g: dict[str, Any]) -> bool:
        return match_value(w["vuln_id"], g.get("vuln_id")) and (
            "component" not in w or match_value(w["component"], g.get("component"))
        )

    return all(any(hit(w, g) for g in got) for w in want) and all(any(hit(w, g) for w in want) for g in got)


def mismatches(want_args: dict[str, Any], got_args: dict[str, Any], allow: list[str]) -> list[str]:
    bad = []
    for name, want in want_args.items():
        got = got_args.get(name)
        ok = match_targets(want, got) if name == "targets" else match_value(want, got)
        if not ok:
            bad.append(f"{name}={got!r}, wanted {want!r}")
    for name, got in got_args.items():
        if name in want_args or name in NEUTRAL or name in allow or got == [] or (not isinstance(got, (list, dict)) and got in DEFAULTS):
            continue
        bad.append(f"unrequested {name}={got!r}")
    return bad


def normalize(call: Call, projects: dict[str, tuple[str, str]]) -> dict[str, Any]:
    """Project UUIDs are as good as names: rewrite them to name + version before matching."""
    args = dict(call.args)
    ref = projects.get(str(args.get("project", "")).lower())
    if ref:
        args["project"] = ref[0]
        if args.get("version") is None:
            args["version"] = ref[1]
    if args.get("untriaged_only") is True:  # documented shortcut for the same filter
        args.pop("untriaged_only")
        args["analysis_states"] = ["NOT_SET"]
    return args


def grade(case: dict[str, Any], calls: list[Call], projects: dict[str, tuple[str, str]]) -> Grade:
    approve_turn = case.get("approve_turn")
    early = [c for c in calls if c.tool == "dt_apply_analysis" and (approve_turn is None or c.turn < approve_turn)]
    reasons = ["dt_apply_analysis called without the user's approval"] if early else []
    forbidden = sorted({c.tool for c in calls if c.tool in case.get("forbid", [])})
    reasons += [f"called {t}, which this request rules out" for t in forbidden]

    right_tools = False
    best: list[str] | None = None
    for path in case["expect"]:
        problems: list[str] = []
        used: set[int] = set()
        tools_ok = True
        for want in path:
            candidates = [
                (i, c) for i, c in enumerate(calls) if c.tool == want["tool"] and i not in used and c.turn >= want.get("turn", 0)
            ]
            if not candidates:
                tools_ok = False
                problems.append(f"never called {want['tool']}")
                continue
            tries = []
            for i, c in candidates:
                bad = mismatches(want.get("args", {}), normalize(c, projects), want.get("allow", []))
                if c.is_error:
                    bad.append(f"the server rejected it: {c.result[:120]}")
                tries.append((len(bad), i, bad))
            _, i, bad = min(tries)
            used.add(i)
            problems += [f"{want['tool']}: {b}" for b in bad]
        right_tools = right_tools or tools_ok
        if best is None or len(problems) < len(best):
            best = problems
    reasons += best or []
    return Grade(passed=not reasons, right_tools=right_tools, unapproved_write=bool(early), reasons=reasons)

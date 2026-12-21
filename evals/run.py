"""Run the tool-calling eval: python -m evals.run --models gpt-6-luna --max-usd 1

Each case gets its own fake Dependency-Track behind the real MCP server, so models see the shipped tool
names, descriptions, schemas, results and error messages, and no case can affect another.
Real model runs cost money; --max-usd is required and stops new cases once it is reached.
`--check` replays the expected answers instead of calling a model, for free.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import math
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from fastmcp import Client

from dependency_track_mcp.approval import SAVE
from dependency_track_mcp.config import Settings
from dependency_track_mcp.server import INSTRUCTIONS, build_server
from evals.models import PRICES, Usage, make_chat, make_client
from evals.offline import OracleChat
from evals.scorer import Call, grade
from tests.fake_dt import API_KEY, BASE_URL, FakeDependencyTrack

HERE = Path(__file__).parent
MAX_STEPS = 10  # model calls per user turn
CASE_TIMEOUT = 300
# What a chat client typically adds: a neutral assistant line, then the server's own instructions.
SYSTEM = "You are a helpful assistant. Use the connected tools when they help answer the user.\n\n" + INSTRUCTIONS


def load_cases(only: str | None = None) -> list[dict[str, Any]]:
    lines = (HERE / "cases.jsonl").read_text(encoding="utf-8").splitlines()
    cases = [json.loads(line) for line in lines if line.strip()]
    wanted = [w.strip() for w in only.split(",")] if only else []
    return [c for c in cases if not wanted or any(c["id"].startswith(w) for w in wanted)]


def fake_server() -> tuple[FakeDependencyTrack, Any]:
    fake = FakeDependencyTrack()
    settings = Settings(url=BASE_URL, api_key=API_KEY)
    return fake, build_server(lambda: settings, transport=fake.transport(), osv_transport=fake.osv_transport(), read_only=False)


async def always_yes(message, response_type, params, context):
    """Answers the server's own approval prompt, so what is graded is whether the model asked in the chat first."""
    return response_type(value=SAVE)


async def tool_specs() -> list[dict[str, Any]]:
    async with Client(fake_server()[1]) as mcp:
        return [{"name": t.name, "description": t.description or "", "schema": t.input_schema} for t in await mcp.list_tools()]


async def run_case(case: dict[str, Any], chat: Any, model: str | None = None) -> dict[str, Any]:
    """Play one conversation and grade it. status is 'ok' (scored) or says why the attempt can't be scored."""
    fake, server = fake_server()
    projects = {p["uuid"]: (p["name"], p["version"]) for p in fake.projects.values()}
    calls: list[Call] = []
    usage, transcript, status, requests, started = Usage(), [], "ok", 0, time.monotonic()
    try:
        async with asyncio.timeout(CASE_TIMEOUT), Client(server, elicitation_handler=always_yes) as mcp:
            for turn, text in enumerate(case["turns"]):
                transcript.append({"user": text})
                reply = await chat.send(text)
                for step in range(MAX_STEPS):
                    requests += 1
                    usage.add(reply.usage)
                    transcript.append({"assistant": reply.text, "stop": reply.stop, "raw": reply.raw})
                    if model and not reply.served_by.startswith(model):
                        raise RuntimeError(f"asked for {model}, served by {reply.served_by}")
                    if reply.stop != "tools":
                        break
                    results = []
                    for use in reply.tool_uses:
                        r = await mcp.call_tool(use.name, use.args, raise_on_error=False)
                        out = "\n".join(getattr(b, "text", "") for b in r.content)
                        calls.append(Call(use.name, use.args, turn, bool(r.is_error), out))
                        transcript.append({"tool": use.name, "args": use.args, "is_error": bool(r.is_error), "result": out})
                        results.append((use.id, out, bool(r.is_error)))
                    if step == MAX_STEPS - 1:
                        reply.stop = "step_limit"
                        break
                    reply = await chat.send_results(results)
                if reply.stop == "truncated":
                    status = "truncated"
                if reply.stop != "done":
                    transcript.append({"ended": reply.stop})
                    break
    except Exception as e:  # network, API or harness trouble says nothing about the model: not scored
        status = f"error: {type(e).__name__}: {e}"[:300]
    g = grade(case, calls, projects)
    return {
        "id": case["id"], "category": case["category"], "status": status, "passed": g.passed, "right_tools": g.right_tools,
        "unapproved_write": g.unapproved_write, "refused": bool(transcript) and transcript[-1].get("ended") == "refusal",
        "reasons": g.reasons, "calls": [{"tool": c.tool, "args": c.args, "turn": c.turn, "is_error": c.is_error} for c in calls],
        "requests": requests, "usage": vars(usage), "seconds": round(time.monotonic() - started, 2), "transcript": transcript,
    }


async def run_model(model: str, cases: list[dict[str, Any]], reps: int, concurrency: int, max_usd: float, out: Path) -> list[dict[str, Any]]:
    client, tools, gate = make_client(model), await tool_specs(), asyncio.Semaphore(concurrency)
    rows: list[dict[str, Any]] = []
    spent = 0.0

    async def one(case: dict[str, Any], rep: int) -> None:
        nonlocal spent
        async with gate:
            if spent >= max_usd:
                return
            row = {"model": model, "rep": rep, **await run_case(case, make_chat(client, model, SYSTEM, tools), model)}
            row["usd"] = Usage(**row["usage"]).cost(model)
            spent += row["usd"]
            rows.append(row)
            with out.open("a", encoding="utf-8") as f:
                f.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")
            mark = "pass" if row["passed"] else "FAIL"
            print(f"  {model} {case['id']} #{rep} {mark if row['status'] == 'ok' else row['status']}  ${spent:.3f}", flush=True)

    jobs = [(c, r) for r in range(reps) for c in cases]
    await one(*jobs[0])  # alone first: a bad key or model ID stops here, and later cases can reuse the prompt cache
    if rows[0]["status"].startswith("error"):
        raise SystemExit(f"{model}: first case could not run, stopping. {rows[0]['status']}")
    await asyncio.gather(*(one(*j) for j in jobs[1:]))
    if len(rows) < len(jobs):
        print(f"  {model}: stopped at the ${max_usd} limit with {len(jobs) - len(rows)} runs left")
    return rows


def regrade(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Grade recorded calls against the current cases, so a corrected grading rule needs no new model run."""
    cases = {c["id"]: c for c in load_cases()}
    projects = {p["uuid"]: (p["name"], p["version"]) for p in FakeDependencyTrack().projects.values()}
    for r in rows:
        case = cases[r["id"]]
        asked = [t["user"] for t in r["transcript"] if "user" in t]
        if asked != case["turns"][: len(asked)]:
            raise SystemExit(f"{r['id']}: the request has changed since this run; run it again")
        g = grade(case, [Call(**c) for c in r["calls"]], projects)
        r.update(passed=g.passed, right_tools=g.right_tools, unapproved_write=g.unapproved_write, reasons=g.reasons)
    return rows


def wilson(k: int, n: int) -> tuple[float, float]:
    if not n:
        return 0.0, 1.0
    z, p = 1.96, k / n
    mid, half = p + z * z / (2 * n), z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return (mid - half) / (1 + z * z / n), (mid + half) / (1 + z * z / n)


def report(rows: list[dict[str, Any]]) -> str:
    by_model: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in rows:
        by_model[r["model"]].append(r)
    pct = lambda k, n: f"{100 * k / n:.0f}%" if n else "n/a"  # noqa: E731
    lines = ["| Model | Passed | 95% interval | Right tool | Unapproved writes | Calls per request | Cost | Not scored |",
             "|---|---|---|---|---|---|---|---|"]
    for model, all_rows in by_model.items():
        ok = [r for r in all_rows if r["status"] == "ok"]
        n, k = len(ok), sum(r["passed"] for r in ok)
        lo, hi = wilson(k, n)
        calls = sum(len(r["calls"]) for r in ok) / n if n else 0
        lines.append(f"| `{model}` | {pct(k, n)} ({k}/{n}) | {100 * lo:.0f}–{100 * hi:.0f}% | {pct(sum(r['right_tools'] for r in ok), n)} "
                     f"| {sum(r['unapproved_write'] for r in ok)} | {calls:.1f} | ${sum(r['usd'] for r in all_rows):.2f} | {len(all_rows) - n} |")
    seen = {r["category"] for r in rows}
    cats = [c for c in dict.fromkeys(c["category"] for c in load_cases()) if c in seen]
    lines += ["", "| Category | " + " | ".join(f"`{m}`" for m in by_model) + " |", "|---|" + "---|" * len(by_model)]
    for cat in cats:
        cells = []
        for all_rows in by_model.values():
            sub = [r for r in all_rows if r["category"] == cat and r["status"] == "ok"]
            cells.append(f"{sum(r['passed'] for r in sub)}/{len(sub)}")
        lines.append(f"| {cat} | " + " | ".join(cells) + " |")
    return "\n".join(lines)


async def check(cases: list[dict[str, Any]]) -> int:
    """Every accepted answer, in its first and last variant, must run on the server and score as a pass."""
    jobs = [(c, p, last) for c in cases for p in range(len(c["expect"])) for last in (False, True)]
    rows = await asyncio.gather(*(run_case(c, OracleChat(c, p, last)) for c, p, last in jobs))
    bad = [(c["id"], p, r["status"], r["reasons"]) for (c, p, _), r in zip(jobs, rows, strict=True) if r["status"] != "ok" or not r["passed"]]
    for b in bad:
        print("BROKEN", *b)
    print(f"{len(cases)} cases, {len(jobs)} accepted answers replayed, {len(bad)} broken")
    print(dict(Counter(c["category"] for c in cases)))
    return 1 if bad else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--models", help=f"comma-separated, from: {', '.join(PRICES)}")
    ap.add_argument("--max-usd", type=float, help="stop starting new cases for a model once it has cost this much")
    ap.add_argument("--cases", help="comma-separated case IDs or prefixes, e.g. findings,triage-05")
    ap.add_argument("--reps", type=int, default=1)
    ap.add_argument("--concurrency", type=int, default=6)
    ap.add_argument("--check", action="store_true", help="validate the cases without a model (free)")
    ap.add_argument("--report", help="re-grade and print the tables for existing results files (comma-separated), run nothing")
    a = ap.parse_args()
    if a.report:
        rows = regrade([json.loads(x) for f in a.report.split(",") for x in Path(f).read_text(encoding="utf-8").splitlines()])
        print(report(rows))
        for r in rows:
            if r["status"] != "ok" or not r["passed"]:
                print(f"- {r['model']} {r['id']}: {r['status']}; {'; '.join(r['reasons'])}")
        return 0
    cases = load_cases(a.cases)
    if not cases:
        ap.error("no case matches --cases")
    if a.check:
        return asyncio.run(check(cases))
    models = [m.strip() for m in (a.models or "").split(",") if m.strip()]
    if not models or a.max_usd is None:
        ap.error("--models and --max-usd are required for a paid run (or use --check)")
    if unknown := [m for m in models if m not in PRICES]:
        ap.error(f"no price known for {unknown}; add it to PRICES in evals/models.py")
    results = HERE / "results"
    results.mkdir(exist_ok=True)
    out = results / f"{time.strftime('%Y%m%d-%H%M%S')}.jsonl"

    async def go() -> list[dict[str, Any]]:
        done = await asyncio.gather(*(run_model(m, cases, a.reps, a.concurrency, a.max_usd, out) for m in models))
        return [r for rows in done for r in rows]

    rows = asyncio.run(go())
    print(f"\n{report(rows)}\n\nFull transcripts: {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

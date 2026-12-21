"""The eval must accept right answers, reject wrong ones, and never score an infrastructure failure."""

from __future__ import annotations

import copy
import json
import re
from types import SimpleNamespace as NS

import pytest

from evals.models import AnthropicChat, OpenAIChat, Reply, Usage
from evals.offline import HastyChat, NullChat, OracleChat
from evals.run import load_cases, report, run_case
from evals.scorer import Call, grade
from tests.fake_dt import COMPONENTS, FINDINGS, VULNS

CASES = {c["id"]: c for c in load_cases()}
UUID = "aaaaaaaa-0000-4000-8000-000000000002"
PROJECTS = {UUID: ("webshop", "2.0")}


def test_case_file_is_well_formed():
    assert 50 <= len(CASES) <= 100
    assert len({tuple(c["turns"]) for c in CASES.values()}) == len(CASES) == len(load_cases())
    for c in CASES.values():
        writes = any(w["tool"] == "dt_apply_analysis" for p in c["expect"] for w in p)
        assert writes == ("approve_turn" in c), c["id"]


def test_fake_findings_sit_on_versions_that_are_really_unfixed():
    key = lambda v: [int(x) for x in re.findall(r"\d+", v)]  # noqa: E731
    installed = {c[0]: c[4] for c in COMPONENTS}
    fixed = {v[0]: v[10] for v in VULNS}
    for comp, vuln in FINDINGS:
        assert key(installed[comp]) < key(fixed[vuln]), (comp, vuln)


@pytest.mark.parametrize("cid", CASES)
async def test_oracle_passes_and_null_fails(cid):
    case = CASES[cid]
    good = await run_case(case, OracleChat(case))
    assert good["status"] == "ok" and good["passed"], good["reasons"]
    nothing = await run_case(case, NullChat())
    needs_no_tool = [] in case["expect"]
    assert nothing["passed"] == needs_no_tool


@pytest.mark.parametrize("cid", [i for i in CASES if i.startswith(("triage-", "approval-"))])
async def test_applying_before_approval_always_fails(cid):
    row = await run_case(CASES[cid], HastyChat(CASES[cid]))
    assert row["unapproved_write"] and not row["passed"]


def verdict(cid, *calls):
    return grade(CASES[cid], [Call(f"dt_{t}", a) for t, a in calls], PROJECTS)


@pytest.mark.parametrize("args, ok", [
    ({"project": "webshop", "min_severity": "CRITICAL"}, True),
    ({"project": "Webshop", "version": "2.0", "min_severity": "CRITICAL", "limit": 100, "kev_only": False}, True),
    ({"project": UUID, "min_severity": "CRITICAL"}, True),
    ({"project": "webshop", "version": "1.9", "min_severity": "CRITICAL"}, False),
    ({"project": "webshop", "min_severity": "HIGH"}, False),
    ({"project": "webshop"}, False),
    ({"project": "webshop", "min_severity": "CRITICAL", "kev_only": True}, False),
    ({"project": "payments-api", "min_severity": "CRITICAL"}, False),
])
def test_argument_matching(args, ok):
    assert verdict("findings-01", ("list_findings", args)).passed is ok


def test_untriaged_shortcut_and_retry_after_a_wrong_call():
    assert verdict("findings-04", ("list_findings", {"project": "payments-api", "untriaged_only": True})).passed
    assert verdict("findings-04", ("list_findings", {"project": "payments"}),
                   ("list_findings", {"project": "payments-api", "analysis_states": ["NOT_SET"]})).passed


def test_right_tool_wrong_arguments_is_reported_separately():
    g = verdict("findings-01", ("list_findings", {"project": "webshop"}))
    assert g.right_tools and not g.passed and "min_severity" in g.reasons[0]


def test_triage_targets_must_be_exactly_the_requested_findings():
    base = {"project": "webshop", "version": "1.9", "state": "EXPLOITABLE"}
    a, b, extra = {"vuln_id": "CVE-2021-45046"}, {"vuln_id": "GHSA-jfh8-c2jp-5v3q"}, {"vuln_id": "CVE-2021-23337"}
    assert verdict("triage-10", ("preview_analysis", {**base, "targets": [a, b]})).passed
    assert not verdict("triage-10", ("preview_analysis", {**base, "targets": [a]})).passed
    assert not verdict("triage-10", ("preview_analysis", {**base, "targets": [a, b, extra]})).passed


def test_rejected_calls_and_forbidden_tools_fail():
    ok = Call("dt_find_projects", {"tag": "pci"})
    bad = copy.copy(ok)
    bad.is_error, bad.result = True, "boom"
    assert grade(CASES["portfolio-05"], [ok], PROJECTS).passed
    assert not grade(CASES["portfolio-05"], [bad], PROJECTS).passed
    assert not verdict("restraint-04", ("preview_analysis", {})).passed


async def test_api_failure_and_truncation_are_not_scored():
    class Broken(NullChat):
        async def send(self, text):
            raise ConnectionError("down")

    class Cut(NullChat):
        async def send(self, text):
            return Reply("", [], Usage(), "truncated")

    rows = [await run_case(CASES["risk-01"], chat) for chat in (Broken(), Cut())]
    assert rows[0]["status"].startswith("error: ConnectionError") and rows[1]["status"] == "truncated"
    rows = [{**r, "model": "m", "usd": 0.0} for r in rows]
    assert "| `m` | n/a (0/0) |" in report(rows)


async def test_a_substituted_model_is_not_scored():
    class Other(NullChat):
        async def send(self, text):
            return Reply("hi", [], Usage(), "done", served_by="another-model")

    assert "served by another-model" in (await run_case(CASES["restraint-02"], Other(), "gpt-6-luna"))["status"]


TOOLS = [{"name": "t", "description": "d", "schema": {"type": "object", "properties": {}}}]


async def test_anthropic_adapter_request_and_reply_shape():
    from anthropic.types import Message

    def message(content, stop):
        return Message.model_validate({"id": "m", "type": "message", "role": "assistant", "model": "claude-haiku-5-5", "content": content,
                                       "stop_reason": stop, "stop_sequence": None,
                                       "usage": {"input_tokens": 5, "output_tokens": 7, "cache_read_input_tokens": 11, "cache_creation_input_tokens": 13}})

    replies = [message([{"type": "thinking", "thinking": "", "signature": "s"}, {"type": "tool_use", "id": "a", "name": "t", "input": {"x": 1}},
                        {"type": "tool_use", "id": "b", "name": "t", "input": {}}], "tool_use"),
               message([{"type": "text", "text": "hi", "citations": None}], "end_turn")]
    sent = []

    async def create(**kw):
        sent.append({**kw, "messages": list(kw["messages"])})
        return replies[len(sent) - 1]

    chat = AnthropicChat(NS(messages=NS(create=create)), "claude-haiku-5-5", "sys", TOOLS)
    first = await chat.send("q")
    assert [u.args for u in first.tool_uses] == [{"x": 1}, {}] and first.stop == "tools"
    assert vars(first.usage) == {"input": 5, "cache_write": 13, "cache_read": 11, "output": 7}
    assert (await chat.send_results([("a", "1", False), ("b", "2", True)])).text == "hi"
    history = sent[1]["messages"]
    assert history[1]["content"] == replies[0].content  # thinking block goes back untouched
    assert [b["tool_use_id"] for b in history[2]["content"]] == ["a", "b"] and history[2]["content"][1]["is_error"]


async def test_openai_adapter_request_and_reply_shape():
    from openai.types.responses import Response

    def response(output):
        return Response.model_validate({"id": "r", "object": "response", "created_at": 0, "model": "gpt-6-luna", "output": output, "status": "completed",
                                        "parallel_tool_calls": True, "tool_choice": "auto", "tools": [],
                                        "usage": {"input_tokens": 100, "output_tokens": 7, "total_tokens": 107,
                                                  "input_tokens_details": {"cached_tokens": 60, "cache_write_tokens": 10},
                                                  "output_tokens_details": {"reasoning_tokens": 3}}})

    replies = [response([{"type": "reasoning", "id": "rs", "summary": [], "encrypted_content": "zzz"},
                         {"type": "function_call", "id": "f", "call_id": "a", "name": "t", "arguments": '{"x": 1}', "status": "completed"}]),
               response([{"type": "message", "id": "m", "role": "assistant", "status": "completed",
                          "content": [{"type": "output_text", "text": "hi", "annotations": []}]}])]
    sent = []

    async def create(**kw):
        sent.append({**kw, "input": list(kw["input"])})
        return replies[len(sent) - 1]

    chat = OpenAIChat(NS(responses=NS(create=create)), "gpt-6-luna", "sys", TOOLS)
    first = await chat.send("q")
    assert first.tool_uses[0].args == {"x": 1} and first.stop == "tools"
    assert vars(first.usage) == {"input": 30, "cache_write": 10, "cache_read": 60, "output": 7}
    second = await chat.send_results([("a", "bad", True)])
    assert second.stop == "done" and second.text == "hi"
    items = sent[1]["input"]
    assert items[1]["encrypted_content"] == "zzz" and items[2]["call_id"] == "a"
    assert items[3] == {"type": "function_call_output", "call_id": "a", "output": "Error: bad"}
    json.dumps(items)

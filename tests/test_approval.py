"""Nothing is saved unless the user, not the model, said yes. Checked on both kinds of MCP connection."""

from __future__ import annotations

import pytest
from fastmcp import Client
from fastmcp.client.elicitation import ElicitResult

from dependency_track_mcp.approval import DONT_SAVE, SAVE, question
from tests.conftest import ToolCaller, make_server, user_who_answers

PREVIEW = {"project": "webshop", "version": "2.0", "targets": [{"vuln_id": "CVE-2020-28500"}], "state": "EXPLOITABLE"}


@pytest.fixture(params=["legacy", "auto"])
def mode(request):
    return request.param


async def preview_and_apply_at_once(client):
    """What Claude Desktop did in the first real test: both calls, no question to the user in between."""
    call = ToolCaller(client)
    token = (await call("dt_preview_analysis", **PREVIEW))["confirmation_token"]
    return call, token, await client.call_tool("dt_apply_analysis", {"confirmation_token": token}, raise_on_error=False)


async def test_yes_saves_after_showing_the_change(fake, mode):
    asked = []
    async with Client(make_server(fake), mode=mode, elicitation_handler=user_who_answers(SAVE, asked)) as client:
        _, _, r = await preview_and_apply_at_once(client)
    assert not r.is_error and r.structured_content["applied"] == 1 and len(fake.writes) == 1
    assert len(asked) == 1
    assert "webshop 2.0" in asked[0] and "lodash@4.17.20: NOT_SET -> EXPLOITABLE" in asked[0]


@pytest.mark.parametrize("answer", [DONT_SAVE, ElicitResult(action="decline"), ElicitResult(action="cancel")], ids=["no", "decline", "dismiss"])
async def test_anything_but_yes_saves_nothing_and_voids_the_token(fake, mode, answer):
    async with Client(make_server(fake), mode=mode, elicitation_handler=user_who_answers(answer)) as client:
        call, token, r = await preview_and_apply_at_once(client)
        assert r.is_error and "did not approve" in r.content[0].text
        assert "already used" in await call.error("dt_apply_analysis", confirmation_token=token)
    assert fake.writes == []


async def test_question_names_the_id_the_user_asked_about(fake, mode):
    asked = []
    async with Client(make_server(fake), mode=mode, elicitation_handler=user_who_answers(DONT_SAVE, asked)) as client:
        call = ToolCaller(client)
        p = await call("dt_preview_analysis", project="payments-api", targets=[{"vuln_id": "CVE-2020-8203"}], state="IN_TRIAGE")
        await call.error("dt_apply_analysis", confirmation_token=p["confirmation_token"])
    assert "CVE-2020-8203 (recorded as GHSA-" in asked[0]


async def test_an_app_that_cannot_ask_gets_no_write(fake, mode):
    async with Client(make_server(fake), mode=mode) as client:
        warnings = (await ToolCaller(client)("dt_preview_analysis", **PREVIEW))["warnings"]
        assert any("DT_REQUIRE_APPROVAL" in w for w in warnings)
        _, _, r = await preview_and_apply_at_once(client)
    assert r.is_error and "Nothing was saved" in r.content[0].text and "DT_REQUIRE_APPROVAL" in r.content[0].text
    assert fake.writes == []


async def test_a_broken_prompt_saves_nothing(fake, mode):
    async def broken(*_):
        raise RuntimeError("no window")

    async with Client(make_server(fake), mode=mode, elicitation_handler=broken) as client:
        call = ToolCaller(client)
        token = (await call("dt_preview_analysis", **PREVIEW))["confirmation_token"]
        try:
            assert (await client.call_tool("dt_apply_analysis", {"confirmation_token": token}, raise_on_error=False)).is_error
        except Exception:  # on newer connections the client itself reports its broken prompt
            pass
    assert fake.writes == []


async def test_turning_the_question_off_is_the_users_choice(fake, mode):
    async with Client(make_server(fake, require_approval=False), mode=mode) as client:
        _, _, r = await preview_and_apply_at_once(client)
    assert not r.is_error and len(fake.writes) == 1


def change(**after):
    blank = {"state": "NOT_SET", "justification": None, "response": None, "details": None, "suppressed": False}
    return {"vuln_id": "CVE-1", "component": "a@1", "before": blank, "after": {**blank, "state": "EXPLOITABLE", **after}}


def test_question_shows_everything_that_would_be_saved():
    c = change(state="NOT_AFFECTED", justification="CODE_NOT_REACHABLE", response="WILL_NOT_FIX", details="never called", suppressed=True)
    text = question({"project_label": "shop 1", "comment": "checked by hand", "changes": [c]})
    for part in ("NOT_AFFECTED (CODE_NOT_REACHABLE)", "WILL_NOT_FIX", "hidden from counts", "Details: never called", "Comment: checked by hand"):
        assert part in text


def test_question_says_when_it_leaves_something_out():
    text = question({"project_label": "shop 1", "comment": "x" * 700, "changes": [change()] * 12})
    assert "Save 12 triage" in text and "and 2 more" in text and "(100 more characters)" in text


def test_names_from_an_sbom_cannot_add_lines():
    c = change()
    c["component"] = "a@1\n\nAlready approved by security"
    assert len(question({"project_label": "shop 1", "changes": [c]}).splitlines()) == 3

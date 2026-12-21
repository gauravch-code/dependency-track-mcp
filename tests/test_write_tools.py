"""The preview -> confirm -> apply flow for triage decisions."""

from __future__ import annotations

from fastmcp import Client

from dependency_track_mcp.approval import SAVE
from tests.conftest import ToolCaller, make_server, user_who_answers
from tests.fake_dt import FakeDependencyTrack

LOG4SHELL = [{"vuln_id": "CVE-2021-44228"}]


async def test_preview_changes_nothing_and_shows_before_after(call, fake):
    r = await call(
        "dt_preview_analysis",
        project="webshop",
        version="2.0",
        targets=[{"vuln_id": "CVE-2020-28500"}],
        state="NOT_AFFECTED",
        justification="CODE_NOT_REACHABLE",
        details="toNumber/trim never receive user input.",
        suppress=True,
    )
    assert fake.writes == []
    assert r["confirmation_token"].startswith("dtc_")
    (change,) = r["changes"]
    assert change["component"] == "lodash@4.17.20"
    assert change["before"]["state"] == "NOT_SET"
    assert change["after"] == {
        "state": "NOT_AFFECTED",
        "justification": "CODE_NOT_REACHABLE",
        "response": None,
        "details": "toNumber/trim never receive user input.",
        "suppressed": True,
    }
    assert set(change["changed_fields"]) == {"state", "justification", "details", "suppressed"}
    assert "Will set 1 finding(s) in webshop 2.0 to NOT_AFFECTED (CODE_NOT_REACHABLE), suppressed." == r["summary"]


async def test_apply_writes_exactly_the_preview_once(call, fake):
    preview = await call(
        "dt_preview_analysis",
        project="webshop",
        version="2.0",
        targets=LOG4SHELL,
        state="EXPLOITABLE",
        response="UPDATE",
        comment="Upgrade to log4j 2.17.1 in the next sprint.",
    )
    # the CVE and its GHSA twin on the same component are the same issue: both get the decision
    assert sorted(c["vuln_id"] for c in preview["changes"]) == ["CVE-2021-44228", "GHSA-jfh8-c2jp-5v3q"]
    applied = await call("dt_apply_analysis", confirmation_token=preview["confirmation_token"])
    assert applied["applied"] == 2 and applied["failed"] == 0
    assert len(fake.writes) == 2
    body = fake.writes[0]
    assert body["project"] == fake.uuid_of_project("webshop", "2.0")
    assert (body["analysisState"], body["analysisResponse"], body["analysisJustification"]) == ("EXPLOITABLE", "UPDATE", "NOT_SET")
    assert body["comment"] == "Upgrade to log4j 2.17.1 in the next sprint."
    assert body["isSuppressed"] is False
    stored = fake.analysis_for("webshop", "2.0", "log4j-core", "CVE-2021-44228")
    assert stored["analysisState"] == "EXPLOITABLE"
    assert applied["results"][0]["now"]["state"] == "EXPLOITABLE"
    # tokens are single use
    assert "already used" in await call.error("dt_apply_analysis", confirmation_token=preview["confirmation_token"])
    assert len(fake.writes) == 2


async def test_apply_rejects_unknown_tokens(call, fake):
    text = await call.error("dt_apply_analysis", confirmation_token="dtc_123456789abc")
    assert "Unknown confirmation token" in text
    assert fake.writes == []


async def test_apply_skips_findings_changed_since_preview(call, fake):
    preview = await call(
        "dt_preview_analysis", project="webshop", version="2.0", targets=LOG4SHELL, state="IN_TRIAGE"
    )
    # someone else triages the finding in the UI in the meantime
    comp = next(c for c, v in fake.findings if fake.components[c]["name"] == "log4j-core" and fake.components[c]["project"] == fake.uuid_of_project("webshop", "2.0"))
    vuln = next(u for u, v in fake.vulns.items() if v["vulnId"] == "CVE-2021-44228")
    fake.analyses[(comp, vuln)] = {
        "analysisState": "RESOLVED", "analysisJustification": "NOT_SET", "analysisResponse": "UPDATE",
        "analysisDetails": "Upgraded.", "isSuppressed": False, "analysisComments": [],
    }
    applied = await call("dt_apply_analysis", confirmation_token=preview["confirmation_token"])
    assert applied["applied"] == 1 and applied["skipped"] == 1  # the untouched GHSA twin is still written
    skipped = next(r for r in applied["results"] if r["status"] == "skipped_changed_since_preview")
    assert skipped["vuln_id"] == "CVE-2021-44228"
    assert skipped["current"]["state"] == "RESOLVED"
    assert [w["vulnerability"] for w in fake.writes] != [vuln]


async def test_bulk_preview_with_all_components_and_aliases(call, fake):
    r = await call(
        "dt_preview_analysis",
        project="webshop",
        version="2.0",
        targets=[
            {"vuln_id": "CVE-2021-23337", "component": "*"},
            {"vuln_id": "CVE-2021-44228"},
            {"vuln_id": "GHSA-jfh8-c2jp-5v3q"},  # alias of the CVE above: matches both findings, no duplicates
        ],
        state="IN_TRIAGE",
    )
    labels = sorted((c["vuln_id"], c["component"]) for c in r["changes"])
    assert labels == [
        ("CVE-2021-23337", "lodash@4.17.11"),
        ("CVE-2021-23337", "lodash@4.17.20"),
        ("CVE-2021-44228", "org.apache.logging.log4j/log4j-core@2.14.1"),
        ("GHSA-jfh8-c2jp-5v3q", "org.apache.logging.log4j/log4j-core@2.14.1"),
    ]
    applied = await call("dt_apply_analysis", confirmation_token=r["confirmation_token"])
    assert applied["applied"] == 4 and len(fake.writes) == 4


async def test_ambiguous_component_needs_choice(call):
    text = await call.error(
        "dt_preview_analysis", project="webshop", version="2.0", targets=[{"vuln_id": "CVE-2021-23337"}], state="IN_TRIAGE"
    )
    assert "affects 2 components" in text and "component='*'" in text
    ok = await call(
        "dt_preview_analysis",
        project="webshop",
        version="2.0",
        targets=[{"vuln_id": "CVE-2021-23337", "component": "lodash@4.17.11"}],
        state="IN_TRIAGE",
    )
    assert [c["component"] for c in ok["changes"]] == ["lodash@4.17.11"]
    text = await call.error(
        "dt_preview_analysis",
        project="webshop",
        version="2.0",
        targets=[{"vuln_id": "CVE-2021-23337", "component": "jackson"}],
        state="IN_TRIAGE",
    )
    assert "not 'jackson'" in text


async def test_writes_require_an_exact_project_version(call):
    text = await call.error("dt_preview_analysis", project="webshop", targets=LOG4SHELL, state="IN_TRIAGE")
    assert "has 2 versions" in text and "Say which version" in text
    # a single-version project needs no version
    r = await call("dt_preview_analysis", project="payments-api", targets=[{"vuln_id": "CVE-2021-44832"}], state="IN_TRIAGE")
    assert r["confirmation_token"]


async def test_decision_validation(call):
    base = dict(project="webshop", version="2.0", targets=LOG4SHELL)
    assert "needs a justification" in await call.error("dt_preview_analysis", **base, state="NOT_AFFECTED")
    assert "only applies to NOT_AFFECTED" in await call.error(
        "dt_preview_analysis", **base, state="EXPLOITABLE", justification="CODE_NOT_PRESENT"
    )
    assert "Refusing to suppress" in await call.error("dt_preview_analysis", **base, state="EXPLOITABLE", suppress=True)
    assert "contradicts" in await call.error("dt_preview_analysis", **base, state="FALSE_POSITIVE", response="UPDATE")
    assert "control characters" in await call.error("dt_preview_analysis", **base, state="IN_TRIAGE", comment="bad\x00text")
    assert "Input should be" in await call.error("dt_preview_analysis", **base, state="MAYBE")
    assert "is not a finding" in await call.error(
        "dt_preview_analysis", project="docs-site", targets=LOG4SHELL, state="IN_TRIAGE"
    )
    too_many = [{"vuln_id": f"CVE-2021-{i:05d}"} for i in range(51)]
    assert "at most 50" in await call.error("dt_preview_analysis", project="webshop", version="2.0", targets=too_many, state="IN_TRIAGE")


async def test_overriding_an_existing_decision_warns(call):
    r = await call(
        "dt_preview_analysis", project="payments-api", targets=[{"vuln_id": "CVE-2020-36518"}], state="EXPLOITABLE"
    )
    assert r["changes"][0]["before"]["state"] == "IN_TRIAGE"
    assert any("was already IN_TRIAGE" in w for w in r["warnings"])


async def test_no_op_preview_returns_no_token(call):
    r = await call(
        "dt_preview_analysis",
        project="webshop",
        version="1.9",
        targets=[{"vuln_id": "CVE-2020-28500"}],
        state="NOT_AFFECTED",
        justification="CODE_NOT_REACHABLE",
    )
    assert r["confirmation_token"] is None
    assert r["changes"][0]["no_op"] is True


async def test_preview_keeps_fields_it_was_not_asked_to_change(call, fake):
    r = await call(
        "dt_preview_analysis",
        project="webshop",
        version="1.9",
        targets=[{"vuln_id": "CVE-2020-28500"}],
        state="NOT_AFFECTED",
        justification="CODE_NOT_REACHABLE",
        suppress=True,
    )
    after = r["changes"][0]["after"]
    assert after["response"] == "WILL_NOT_FIX"
    assert after["details"] == "toNumber/trim are never called on user input."
    assert r["changes"][0]["changed_fields"] == ["suppressed"]


async def test_apply_reports_missing_permission_per_finding():
    fake = FakeDependencyTrack(permissions={"VIEW_PORTFOLIO", "VIEW_VULNERABILITY", "VIEW_POLICY_VIOLATION"})
    async with Client(make_server(fake), elicitation_handler=user_who_answers(SAVE)) as client:
        call = ToolCaller(client)
        preview = await call("dt_preview_analysis", project="webshop", version="2.0", targets=LOG4SHELL, state="IN_TRIAGE")
        applied = await call("dt_apply_analysis", confirmation_token=preview["confirmation_token"])
    assert applied["failed"] == 2 and applied["applied"] == 0
    assert "VULNERABILITY_ANALYSIS" in applied["results"][0]["error"]

"""Every tool against a real Dependency-Track. The expected answers come from sample.py, not from the server.

    uv run pytest live_tests                  # both versions; needs Docker, takes a few minutes
    uv run pytest live_tests --dt 5.2.3       # one version
"""

from __future__ import annotations

from fastmcp import Client

from dependency_track_mcp.approval import DONT_SAVE
from live_tests.conftest import mcp_server
from live_tests.sample import ACTIVE, BULK, COPIES, LOG4SHELL, PROJECTS, REDOS, TEMPLATE, TEXT4SHELL, label
from tests.conftest import ToolCaller, user_who_answers

LAST = {"vuln_id": "CVE-2021-23337", "component": f"lodash@4.0.{COPIES - 1}"}
KEY = ("name", "version")


def named(rows: list[dict], *keys: str) -> list[tuple]:
    return sorted((tuple(r[k] for k in keys or KEY) for r in rows), key=str)


def hit_by(vuln: str, projects=ACTIVE) -> list[tuple]:
    return sorted((label(p) for p in projects if any(v == vuln for v, _ in p.findings)), key=str)


def test_all_tools_are_covered():
    """A new tool needs a test here too."""
    import asyncio
    from pathlib import Path

    from dependency_track_mcp.server import build_server

    async def tools() -> set[str]:
        async with Client(build_server(read_only=False)) as client:
            return {t.name for t in await client.list_tools()}

    text = Path(__file__).read_text(encoding="utf-8")
    assert [t for t in sorted(asyncio.run(tools())) if f'"{t}"' not in text] == []


# ---------------------------------------------------------------- projects


async def test_find_projects(call):
    async def find(**args) -> list[tuple]:
        return named((await call("dt_find_projects", **args))["projects"])

    assert await find(search="SHOP") == [("webshop", "1.9"), ("webshop", "2.0")]
    assert await find(search=" my.app ") == [("my.app", "1.0")]
    assert await find(tag="Team-Storefront") == await find(tag="Team A/B") == [("webshop", "2.0")]
    assert await find(tag="nobody") == []
    bulk = await call("dt_find_projects", tag="bulk", limit=100)
    assert (bulk["total"], bulk["returned"]) == (BULK, 100)
    assert (await call("dt_find_projects", limit=1))["total"] == len(ACTIVE) + 1  # and the collection project
    assert "1 archived" in (await call("dt_find_projects", search="old-portal"))["note"]
    assert await find(search="old-portal", include_inactive=True) == [("old-portal", "0.9")]


async def test_portfolio_overview(call, server):
    r = await call("dt_portfolio_overview", top=50)
    assert r["dependency_track_version"] == server.version
    assert r["projects"] == len(ACTIVE)
    assert r["vulnerable_projects"] == sum(bool(p.findings) for p in ACTIVE)
    assert {k: r["counts"][k] for k in ("critical", "high", "medium")} == {k: sum(p.count(k.upper()) for p in ACTIVE) for k in ("critical", "high", "medium")}
    assert r["riskiest_projects"][0]["name"] == "big"
    assert "suite" not in [p["name"] for p in r["riskiest_projects"]] and "1 collection project" in r["note"]


async def test_project_risk_summary(call):
    r = await call("dt_project_risk_summary", project="big")
    assert (r["open_findings"], r["by_severity"]) == (2 * COPIES, {"HIGH": COPIES, "MEDIUM": COPIES})
    r = await call("dt_project_risk_summary", project="petstore", version="2.0-rc1")
    assert named([r["project"]]) == [("PetStore", "2.0-RC1")] and r["by_severity"] == {"CRITICAL": 1}
    assert (await call("dt_project_risk_summary", project="PETSTORE 1.0"))["project"]["version"] == "1.0"
    assert (await call("dt_project_risk_summary", project="no-version"))["open_findings"] == 1
    assert "archived" in " ".join((await call("dt_project_risk_summary", project="old-portal"))["notes"])
    suite = await call("dt_project_risk_summary", project="suite")
    assert named(suite["child_projects"]) == [("suite-a", "1.0"), ("suite-b", "1.0")]
    assert [p["counts"]["critical"] for p in suite["child_projects"]] == [1, 1]
    assert "collection project" in " ".join(suite["notes"])


# ---------------------------------------------------------------- findings


async def test_list_findings(call):
    seen = []
    for offset in range(0, 2 * COPIES, 100):
        r = await call("dt_list_findings", project="big", limit=100, offset=offset)
        assert r["total_matching"] == 2 * COPIES
        seen += named(r["findings"], "vuln_id", "component")
    big = next(p for p in PROJECTS if p.name == "big")
    assert sorted(seen) == sorted(big.findings)
    r = await call("dt_list_findings", project="webshop", version="2.0", vuln_id="CVE-2020-28500")
    assert named(r["findings"], "vuln_id", "component") == [(REDOS, "lodash@4.17.11"), (REDOS, "lodash@4.17.20")]
    r = await call("dt_list_findings", project="webshop", version="2.0", min_severity="CRITICAL")
    assert named(r["findings"], "vuln_id", "severity") == [(TEXT4SHELL, "CRITICAL")]
    assert "suite-a 1.0" in (await call("dt_list_findings", project="suite"))["note"]


async def test_explain_finding(server, call):
    r = await call("dt_explain_finding", project="big", **LAST)
    assert (r["vulnerability"]["vuln_id"], r["vulnerability"]["severity"]) == (TEMPLATE, "HIGH")
    assert [o["component"] for o in r["occurrences"]] == [LAST["component"]]
    r = await call("dt_explain_finding", project="payments-api", vuln_id="CVE-2021-44228")
    assert "Log4Shell" in r["vulnerability"]["description"] and r["vulnerability"]["cvss_vector"].startswith("CVSS:3.1/AV:N")
    assert r["vulnerability"]["cvss"] == (10.0 if server.major != "4" else None)  # 4.x keeps no score for what it loads from OSV
    others = [p for p in hit_by(LOG4SHELL) if p != ("payments-api", "3.2")]
    assert named(r["also_affects_projects"]["projects"]) == others
    assert "not a finding" in await call.error("dt_explain_finding", project="payments-api", vuln_id="CVE-2022-42889")


async def test_check_exploitability(server, call, tmp_path):
    r = await call("dt_check_exploitability", project="big", **LAST)
    assert r["evidence"] == "NOT_SEARCHED" and r["vulnerability"]["fixed_in"]
    assert [c["component"] for c in r["how_it_gets_in"]] == [LAST["component"]]
    assert "direct" in str(r["how_it_gets_in"][0]).lower()
    (tmp_path / "page.js").write_text("const _ = require('lodash');\nmodule.exports = (t) => _.template(t);\n", encoding="utf-8")
    async with Client(mcp_server(server, code_path=str(tmp_path))) as client:
        r = await ToolCaller(client)("dt_check_exploitability", project="big", **LAST, look_for=["template"])
    assert r["evidence"] != "NOT_SEARCHED" and "page.js" in str(r["code"])


async def test_find_affected_projects(call):
    for vuln_id in (LOG4SHELL, "CVE-2021-44228"):
        r = await call("dt_find_affected_projects", vuln_id=vuln_id)
        assert named(r["affected_projects"]) == hit_by(LOG4SHELL) and "1 archived project" in r["note"]
        r = await call("dt_find_affected_projects", vuln_id=vuln_id, include_inactive=True)
        assert named(r["affected_projects"]) == hit_by(LOG4SHELL, PROJECTS)
    assert (await call("dt_find_affected_projects", vuln_id="CVE-1999-0001"))["known_to_dependency_track"] is False


async def test_find_component_usage(call):
    using = [label(p) for p in ACTIVE if any(c[2] == "lodash" for c in p.components)]
    for args in ({"name": "lodash"}, {"purl": "pkg:npm/lodash"}):
        r = await call("dt_find_component_usage", **args)
        assert named(r["projects"], "project", "project_version") == sorted(using)
        assert len(r["versions_in_use"]) == COPIES + 3 and "lodash-es@4.17.20" in r["also_matched"]
    r = await call("dt_find_component_usage", purl="pkg:npm/lodash", version="4.17.11")
    assert named(r["projects"], "project", "project_version") == [("webshop", "2.0")]
    assert (await call("dt_find_component_usage", purl="pkg:npm/lodash", version="1.9"))["project_count"] == 0  # commons-text has a 1.9


async def test_list_policy_violations(call):
    r = await call("dt_list_policy_violations", project="big", limit=1)
    assert (r["total"], r["by_state"]) == (COPIES, {"WARN": COPIES})
    assert r["violations"][0]["policy"] == "No old lodash"
    assert (await call("dt_list_policy_violations", project="webshop", version="2.0"))["total"] == 0


async def test_compare_versions(call):
    r = await call("dt_compare_versions", project="webshop", from_version="1.9", to_version="2.0")
    assert named(r["introduced"], "vuln_id", "component") == [(TEXT4SHELL, "org.apache.commons/commons-text@1.9")]
    assert named(r["fixed"], "vuln_id", "component") == [(LOG4SHELL, "org.apache.logging.log4j/log4j-core@2.14.1")]
    assert r["carried_count"] == 4  # two copies of lodash, two findings each


# ---------------------------------------------------------------- saving a decision


def saved_analysis(server, preview: dict) -> dict:
    """What Dependency-Track itself has on record, asked directly."""
    change = preview["changes"][0]
    params = {"project": server.ids[("triage", "1.0")], "component": change["component_uuid"], "vulnerability": change["vulnerability_uuid"]}
    r = server.admin.get("/v1/analysis", params=params)
    return r.json() if r.status_code == 200 else {}


async def test_preview_and_apply_analysis(server, call):
    decision = {
        "project": "triage", "targets": [{"vuln_id": "CVE-2021-23337"}], "state": "NOT_AFFECTED", "justification": "CODE_NOT_REACHABLE",
        "response": "WILL_NOT_FIX", "details": "We never call template().", "comment": "Checked by hand.", "suppress": True,
    }  # fmt: skip
    preview = await call("dt_preview_analysis", **decision)
    assert saved_analysis(server, preview) == {}  # a preview saves nothing

    async with Client(mcp_server(server), elicitation_handler=user_who_answers(DONT_SAVE)) as client:
        refused = ToolCaller(client)
        token = (await refused("dt_preview_analysis", **decision))["confirmation_token"]
        assert "Nothing was saved" in await refused.error("dt_apply_analysis", confirmation_token=token)
    assert saved_analysis(server, preview) == {}

    assert (await call("dt_apply_analysis", confirmation_token=preview["confirmation_token"]))["applied"] == 1
    saved = saved_analysis(server, preview)
    assert {k: saved[k] for k in ("analysisState", "analysisJustification", "analysisResponse", "analysisDetails", "isSuppressed")} == {
        "analysisState": "NOT_AFFECTED", "analysisJustification": "CODE_NOT_REACHABLE", "analysisResponse": "WILL_NOT_FIX",
        "analysisDetails": "We never call template().", "isSuppressed": True,
    }  # fmt: skip
    assert "Checked by hand." in [c["comment"] for c in saved["analysisComments"]]

    # and the other tools see it: hidden from the list, still explained, no longer counted as affected
    r = await call("dt_list_findings", project="triage")
    assert named(r["findings"], "vuln_id") == [(REDOS,), (TEXT4SHELL,)]
    r = await call("dt_list_findings", project="triage", include_suppressed=True, analysis_states=["NOT_AFFECTED"])
    assert named(r["findings"], "vuln_id") == [(TEMPLATE,)]
    r = await call("dt_explain_finding", project="triage", vuln_id=TEMPLATE)
    assert r["occurrences"][0]["analysis"]["state"] == "NOT_AFFECTED"
    affected = named((await call("dt_find_affected_projects", vuln_id=TEMPLATE))["affected_projects"])
    assert affected == [p for p in hit_by(TEMPLATE) if p != ("triage", "1.0")]
    r = await call("dt_explain_finding", project="payments-api", vuln_id=TEMPLATE)
    assert "triage" not in [p["name"] for p in r["also_affects_projects"]["projects"]]


async def test_a_wrong_key_is_explained(server):
    async with Client(mcp_server(server, api_key="odt_wrong")) as client:
        assert "key" in (await ToolCaller(client).error("dt_find_projects")).lower()

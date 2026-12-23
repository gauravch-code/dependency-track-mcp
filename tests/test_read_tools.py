"""Read tools, end to end through the MCP protocol against the fake Dependency-Track."""

from __future__ import annotations

from fastmcp import Client

from tests.conftest import ToolCaller, make_server
from tests.fake_dt import FakeDependencyTrack


async def test_tool_list_and_annotations(call):
    tools = {t.name: t for t in await call.client.list_tools()}
    assert len(tools) == 12
    assert tools["dt_list_findings"].annotations.read_only_hint is True
    assert tools["dt_apply_analysis"].annotations.read_only_hint is False
    for t in tools.values():
        assert t.description and len(t.description) > 40, t.name
        for name, prop in t.input_schema["properties"].items():
            assert prop.get("description") or "$ref" in prop or "anyOf" in prop, f"{t.name}.{name} lacks a description"


async def test_read_only_mode_hides_write_tools():
    async with Client(make_server(FakeDependencyTrack(), read_only=True)) as client:
        names = {t.name for t in await client.list_tools()}
    assert len(names) == 10
    assert not names & {"dt_preview_analysis", "dt_apply_analysis"}


async def test_missing_configuration_is_a_tool_error_not_a_crash(fake):
    from dependency_track_mcp.config import Settings
    from dependency_track_mcp.server import build_server

    server = build_server(lambda: Settings.from_env({}), transport=fake.transport(), read_only=False)
    async with Client(server) as client:
        text = await ToolCaller(client).error("dt_find_projects")
    assert "DT_URL is not set" in text


async def test_find_projects_filters(call):
    r = await call("dt_find_projects")
    assert r["total"] == 4  # legacy-portal is inactive
    assert {p["name"] for p in r["projects"]} == {"webshop", "payments-api", "docs-site"}
    webshop2 = next(p for p in r["projects"] if p["version"] == "2.0")
    # Dependency-Track's own metrics count the CVE and its GHSA twin separately
    assert webshop2["counts"]["critical"] == 4 and webshop2["is_latest"] is True
    assert (await call("dt_find_projects", search="web"))["total"] == 2
    assert [p["name"] for p in (await call("dt_find_projects", tag="pci"))["projects"]] == ["payments-api"]
    assert (await call("dt_find_projects", include_inactive=True))["total"] == 5
    assert (await call("dt_find_projects", limit=1))["returned"] == 1


async def test_portfolio_overview_ranks_riskiest_first(call):
    r = await call("dt_portfolio_overview", top=3)
    assert r["dependency_track_version"] == "5.2.3"
    assert r["projects"] == 4
    top = r["riskiest_projects"][0]
    assert (top["name"], top["version"]) == ("webshop", "2.0")
    assert len(r["riskiest_projects"]) == 3
    tp = r["triage_progress"]
    assert tp["findings_total"] == tp["triaged"] + tp["untriaged"]


async def test_project_risk_summary_uses_latest_version_and_says_so(call):
    r = await call("dt_project_risk_summary", project="webshop")
    assert r["project"]["version"] == "2.0"
    assert any("using 2.0" in n for n in r["notes"])
    # 7 unsuppressed findings, CVE-2021-44228 and its GHSA merged into one row
    assert r["open_findings"] == 6
    assert r["by_severity"] == {"CRITICAL": 3, "HIGH": 2, "MEDIUM": 1}
    assert r["known_exploited_kev"] == 2
    assert r["untriaged"] == 6
    assert r["top_findings"][0]["priority"] == "P1"
    assert r["top_findings"][0]["kev"] is True
    assert r["policy_violations"]["FAIL"] == 2


async def test_risk_summary_on_dt4_reports_kev_unknown():
    async with Client(make_server(FakeDependencyTrack(version="4.14.8"))) as client:
        r = await ToolCaller(client)("dt_project_risk_summary", project="webshop", version="2.0")
    assert "unknown" in r["known_exploited_kev"]
    # without KEV data, Text4Shell (critical, EPSS 0.97) leads
    assert r["top_findings"][0]["vuln_id"] == "CVE-2022-42889"


async def test_risk_summary_notes_missing_policy_permission():
    fake = FakeDependencyTrack(permissions={"VIEW_PORTFOLIO", "VIEW_VULNERABILITY"})
    async with Client(make_server(fake)) as client:
        r = await ToolCaller(client)("dt_project_risk_summary", project="payments-api")
    assert r["policy_violations"] is None
    assert any("VIEW_POLICY_VIOLATION" in n for n in r["notes"])


async def test_list_findings_filters(call):
    base = dict(project="webshop", version="2.0")
    assert (await call("dt_list_findings", **base))["total_matching"] == 6
    high = await call("dt_list_findings", **base, min_severity="HIGH")
    assert high["total_matching"] == 5
    assert all(f["severity"] in ("CRITICAL", "HIGH") for f in high["findings"])
    with_supp = await call("dt_list_findings", **base, include_suppressed=True)
    assert with_supp["total_matching"] == 7
    jackson = next(f for f in with_supp["findings"] if f["vuln_id"] == "CVE-2020-36518")
    assert jackson["suppressed"] is True and jackson["analysis_state"] == "FALSE_POSITIVE"
    lodash = await call("dt_list_findings", **base, component="lodash")
    assert {f["component"] for f in lodash["findings"]} == {"lodash@4.17.20", "lodash@4.17.11"}
    assert (await call("dt_list_findings", **base, kev_only=True))["total_matching"] == 2
    assert (await call("dt_list_findings", **base, min_epss=0.5))["total_matching"] == 3


async def test_list_findings_matches_aliases_and_reports_duplicates(call):
    r = await call("dt_list_findings", project="webshop", version="2.0", vuln_id="ghsa-jfh8-c2jp-5v3q")
    assert r["total_matching"] == 1
    assert r["findings"][0]["vuln_id"] == "CVE-2021-44228"
    assert r["findings"][0]["also_reported_as"] == ["GHSA-jfh8-c2jp-5v3q"]
    raw = await call("dt_list_findings", project="webshop", version="2.0", merge_aliases=False)
    assert raw["total_matching"] == 7


async def test_list_findings_paging_and_sorting(call):
    page1 = await call("dt_list_findings", project="webshop", version="2.0", limit=4)
    assert page1["returned"] == 4 and page1["next_offset"] == 4
    page2 = await call("dt_list_findings", project="webshop", version="2.0", limit=4, offset=4)
    assert page2["returned"] == 2 and "next_offset" not in page2
    by_epss = await call("dt_list_findings", project="webshop", version="2.0", sort_by="epss")
    epss = [f.get("epss", 0) for f in by_epss["findings"]]
    assert epss == sorted(epss, reverse=True)


async def test_untriaged_filter(call):
    r = await call("dt_list_findings", project="webshop", version="1.9", untriaged_only=True)
    assert "CVE-2020-28500" not in {f["vuln_id"] for f in r["findings"]}  # NOT_AFFECTED in 1.9
    r = await call("dt_list_findings", project="payments-api", analysis_states=["IN_TRIAGE"])
    assert [f["vuln_id"] for f in r["findings"]] == ["CVE-2020-36518"]


async def test_kev_filter_on_dt4_explains_itself():
    async with Client(make_server(FakeDependencyTrack(version="4.14.8"))) as client:
        text = await ToolCaller(client).error("dt_list_findings", project="webshop", version="2.0", kev_only=True)
    assert "does not track CISA KEV" in text


async def test_project_resolution_errors(call):
    assert "Similar names: webshop" in await call.error("dt_list_findings", project="websho")
    assert "No project named 'nope'" in await call.error("dt_list_findings", project="nope")
    text = await call.error("dt_list_findings", project="webshop", version="9.9")
    assert "has no version '9.9'" in text and "1.9" in text and "2.0" in text
    assert "No project has UUID" in await call.error(
        "dt_list_findings", project="aaaaaaaa-0000-4000-8000-999999999999"
    )
    by_uuid = await call("dt_list_findings", project="aaaaaaaa-0000-4000-8000-000000000003")
    assert by_uuid["project"]["name"] == "payments-api"


async def test_explain_finding(call):
    r = await call("dt_explain_finding", project="webshop", version="2.0", vuln_id="CVE-2021-44228")
    v = r["vulnerability"]
    assert v["patched_versions"] == "2.15.0"
    assert v["kev"] is True and v["priority"] == "P1"
    assert "CWE-502" in v["cwes"][0]
    assert v["references"][0].startswith("https://nvd.nist.gov/")
    occ = r["occurrences"][0]
    assert occ["component"] == "org.apache.logging.log4j/log4j-core@2.14.1"
    assert occ["latest_version_available"] == "2.24.3"
    assert occ["analysis"]["state"] == "NOT_SET"
    others = {(p["name"], p["version"]) for p in r["also_affects_projects"]["projects"]}
    assert others == {("webshop", "1.9")}  # the inactive legacy portal is left out


async def test_explain_finding_includes_history_and_multi_component(call):
    r = await call("dt_explain_finding", project="webshop", version="2.0", vuln_id="CVE-2020-36518")
    a = r["occurrences"][0]["analysis"]
    assert a["state"] == "FALSE_POSITIVE" and a["suppressed"] is True
    assert a["comments"][0]["by"] == "alice"
    both = await call("dt_explain_finding", project="webshop", version="2.0", vuln_id="CVE-2021-23337", component="*")
    assert len(both["occurrences"]) == 2
    text = await call.error("dt_explain_finding", project="webshop", version="2.0", vuln_id="CVE-2021-23337")
    assert "affects 2 components" in text and "lodash@4.17.11" in text


async def test_explain_unknown_finding(call):
    text = await call.error("dt_explain_finding", project="docs-site", vuln_id="CVE-2021-44228")
    assert "is not a finding in docs-site 1.0" in text


async def test_find_affected_projects_follows_aliases(call):
    r = await call("dt_find_affected_projects", vuln_id="GHSA-jfh8-c2jp-5v3q")
    assert {(p["name"], p["version"]) for p in r["affected_projects"]} == {("webshop", "1.9"), ("webshop", "2.0")}
    assert r["affected_project_count"] == 2
    with_inactive = await call("dt_find_affected_projects", vuln_id="CVE-2021-44228", include_inactive=True)
    assert with_inactive["affected_project_count"] == 3
    unknown = await call("dt_find_affected_projects", vuln_id="CVE-2099-0001")
    assert unknown["known_to_dependency_track"] is False and unknown["affected_projects"] == []


async def test_find_component_usage(call):
    r = await call("dt_find_component_usage", name="lodash")
    assert r["project_count"] == 3
    assert r["versions_in_use"] == ["4.17.11", "4.17.15", "4.17.20"]
    webshop2 = next(p for p in r["projects"] if p["project_version"] == "2.0")
    assert sorted(webshop2["components"]) == ["lodash@4.17.11", "lodash@4.17.20"]
    by_purl = await call("dt_find_component_usage", purl="pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1")
    assert by_purl["project_count"] == 2  # inactive legacy portal excluded
    assert "Give a component name or a purl" in await call.error("dt_find_component_usage")


def _add_component(fake, uuid, group, name, version, like="lodash"):
    twin = next(c for c in fake.components.values() if c["name"] == like)
    purl = f"pkg:npm/{group + '/' if group else ''}{name}@{version}"
    fake.components[uuid] = {**twin, "uuid": uuid, "group": group, "name": name, "version": version, "purl": purl}


async def test_component_usage_keeps_similar_names_apart(fake, call):
    _add_component(fake, "x1", None, "lodash-es", "4.17.99")
    r = await call("dt_find_component_usage", name="Lodash")
    assert r["versions_in_use"] == ["4.17.11", "4.17.15", "4.17.20"]
    assert r["also_matched"] == ["lodash-es@4.17.99"]
    by_purl = await call("dt_find_component_usage", purl="pkg:npm/lodash")
    assert by_purl["versions_in_use"] == r["versions_in_use"] and by_purl["also_matched"] == ["lodash-es@4.17.99"]


async def test_component_usage_with_purl_and_version(call):
    r = await call("dt_find_component_usage", purl="pkg:npm/lodash", version="4.17.20")
    assert r["versions_in_use"] == ["4.17.20"]
    assert {c for p in r["projects"] for c in p["components"]} == {"lodash@4.17.20"}


async def test_component_usage_version_is_exact(fake, call):
    _add_component(fake, "x1", None, "lodash", "14.17.20")
    r = await call("dt_find_component_usage", name="lodash", version="4.17.20")
    assert r["versions_in_use"] == ["4.17.20"] and r["also_matched"] == ["lodash@14.17.20"]
    r = await call("dt_find_component_usage", purl="pkg:npm/lodash@4.17.2")
    assert r["project_count"] == 0 and "lodash@4.17.20" in r["also_matched"]


async def test_component_usage_ignores_the_v_in_go_versions(fake, call):
    _add_component(fake, "x1", None, "github.com/gin-gonic/gin", "v1.9.1")
    for version in ("1.9.1", "v1.9.1"):
        r = await call("dt_find_component_usage", name="github.com/gin-gonic/gin", version=version)
        assert r["versions_in_use"] == ["v1.9.1"] and "note" not in r
    r = await call("dt_find_component_usage", name="lodash", version="v4.17.20")
    assert r["versions_in_use"] == ["4.17.20"]


async def test_component_usage_part_of_a_name(call):
    r = await call("dt_find_component_usage", name="log4j")
    assert r["project_count"] == 3  # webshop 1.9 and 2.0, payments-api
    assert "No library named exactly 'log4j' was found; these names contain it" in r["note"]


async def test_component_usage_name_with_its_group(fake, call):
    _add_component(fake, "x1", "@angular", "core", "17.0.0")
    _add_component(fake, "x2", None, "core-js", "3.0.0")
    r = await call("dt_find_component_usage", name="@angular/core")
    assert r["versions_in_use"] == ["17.0.0"]
    r = await call("dt_find_component_usage", name="org.apache.logging.log4j:log4j-core")
    assert r["project_count"] == 3
    r = await call("dt_find_component_usage", name="@vue/core")
    assert r["project_count"] == 0 and "also_matched" not in r


async def test_component_usage_never_reads_a_bad_purl_as_unused(call):
    for purl in ("lodash@4.17.20", "pkg:lodash", "pkg:npm/", "pkg:npm/@4.17.20"):
        assert "is not a package URL" in await call.error("dt_find_component_usage", purl=purl)
    r = await call("dt_find_component_usage", purl="pkg:npm/@angular/core@17.0.0")
    assert r["project_count"] == 0
    r = await call("dt_find_component_usage", name="left-pad")
    assert r["project_count"] == 0 and "SBOM" in r["note"]


async def test_policy_violations(call):
    r = await call("dt_list_policy_violations", project="webshop", version="2.0")
    assert r["total"] == 4 and r["by_state"] == {"FAIL": 2, "WARN": 1, "INFO": 1}
    assert r["violations"][0]["violation_state"] == "FAIL"
    lic = await call("dt_list_policy_violations", project="webshop", version="2.0", violation_type="LICENSE")
    assert [v["policy"] for v in lic["violations"]] == ["Approved licenses only"]


async def test_compare_versions(call):
    r = await call("dt_compare_versions", project="webshop", from_version="1.9", to_version="2.0")
    assert {f["vuln_id"] for f in r["introduced"]} == {"GHSA-jfh8-c2jp-5v3q", "CVE-2020-36518", "CVE-2022-42889"}
    assert [f["vuln_id"] for f in r["fixed"]] == ["CVE-2022-22965"]
    assert r["carried_count"] == 5  # 2.0 holds two copies of lodash, each with CVE-2021-23337
    carry = r["triage_not_carried_over"]
    assert [(f["vuln_id"], f["previous_analysis_state"]) for f in carry] == [("CVE-2020-28500", "NOT_AFFECTED")]


async def test_bad_api_key_message():
    async with Client(make_server(FakeDependencyTrack(), api_key="wrong")) as client:
        text = await ToolCaller(client).error("dt_find_projects")
    assert "rejected the API key" in text


async def test_input_validation_rejects_bad_arguments(call):
    assert "less than or equal to 100" in await call.error("dt_find_projects", limit=500)
    assert "Input should be" in await call.error("dt_list_findings", project="webshop", min_severity="SEVERE")
    assert "doesn't look like a vulnerability ID" in await call.error(
        "dt_find_affected_projects", vuln_id="log4shell bug"
    )

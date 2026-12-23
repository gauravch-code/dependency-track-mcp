"""How real Dependency-Track servers (checked on 4.14.8 and 5.2.3) answer in the awkward cases."""

from __future__ import annotations

import pytest
from fastmcp import Client

from tests.conftest import ToolCaller, make_server
from tests.fake_dt import FakeDependencyTrack


@pytest.fixture(params=["4.14.8", "5.2.3"])
def fake(request) -> FakeDependencyTrack:
    return FakeDependencyTrack(version=request.param)


def many_findings(fake: FakeDependencyTrack) -> None:
    fake.add_project("big", "1.0", components=[("lodash", f"4.0.{i}") for i in range(130)], findings=[5, 6])


# ---------------------------------------------------------------- more findings than fit on one page


async def test_every_finding_of_a_big_project_is_read(fake, call):
    many_findings(fake)
    risk = await call("dt_project_risk_summary", project="big")
    assert risk["open_findings"] == 260 and risk["by_severity"] == {"HIGH": 130, "MEDIUM": 130}
    rows = await call("dt_list_findings", project="big", offset=250)
    assert rows["total_matching"] == 260 and rows["returned"] == 10


async def test_a_finding_past_the_first_page_can_be_explained_checked_and_triaged(fake, call):
    many_findings(fake)
    last = {"vuln_id": "CVE-2020-28500", "component": "lodash@4.0.129"}
    assert (await call("dt_explain_finding", project="big", **last))["occurrences"][0]["component"] == "lodash@4.0.129"
    assert (await call("dt_check_exploitability", project="big", **last))["how_it_gets_in"][0]["component"] == "lodash@4.0.129"
    assert len((await call("dt_preview_analysis", project="big", targets=[last], state="IN_TRIAGE"))["changes"]) == 1


async def test_comparing_big_versions_reports_no_false_changes(fake, call):
    parts = [("lodash", f"4.0.{i}") for i in range(130)]
    fake.add_project("app", "1", components=parts + [("marked", "4.0.8")], findings=[10])
    fake.add_project("app", "2", components=[("marked", "4.0.8")] + parts, findings=[10])
    r = await call("dt_compare_versions", project="app", from_version="1", to_version="2")
    assert (r["introduced_count"], r["fixed_count"], r["carried_count"]) == (0, 0, 131)


async def test_an_answer_cut_short_says_so(fake, call, monkeypatch):
    many_findings(fake)
    monkeypatch.setattr("dependency_track_mcp.server.MAX_FINDINGS", 200)
    assert "Only the first 200 of 260 findings were read" in (await call("dt_list_findings", project="big"))["note"]
    monkeypatch.setattr("dependency_track_mcp.server.MAX_PROJECTS", 3)
    r = await call("dt_find_projects")
    assert r["total"] == 5 and "Only the first 3 of 5 projects were read" in r["note"]
    assert "Only the first 3 of 5 projects were read" in (await call("dt_portfolio_overview"))["note"]


# ---------------------------------------------------------------- collection projects


def suite(fake: FakeDependencyTrack) -> None:
    parent = fake.add_project("suite", "1.0", collectionLogic="AGGREGATE_DIRECT_CHILDREN", lastBomImport=None)
    fake.add_project("suite-a", "1.0", components=[("lodash", "4.17.20")], findings=[5], parent=parent)
    fake.add_project("suite-b", "1.0", components=[("lodash", "4.17.20")], findings=[5, 6], parent=parent)


async def test_a_collection_project_points_to_its_children(fake, call):
    suite(fake)
    risk = await call("dt_project_risk_summary", project="suite")
    assert [(p["name"], p["counts"]["high"]) for p in risk["child_projects"]] == [("suite-b", 1), ("suite-a", 1)]
    text = " ".join(risk["notes"])
    assert "collection project" in text and "clean" not in text
    for tool in ("dt_list_findings", "dt_list_policy_violations"):
        note = (await call(tool, project="suite"))["note"]
        assert "collection project" in note and "suite-a 1.0" in note
    error = await call.error("dt_explain_finding", project="suite", vuln_id="CVE-2021-23337")
    assert "collection project" in error and "suite-b 1.0" in error


async def test_collection_projects_are_not_counted_twice(fake, call):
    fake.portfolio_stale = True
    before = await call("dt_portfolio_overview")
    suite(fake)
    after = await call("dt_portfolio_overview")
    assert after["counts"]["high"] - before["counts"]["high"] == 2
    assert after["projects"] - before["projects"] == 2
    assert "suite" not in [p["name"] for p in after["riskiest_projects"]]
    assert "1 collection project" in after["note"]


# ---------------------------------------------------------------- finding the right project


async def test_tags_with_capitals_spaces_and_slashes(fake, call):
    fake.add_project("tagged", "1.0", tags=["Team A/B"])
    for tag in ("Team A/B", " team a/b "):
        assert [p["name"] for p in (await call("dt_find_projects", tag=tag))["projects"]] == ["tagged"]


async def test_search_ignores_spaces_around_it_and_takes_a_dot_literally(fake, call):
    fake.add_project("my-app", "1.0")
    fake.add_project("my.app", "1.0")
    assert [p["name"] for p in (await call("dt_find_projects", search=" my.app "))["projects"]] == ["my.app"]


async def test_names_and_versions_match_whatever_their_case(fake, call):
    fake.add_project("PetStore", "2.0-RC1")
    fake.add_project("PetStore", "1.0")
    r = await call("dt_project_risk_summary", project="petstore", version="2.0-rc1")
    assert (r["project"]["name"], r["project"]["version"]) == ("PetStore", "2.0-RC1")
    assert (await call("dt_project_risk_summary", project="PETSTORE 1.0"))["project"]["version"] == "1.0"
    fake.add_project("petStore", "1.0")
    assert "PetStore, petStore" in await call.error("dt_project_risk_summary", project="petstore")
    assert (await call("dt_project_risk_summary", project="petStore"))["project"]["name"] == "petStore"


async def test_a_project_without_a_version_can_be_chosen(fake, call):
    uuid = fake.add_project("nover", None)
    fake.add_project("nover", "2.0", lastBomImport=1)
    assert "using the one without a version" in (await call("dt_project_risk_summary", project="nover"))["notes"][0]
    target = [{"vuln_id": "CVE-2021-23337"}]
    assert uuid in await call.error("dt_preview_analysis", project="nover", targets=target, state="IN_TRIAGE")


# ---------------------------------------------------------------- archived projects


async def test_archived_projects_are_mentioned(fake, call):
    r = await call("dt_find_projects", search="legacy")
    assert r["total"] == 0 and "1 archived" in r["note"] and "include_inactive" in r["note"]
    r = await call("dt_find_affected_projects", vuln_id="CVE-2021-44228")
    assert "legacy-portal" not in [p["name"] for p in r["affected_projects"]]
    assert "1 archived project" in r["note"]
    r = await call("dt_find_affected_projects", vuln_id="CVE-2021-44228", include_inactive=True)
    assert "legacy-portal" in [p["name"] for p in r["affected_projects"]] and "include_inactive" not in r.get("note", "")
    assert "archived" in (await call("dt_list_findings", project="legacy-portal"))["note"]


async def test_a_project_whose_finding_was_hidden_is_not_affected(fake, call):
    # webshop 2.0 and payments-api both have it; in webshop 2.0 someone suppressed it as a false positive
    r = await call("dt_find_affected_projects", vuln_id="CVE-2020-36518")
    assert [p["name"] for p in r["affected_projects"]] == ["payments-api"]
    r = await call("dt_find_affected_projects", vuln_id="CVE-2020-36518", include_inactive=True)
    assert [p["name"] for p in r["affected_projects"]] == ["payments-api"]
    r = await call("dt_explain_finding", project="payments-api", vuln_id="CVE-2020-36518")
    assert r["also_affects_projects"]["count"] == 0


async def test_4x_may_list_an_archived_project_whose_finding_was_hidden_and_says_so(fake, call):
    hidden = fake.add_project("attic", "1.0", components=[("lodash", "4.17.20")], findings=[5], active=False)
    for (c, v) in fake.findings:
        if fake.components[c]["project"] == hidden:
            fake.analyses[(c, v)] = {"analysisState": "NOT_AFFECTED", "isSuppressed": True, "analysisComments": []}
    r = await call("dt_find_affected_projects", vuln_id="CVE-2021-23337", include_inactive=True)
    listed = "attic" in [p["name"] for p in r["affected_projects"]]
    assert listed == fake.version.startswith("4.") == ("even if the finding was suppressed" in r.get("note", ""))


async def test_an_active_version_wins_over_a_newer_archived_one(fake, call):
    fake.add_project("shop", "1.0", lastBomImport=1)
    fake.add_project("shop", "2.0", active=False, isLatest=True)
    assert (await call("dt_project_risk_summary", project="shop"))["project"]["version"] == "1.0"


# ---------------------------------------------------------------- comparing versions


async def test_compare_lists_each_copy_of_a_library(fake, call):
    fake.add_project("app", "1", components=[("marked", "4.0.8")], findings=[10])
    fake.add_project("app", "2", components=[("lodash", "4.17.11"), ("lodash", "4.17.20")], findings=[5])
    r = await call("dt_compare_versions", project="app", from_version="1", to_version="2")
    assert sorted(f["component"] for f in r["introduced"]) == ["lodash@4.17.11", "lodash@4.17.20"]
    assert r["introduced_count"] == 2


async def test_compare_uses_the_decision_made_for_the_same_library_version(fake, call):
    parts = [("lodash", "4.17.20"), ("lodash", "4.17.11")]
    old = fake.add_project("app", "1", components=parts, findings=[5])
    fake.add_project("app", "2", components=parts, findings=[5])
    decided = next(u for u, c in fake.components.items() if c["project"] == old and c["version"] == "4.17.20")
    vuln = next(u for u, v in fake.vulns.items() if v["vulnId"] == "CVE-2021-23337")
    fake.analyses[(decided, vuln)] = {"analysisState": "NOT_AFFECTED", "isSuppressed": False, "analysisComments": []}
    r = await call("dt_compare_versions", project="app", from_version="1", to_version="2")
    assert [(f["component"], f["previous_analysis_state"]) for f in r["triage_not_carried_over"]] == [("lodash@4.17.20", "NOT_AFFECTED")]


async def test_the_4x_server_is_not_asked_for_pages_it_does_not_have():
    fake = FakeDependencyTrack(version="4.14.8")
    many_findings(fake)
    async with Client(make_server(fake)) as client:
        await ToolCaller(client)("dt_list_findings", project="big")
    assert sum(1 for _, path, _ in fake.requests if "/v1/finding/project/" in path) == 1

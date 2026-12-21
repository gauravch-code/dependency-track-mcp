"""Behaviour found against a real Dependency-Track 4.14.8: GHSA-only findings and stale portfolio metrics.

With OSV mirroring and its alias sync off (the default), Dependency-Track stores Log4Shell & co. under
their GHSA IDs with no aliases, so asking about the CVE must fall back to an alias lookup, or the
answer would be a false "not affected".
"""

from __future__ import annotations

import pytest
from fastmcp import Client

from dependency_track_mcp.config import Settings
from tests.conftest import ToolCaller, make_server
from tests.fake_dt import FakeDependencyTrack, _u

CVE = "CVE-2020-8203"  # stored only as GHSA-p6mc-m468-83gw on payments-api's lodash
GHSA = "GHSA-p6mc-m468-83gw"


async def _caller(fake: FakeDependencyTrack, **kw):
    client = Client(make_server(fake, **kw))
    await client.__aenter__()
    return client, ToolCaller(client)


async def test_affected_projects_found_through_osv_alias(call, fake):
    r = await call("dt_find_affected_projects", vuln_id=CVE)
    assert r["known_to_dependency_track"] is True
    assert r["recorded_as"] == [GHSA]
    assert [(p["name"], p["matched_as"]) for p in r["affected_projects"]] == [("payments-api", GHSA)]
    assert "osv.dev" in r["note"]
    assert fake.osv_requests == [CVE]


async def test_alias_lookup_can_be_turned_off():
    fake = FakeDependencyTrack()
    client, call = await _caller(fake, osv=False)
    try:
        r = await call("dt_find_affected_projects", vuln_id=CVE)
        # Dependency-Track has the NVD record but no finding points at it: say so, don't imply "safe"
        assert r["known_to_dependency_track"] is True and r["affected_projects"] == []
        assert "DT_OSV_ALIAS_LOOKUP=false" in r["note"]
        text = await call.error("dt_explain_finding", project="payments-api", vuln_id=CVE)
        assert "GHSA" in text and "DT_OSV_ALIAS_LOOKUP=false" in text
    finally:
        await client.__aexit__(None, None, None)
    assert fake.osv_requests == []


async def test_list_and_explain_by_cve_when_only_ghsa_is_stored(call):
    r = await call("dt_list_findings", project="payments-api", vuln_id=CVE)
    assert [f["vuln_id"] for f in r["findings"]] == [GHSA]
    assert "recorded in Dependency-Track as GHSA-p6mc-m468-83gw" in r["note"]
    e = await call("dt_explain_finding", project="payments-api", vuln_id=CVE)
    assert e["vulnerability"]["vuln_id"] == GHSA
    assert "osv.dev" in e["note"]


async def test_triage_by_cve_writes_the_ghsa_finding(call, fake):
    p = await call("dt_preview_analysis", project="payments-api", targets=[{"vuln_id": CVE}], state="IN_TRIAGE")
    assert [c["vuln_id"] for c in p["changes"]] == [GHSA]
    assert any("osv.dev" in w for w in p["warnings"])
    a = await call("dt_apply_analysis", confirmation_token=p["confirmation_token"])
    assert a["applied"] == 1
    assert fake.writes[0]["vulnerability"] == _u(11, "v")


async def test_direct_matches_never_call_osv(call, fake):
    await call("dt_list_findings", project="webshop", version="2.0", vuln_id="CVE-2021-44228")
    await call("dt_find_affected_projects", vuln_id="CVE-2021-44228")  # DT has aliases for it
    await call("dt_explain_finding", project="payments-api", vuln_id=GHSA)
    assert "CVE-2021-44228" not in fake.osv_requests  # matched directly, no alias lookup
    assert fake.osv_requests.count(GHSA) <= 1  # the GHSA-only finding's CVE lookup (score enrichment) is cached


async def test_unknown_ids_are_cached_and_osv_outage_is_reported():
    fake = FakeDependencyTrack()
    client, call = await _caller(fake)
    try:
        for _ in range(2):
            r = await call("dt_find_affected_projects", vuln_id="CVE-2099-0001")
            assert r["known_to_dependency_track"] is False
        assert fake.osv_requests == ["CVE-2099-0001"]  # 404 answers are cached
        fake.osv_down = True
        text = await call.error("dt_explain_finding", project="payments-api", vuln_id=CVE)
        assert "osv.dev alias lookup failed: ConnectError" in text
    finally:
        await client.__aexit__(None, None, None)


async def test_stale_portfolio_snapshot_falls_back_to_project_metrics():
    fake = FakeDependencyTrack()
    fresh_client, fresh = await _caller(fake)
    try:
        expected = await fresh("dt_portfolio_overview")
    finally:
        await fresh_client.__aexit__(None, None, None)
    assert "note" not in expected
    fake.portfolio_stale = True
    client, call = await _caller(fake)
    try:
        r = await call("dt_portfolio_overview")
    finally:
        await client.__aexit__(None, None, None)
    assert "predates the latest BOM upload" in r["note"]
    for key in ("projects", "vulnerable_projects", "components", "counts", "triage_progress", "policy_violations", "risk_score"):
        assert r[key] == expected[key], key


async def test_risk_summary_explains_missing_epss(call, fake):
    for v in fake.vulns.values():
        v["epssScore"] = None
    r = await call("dt_project_risk_summary", project="docs-site")
    assert any("No finding has an EPSS score" in n for n in r["notes"])


@pytest.mark.parametrize(("raw", "expected"), [(None, True), ("false", False), ("0", False), ("true", True)])
def test_osv_alias_setting(raw, expected):
    env = {"DT_URL": "http://dt:8081", "DT_API_KEY": "k"}
    if raw is not None:
        env["DT_OSV_ALIAS_LOOKUP"] = raw
    assert Settings.from_env(env).osv_alias_lookup is expected


# --------------------------------------------------------------- EPSS / KEV borrowed from the CVE record


async def test_ghsa_finding_borrows_kev_and_epss_from_its_cve(call, fake):
    r = await call("dt_project_risk_summary", project="payments-api")
    top = r["top_findings"][0]
    assert (top["vuln_id"], top["priority"], top["kev"], top["epss"]) == (GHSA, "P1", True, 0.45)
    assert top["scores_from"] == CVE
    assert any("come from the matching CVE record" in n for n in r["notes"])
    assert r["known_exploited_kev"] == 1
    kev = await call("dt_list_findings", project="payments-api", kev_only=True)
    assert [f["vuln_id"] for f in kev["findings"]] == [GHSA]
    e = await call("dt_explain_finding", project="payments-api", vuln_id=GHSA)
    assert e["vulnerability"]["scores_from"] == CVE and e["vulnerability"]["epss_percentile"] == 0.97


async def test_enrichment_is_cached_and_skipped_for_writes(call, fake):
    await call("dt_list_findings", project="payments-api")
    await call("dt_list_findings", project="payments-api")
    nvd_lookups = [p for m, p, q in fake.requests if p.endswith(f"/vuln/{CVE}")]
    assert len(nvd_lookups) == 1
    fake.osv_requests.clear()
    await call("dt_preview_analysis", project="payments-api", targets=[{"vuln_id": GHSA}], state="IN_TRIAGE")
    assert fake.osv_requests == []


async def test_enrichment_on_v4_copies_epss_but_kev_stays_unknown():
    fake = FakeDependencyTrack(version="4.14.8")
    client, call = await _caller(fake)
    try:
        r = await call("dt_list_findings", project="payments-api", vuln_id=GHSA)
    finally:
        await client.__aexit__(None, None, None)
    (row,) = r["findings"]
    assert row["epss"] == 0.45 and "kev" not in row and row["priority"] == "P1"


async def test_no_enrichment_without_aliases_when_lookup_is_off():
    fake = FakeDependencyTrack()
    client, call = await _caller(fake, osv=False)
    try:
        r = await call("dt_list_findings", project="payments-api", vuln_id=GHSA)
    finally:
        await client.__aexit__(None, None, None)
    (row,) = r["findings"]
    assert "scores_from" not in row and row["priority"] == "P2"

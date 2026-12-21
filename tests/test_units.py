"""Unit tests for config parsing, prioritization, alias merging and confirmation tokens."""

from __future__ import annotations

import pytest
from fastmcp.exceptions import ToolError

from dependency_track_mcp.config import Settings
from dependency_track_mcp.confirm import Confirmations
from dependency_track_mcp.resolve import candidate_sources, normalize_vuln_id
from dependency_track_mcp.triage import compact_finding, dedupe_aliases, iso, priority

# ------------------------------------------------------------------ config


def test_settings_require_url_and_key():
    with pytest.raises(ToolError, match="DT_URL is not set"):
        Settings.from_env({"DT_API_KEY": "k"})
    with pytest.raises(ToolError, match="DT_API_KEY is not set"):
        Settings.from_env({"DT_URL": "http://dt:8081"})


def test_settings_normalize_url_and_parse_options():
    s = Settings.from_env(
        {"DT_URL": "https://dt.example.com/api/", "DT_API_KEY": " k ", "DT_VERIFY_TLS": "false", "DT_READ_ONLY": "yes", "DT_TIMEOUT": "12"}
    )
    assert s.url == "https://dt.example.com"
    assert s.api_base == "https://dt.example.com/api"
    assert (s.api_key, s.verify_tls, s.read_only, s.timeout) == ("k", False, True, 12.0)


@pytest.mark.parametrize(
    "env, message",
    [
        ({"DT_URL": "dt:8081"}, "must start with http"),
        ({"DT_VERIFY_TLS": "maybe"}, "DT_VERIFY_TLS must be true or false"),
        ({"DT_TIMEOUT": "soon"}, "DT_TIMEOUT must be a number"),
        ({"DT_TIMEOUT": "0"}, "between 1 and 300"),
    ],
)
def test_settings_reject_bad_values(env, message):
    with pytest.raises(ToolError, match=message):
        Settings.from_env({"DT_URL": "http://dt:8081", "DT_API_KEY": "k", **env})


# ------------------------------------------------------------------ prioritization


@pytest.mark.parametrize(
    "vuln, tier",
    [
        ({"severity": "LOW", "isKev": True}, "P1"),
        ({"severity": "CRITICAL", "epssScore": 0.5}, "P1"),
        ({"severity": "HIGH", "epssScore": 0.02}, "P2"),
        ({"severity": "CRITICAL"}, "P2"),
        ({"severity": "MEDIUM", "epssScore": 0.001}, "P3"),
        ({"severity": "LOW", "epssScore": 0.05}, "P3"),
        ({"severity": "LOW"}, "P4"),
        ({}, "P4"),
    ],
)
def test_priority_tiers(vuln, tier):
    assert priority(vuln)[0] == tier


def _finding(comp: str, vuln_id: str, aliases: list[dict], severity="CRITICAL", epss=None):
    return {
        "component": {"uuid": comp, "name": "log4j-core", "version": "2.14.1"},
        "vulnerability": {"uuid": vuln_id, "vulnId": vuln_id, "severity": severity, "aliases": aliases, "epssScore": epss},
        "analysis": {},
    }


def test_dedupe_merges_aliases_on_same_component_only():
    alias = [{"cveId": "CVE-2021-44228", "ghsaId": "GHSA-jfh8-c2jp-5v3q"}]
    rows = [
        compact_finding(_finding("c1", "GHSA-jfh8-c2jp-5v3q", alias)),
        compact_finding(_finding("c1", "CVE-2021-44228", alias, epss=0.9)),
        compact_finding(_finding("c2", "CVE-2021-44228", alias, epss=0.9)),
    ]
    merged = dedupe_aliases(rows)
    assert len(merged) == 2
    c1 = next(r for r in merged if r["component_uuid"] == "c1")
    assert c1["vuln_id"] == "CVE-2021-44228"  # higher-priority row (has EPSS) is kept
    assert c1["also_reported_as"] == ["GHSA-jfh8-c2jp-5v3q"]


def test_iso_formats_epoch_millis_and_tolerates_junk():
    assert iso(1733000000000) == "2024-11-30T20:53:20Z"
    assert iso(None) is None
    assert iso("not-a-time") == "not-a-time"


def test_vuln_id_normalization_and_sources():
    assert normalize_vuln_id(" cve-2021-44228 ") == "CVE-2021-44228"
    assert normalize_vuln_id("ghsa-JFH8-c2jp-5v3q") == "GHSA-jfh8-c2jp-5v3q"
    assert normalize_vuln_id("PYSEC-2021-19") == "PYSEC-2021-19"
    with pytest.raises(ToolError, match="doesn't look like a vulnerability ID"):
        normalize_vuln_id("log4shell")
    assert candidate_sources("GHSA-x-y")[0] == "GITHUB"
    assert candidate_sources("RUSTSEC-2021-1")[0] == "OSV"


# ------------------------------------------------------------------ confirmations


def test_confirmation_token_round_trip_and_single_use():
    c = Confirmations()
    token, _ = c.issue("analysis", {"x": 1})
    assert token.startswith("dtc_") and len(token) == 16
    assert c.redeem("analysis", token) == {"x": 1}
    with pytest.raises(ToolError, match="already used"):
        c.redeem("analysis", token)


def test_confirmation_token_expiry_kind_and_unknown():
    now = [1000.0]
    c = Confirmations(ttl=60, clock=lambda: now[0])
    token, _ = c.issue("analysis", {})
    with pytest.raises(ToolError, match="different kind"):
        c.redeem("other", token)
    now[0] += 61
    with pytest.raises(ToolError, match="expired"):
        c.redeem("analysis", token)
    with pytest.raises(ToolError, match="Unknown confirmation token"):
        c.redeem("analysis", "dtc_doesnotexist")

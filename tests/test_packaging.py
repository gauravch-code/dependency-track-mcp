"""The places that repeat the version, tool list and settings must agree, or a release breaks in someone's client."""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

import pytest
from fastmcp import Client

import dependency_track_mcp
from dependency_track_mcp.config import Settings
from tests.conftest import make_server

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = json.loads((ROOT / "mcpb/manifest.json").read_text(encoding="utf-8"))
REGISTRY = json.loads((ROOT / "server.json").read_text(encoding="utf-8"))
README = (ROOT / "README.md").read_text(encoding="utf-8")
CONFIG = (ROOT / "src/dependency_track_mcp/config.py").read_text(encoding="utf-8")


def test_versions_agree():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
    assert {project, dependency_track_mcp.__version__, MANIFEST["version"], REGISTRY["version"], REGISTRY["packages"][0]["version"]} == {project}


async def test_tool_lists_agree(fake):
    async with Client(make_server(fake)) as client:
        tools = {t.name for t in await client.list_tools()}
    assert {t["name"] for t in MANIFEST["tools"]} == tools
    assert set(re.findall(r"^\| `(dt_\w+)`", README, re.M)) == tools


def test_every_documented_setting_exists():
    known = set(re.findall(r'"(DT_[A-Z_]+)"', CONFIG))
    assert set(MANIFEST["server"]["mcp_config"]["env"]) <= known
    assert {v["name"] for v in REGISTRY["packages"][0]["environmentVariables"]} == known
    assert set(re.findall(r"^\| `(DT_\w+)`", README, re.M)) == known


def test_registry_can_verify_ownership():
    assert re.search(rf"mcp-name: {re.escape(REGISTRY['name'])}(\s|-->)", README)
    assert len(REGISTRY["description"]) <= 100


def test_readme_links_work_on_pypi():
    targets = re.findall(r"\]\(([^)]+)\)", README)
    assert targets and all(t.startswith(("https://", "#")) for t in targets)


@pytest.mark.parametrize("blank", ["", "  "])
def test_blank_settings_keep_the_safe_defaults(blank):
    s = Settings.from_env({"DT_URL": "http://x", "DT_API_KEY": "k", "DT_VERIFY_TLS": blank, "DT_READ_ONLY": blank, "DT_OSV_ALIAS_LOOKUP": blank, "DT_REQUIRE_APPROVAL": blank, "DT_TIMEOUT": blank, "DT_CODE_PATH": blank})
    assert s.verify_tls and not s.read_only and s.osv_alias_lookup and s.require_approval and s.timeout == 30 and s.code_path is None

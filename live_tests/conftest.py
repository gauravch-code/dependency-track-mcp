from __future__ import annotations

import json
import sys
from collections.abc import AsyncIterator, Iterator
from pathlib import Path

import httpx
import pytest
from fastmcp import Client

from dependency_track_mcp.approval import SAVE
from dependency_track_mcp.config import Settings
from dependency_track_mcp.server import build_server
from live_tests.feed import ADVISORIES
from live_tests.server import LiveServer
from tests.conftest import ToolCaller, user_who_answers

VERSIONS = json.loads(Path(__file__).with_name("versions.json").read_text(encoding="utf-8"))


def pytest_addoption(parser):
    parser.addoption("--dt", action="append", metavar="VERSION", help=f"Dependency-Track version to test, repeatable (default: {', '.join(VERSIONS)})")


def pytest_generate_tests(metafunc):
    if "server" in metafunc.fixturenames:
        metafunc.parametrize("server", metafunc.config.getoption("--dt") or VERSIONS, indirect=True, scope="session")


@pytest.fixture(scope="session")
def server(request) -> Iterator[LiveServer]:
    live = LiveServer(request.param)
    try:
        live.start()
    except Exception:
        try:
            print(live.compose("logs", "--no-color", "--tail", "60"), file=sys.stderr)
        finally:
            live.stop()
        raise
    yield live
    live.stop()


def osv(request: httpx.Request) -> httpx.Response:
    """Stands in for api.osv.dev, so the only real thing here is Dependency-Track."""
    asked = request.url.path.rsplit("/", 1)[-1].upper()
    for a in ADVISORIES:
        ids = [a["id"], *a["aliases"]]
        if asked in [i.upper() for i in ids]:
            return httpx.Response(200, json={**a, "aliases": [i for i in ids if i.upper() != asked]})
    return httpx.Response(404, json={"code": 5})


def mcp_server(server: LiveServer, **settings):
    settings = {"url": server.url, "api_key": server.api_key, **settings}
    return build_server(lambda: Settings(**settings), osv_transport=httpx.MockTransport(osv), read_only=False)


@pytest.fixture
async def call(server) -> AsyncIterator[ToolCaller]:
    async with Client(mcp_server(server), elicitation_handler=user_who_answers(SAVE)) as client:
        yield ToolCaller(client)

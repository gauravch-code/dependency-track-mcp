from __future__ import annotations

from typing import Any

import pytest
from fastmcp import Client

from dependency_track_mcp.config import Settings
from dependency_track_mcp.server import build_server
from tests.fake_dt import API_KEY, BASE_URL, FakeDependencyTrack


def make_server(fake: FakeDependencyTrack, *, read_only: bool = False, api_key: str = API_KEY, osv: bool = True):
    return build_server(
        lambda: Settings(url=BASE_URL, api_key=api_key, osv_alias_lookup=osv),
        transport=fake.transport(),
        osv_transport=fake.osv_transport(),
        read_only=read_only,
    )


class ToolCaller:
    def __init__(self, client: Client):
        self.client = client

    async def __call__(self, tool: str, /, **args: Any) -> dict[str, Any]:
        result = await self.client.call_tool(tool, args, raise_on_error=False)
        if result.is_error:
            raise AssertionError(f"{tool} failed: {result.content[0].text}")
        return result.structured_content

    async def error(self, tool: str, /, **args: Any) -> str:
        result = await self.client.call_tool(tool, args, raise_on_error=False)
        assert result.is_error, f"{tool} unexpectedly succeeded: {result.structured_content}"
        return result.content[0].text


@pytest.fixture
def fake() -> FakeDependencyTrack:
    return FakeDependencyTrack()


@pytest.fixture
async def call(fake):
    async with Client(make_server(fake)) as client:
        yield ToolCaller(client)


@pytest.fixture(autouse=True)
def no_retry_sleep(monkeypatch):
    async def instant(_seconds):
        return None

    monkeypatch.setattr("dependency_track_mcp.client.asyncio.sleep", instant)

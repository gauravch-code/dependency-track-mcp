from __future__ import annotations

from typing import Any

import pytest
from fastmcp import Client
from fastmcp.client.elicitation import ElicitResult

from dependency_track_mcp.approval import SAVE
from dependency_track_mcp.config import Settings
from dependency_track_mcp.server import build_server
from tests.fake_dt import API_KEY, BASE_URL, FakeDependencyTrack


def make_server(fake: FakeDependencyTrack, *, read_only: bool = False, api_key: str = API_KEY, osv: bool = True, require_approval: bool = True, code_path: str | None = None):
    return build_server(
        lambda: Settings(url=BASE_URL, api_key=api_key, osv_alias_lookup=osv, require_approval=require_approval, code_path=code_path),
        transport=fake.transport(),
        osv_transport=fake.osv_transport(),
        read_only=read_only,
    )


def user_who_answers(answer: str | ElicitResult, asked: list[str] | None = None):
    """Stands in for the person looking at the app's approval prompt."""

    async def handler(message, response_type, params, context):
        if asked is not None:
            asked.append(message)
        return answer if isinstance(answer, ElicitResult) else response_type(value=answer)

    return handler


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
    async with Client(make_server(fake), elicitation_handler=user_who_answers(SAVE)) as client:
        yield ToolCaller(client)


@pytest.fixture(autouse=True)
def no_real_browser(monkeypatch):
    """Tests must never open a page on the developer's screen; those that need one bring their own."""
    monkeypatch.setattr("dependency_track_mcp.approval_page.open_in_browser", lambda url: False)


@pytest.fixture(autouse=True)
def no_retry_sleep(monkeypatch):
    async def instant(_seconds):
        return None

    monkeypatch.setattr("dependency_track_mcp.client.asyncio.sleep", instant)

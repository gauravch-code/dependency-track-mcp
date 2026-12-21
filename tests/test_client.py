"""HTTP client behavior: paging, retries, and the error messages users see."""

from __future__ import annotations

import httpx
import pytest
from fastmcp.exceptions import ToolError

from dependency_track_mcp.client import DTClient, NotFound
from dependency_track_mcp.config import Settings
from tests.fake_dt import API_KEY, BASE_URL, FakeDependencyTrack


def client_for(handler) -> DTClient:
    return DTClient(Settings(url=BASE_URL, api_key=API_KEY, timeout=5), transport=httpx.MockTransport(handler))


async def test_sends_api_key_header():
    seen = {}

    def handler(request):
        seen.update(request.headers)
        return httpx.Response(200, json=[])

    await client_for(handler).get("/v1/project")
    assert seen["x-api-key"] == API_KEY
    assert seen["user-agent"].startswith("dependency-track-mcp/")


async def test_get_all_follows_pages():
    items = [{"i": i} for i in range(250)]

    def handler(request):
        page = int(request.url.params["pageNumber"])
        size = int(request.url.params["pageSize"])
        return httpx.Response(200, json=items[(page - 1) * size : page * size], headers={"X-Total-Count": "250"})

    got = await client_for(handler).get_all("/v1/project")
    assert len(got) == 250 and got[-1] == {"i": 249}
    assert len(await client_for(handler).get_all("/v1/project", max_items=120)) == 120


@pytest.mark.parametrize(
    "status, text, expected",
    [
        (401, "", "rejected the API key"),
        (403, "", "Grant the team the VIEW_VULNERABILITY permission"),
        (400, "Invalid UUID", "refused the request (HTTP 400): Invalid UUID"),
        (500, "boom", "HTTP 500"),
    ],
)
async def test_http_errors_become_readable_messages(status, text, expected):
    c = client_for(lambda r: httpx.Response(status, text=text))
    with pytest.raises(ToolError, match=expected.replace("(", r"\(").replace(")", r"\)")):
        await c.get("/v1/finding/project/x", needs="VIEW_VULNERABILITY")


async def test_404_is_distinguishable():
    with pytest.raises(NotFound):
        await client_for(lambda r: httpx.Response(404, text="The project could not be found.")).get("/v1/project/x")


async def test_frontend_url_gives_a_hint():
    c = client_for(lambda r: httpx.Response(200, text="<html><body>app</body></html>", headers={"content-type": "text/html"}))
    with pytest.raises(ToolError, match="points at the Dependency-Track frontend"):
        await c.get("/v1/project")


async def test_connection_failure_message():
    def handler(request):
        raise httpx.ConnectError("refused")

    with pytest.raises(ToolError, match=f"Could not connect to Dependency-Track at {BASE_URL}"):
        await client_for(handler).get("/v1/project")


async def test_timeout_message():
    def handler(request):
        raise httpx.ReadTimeout("slow")

    with pytest.raises(ToolError, match="did not answer within 5s"):
        await client_for(handler).get("/v1/project")


async def test_gets_retry_on_503_but_writes_do_not():
    fake = FakeDependencyTrack()
    c = DTClient(Settings(url=BASE_URL, api_key=API_KEY), transport=fake.transport())
    fake.fail_next = [503, 503]
    assert (await c.get("/version"))["version"] == "5.2.3"
    fake.fail_next = [503]
    with pytest.raises(ToolError, match="HTTP 503"):
        await c.put("/v1/analysis", {}, needs="VULNERABILITY_ANALYSIS")


async def test_version_is_cached_and_survives_errors():
    fake = FakeDependencyTrack(version="4.14.8")
    c = DTClient(Settings(url=BASE_URL, api_key=API_KEY), transport=fake.transport())
    assert await c.version() == "4.14.8"
    assert await c.version() == "4.14.8"
    assert sum(1 for _, p, _ in fake.requests if p == "/api/version") == 1
    broken = client_for(lambda r: httpx.Response(500))
    assert await broken.version() == "unknown"

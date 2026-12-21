"""The browser page used when the MCP client can't show a question: only the user's own click may save."""

from __future__ import annotations

import asyncio
import sys
import threading
from urllib.parse import urlsplit

import httpx
import pytest
from fastmcp import Client

from dependency_track_mcp import approval_page
from tests.conftest import ToolCaller, make_server
from tests.test_approval import PREVIEW, preview_and_apply_at_once

OPENER = "dependency_track_mcp.approval_page.open_in_browser"
real_open_in_browser = approval_page.open_in_browser


@pytest.fixture
def browser(monkeypatch):
    """Runs the given steps against the page, as a browser would, and keeps what they return."""

    def use(steps):
        seen = {}

        def opener(url):
            seen["url"] = url
            seen["result"] = steps(url)
            return True

        monkeypatch.setattr(OPENER, opener)
        return seen

    return use


def click(url, answer="save", **headers):
    return httpx.post(url, data={"answer": answer}, headers=headers, trust_env=False)


@pytest.mark.parametrize("mode", ["legacy", "auto"])
async def test_clicking_save_saves(fake, browser, mode):
    seen = browser(lambda url: (httpx.get(url, trust_env=False), click(url)))
    async with Client(make_server(fake), mode=mode) as client:
        preview = await ToolCaller(client)("dt_preview_analysis", **PREVIEW)
        assert "web browser" in preview["approval"]
        _, _, r = await preview_and_apply_at_once(client)
    page, done = seen["result"]
    assert "webshop 2.0" in page.text and "NOT_SET -&gt; EXPLOITABLE" in page.text and "Approved" in done.text
    assert not r.is_error and len(fake.writes) == 1


async def test_clicking_dont_save_saves_nothing(fake, browser):
    browser(lambda url: click(url, "no"))
    async with Client(make_server(fake)) as client:
        call, token, r = await preview_and_apply_at_once(client)
        assert r.is_error and "did not approve" in r.content[0].text
        assert "already used" in await call.error("dt_apply_analysis", confirmation_token=token)
    assert fake.writes == []


async def test_no_answer_saves_nothing_and_the_model_never_sees_the_address(fake, browser, monkeypatch):
    monkeypatch.setattr(approval_page, "TIMEOUT_SECONDS", 0.2)
    seen = browser(lambda url: None)
    async with Client(make_server(fake)) as client:
        _, _, r = await preview_and_apply_at_once(client)
    assert r.is_error and "in time" in r.content[0].text and "127.0.0.1" not in str(r)
    assert fake.writes == []
    await asyncio.sleep(0.5)
    with pytest.raises(httpx.TransportError):
        click(seen["url"])


ATTACKS = {
    "only opening the link": lambda url: httpx.get(url, trust_env=False),
    "guessing the address": lambda url: click(url[:-1] + ("a" if url[-1] != "a" else "b")),
    "no secret at all": lambda url: click(url.rsplit("/", 1)[0] + "/"),
    "a form on another website": lambda url: click(url, Origin="https://evil.example"),
    "a sandboxed frame": lambda url: click(url, Origin="null"),
    "a DNS name pointing here": lambda url: click(url, Host=f"evil.example:{urlsplit(url).port}"),
    "an unknown answer": lambda url: click(url, "maybe"),
    "an oversized body": lambda url: httpx.post(url, content=b"answer=save" + b"&" * 500, trust_env=False),
}


@pytest.mark.parametrize("attack", ATTACKS.values(), ids=ATTACKS)
async def test_nothing_but_the_users_click_counts(fake, browser, monkeypatch, attack):
    monkeypatch.setattr(approval_page, "TIMEOUT_SECONDS", 0.3)
    browser(attack)
    async with Client(make_server(fake)) as client:
        _, _, r = await preview_and_apply_at_once(client)
    assert r.is_error and fake.writes == []


async def test_first_answer_wins(browser):
    seen = browser(lambda url: (click(url, "no").status_code, click(url, "save").status_code))
    assert await approval_page.ask_in_browser("Save?") is False
    assert seen["result"] == (200, 410)


async def test_cancelling_closes_the_page(browser):
    opened = threading.Event()
    seen = browser(lambda url: opened.set())
    task = asyncio.create_task(approval_page.ask_in_browser("Save?"))
    await asyncio.to_thread(opened.wait, 5)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    await asyncio.sleep(0.5)
    with pytest.raises(httpx.TransportError):
        click(seen["url"])


async def test_page_escapes_names_and_cannot_be_framed(browser):
    seen = browser(lambda url: (httpx.get(url, trust_env=False), click(url, "no")))
    await approval_page.ask_in_browser("Save in <script>alert(1)</script>?\n- <img src=x> on a@1")
    page = seen["result"][0]
    assert "<script" not in page.text and "<img" not in page.text
    assert "frame-ancestors 'none'" in page.headers["content-security-policy"]


def test_opening_the_browser_never_writes_to_the_mcp_connection(monkeypatch, tmp_path, capfd):
    noisy = tmp_path / "noisy.py"
    noisy.write_text(f"import sys; print('noise'); open({str(tmp_path / 'url')!r}, 'w').write(sys.argv[1])")
    monkeypatch.setenv("BROWSER", f'"{sys.executable}" "{noisy}" %s'.replace("\\", "/"))
    monkeypatch.setenv("DISPLAY", ":0")
    assert real_open_in_browser("http://127.0.0.1:1/x")
    assert (tmp_path / "url").read_text() == "http://127.0.0.1:1/x"
    assert capfd.readouterr().out == ""


def test_no_browser_without_a_screen(monkeypatch):
    monkeypatch.setattr(sys, "platform", "linux")
    for name in ("DISPLAY", "WAYLAND_DISPLAY"):
        monkeypatch.delenv(name, raising=False)
    assert real_open_in_browser("http://127.0.0.1:1/x") is False

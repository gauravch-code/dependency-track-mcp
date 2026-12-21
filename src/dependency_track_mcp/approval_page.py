"""An approval page in the user's own browser, for MCP clients that can't show a question themselves.

The page is served on 127.0.0.1 only, on a random port, for one change, and only until it is answered.
Its address holds a random secret. That address is never put in a tool result, so the model can't
open the page and approve its own change.
"""

from __future__ import annotations

import asyncio
import hmac
import html
import os
import secrets
import subprocess
import sys
import threading
from collections.abc import Awaitable, Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TIMEOUT_SECONDS = 180
TICK_SECONDS = 5

STYLE = """
:root{color-scheme:light dark;--bg:#f6f7f9;--card:#fff;--text:#1b1f24;--muted:#59636e;--line:#d5dae0;--go:#0b6b50}
@media (prefers-color-scheme:dark){:root{--bg:#14171a;--card:#1d2125;--text:#e8eaed;--muted:#a3abb5;--line:#3a4149;--go:#2a8f70}}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;background:var(--bg);color:var(--text);
font:16px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}
main{width:100%;max-width:640px;background:var(--card);border:1px solid var(--line);border-radius:12px;padding:28px}
h1{font-size:22px;line-height:1.3;margin:0 0 16px;overflow-wrap:anywhere}
p{margin:0 0 12px;overflow-wrap:anywhere;white-space:pre-wrap}
.muted{color:var(--muted);font-size:14px;margin:20px 0 0}
form{display:flex;gap:12px;flex-wrap:wrap;margin-top:24px}
button{font:inherit;font-weight:600;padding:10px 18px;border-radius:8px;border:1px solid var(--line);background:transparent;color:inherit;cursor:pointer}
button.go{background:var(--go);border-color:var(--go);color:#fff}
button:focus-visible{outline:3px solid #4c8dff;outline-offset:2px}
"""


def _page(title: str, body: str) -> bytes:
    return (
        f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">'
        f"<title>{html.escape(title)}</title><style>{STYLE}</style></head><body><main>{body}</main></body></html>"
    ).encode()


def _question_page(text: str) -> bytes:
    title, _, rest = text.partition("\n")
    lines = "".join(f"<p>{html.escape(line.removeprefix('- '))}</p>" for line in rest.splitlines() if line.strip())
    return _page(
        "Approve a Dependency-Track change",
        f"<h1>{html.escape(title)}</h1>{lines}"
        '<form method="post"><button class="go" name="answer" value="save">Save this change</button>'
        '<button name="answer" value="no">Don\'t save</button></form>'
        '<p class="muted">Your AI assistant asked for this change through dependency-track-mcp. '
        f"This page works once and expires after {TIMEOUT_SECONDS // 60} minutes.</p>",
    )


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False  # on Windows, reuse would let another program share the port


def _handler(text: str, secret: str, answered: Callable[[bool], bool]) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        timeout = 10

        def _allowed(self) -> bool:
            # The Host check stops a website from reaching this page through a DNS name it controls.
            host = f"127.0.0.1:{self.server.server_address[1]}"
            return self.headers.get("Host") == host and hmac.compare_digest(self.path.encode(), f"/{secret}".encode())

        def _send(self, status: int, body: bytes) -> None:
            self.send_response(status)
            for name, value in {
                "Content-Type": "text/html; charset=utf-8",
                "Content-Length": str(len(body)),
                "Cache-Control": "no-store",
                "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
                "X-Frame-Options": "DENY",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "same-origin",
                "Connection": "close",
            }.items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)

        def _refuse(self) -> None:
            self._send(404, _page("Not found", "<h1>This page isn't available</h1>"))

        def do_GET(self) -> None:  # only ever shows the question: opening or prefetching the link decides nothing
            self._send(200, _question_page(text)) if self._allowed() else self._refuse()

        def do_POST(self) -> None:
            origin = self.headers.get("Origin")
            if not self._allowed() or origin not in (None, f"http://{self.headers.get('Host')}"):
                return self._refuse()
            try:
                size = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                size = -1
            body = self.rfile.read(size) if 0 < size <= 100 else b""
            if body not in (b"answer=save", b"answer=no"):
                return self._refuse()
            save = body == b"answer=save"
            if not answered(save):
                return self._send(410, _page("Already answered", "<h1>This was already answered or has expired</h1>"))
            title = "Approved" if save else "Not saved"
            detail = "The result appears in your chat." if save else "Nothing was changed in Dependency-Track."
            self._send(200, _page(title, f"<h1>{title}</h1><p>{detail} You can close this tab.</p>"))

        def log_message(self, *args) -> None:  # the default would log the secret address
            pass

    return Handler


def open_in_browser(url: str) -> bool:
    """Open the default browser. A child process does it, because some openers print to stdout, which
    belongs to the MCP connection."""
    if sys.platform.startswith("linux") and not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        return False
    code = "import sys, webbrowser; sys.exit(0 if webbrowser.open(sys.argv[1]) else 1)"
    quiet = subprocess.DEVNULL
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        done = subprocess.run([sys.executable, "-c", code, url], stdin=quiet, stdout=quiet, stderr=quiet, timeout=20, creationflags=flags)
    except (OSError, subprocess.SubprocessError):
        return False
    return done.returncode == 0


async def ask_in_browser(text: str, tick: Callable[[], Awaitable[None]] | None = None) -> bool | None:
    """The user's answer, or None if they didn't give one in time. Raises OSError if no page could be shown."""
    loop = asyncio.get_running_loop()
    answer: asyncio.Future[bool] = loop.create_future()
    lock, taken = threading.Lock(), False

    def answered(save: bool) -> bool:
        nonlocal taken
        with lock:
            if taken:
                return False
            taken = True
        loop.call_soon_threadsafe(lambda: answer.done() or answer.set_result(save))
        return True

    secret = secrets.token_urlsafe(32)
    server = _Server(("127.0.0.1", 0), _handler(text, secret, answered))
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True).start()
    try:
        if not await asyncio.to_thread(open_in_browser, f"http://127.0.0.1:{server.server_address[1]}/{secret}"):
            raise OSError("no browser could be opened")
        deadline = loop.time() + TIMEOUT_SECONDS
        while (left := deadline - loop.time()) > 0:
            done, _ = await asyncio.wait({answer}, timeout=min(TICK_SECONDS, left))
            if done:
                await asyncio.sleep(0.3)  # let the "you can close this tab" page reach the browser
                return answer.result()
            if tick:
                await tick()  # keeps clients that watch for progress from giving up
        with lock:
            late, taken = taken, True  # from here on a click is told that it came too late
        return await answer if late else None
    finally:
        with lock:
            taken = True
        # Not awaited, so the page also goes away when the client cancels the call.
        threading.Thread(target=lambda: (server.shutdown(), server.server_close()), daemon=True).start()

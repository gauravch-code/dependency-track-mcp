"""Render docs/approval_page.png and docs/approval_done.png from the page the server really serves.

Run: python docs/make_approval_page.py <path to Chrome or Edge>
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

from dependency_track_mcp.approval import question
from dependency_track_mcp.approval_page import _page, _question_page

# the change in the recorded session that docs/demo.gif replays
SESSION = json.loads(Path(__file__).with_name("demo_sessions.jsonl").read_text(encoding="utf-8").splitlines()[0])
PREVIEW = next(t for t in SESSION["transcript"] if t.get("tool") == "dt_preview_analysis")
PAYLOAD = {"project_label": "webshop 2.0", "changes": json.loads(PREVIEW["result"])["changes"], "comment": PREVIEW["args"].get("comment")}
PAGES = {
    "approval_page": _question_page(question(PAYLOAD)),
    "approval_done": _page("Approved", "<h1>Approved</h1><p>The result appears in your chat. You can close this tab.</p>"),
}

for name, page in PAGES.items():
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        source = Path(tmp) / "page.html"
        source.write_bytes(page.replace(b"(prefers-color-scheme:dark)", b"all"))  # always the dark version
        out = Path(__file__).with_name(f"{name}.png").resolve()
        flags = ["--headless", "--disable-gpu", "--no-first-run", f"--user-data-dir={tmp}/profile", "--window-size=1000,522", "--force-device-scale-factor=2"]
        subprocess.run([sys.argv[1], *flags, f"--screenshot={out}", source.as_uri()], check=True, timeout=40, capture_output=True)
        print(out.name, out.stat().st_size)

"""Record the conversation that docs/make_demo.py draws: python docs/record_demo.py

A real model talks to the real server through Claude Code. Dependency-Track is the fake one from the tests, and the
code folder holds the small sample app below. The approval page is off while recording (nobody is there to click);
make_demo.py inserts it. Saves docs/demo_sessions.jsonl.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
QUESTIONS = [
    "Is CVE-2022-42889 really exploitable in webshop 2.0? Short answer please.",
    "OK, mark it as exploitable.",
    "Yes, go ahead.",
]
JAVA = "webshop/src/main/java/com/acme/webshop"
CODE = {
    "webshop/pom.xml": "<project>\n  <dependency>\n    <groupId>org.apache.commons</groupId>\n    <artifactId>commons-text</artifactId>\n"
    "    <version>1.9</version>\n  </dependency>\n</project>\n",
    f"{JAVA}/MailTemplates.java": """package com.acme.webshop;

import org.apache.commons.text.StringSubstitutor;

class MailTemplates {
    String render(String template) {
        return StringSubstitutor.createInterpolator().replace(template);
    }
}
""",
    f"{JAVA}/GreetingController.java": """package com.acme.webshop;

import org.springframework.web.bind.annotation.*;

@RestController
class GreetingController {
    private final MailTemplates templates = new MailTemplates();

    @PostMapping("/greeting")
    String greeting(@RequestParam String text) {
        return templates.render(text);
    }
}
""",
}


def serve(code: str) -> None:
    sys.path[:0] = [str(HERE.parent), str(HERE.parent / "src")]
    from dependency_track_mcp.config import Settings
    from dependency_track_mcp.server import build_server
    from tests.fake_dt import API_KEY, BASE_URL, FakeDependencyTrack

    fake = FakeDependencyTrack()
    settings = Settings(url=BASE_URL, api_key=API_KEY, code_path=code, require_approval=False)
    build_server(lambda: settings, transport=fake.transport(), osv_transport=fake.osv_transport(), read_only=False).run(show_banner=False)


def record(model: str) -> None:
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        for name, text in CODE.items():
            path = Path(tmp) / "code" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        server = {"command": sys.executable, "args": [str(Path(__file__).resolve()), "--serve", str(Path(tmp) / "code")]}
        config = Path(tmp) / "mcp.json"
        config.write_text(json.dumps({"mcpServers": {"dependency-track": server}}), encoding="utf-8")
        flags = ["--model", model, "--mcp-config", str(config), "--strict-mcp-config", "--tools", "", "--allowedTools", "mcp__dependency-track"]
        flags += ["--setting-sources", "", "--no-session-persistence", "--verbose", "--input-format", "stream-json", "--output-format", "stream-json"]
        claude = subprocess.Popen(
            [shutil.which("claude"), "-p", *flags], cwd=tmp, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, encoding="utf-8"
        )
        rows, used = [], model
        for question in QUESTIONS:
            rows.append({"user": question})
            claude.stdin.write(json.dumps({"type": "user", "message": {"role": "user", "content": question}}) + "\n")
            claude.stdin.flush()
            for line in claude.stdout:
                event = json.loads(line)
                used = event.get("model") or used
                if event["type"] == "assistant":
                    for block in event["message"]["content"]:
                        if block["type"] == "text":
                            rows.append({"assistant": block["text"]})
                        elif block["type"] == "tool_use":
                            rows.append({"tool": block["name"].split("__")[-1], "args": block["input"], "id": block["id"]})
                elif event["type"] == "user" and isinstance(event["message"]["content"], list):
                    for block in event["message"]["content"]:
                        for row in rows:
                            if block.get("type") == "tool_result" and row.get("id") == block["tool_use_id"]:
                                body = block["content"]
                                row["result"] = body if isinstance(body, str) else "".join(b.get("text", "") for b in body)
                                row["is_error"] = bool(block.get("is_error"))
                elif event["type"] == "result":
                    break
        claude.stdin.close()
        claude.wait(30)
    for row in rows:
        row.pop("id", None)
    session = {"id": "exploitable", "model": used, "transcript": rows}
    (HERE / "demo_sessions.jsonl").write_text(json.dumps(session, ensure_ascii=False) + "\n", encoding="utf-8")
    for row in rows:
        print("\n" + "\n".join(f"{k}: {str(v)[:700]}" for k, v in row.items()))


if __name__ == "__main__":
    if sys.argv[1:2] == ["--serve"]:
        serve(sys.argv[2])
    else:
        record(sys.argv[1] if len(sys.argv) > 1 else "sonnet")

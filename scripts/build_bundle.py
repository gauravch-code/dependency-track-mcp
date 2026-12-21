"""Build dist/dependency-track-mcp-<version>.mcpb for Claude Desktop. Needs Node (npx) and uv.lock."""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CLI = "@anthropic-ai/mcpb@2.1.2"


def main() -> None:
    npx = shutil.which("npx")
    if not npx:
        raise SystemExit("npx not found: install Node.js")
    version = json.loads((ROOT / "mcpb/manifest.json").read_text(encoding="utf-8"))["version"]
    out = ROOT / "dist" / f"dependency-track-mcp-{version}.mcpb"
    out.parent.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp) / "bundle"
        stage.mkdir()
        for name in ("manifest.json", "server.py", "icon.png", "uv.toml"):
            shutil.copy(ROOT / "mcpb" / name, stage)
        for name in ("pyproject.toml", "uv.lock", "README.md", "LICENSE"):
            shutil.copy(ROOT / name, stage)
        shutil.copytree(ROOT / "src", stage / "src", ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        subprocess.run([npx, "-y", CLI, "validate", str(stage / "manifest.json")], check=True)
        subprocess.run([npx, "-y", CLI, "pack", str(stage), str(out)], check=True)
    print(out)


if __name__ == "__main__":
    main()

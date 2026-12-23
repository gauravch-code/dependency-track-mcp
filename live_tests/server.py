"""Starts a throwaway Dependency-Track in Docker, loads the feed and the sample projects, and makes an API key."""

from __future__ import annotations

import base64
import json
import os
import secrets
import subprocess
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx

from live_tests.feed import ADVISORIES
from live_tests.sample import COPIES, PROJECTS, Project

HERE = Path(__file__).parent
FEED = "http://feed:8000"
PERMISSIONS = ["VIEW_PORTFOLIO", "VIEW_VULNERABILITY", "VULNERABILITY_ANALYSIS", "VIEW_POLICY_VIOLATION"]  # those the README asks for


class LiveServer:
    def __init__(self, version: str):
        self.version = version
        self.major = version.split(".")[0]
        self.service = f"dt{self.major}"
        self.url = self.api_key = ""
        self.ids: dict[tuple[str, str | None], str] = {}
        self.admin = httpx.Client(timeout=60)

    # ---------------------------------------------------------------- containers

    def compose(self, *args: str) -> str:
        cmd = ["docker", "compose", "-p", f"dtmcp-live-{self.major}", "-f", str(HERE / "docker-compose.yml"), "--profile", self.major, *args]
        done = subprocess.run(cmd, env={**os.environ, "DT_VERSION": self.version}, capture_output=True, text=True, encoding="utf-8", errors="replace")
        if done.returncode:
            raise RuntimeError(f"docker compose {args[0]} failed:\n{done.stderr[-2000:]}")
        return done.stdout

    def start(self) -> None:
        self.compose("down", "-v")  # left over from an interrupted run
        self.compose("up", "-d", "--quiet-pull")
        self.wait_until_up()
        self.log_in()
        self.load_feed()
        self.make_key()
        self.add_policy()
        self.add_projects()

    def stop(self) -> None:
        self.admin.close()
        self.compose("down", "-v")

    def wait_until_up(self) -> None:
        self.url = "http://" + self.compose("port", self.service, "8080").strip()  # Docker picks a free port at each start
        self.admin.base_url = self.url + "/api"

        def up() -> bool:
            try:
                return self.admin.get("/version").status_code == 200
            except httpx.TransportError:
                return False

        wait_for("Dependency-Track to start", up, seconds=240)

    # ---------------------------------------------------------------- setup

    def call(self, method: str, path: str, *ok: int, **kw: Any) -> httpx.Response:
        r = self.admin.request(method, path, **kw)
        if r.status_code not in (ok or (200, 201, 202, 204, 304)):
            raise RuntimeError(f"{method} {path}: HTTP {r.status_code} {r.text[:300]}")
        return r

    def log_in(self) -> None:
        password = secrets.token_urlsafe(18)
        change = {"username": "admin", "password": "admin", "newPassword": password, "confirmPassword": password}
        wait_for("the admin user", lambda: self.admin.post("/v1/user/forceChangePassword", data=change).status_code == 200, seconds=60)
        token = self.call("POST", "/v1/user/login", data={"username": "admin", "password": password}).text.strip()
        self.admin.headers["Authorization"] = f"Bearer {token}"

    def load_feed(self) -> None:
        if self.major == "4":
            values = {"vuln-source": {"google.osv.base.url": FEED, "google.osv.enabled": "Maven;npm", "nvd.enabled": "false"}, "scanner": {"ossindex.enabled": "false"}}
            props = [{"groupName": g, "propertyName": k, "propertyValue": v} for g, kv in values.items() for k, v in kv.items()]
            self.call("POST", "/v1/configProperty/aggregate", json=props)
            self.compose("restart", self.service)  # 4.x loads its feeds shortly after it starts
            self.wait_until_up()
        else:
            sources = "/v2/extension-points/vuln-data-source/extensions"
            for name, change in (("nvd", {"enabled": False}), ("osv", {"enabled": True, "dataUrl": FEED, "ecosystems": ["Maven", "npm"]})):
                config = self.call("GET", f"{sources}/{name}/config").json()["config"]
                self.call("PUT", f"{sources}/{name}/config", json={"config": {**config, **change}})
            self.call("POST", "/v2/vuln-data-sources/osv/mirror-runs")
        for a in ADVISORIES:
            path = f"/v1/vulnerability/source/GITHUB/vuln/{a['id']}"
            wait_for(f"{a['id']} from the feed", lambda path=path: self.admin.get(path).status_code == 200, seconds=120)

    def make_key(self) -> None:
        team = self.call("PUT", "/v1/team", json={"name": "mcp"}).json()["uuid"]
        for permission in PERMISSIONS:
            self.call("POST", f"/v1/permission/{permission}/team/{team}")
        self.api_key = self.call("PUT", f"/v1/team/{team}/key").json()["key"]

    def add_policy(self) -> None:
        policy = self.call("PUT", "/v1/policy", json={"name": "No old lodash", "operator": "ANY", "violationState": "WARN"}).json()["uuid"]
        condition = {"subject": "PACKAGE_URL", "operator": "MATCHES", "value": "pkg:npm/lodash@4.0.*"}
        self.call("PUT", f"/v1/policy/{policy}/condition", json=condition)

    def add_projects(self) -> None:
        for p in PROJECTS:
            body: dict[str, Any] = {"name": p.name, "classifier": "APPLICATION", "active": True, "tags": [{"name": t} for t in p.tags]}
            if p.version:
                body["version"] = p.version
            if p.collection:
                body["collectionLogic"] = "AGGREGATE_DIRECT_CHILDREN"
            if p.parent:
                body["parent"] = {"uuid": self.ids[(p.parent, "1.0")]}
            uuid = self.ids[(p.name, p.version)] = self.call("PUT", "/v1/project", json=body).json()["uuid"]
            if p.components:
                self.call("PUT", "/v1/bom", json={"project": uuid, "bom": bom(p)})
        for p in PROJECTS:
            if p.components:
                self.wait_for_findings(p)
            if not p.active:
                self.call("PATCH", f"/v1/project/{self.ids[(p.name, p.version)]}", json={"active": False})

    def wait_for_findings(self, p: Project) -> None:
        """Until the server's own count, not the MCP server's, is what the sample says."""
        uuid = self.ids[(p.name, p.version)]

        def ready() -> bool:
            project = self.call("GET", f"/v1/project/{uuid}").json()
            m = project.get("metrics") or {}
            done = project.get("lastBomImport") and m.get("components") == len(p.components) and m.get("vulnerabilities") == len(p.findings)
            if done and p.name == "big":
                done = m.get("policyViolationsWarn") == COPIES
            if not done:
                self.call("GET", f"/v1/metrics/project/{uuid}/refresh")
            return bool(done)

        wait_for(f"the findings of {p.name} {p.version}", ready, seconds=120)


def bom(p: Project) -> str:
    parts = [
        {"type": "library", "bom-ref": f"{n}@{v}", "name": n, "version": v, "purl": f"pkg:{kind}/{group + '/' if group else ''}{n}@{v}", **({"group": group} if group else {})}
        for kind, group, n, v in p.components
    ]
    root = {"type": "application", "bom-ref": "root", "name": p.name, "version": p.version or "0"}
    doc = {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "metadata": {"component": root}, "components": parts,
        "dependencies": [{"ref": "root", "dependsOn": [c["bom-ref"] for c in parts]}],
    }  # fmt: skip
    return base64.b64encode(json.dumps(doc).encode()).decode()


def wait_for(what: str, ready: Callable[[], bool], *, seconds: float) -> None:
    end = time.monotonic() + seconds
    while not ready():
        if time.monotonic() > end:
            raise TimeoutError(f"Gave up after {seconds:.0f} s waiting for {what}.")
        time.sleep(1)

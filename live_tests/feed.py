"""The vulnerabilities the test servers know: four real advisories, cut down to what matching needs.

Dependency-Track loads them the way it loads osv.dev's data, one zip per ecosystem. A fixed set keeps the
results the same on every run and avoids a download of hundreds of megabytes. Runs inside a container
(standard library only); the tests import ADVISORIES from it.
"""

from __future__ import annotations

import io
import json
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def _advisory(ghsa: str, cve: str, severity: str, vector: str, cwe: str, summary: str, packages: list[tuple[str, str, str, str]]) -> dict:
    return {
        "schema_version": "1.7.0",
        "id": ghsa,
        "aliases": [cve],
        "published": "2022-01-01T00:00:00Z",
        "modified": "2024-01-01T00:00:00Z",
        "summary": summary,
        "details": summary,
        "severity": [{"type": "CVSS_V3", "score": f"CVSS:3.1/{vector}"}],
        "affected": [
            {
                "package": {"ecosystem": ecosystem, "name": name, "purl": f"pkg:{ecosystem.lower()}/{name.replace(':', '/')}"},
                "ranges": [{"type": "SEMVER" if ecosystem == "npm" else "ECOSYSTEM", "events": [{"introduced": introduced}, {"fixed": fixed}]}],
            }
            for ecosystem, name, introduced, fixed in packages
        ],
        "references": [{"type": "ADVISORY", "url": f"https://github.com/advisories/{ghsa}"}],
        "database_specific": {"severity": severity, "cwe_ids": [cwe], "github_reviewed": True},
    }


ADVISORIES = [
    _advisory("GHSA-jfh8-c2jp-5v3q", "CVE-2021-44228", "CRITICAL", "AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "CWE-502", "Log4Shell: remote code execution in log4j-core.",
              [("Maven", "org.apache.logging.log4j:log4j-core", "2.13.0", "2.15.0")]),
    _advisory("GHSA-599f-7c49-w659", "CVE-2022-42889", "CRITICAL", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CWE-94", "Text4Shell: code execution through string interpolation in commons-text.",
              [("Maven", "org.apache.commons:commons-text", "1.5", "1.10.0")]),
    _advisory("GHSA-35jh-r3h4-6jhm", "CVE-2021-23337", "HIGH", "AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", "CWE-94", "Command injection through the template function in lodash.",
              [("npm", "lodash", "0", "4.17.21"), ("npm", "lodash-es", "0", "4.17.21")]),
    _advisory("GHSA-29mw-wpgm-hmr9", "CVE-2020-28500", "MODERATE", "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L", "CWE-1333", "Slow regular expressions in lodash.",
              [("npm", "lodash", "4.0.0", "4.17.21")]),
]


def archive(ecosystem: str) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for a in ADVISORIES:
            if any(p["package"]["ecosystem"] == ecosystem for p in a["affected"]):
                z.writestr(f"{a['id']}.json", json.dumps(a))
    return out.getvalue()


class Feed(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        ecosystem, _, name = self.path.strip("/").partition("/")
        found = ecosystem in ("Maven", "npm") and name == "all.zip"
        body = archive(ecosystem) if found else b""
        self.send_response(200 if found else 404)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    ThreadingHTTPServer(("", 8000), Feed).serve_forever()

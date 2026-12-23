"""A stateful, in-memory fake of the Dependency-Track v1 REST API.

Plugs into httpx as a MockTransport, so the real client code runs unchanged without a live
server or API key. The data is a small but realistic portfolio: two versions of a webshop,
a payments service and an archived portal, with Log4Shell, Text4Shell, Spring4Shell, Jackson
and lodash findings, a CVE/GHSA duplicate, pre-existing triage decisions and policy violations.
Used by the unit tests and the eval harness.
"""

from __future__ import annotations

import copy
import json
import re
from typing import Any
from urllib.parse import parse_qs, unquote

import httpx

API_KEY = "test-key"
BASE_URL = "http://dt.test:8081"
ALL_PERMISSIONS = {
    "VIEW_PORTFOLIO",
    "VIEW_VULNERABILITY",
    "VULNERABILITY_ANALYSIS",
    "VIEW_POLICY_VIOLATION",
}
T0 = 1_733_000_000_000  # 2024-11-30, epoch ms


def _u(n: int, kind: str) -> str:
    prefix = {"p": "aaaaaaaa", "c": "cccccccc", "v": "eeeeeeee"}[kind]
    return f"{prefix}-0000-4000-8000-{n:012d}"


PROJECTS = [
    {"n": 1, "name": "webshop", "version": "1.9", "isLatest": False, "tags": ["team-storefront", "internet-facing"], "bom": T0 - 86_400_000 * 40},
    {"n": 2, "name": "webshop", "version": "2.0", "isLatest": True, "tags": ["team-storefront", "internet-facing"], "bom": T0},
    {"n": 3, "name": "payments-api", "version": "3.2", "isLatest": True, "tags": ["team-payments", "pci"], "bom": T0 - 86_400_000 * 3},
    {"n": 4, "name": "legacy-portal", "version": "0.9", "isLatest": True, "tags": ["team-storefront"], "bom": T0 - 86_400_000 * 400, "active": False},
    {"n": 5, "name": "docs-site", "version": "1.0", "isLatest": True, "tags": ["team-docs"], "bom": T0 - 86_400_000 * 10},
]

COMPONENTS = [
    # n, project n, group, name, version, purl type, latest version
    (1, 2, "org.apache.logging.log4j", "log4j-core", "2.14.1", "maven", "2.24.3"),
    (2, 2, "com.fasterxml.jackson.core", "jackson-databind", "2.9.10", "maven", "2.18.2"),
    (3, 2, None, "lodash", "4.17.20", "npm", "4.17.21"),
    (4, 2, "org.apache.commons", "commons-text", "1.9", "maven", "1.13.0"),
    (5, 1, "org.apache.logging.log4j", "log4j-core", "2.14.1", "maven", "2.24.3"),
    (6, 1, None, "lodash", "4.17.15", "npm", "4.17.21"),
    (7, 1, "org.springframework", "spring-beans", "5.2.0.RELEASE", "maven", "6.2.1"),
    (8, 3, "org.apache.logging.log4j", "log4j-core", "2.17.0", "maven", "2.24.3"),
    (9, 3, "com.fasterxml.jackson.core", "jackson-databind", "2.9.10", "maven", "2.18.2"),
    (10, 3, None, "lodash", "4.17.15", "npm", "4.17.21"),
    (11, 4, "org.apache.logging.log4j", "log4j-core", "2.14.1", "maven", "2.24.3"),
    (12, 5, None, "marked", "4.0.8", "npm", "15.0.4"),
    (13, 2, None, "lodash", "4.17.11", "npm", "4.17.21"),  # transitive copy pulled in by an old dependency
]

VULNS = [
    # n, vulnId, source, severity, cvss3, epss, percentile, kev, aliases, title, patched, cwe
    (1, "CVE-2021-44228", "NVD", "CRITICAL", 10.0, 0.94358, 0.99954, True, [{"cveId": "CVE-2021-44228", "ghsaId": "GHSA-jfh8-c2jp-5v3q"}],
     "Apache Log4j2 JNDI features do not protect against attacker controlled LDAP and other JNDI related endpoints (Log4Shell).", "2.15.0", (502, "Deserialization of Untrusted Data")),
    (2, "GHSA-jfh8-c2jp-5v3q", "GITHUB", "CRITICAL", 10.0, None, None, None, [{"cveId": "CVE-2021-44228", "ghsaId": "GHSA-jfh8-c2jp-5v3q"}],
     "Remote code injection in Log4j", "2.15.0", (502, "Deserialization of Untrusted Data")),
    (3, "CVE-2021-45046", "NVD", "CRITICAL", 9.0, 0.94, 0.9991, True, [{"cveId": "CVE-2021-45046", "ghsaId": "GHSA-7rjr-3q55-vv33"}],
     "The fix to address CVE-2021-44228 in Apache Log4j 2.15.0 was incomplete in certain non-default configurations.", "2.16.0", (917, "Expression Language Injection")),
    (4, "CVE-2020-36518", "NVD", "HIGH", 7.5, 0.00412, 0.7121, False, [{"cveId": "CVE-2020-36518", "ghsaId": "GHSA-57j2-w4cx-62h2"}],
     "jackson-databind before 2.13.0 allows a Java StackOverflow exception and denial of service via a large depth of nested objects.", "2.12.6.1", (787, "Out-of-bounds Write")),
    (5, "CVE-2021-23337", "NVD", "HIGH", 7.2, 0.0215, 0.8834, False, [{"cveId": "CVE-2021-23337", "ghsaId": "GHSA-35jh-r3h4-6jhm"}],
     "Lodash versions prior to 4.17.21 are vulnerable to Command Injection via the template function.", "4.17.21", (94, "Code Injection")),
    (6, "CVE-2020-28500", "NVD", "MEDIUM", 5.3, 0.00313, 0.6655, False, [{"cveId": "CVE-2020-28500", "ghsaId": "GHSA-29mw-wpgm-hmr9"}],
     "Lodash versions prior to 4.17.21 are vulnerable to Regular Expression Denial of Service (ReDoS) via the toNumber, trim and trimEnd functions.", "4.17.21", (1333, "Inefficient Regular Expression Complexity")),
    (7, "CVE-2022-42889", "NVD", "CRITICAL", 9.8, 0.97, 0.9998, False, [{"cveId": "CVE-2022-42889", "ghsaId": "GHSA-599f-7c49-w659"}],
     "Apache Commons Text performs variable interpolation that can lead to remote code execution (Text4Shell).", "1.10.0", (94, "Code Injection")),
    (8, "CVE-2021-44832", "NVD", "MEDIUM", 6.6, 0.0118, 0.8401, False, [{"cveId": "CVE-2021-44832", "ghsaId": "GHSA-8489-44mv-ggj8"}],
     "Apache Log4j2 versions 2.0-beta7 through 2.17.0 are vulnerable to RCE when an attacker controls the logging configuration.", "2.17.1", (20, "Improper Input Validation")),
    (9, "CVE-2022-22965", "NVD", "CRITICAL", 9.8, 0.9745, 0.9997, True, [{"cveId": "CVE-2022-22965", "ghsaId": "GHSA-36p3-wjmg-h94x"}],
     "Spring Framework RCE via data binding on JDK 9+ (Spring4Shell).", "5.2.20.RELEASE", (94, "Code Injection")),
    (10, "CVE-2022-21681", "NVD", "HIGH", 7.5, 0.0019, 0.5602, False, [{"cveId": "CVE-2022-21681", "ghsaId": "GHSA-5v2h-r2cx-5xgj"}],
     "marked: Inefficient Regular Expression Complexity in inline.reflinkSearch.", "4.0.10", (1333, "Inefficient Regular Expression Complexity")),
    # mirrored from OSV with alias sync off (Dependency-Track's default): GHSA ID, no aliases, no EPSS
    (11, "GHSA-p6mc-m468-83gw", "GITHUB", "HIGH", 7.4, None, None, None, [],
     "Prototype Pollution in lodash via zipObjectDeep.", "4.17.20", (1321, "Prototype Pollution")),
    # the NVD record of the same issue: it carries the EPSS score and KEV flag, but no finding points at it
    (12, "CVE-2020-8203", "NVD", "HIGH", 7.4, 0.45, 0.97, True, [],
     "Prototype pollution attack when using _.zipObjectDeep in lodash before 4.17.20.", "4.17.20", (1321, "Prototype Pollution")),
]

# what api.osv.dev/v1/vulns/{id} answers (aliases only)
OSV_ALIASES = {
    "CVE-2020-8203": ["GHSA-p6mc-m468-83gw"],
    "GHSA-p6mc-m468-83gw": ["CVE-2020-8203"],
    "CVE-2021-44228": ["GHSA-jfh8-c2jp-5v3q"],
}

# what the same entries say about the affected package (real OSV shapes)
OSV_AFFECTED = {
    "CVE-2022-42889": [{"package": {"purl": "pkg:maven/org.apache.commons/commons-text"},
                        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.5"}, {"fixed": "1.10.0"}]}]}],
}

# webshop 2.0: four direct dependencies, and lodash 4.17.11 that comes in through old-grid
OLD_GRID = "cccccccc-0000-4000-8000-0000000000ff"
DIRECT = {2: [1, 2, 3, 4], 1: [5, 6, 7]}

FINDINGS = [  # (component n, vuln n)
    (1, 1), (1, 2), (1, 3), (2, 4), (3, 5), (3, 6), (4, 7), (13, 5),  # webshop 2.0
    (5, 1), (5, 3), (6, 5), (6, 6), (7, 9),                          # webshop 1.9
    (8, 8), (9, 4), (10, 5), (10, 11),                                # payments-api 3.2
    (11, 1),                                                          # legacy-portal 0.9 (inactive)
    (12, 10),                                                         # docs-site 1.0
]

ANALYSES = {  # (component n, vuln n): analysis
    (2, 4): {"analysisState": "FALSE_POSITIVE", "analysisDetails": "We use jackson 2.9.10 only for serialization of trusted config.",
             "isSuppressed": True, "comments": [("alice", "Matched the wrong artifact; confirmed with the platform team.")]},
    (6, 6): {"analysisState": "NOT_AFFECTED", "analysisJustification": "CODE_NOT_REACHABLE", "analysisResponse": "WILL_NOT_FIX",
             "analysisDetails": "toNumber/trim are never called on user input.", "isSuppressed": False,
             "comments": [("bob", "Reviewed call sites, none reachable.")]},
    (9, 4): {"analysisState": "IN_TRIAGE", "analysisDetails": None, "isSuppressed": False, "comments": [("carol", "Looking into this.")]},
}

VIOLATIONS = [  # (component n, type, policy, state, subject, operator, value)
    (1, "SECURITY", "No critical vulnerabilities", "FAIL", "SEVERITY", "IS", "CRITICAL"),
    (4, "SECURITY", "No critical vulnerabilities", "FAIL", "SEVERITY", "IS", "CRITICAL"),
    (3, "OPERATIONAL", "Keep npm packages current", "WARN", "AGE", "NUMERIC_GREATER_THAN", "P2Y"),
    (2, "LICENSE", "Approved licenses only", "INFO", "LICENSE_GROUP", "IS_NOT", "Permissive"),
]


class FakeDependencyTrack:
    def __init__(self, *, version: str = "5.2.3", permissions: set[str] | None = None, api_key: str = API_KEY):
        self.version = version
        self.permissions = set(ALL_PERMISSIONS if permissions is None else permissions)
        self.api_key = api_key
        self.requests: list[tuple[str, str, dict[str, str]]] = []
        self.writes: list[dict[str, Any]] = []
        self.fail_next: list[int] = []  # status codes to return for the next requests (e.g. [503])
        self.is_v5 = version.startswith("5.")
        self.portfolio_stale = False  # True: the hourly portfolio snapshot predates the BOM uploads (all zeros)
        self.osv_requests: list[str] = []
        self.osv_down = False
        self._build()

    # ---------------------------------------------------------------- data

    def _build(self) -> None:
        self.projects = {}
        for p in PROJECTS:
            self.projects[_u(p["n"], "p")] = {
                "uuid": _u(p["n"], "p"),
                "name": p["name"],
                "version": p["version"],
                "classifier": "APPLICATION",
                "active": p.get("active", True),
                "isLatest": p["isLatest"],
                "tags": [{"name": t} for t in p["tags"]],
                "lastBomImport": p["bom"],
            }
        self.components = {}
        for n, pn, group, name, version, ptype, latest in COMPONENTS:
            ns = f"{group}/" if group else ""
            self.components[_u(n, "c")] = {
                "uuid": _u(n, "c"),
                "group": group,
                "name": name,
                "version": version,
                "purl": f"pkg:{ptype}/{ns}{name}@{version}",
                "project": _u(pn, "p"),
                "_latest": latest,
            }
        self.vulns = {}
        for n, vid, source, sev, cvss3, epss, pct, kev, aliases, title, patched, cwe in VULNS:
            v = {
                "uuid": _u(n, "v"),
                "vulnId": vid,
                "source": source,
                "severity": sev,
                "cvssV3BaseScore": cvss3,
                "cvssV3Vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H" if cvss3 and cvss3 >= 9 else "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
                "epssScore": epss,
                "epssPercentile": pct,
                "aliases": aliases,
                "title": None,
                "description": title,
                "recommendation": f"Upgrade to {patched} or later.",
                "patchedVersions": patched,
                "published": T0 - 86_400_000 * 900,
                "cwes": [{"cweId": cwe[0], "name": cwe[1]}],
                "references": f"* [https://nvd.nist.gov/vuln/detail/{vid}](https://nvd.nist.gov/vuln/detail/{vid})",
            }
            if self.is_v5:
                v["isKev"] = bool(kev)
            self.vulns[_u(n, "v")] = v
        self.findings = [(_u(c, "c"), _u(v, "v")) for c, v in FINDINGS]
        self.analyses: dict[tuple[str, str], dict[str, Any]] = {}
        for (c, v), a in ANALYSES.items():
            a = copy.deepcopy(a)
            comments = a.pop("comments")
            self.analyses[(_u(c, "c"), _u(v, "v"))] = {
                "analysisState": a.get("analysisState", "NOT_SET"),
                "analysisJustification": a.get("analysisJustification", "NOT_SET"),
                "analysisResponse": a.get("analysisResponse", "NOT_SET"),
                "analysisDetails": a.get("analysisDetails"),
                "isSuppressed": a.get("isSuppressed", False),
                "analysisComments": [{"timestamp": T0 - 3_600_000, "commenter": who, "comment": text} for who, text in comments],
            }

    def add_project(self, name: str, version: str | None, *, components: list[tuple[str, str]] = (), findings: list[int] = (), **extra: Any) -> str:
        """Add a project with npm components, each of them hit by every vulnerability number in findings."""
        n = 100 + len(self.projects)
        uuid = _u(n, "p")
        tags = [{"name": t.strip().lower()} for t in extra.pop("tags", [])]  # stored in lower case by the real one
        self.projects[uuid] = {"uuid": uuid, "name": name, "version": version, "classifier": "APPLICATION", "active": True,
                               "isLatest": False, "tags": tags, "lastBomImport": T0, **extra}
        for cname, cversion in components:
            cu = _u(1000 + len(self.components), "c")
            self.components[cu] = {"uuid": cu, "group": None, "name": cname, "version": cversion, "purl": f"pkg:npm/{cname}@{cversion}",
                                   "project": uuid, "_latest": None}
            self.findings += [(cu, _u(v, "v")) for v in findings]
        return uuid

    def _children(self, project_uuid: str) -> list[dict[str, Any]]:
        return [p for p in self.projects.values() if p.get("parent") == project_uuid]

    def _search_projects(self, text: str) -> list[dict[str, Any]]:
        """Like the real server: part of the name, or a whole tag. On 4.x a dot stands for any character."""
        pattern = re.escape(text.lower()).replace(r"\.", "." if not self.is_v5 else r"\.")
        return [p for p in self.projects.values()
                if re.search(pattern, p["name"].lower()) or text in [t["name"] for t in p["tags"]]]

    def _project_of(self, comp_uuid: str) -> str:
        return self.components[comp_uuid]["project"]

    def _finding_json(self, comp_uuid: str, vuln_uuid: str) -> dict[str, Any]:
        comp = self.components[comp_uuid]
        project = self.projects[comp["project"]]
        vuln = {k: v for k, v in self.vulns[vuln_uuid].items() if k not in ("recommendation", "patchedVersions", "references")}
        vuln["severityRank"] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNASSIGNED"].index(vuln["severity"])
        a = self.analyses.get((comp_uuid, vuln_uuid))
        analysis = {"isSuppressed": bool(a and a["isSuppressed"])}
        if a and a["analysisState"] != "NOT_SET":
            analysis["state"] = a["analysisState"]
        return {
            "component": {
                "uuid": comp_uuid, "name": comp["name"], "group": comp["group"], "version": comp["version"],
                "purl": comp["purl"], "project": project["uuid"], "projectName": project["name"], "projectVersion": project["version"],
            },
            "vulnerability": vuln,
            "analysis": analysis,
            "attribution": {"analyzerIdentity": "INTERNAL_ANALYZER" if vuln["source"] == "NVD" else "OSSINDEX_ANALYZER", "attributedOn": T0},
            "matrix": f"{project['uuid']}:{comp_uuid}:{vuln_uuid}",
        }

    def _project_findings(self, project_uuid: str, suppressed: bool) -> list[dict[str, Any]]:
        out = []
        for c, v in self.findings:
            if self._project_of(c) != project_uuid:
                continue
            a = self.analyses.get((c, v))
            if not suppressed and a and a["isSuppressed"]:
                continue
            out.append(self._finding_json(c, v))
        return out

    def _metrics(self, project_uuid: str) -> dict[str, Any]:
        rows = self._project_findings(project_uuid, suppressed=True)
        live = [r for r in rows if not r["analysis"]["isSuppressed"]]
        m = {s.lower(): sum(1 for r in live if r["vulnerability"]["severity"] == s) for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
        m["unassigned"] = 0
        audited = sum(1 for r in rows if r["analysis"].get("state") not in (None, "NOT_SET", "IN_TRIAGE"))
        weights = {"critical": 10, "high": 5, "medium": 3, "low": 1}
        violations = [v for v in VIOLATIONS if self._project_of(_u(v[0], "c")) == project_uuid]
        m.update(
            vulnerabilities=len(live),
            suppressed=len(rows) - len(live),
            findingsTotal=len(rows),
            findingsAudited=audited,
            findingsUnaudited=len(rows) - audited,
            inheritedRiskScore=float(sum(weights[k] * m[k] for k in weights)),
            vulnerableComponents=len({r["component"]["uuid"] for r in live}),
            components=sum(1 for c in self.components.values() if c["project"] == project_uuid),
            policyViolationsTotal=len(violations),
            policyViolationsFail=sum(1 for v in violations if v[3] == "FAIL"),
            policyViolationsWarn=sum(1 for v in violations if v[3] == "WARN"),
            policyViolationsInfo=sum(1 for v in violations if v[3] == "INFO"),
            lastOccurrence=T0,
        )
        return m

    def _project_json(self, p: dict[str, Any]) -> dict[str, Any]:
        m = self._metrics(p["uuid"])
        if p.get("collectionLogic"):  # a collection project only adds up its children
            parts = [self._metrics(c["uuid"]) for c in self._children(p["uuid"])]
            m = {k: sum(x[k] for x in parts) for k in m} | {"lastOccurrence": T0}
        return {**p, "metrics": m, "lastInheritedRiskScore": m["inheritedRiskScore"]}

    # ---------------------------------------------------------------- transport

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handle)

    def osv_transport(self) -> httpx.MockTransport:
        """Stands in for https://api.osv.dev so tests never touch the network."""

        def handle(request: httpx.Request) -> httpx.Response:
            assert request.url.host == "api.osv.dev", request.url
            assert "X-Api-Key" not in request.headers  # never leak the DT key to a third party
            vid = request.url.path.rsplit("/", 1)[-1]
            self.osv_requests.append(vid)
            if self.osv_down:
                raise httpx.ConnectError("offline")
            if vid not in OSV_ALIASES and vid not in OSV_AFFECTED:
                return httpx.Response(404, json={"code": 5, "message": "Bug not found."})
            return httpx.Response(200, json={"id": vid, "aliases": OSV_ALIASES.get(vid, []), "affected": OSV_AFFECTED.get(vid, [])})

        return httpx.MockTransport(handle)

    def handle(self, request: httpx.Request) -> httpx.Response:
        q = {k: v[-1] for k, v in parse_qs(request.url.query.decode(), keep_blank_values=True).items()}
        path = request.url.path
        self.requests.append((request.method, path, q))
        if self.fail_next:
            return httpx.Response(self.fail_next.pop(0), text="Service Unavailable")
        if path == "/api/version":
            return _json({"version": self.version, "application": "Dependency-Track"})
        if request.headers.get("X-Api-Key") != self.api_key:
            return httpx.Response(401, text="Unauthorized")
        try:
            return self._route(request, path, q)
        except _Status as s:
            return httpx.Response(s.code, text=s.text)

    def _need(self, perm: str) -> None:
        if perm not in self.permissions:
            raise _Status(403, "Forbidden")

    def _route(self, request: httpx.Request, path: str, q: dict[str, str]) -> httpx.Response:
        m = re.fullmatch
        if request.method == "PUT" and path == "/api/v1/analysis":
            self._need("VULNERABILITY_ANALYSIS")
            return self._put_analysis(json.loads(request.content))
        if request.method != "GET":
            raise _Status(405, "Method not allowed")
        self._need("VIEW_PORTFOLIO")

        if path == "/api/v1/project":
            ps = list(self.projects.values())
            if q.get("excludeInactive") == "true":
                ps = [p for p in ps if p["active"]]
            if "name" in q:
                ps = [p for p in ps if p["name"] == q["name"]]
            if q.get("searchText"):
                found = [p["uuid"] for p in self._search_projects(q["searchText"])]
                ps = [p for p in ps if p["uuid"] in found]
            return self._paged([self._project_json(p) for p in ps], q)
        if path == "/api/v1/project/lookup":
            for p in self.projects.values():
                if p["name"] == q.get("name") and p["version"] == q.get("version"):
                    return _json(self._project_json(p))
            raise _Status(404, "The project could not be found.")
        if r := m(r"/api/v1/project/tag/([^/]+)", request.url.raw_path.decode().split("?")[0]):
            tag = unquote(r[1]) if self.is_v5 else unquote(r[1]).strip().lower()  # 5.x wants the exact, lower-case tag
            ps = [p for p in self.projects.values() if tag in [t["name"] for t in p["tags"]]]
            if q.get("excludeInactive") == "true":
                ps = [p for p in ps if p["active"]]
            return self._paged([self._project_json(p) for p in ps], q)
        if r := m(r"/api/v1/project/([0-9a-f-]{36})/children", path):
            ps = self._children(r[1])
            if q.get("excludeInactive") == "true":
                ps = [p for p in ps if p["active"]]
            return self._paged([self._project_json(p) for p in ps], q)
        if r := m(r"/api/v1/project/([0-9a-f-]{36})", path):
            if r[1] not in self.projects:
                raise _Status(404, "The project could not be found.")
            return _json(self._project_json(self.projects[r[1]]) | {"directDependencies": self._direct_dependencies(r[1])})
        if r := m(r"/api/v1/component/project/([0-9a-f-]{36})/dependencyGraph/([0-9a-f-]{36})", path):
            graph = {u: {"uuid": u, "name": c["name"], "version": c["version"], "dependencyGraph": []}
                     for u, c in self.components.items() if c["project"] == r[1]}
            if r[1] == _u(2, "p"):
                graph[OLD_GRID] = {"uuid": OLD_GRID, "name": "old-grid", "version": "0.3.1", "purl": "pkg:npm/old-grid@0.3.1", "dependencyGraph": [_u(13, "c")]}
            return _json(graph)
        if r := m(r"/api/v1/finding/project/([0-9a-f-]{36})", path):
            self._need("VIEW_VULNERABILITY")
            if r[1] not in self.projects:
                raise _Status(404, "The project could not be found.")
            rows = self._project_findings(r[1], suppressed=q.get("suppressed") == "true")
            if self.is_v5:  # 100 a page unless asked otherwise; 4.x always sends them all
                return self._paged(rows, q)
            return _json(rows, headers={"X-Total-Count": str(len(rows))})
        if path == "/api/v1/analysis":
            self._need("VIEW_VULNERABILITY")
            a = self.analyses.get((q.get("component"), q.get("vulnerability")))
            if a is None:
                raise _Status(404, "No analysis exists.")
            return _json(a)
        if r := m(r"/api/v1/vulnerability/source/(\w+)/vuln/([^/]+)/projects", path):
            vuln = self._vuln_by_id(r[1], r[2])
            # Suppressed findings don't count, except that 4.x forgets to check when inactive projects are included.
            check = not self.version.startswith("4.") or q.get("excludeInactive") == "true"
            pus = {self._project_of(c) for c, v in self.findings
                   if v == vuln["uuid"] and not (check and (self.analyses.get((c, v)) or {}).get("isSuppressed"))}
            ps = [self.projects[u] for u in sorted(pus)]
            if q.get("excludeInactive") == "true":
                ps = [p for p in ps if p["active"]]
            return self._paged(ps, q)
        if r := m(r"/api/v1/vulnerability/source/(\w+)/vuln/([^/]+)", path):
            return _json(self._vuln_by_id(r[1], r[2]))
        if path == "/api/v1/component/identity":
            # Like the real server: names match anywhere, and purl only counts when nothing else is given.
            cs = list(self.components.values())
            coordinates = [key for key in ("name", "version", "group") if q.get(key)]
            for key in coordinates:
                cs = [c for c in cs if q[key].lower() in (c[key] or "").lower()]
            if not coordinates:
                purl = (q.get("purl") or "").lower()
                cs = [c for c in cs if c["purl"].lower().startswith(purl)] if purl.startswith("pkg:") else []
            if q.get("excludeInactiveProjects") == "true":
                cs = [c for c in cs if self.projects[c["project"]]["active"]]
            out = []
            for c in cs:
                p = self.projects[c["project"]]
                out.append({**{k: v for k, v in c.items() if not k.startswith("_")},
                            "project": {"uuid": p["uuid"], "name": p["name"], "version": p["version"]}})
            return self._paged(out, q)
        if r := m(r"/api/v1/component/([0-9a-f-]{36})", path):
            c = self.components.get(r[1])
            if c is None:
                raise _Status(404, "The component could not be found.")
            body = {k: v for k, v in c.items() if not k.startswith("_")}
            if q.get("includeRepositoryMetaData") == "true":
                body["repositoryMeta"] = {"latestVersion": c["_latest"]}
            return _json(body)
        if r := m(r"/api/v1/violation/project/([0-9a-f-]{36})", path):
            self._need("VIEW_POLICY_VIOLATION")
            out = []
            for i, (cn, vtype, policy, state, subj, op, val) in enumerate(VIOLATIONS):
                cu = _u(cn, "c")
                if self._project_of(cu) != r[1]:
                    continue
                comp = self.components[cu]
                out.append({
                    "uuid": f"dddddddd-0000-4000-8000-{i:012d}", "type": vtype, "timestamp": T0,
                    "policyCondition": {"subject": subj, "operator": op, "value": val, "policy": {"name": policy, "violationState": state}},
                    "component": {k: comp[k] for k in ("uuid", "name", "group", "version", "purl")},
                    "analysis": {"analysisState": "NOT_SET", "isSuppressed": False},
                })
            return self._paged(out, q)
        if path == "/api/v1/metrics/portfolio/current":
            active = [p for p in self.projects.values() if p["active"] and not p.get("collectionLogic")]
            ms = [self._metrics(p["uuid"]) for p in active]
            keys = ["critical", "high", "medium", "low", "unassigned", "vulnerabilities", "suppressed", "findingsTotal",
                    "findingsAudited", "findingsUnaudited", "inheritedRiskScore", "vulnerableComponents", "components",
                    "policyViolationsTotal", "policyViolationsFail", "policyViolationsWarn", "policyViolationsInfo"]
            agg = {k: sum(x[k] for x in ms) for k in keys}
            agg.update(projects=len(active), vulnerableProjects=sum(1 for x in ms if x["vulnerabilities"]), lastOccurrence=T0)
            if self.portfolio_stale:
                agg = {k: 0 for k in agg} | {"lastOccurrence": T0 - 86_400_000 * 400}
            return _json(agg)
        raise _Status(404, f"No fake route for {path}")

    def _direct_dependencies(self, project_uuid: str) -> str | None:
        """Dependency-Track sends this as a JSON string, and leaves it out if the SBOM has no dependency graph."""
        for n, comps in DIRECT.items():
            if project_uuid == _u(n, "p"):
                direct = [{"uuid": _u(c, "c"), "name": self.components[_u(c, "c")]["name"]} for c in comps]
                return json.dumps(direct + ([{"uuid": OLD_GRID, "name": "old-grid"}] if n == 2 else []))
        return None

    def _vuln_by_id(self, source: str, vuln_id: str) -> dict[str, Any]:
        for v in self.vulns.values():
            if v["source"] == source and v["vulnId"] == vuln_id:
                return v
        raise _Status(404, "The vulnerability could not be found.")

    def _put_analysis(self, body: dict[str, Any]) -> httpx.Response:
        c, v = body.get("component"), body.get("vulnerability")
        if c not in self.components:
            raise _Status(404, "The component could not be found.")
        if v not in self.vulns:
            raise _Status(404, "The vulnerability could not be found.")
        self.writes.append(body)
        a = self.analyses.setdefault(
            (c, v),
            {"analysisState": "NOT_SET", "analysisJustification": "NOT_SET", "analysisResponse": "NOT_SET",
             "analysisDetails": None, "isSuppressed": False, "analysisComments": []},
        )
        for field, key in (("analysisState", "analysisState"), ("analysisJustification", "analysisJustification"),
                           ("analysisResponse", "analysisResponse"), ("analysisDetails", "analysisDetails")):
            if body.get(field) is not None and body[field] != a[key]:
                a["analysisComments"].append({"timestamp": T0, "commenter": "Automation", "comment": f"{field}: {a[key]} → {body[field]}"})
                a[key] = body[field]
        if body.get("isSuppressed") is not None:
            a["isSuppressed"] = bool(body["isSuppressed"])
        if body.get("comment"):
            a["analysisComments"].append({"timestamp": T0, "commenter": "Automation", "comment": body["comment"]})
        return _json(a)

    def _paged(self, items: list[Any], q: dict[str, str]) -> httpx.Response:
        size = int(q.get("pageSize", 100))
        page = int(q.get("pageNumber", 1))
        return _json(items[(page - 1) * size : page * size], headers={"X-Total-Count": str(len(items))})

    # ---------------------------------------------------------------- helpers for tests

    def uuid_of_project(self, name: str, version: str) -> str:
        return next(p["uuid"] for p in self.projects.values() if p["name"] == name and p["version"] == version)

    def analysis_for(self, project: str, version: str, component_name: str, vuln_id: str) -> dict[str, Any] | None:
        pu = self.uuid_of_project(project, version)
        for c, v in self.findings:
            comp = self.components[c]
            if comp["project"] == pu and comp["name"] == component_name and self.vulns[v]["vulnId"] == vuln_id:
                return self.analyses.get((c, v))
        raise KeyError((project, version, component_name, vuln_id))


class _Status(Exception):
    def __init__(self, code: int, text: str):
        self.code, self.text = code, text


def _json(data: Any, headers: dict[str, str] | None = None) -> httpx.Response:
    return httpx.Response(200, json=data, headers=headers)

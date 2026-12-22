"""Lookups through the public OSV API: aliases (CVE <-> GHSA ...), vulnerable functions and fixed versions.

Dependency-Track only knows that CVE-2021-44228 and GHSA-jfh8-c2jp-5v3q are the same issue when
alias synchronization is on, and for OSV it is off by default. A purl-only SBOM analyzed against
OSV or GitHub advisories then has GHSA findings with no aliases, so a question about the CVE
would wrongly come back empty. When an ID doesn't match anything in Dependency-Track, the server
asks osv.dev for its aliases and tries those. The same record also names the vulnerable functions for Go
and Rust, and the fixed versions, which Dependency-Track doesn't keep.

Only the public vulnerability ID is sent, never the API key or any project data. Results are
cached for the process. Set DT_OSV_ALIAS_LOOKUP=false to turn this off (e.g. air-gapped hosts).
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import unquote

import httpx

OSV_API = "https://api.osv.dev/v1/vulns/"
_ID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9._:]+)+$")


class OsvAliases:
    def __init__(self, enabled: bool, *, transport: httpx.AsyncBaseTransport | None = None, timeout: float = 8.0):
        self.enabled = enabled
        self._transport = transport
        self._timeout = timeout
        self._client: httpx.AsyncClient | None = None
        self._cache: dict[str, dict[str, Any]] = {}
        self.last_error: str | None = None

    async def lookup(self, vuln_id: str) -> list[str]:
        """Other IDs for the same vulnerability, e.g. CVE-2021-44228 -> [GHSA-jfh8-c2jp-5v3q]. Empty on any failure."""
        out: list[str] = []
        for alias in (await self.record(vuln_id)).get("aliases") or []:
            if isinstance(alias, str) and _ID_RE.match(alias) and alias.upper() != vuln_id.upper() and alias not in out:
                out.append(alias)
        return out

    async def record(self, vuln_id: str) -> dict[str, Any]:
        """The OSV entry's aliases and affected packages. Empty on any failure."""
        if not self.enabled:
            return {}
        key = vuln_id.upper()
        if key in self._cache:
            return self._cache[key]
        if self._client is None:
            # deliberately a separate client: no Dependency-Track credentials, always verify TLS
            self._client = httpx.AsyncClient(
                timeout=self._timeout,
                transport=self._transport,
                headers={"User-Agent": "dependency-track-mcp (alias lookup)"},
            )
        try:
            resp = await self._client.get(OSV_API + vuln_id)
        except httpx.HTTPError as exc:
            self.last_error = f"osv.dev alias lookup failed: {type(exc).__name__}"
            return {}
        if resp.status_code == 404:
            self._cache[key] = {}
            return {}
        if resp.status_code != 200:
            self.last_error = f"osv.dev alias lookup failed: HTTP {resp.status_code}"
            return {}
        try:
            data = resp.json()
        except ValueError:
            return {}
        if not isinstance(data, dict):
            return {}
        self._cache[key] = {k: data.get(k) for k in ("aliases", "affected")}
        return self._cache[key]

    async def package_facts(self, vuln_id: str, ecosystem: str, full_name: str) -> dict[str, list[str]]:
        """What OSV says about one package: fixed versions, and for Go and Rust the vulnerable functions and packages."""
        facts: dict[str, list[str]] = {"fixed_in": [], "functions": [], "packages": []}
        ids = [vuln_id]
        if ecosystem in ("golang", "cargo"):  # only the Go and Rust databases list functions
            ids += [a for a in await self.lookup(vuln_id) if a.startswith(("GO-", "RUSTSEC-"))][:2]
        for vid in ids:
            for affected in (await self.record(vid)).get("affected") or []:
                if _package(affected) == (ecosystem, full_name.lower()):
                    _collect(affected, facts)
        return facts


def _package(affected: dict[str, Any]) -> tuple[str, str]:
    purl = str((affected.get("package") or {}).get("purl") or "").removeprefix("pkg:")
    ecosystem, _, name = purl.partition("/")
    return ecosystem, unquote(name).lower()


def _collect(affected: dict[str, Any], facts: dict[str, list[str]]) -> None:
    def add(key: str, value: Any) -> None:
        if isinstance(value, str) and value and value not in facts[key] and len(facts[key]) < 25:
            facts[key].append(value)

    for r in affected.get("ranges") or []:
        if r.get("type") == "GIT":  # commit hashes
            continue
        start = None
        for event in r.get("events") or []:
            start = event.get("introduced", start)
            if fixed := event.get("fixed"):
                add("fixed_in", fixed if start in (None, "0") else f"{fixed} (from {start})")
    specific = affected.get("ecosystem_specific") or {}
    for item in specific.get("imports") or []:
        add("packages", item.get("path"))
        for symbol in item.get("symbols") or []:
            add("functions", symbol)
    functions = (specific.get("affects") or {}).get("functions") or specific.get("affected_functions") or []
    for name in functions:
        add("functions", name)

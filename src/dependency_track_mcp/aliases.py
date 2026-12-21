"""Fallback alias lookup (CVE <-> GHSA ...) through the public OSV API.

Dependency-Track only knows that CVE-2021-44228 and GHSA-jfh8-c2jp-5v3q are the same issue when
alias synchronization is on, and for OSV it is off by default. A purl-only SBOM analyzed against
OSV or GitHub advisories then has GHSA findings with no aliases, so a question about the CVE
would wrongly come back empty. When an ID doesn't match anything in Dependency-Track, the server
asks osv.dev for its aliases and tries those.

Only the public vulnerability ID is sent, never the API key or any project data. Results are
cached for the process. Set DT_OSV_ALIAS_LOOKUP=false to turn this off (e.g. air-gapped hosts).
"""

from __future__ import annotations

import re

import httpx

OSV_API = "https://api.osv.dev/v1/vulns/"
_ID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9._:]+)+$")


class OsvAliases:
    def __init__(self, enabled: bool, *, transport: httpx.AsyncBaseTransport | None = None, timeout: float = 8.0):
        self.enabled = enabled
        self._transport = transport
        self._timeout = timeout
        self._client: httpx.AsyncClient | None = None
        self._cache: dict[str, list[str]] = {}
        self.last_error: str | None = None

    async def lookup(self, vuln_id: str) -> list[str]:
        """Other IDs for the same vulnerability, e.g. CVE-2021-44228 -> [GHSA-jfh8-c2jp-5v3q]. Empty on any failure."""
        if not self.enabled:
            return []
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
            return []
        if resp.status_code == 404:
            self._cache[key] = []
            return []
        if resp.status_code != 200:
            self.last_error = f"osv.dev alias lookup failed: HTTP {resp.status_code}"
            return []
        try:
            data = resp.json()
        except ValueError:
            return []
        out = []
        for alias in data.get("aliases") or []:
            if isinstance(alias, str) and _ID_RE.match(alias) and alias.upper() != key and alias not in out:
                out.append(alias)
        self._cache[key] = out
        return out

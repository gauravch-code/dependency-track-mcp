"""Borrow EPSS and KEV from the CVE record for findings reported under a GHSA/OSV ID.

Seen on a real Dependency-Track 5.2.3 with default feeds (NVD + OSV, alias sync off): the
Log4Shell finding is GHSA-jfh8-c2jp-5v3q with no EPSS and no KEV flag, while Dependency-Track's own
CVE-2021-44228 record carries KEV=true and EPSS 0.99999. Ranking by the GHSA record alone would put
Log4Shell in the same tier as dozens of ordinary findings. EPSS and KEV are keyed by CVE, so for such
findings we find the CVE (from Dependency-Track's aliases, else from osv.dev) and copy the scores
from the CVE record Dependency-Track already has.
"""

from __future__ import annotations

import asyncio
import time
from typing import Any

from .aliases import OsvAliases
from .client import DTClient, NotFound
from .triage import SEVERITY_RANK

MAX_LOOKUPS = 300  # unique vulnerabilities enriched per call; the most severe go first
CACHE_TTL = 3600.0


class ScoreEnricher:
    def __init__(self, aliases: OsvAliases, *, concurrency: int = 8, clock=time.monotonic):
        self._aliases = aliases
        self._sem = asyncio.Semaphore(concurrency)
        self._clock = clock
        self._records: dict[str, tuple[float, dict[str, Any] | None]] = {}

    async def _cve_record(self, client: DTClient, cve: str) -> dict[str, Any] | None:
        hit = self._records.get(cve)
        if hit and self._clock() - hit[0] < CACHE_TTL:
            return hit[1]
        try:
            record = await client.get(f"/v1/vulnerability/source/NVD/vuln/{cve}")
        except NotFound:
            record = None
        self._records[cve] = (self._clock(), record or None)
        return record or None

    async def _enrich_one(self, client: DTClient, vuln: dict[str, Any]) -> None:
        async with self._sem:
            cves = [a["cveId"] for a in vuln.get("aliases") or [] if isinstance(a, dict) and a.get("cveId")]
            from_osv = False
            if not cves:
                cves = [a for a in await self._aliases.lookup(vuln["vulnId"]) if a.upper().startswith("CVE-")]
                from_osv = bool(cves)
            for cve in cves[:3]:
                record = await self._cve_record(client, cve)
                if not record:
                    continue
                if record.get("epssScore") is None and not record.get("isKev"):
                    continue
                vuln["epssScore"] = record.get("epssScore")
                vuln["epssPercentile"] = record.get("epssPercentile")
                if record.get("isKev") is not None:
                    vuln["isKev"] = bool(vuln.get("isKev")) or bool(record.get("isKev"))
                vuln["_scores_from"] = cve
                if from_osv:
                    vuln.setdefault("aliases", [])
                    vuln["aliases"] = [*vuln["aliases"], {"cveId": cve}]
                    vuln["_alias_from_osv"] = True
                return

    async def enrich(self, client: DTClient, findings: list[dict[str, Any]]) -> int:
        """Fill in EPSS/KEV in place. Returns how many vulnerabilities were left out by the cap."""
        todo: dict[str, dict[str, Any]] = {}
        for f in findings:
            v = f.get("vulnerability") or {}
            vid = (v.get("vulnId") or "").upper()
            if not vid or vid.startswith("CVE-") or v.get("epssScore") is not None or v.get("_scores_from"):
                continue
            todo.setdefault(v.get("uuid") or vid, v)
        if not todo:
            return 0
        ordered = sorted(todo.values(), key=lambda v: -SEVERITY_RANK.get((v.get("severity") or "").upper(), 0))
        chosen, skipped = ordered[:MAX_LOOKUPS], len(ordered) - MAX_LOOKUPS
        await asyncio.gather(*(self._enrich_one(client, v) for v in chosen))
        # findings share nothing between rows, so copy the result to every row of the same vulnerability
        by_key = {v.get("uuid") or v["vulnId"].upper(): v for v in chosen}
        for f in findings:
            v = f.get("vulnerability") or {}
            src = by_key.get(v.get("uuid") or (v.get("vulnId") or "").upper())
            if src is not None and src is not v and src.get("_scores_from"):
                for k in ("epssScore", "epssPercentile", "isKev", "_scores_from", "aliases", "_alias_from_osv"):
                    if k in src:
                        v[k] = src[k]
        return max(skipped, 0)

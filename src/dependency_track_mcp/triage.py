"""Turn raw Dependency-Track findings into compact, prioritized rows an agent can reason about."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNASSIGNED"]
SEVERITY_RANK = {s: len(SEVERITIES) - i for i, s in enumerate(SEVERITIES)}  # CRITICAL=6 ... UNASSIGNED=1

ANALYSIS_STATES = ["EXPLOITABLE", "IN_TRIAGE", "FALSE_POSITIVE", "NOT_AFFECTED", "RESOLVED", "NOT_SET"]
JUSTIFICATIONS = [
    "CODE_NOT_PRESENT",
    "CODE_NOT_REACHABLE",
    "REQUIRES_CONFIGURATION",
    "REQUIRES_DEPENDENCY",
    "REQUIRES_ENVIRONMENT",
    "PROTECTED_BY_COMPILER",
    "PROTECTED_AT_RUNTIME",
    "PROTECTED_AT_PERIMETER",
    "PROTECTED_BY_MITIGATING_CONTROL",
]
RESPONSES = ["CAN_NOT_FIX", "WILL_NOT_FIX", "UPDATE", "ROLLBACK", "WORKAROUND_AVAILABLE"]

HIGH_EPSS = 0.1  # ~top few percent of all CVEs by exploitation probability


def iso(ms: Any) -> str | None:
    """Dependency-Track sends timestamps as epoch milliseconds."""
    if ms in (None, ""):
        return None
    try:
        return datetime.fromtimestamp(int(ms) / 1000, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (TypeError, ValueError, OverflowError, OSError):
        return str(ms)


def component_label(c: dict[str, Any]) -> str:
    name = c.get("name") or "?"
    if c.get("group"):
        name = f"{c['group']}/{name}"
    return f"{name}@{c['version']}" if c.get("version") else name


def alias_ids(vuln: dict[str, Any]) -> list[str]:
    """All identifiers this vulnerability is known by (CVE, GHSA, OSV, ...), excluding its own vulnId."""
    out: list[str] = []
    own = (vuln.get("vulnId") or "").upper()
    for alias in vuln.get("aliases") or []:
        if isinstance(alias, dict):
            for value in alias.values():
                if isinstance(value, str) and value and value.upper() != own and value not in out:
                    out.append(value)
    return out


def matches_vuln_id(vuln: dict[str, Any], vuln_id: str) -> bool:
    wanted = vuln_id.strip().upper()
    return (vuln.get("vulnId") or "").upper() == wanted or wanted in (a.upper() for a in alias_ids(vuln))


def cvss(vuln: dict[str, Any]) -> float | None:
    for key in ("cvssV4Score", "cvssV3BaseScore", "cvssV2BaseScore"):
        if vuln.get(key) is not None:
            try:
                return float(vuln[key])
            except (TypeError, ValueError):
                continue
    return None


def kev(vuln: dict[str, Any]) -> bool | None:
    """True/False on Dependency-Track 5.x; None (unknown) on 4.x, which does not track CISA KEV."""
    value = vuln.get("isKev")
    return bool(value) if value is not None else None


def priority(vuln: dict[str, Any]) -> tuple[str, str]:
    """A transparent tier: P1 act now, P2 fix soon, P3 plan, P4 low. Returns (tier, reason)."""
    sev = (vuln.get("severity") or "UNASSIGNED").upper()
    epss = vuln.get("epssScore")
    epss = float(epss) if epss is not None else None
    if kev(vuln):
        return "P1", "listed in CISA KEV (known exploited)"
    if sev in ("CRITICAL", "HIGH") and epss is not None and epss >= HIGH_EPSS:
        return "P1", f"{sev.lower()} severity with high exploit probability (EPSS {epss:.2f})"
    if sev in ("CRITICAL", "HIGH"):
        why = f"{sev.lower()} severity"
        return "P2", why + (f", low EPSS {epss:.3f}" if epss is not None else ", no EPSS score")
    if sev == "MEDIUM" or (epss is not None and epss >= 0.01):
        return "P3", f"{sev.lower()} severity" + (f", EPSS {epss:.3f}" if epss is not None else "")
    return "P4", f"{sev.lower()} severity"


def sort_key(row: dict[str, Any]) -> tuple:
    return (
        row["priority"],
        not row["kev"],  # known-exploited first within a tier
        -SEVERITY_RANK.get(row["severity"], 0),
        -(row["epss"] or 0.0),
        -(row["cvss"] or 0.0),
        row["vuln_id"],
    )


def analysis_state(finding: dict[str, Any]) -> str:
    return ((finding.get("analysis") or {}).get("state") or "NOT_SET").upper()


def is_suppressed(finding: dict[str, Any]) -> bool:
    return bool((finding.get("analysis") or {}).get("isSuppressed"))


def compact_finding(f: dict[str, Any], *, description_chars: int = 160) -> dict[str, Any]:
    comp = f.get("component") or {}
    vuln = f.get("vulnerability") or {}
    tier, reason = priority(vuln)
    desc = (vuln.get("title") or vuln.get("description") or "").strip().replace("\n", " ")
    if len(desc) > description_chars:
        desc = desc[: description_chars - 1].rstrip() + "…"
    epss = vuln.get("epssScore")
    return {
        "vuln_id": vuln.get("vulnId"),
        "source": vuln.get("source"),
        "aliases": alias_ids(vuln),
        "severity": (vuln.get("severity") or "UNASSIGNED").upper(),
        "cvss": cvss(vuln),
        "epss": float(epss) if epss is not None else None,
        "kev": kev(vuln),
        "scores_from": vuln.get("_scores_from"),
        "priority": tier,
        "priority_reason": reason,
        "summary": desc or None,
        "component": component_label(comp),
        "purl": comp.get("purl"),
        "analysis_state": analysis_state(f),
        "suppressed": is_suppressed(f),
        "first_seen": iso((f.get("attribution") or {}).get("attributedOn")),
        "component_uuid": comp.get("uuid"),
        "vulnerability_uuid": vuln.get("uuid"),
    }


def dedupe_aliases(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Merge rows for the same component whose IDs alias each other (e.g. a CVE and its GHSA).

    Analyzers often report one issue twice under different IDs; keeping the higher-priority
    row and listing the others under ``also_reported_as`` avoids double counting.
    """
    kept: list[dict[str, Any]] = []
    for row in sorted(rows, key=sort_key):
        ids = {row["vuln_id"].upper(), *(a.upper() for a in row["aliases"])} if row["vuln_id"] else set()
        for k in kept:
            if k["component_uuid"] != row["component_uuid"]:
                continue
            k_ids = {k["vuln_id"].upper(), *(a.upper() for a in k["aliases"])}
            if ids & k_ids:
                k.setdefault("also_reported_as", []).append(row["vuln_id"])
                break
        else:
            kept.append(dict(row))
    return kept


def count_by(rows: list[dict[str, Any]], key: str, order: list[str]) -> dict[str, int]:
    counts = {k: 0 for k in order}
    for row in rows:
        counts[row[key]] = counts.get(row[key], 0) + 1
    return {k: v for k, v in counts.items() if v}

"""MCP tools for Dependency-Track.

Tools are shaped around the questions people ask while triaging ("what should we fix first in
webshop?", "are we affected by CVE-2021-44228?") rather than mirroring REST endpoints one to one.
Every write goes through a preview that returns a confirmation token, and only that token can
be applied.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any, Literal
from urllib.parse import quote

import httpx
from fastmcp import Context, FastMCP
from fastmcp.dependencies import CurrentContext
from fastmcp.exceptions import ToolError
from mcp_types import InputRequiredResult
from pydantic import BaseModel, Field

from . import __version__
from . import codesearch
from .approval import IN_BROWSER, ask_user, can_ask
from .client import DTClient, NotFound
from .config import Settings, read_only_from_env
from .confirm import Confirmations
from .aliases import OsvAliases
from .enrich import ScoreEnricher
from .exploitability import DECISION_GUIDE, dependency_paths, open_questions, parents_in_graph, read_evidence, search_view
from .resolve import ResolvedProject, is_collection, lookup_vulnerability, normalize_vuln_id, resolve_project
from .triage import (
    ANALYSIS_STATES,
    HIGH_EPSS,
    SEVERITIES,
    SEVERITY_RANK,
    analysis_state,
    compact_finding,
    component_label,
    count_by,
    dedupe_aliases,
    iso,
    matches_vuln_id,
    sort_key,
)
from .usage import PURL, find_components

# Far above normal sizes; an answer that hits one of these says that it is incomplete.
MAX_FINDINGS = 20_000
MAX_PROJECTS = 10_000
MAX_CHILDREN = 25  # child projects named in an answer

Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNASSIGNED"]
AnalysisStateT = Literal["EXPLOITABLE", "IN_TRIAGE", "FALSE_POSITIVE", "NOT_AFFECTED", "RESOLVED", "NOT_SET"]
Justification = Literal[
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
Response = Literal["CAN_NOT_FIX", "WILL_NOT_FIX", "UPDATE", "ROLLBACK", "WORKAROUND_AVAILABLE"]

ProjectArg = Annotated[
    str,
    Field(min_length=1, max_length=255, description="Project name (e.g. 'webshop') or project UUID."),
]
VersionArg = Annotated[
    str | None,
    Field(
        default=None,
        max_length=255,
        description="Project version, e.g. '2.0'. Omit to use the latest version of the project.",
    ),
]
VulnIdArg = Annotated[
    str,
    Field(min_length=3, max_length=100, description="Vulnerability ID: CVE-..., GHSA-..., PYSEC-..., etc."),
]

INSTRUCTIONS = """\
Tools for OWASP Dependency-Track, a platform that tracks vulnerable components in software (SBOMs).

Typical flow: dt_portfolio_overview or dt_find_projects to orient; dt_project_risk_summary for one
project; dt_list_findings to filter; dt_explain_finding before recommending a decision;
dt_check_exploitability when the question is whether a finding is really exploitable in the project's code.
Findings carry a priority tier: P1 = known exploited (CISA KEV) or critical/high with EPSS >= 0.1;
P2 = other critical/high; P3 = medium or EPSS >= 0.01; P4 = the rest.

Recording a triage decision always takes two steps: dt_preview_analysis, then show the preview to
the user and call dt_apply_analysis with its confirmation_token only after the user approves.
Never apply a change the user has not seen. NOT_AFFECTED needs a justification (CycloneDX VEX).
"""

STATE_FIELDS = ("state", "justification", "response", "details", "suppressed")


class AnalysisTarget(BaseModel):
    vuln_id: VulnIdArg
    component: str | None = Field(
        default=None,
        max_length=500,
        description=(
            "Which affected component: name, name@version, group/name, purl or UUID. Needed only when "
            "the vulnerability affects several components in the project. '*' means all of them."
        ),
    )


class Runtime:
    """Lazily built per-process state, so a missing setting becomes a tool error, not a crash."""

    def __init__(
        self,
        settings_factory: Callable[[], Settings] = Settings.from_env,
        transport: httpx.AsyncBaseTransport | None = None,
        osv_transport: httpx.AsyncBaseTransport | None = None,
    ):
        self._settings_factory = settings_factory
        self._transport = transport
        self._osv_transport = osv_transport
        self._client: DTClient | None = None
        self._aliases: OsvAliases | None = None
        self._enricher: ScoreEnricher | None = None
        self.confirmations = Confirmations()

    def client(self) -> DTClient:
        if self._client is None:
            self._client = DTClient(self._settings_factory(), transport=self._transport)
        return self._client

    def aliases(self) -> OsvAliases:
        if self._aliases is None:
            enabled = self.client().settings.osv_alias_lookup
            self._aliases = OsvAliases(enabled, transport=self._osv_transport)
        return self._aliases

    def enricher(self) -> ScoreEnricher:
        if self._enricher is None:
            self._enricher = ScoreEnricher(self.aliases())
        return self._enricher


def build_server(
    settings_factory: Callable[[], Settings] = Settings.from_env,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    read_only: bool | None = None,
    osv_transport: httpx.AsyncBaseTransport | None = None,
) -> FastMCP:
    rt = Runtime(settings_factory, transport, osv_transport)
    read_only = read_only_from_env() if read_only is None else read_only
    mcp = FastMCP(
        "dependency-track",
        instructions=INSTRUCTIONS,
        version=__version__,
        website_url="https://github.com/gauravch-code/dependency-track-mcp",
        mask_error_details=True,
    )
    read = {"readOnlyHint": True, "openWorldHint": False}

    async def project_findings(uuid: str, *, suppressed: bool, enrich: bool = True) -> list[dict[str, Any]]:
        return (await project_findings_info(uuid, suppressed=suppressed, enrich=enrich))[0]

    async def project_findings_info(uuid: str, *, suppressed: bool, enrich: bool = True) -> tuple[list[dict[str, Any]], list[str]]:
        """A project's findings, with EPSS/KEV borrowed from CVE records where the finding has none."""
        client = rt.client()
        try:
            # Dependency-Track 5 sends 100 at a time, 4.x all at once.
            data = await client.get_all(
                f"/v1/finding/project/{uuid}", {"suppressed": suppressed}, max_items=MAX_FINDINGS, needs="VIEW_VULNERABILITY"
            )
        except NotFound:
            return [], []
        notes = [cut] if (cut := data.cut_note("findings")) else []
        if enrich and data:
            skipped = await rt.enricher().enrich(client, data)
            borrowed = sum(1 for f in data if (f.get("vulnerability") or {}).get("_scores_from"))
            if borrowed:
                notes.append(
                    f"EPSS/KEV for {borrowed} finding(s) reported under GHSA/OSV IDs come from the matching CVE "
                    "record in Dependency-Track (see scores_from)."
                )
            if skipped:
                notes.append(f"{skipped} lower-severity GHSA/OSV vulnerabilities were not checked for CVE scores.")
        return data, notes

    async def match_findings(findings: list[dict[str, Any]], vid: str) -> tuple[list[dict[str, Any]], str | None]:
        """Findings for a vulnerability ID, falling back to OSV aliases when Dependency-Track has none."""
        hits = [f for f in findings if matches_vuln_id(f.get("vulnerability") or {}, vid)]
        if hits:
            recorded = sorted({f["vulnerability"].get("vulnId") for f in hits})
            if all(r and r.upper() != vid.upper() for r in recorded):
                via = ", alias from osv.dev" if any(f["vulnerability"].get("_alias_from_osv") for f in hits) else ""
                return hits, f"{vid} is recorded in Dependency-Track as {', '.join(recorded)} (same issue{via})."
            return hits, None
        if not findings:
            return [], None
        alts = await rt.aliases().lookup(vid)
        for alt in alts:
            hits += [f for f in findings if matches_vuln_id(f.get("vulnerability") or {}, alt) and f not in hits]
        if not hits:
            return [], None
        recorded = sorted({f["vulnerability"].get("vulnId") for f in hits})
        return hits, f"{vid} is recorded in Dependency-Track as {', '.join(recorded)} (same issue, alias from osv.dev)."

    async def not_a_finding(rp: ResolvedProject, vid: str, then: str = "") -> str:
        if is_collection(rp.data):
            return f"{vid} is not a finding in {rp.label}. {await _collection_note(rt.client(), rp)}"
        return f"{vid} is not a finding in {rp.label}{then}.{not_found_hint(vid)}"

    def not_found_hint(vid: str) -> str:
        if rt.aliases().enabled:
            extra = f" ({rt.aliases().last_error})" if rt.aliases().last_error else ""
            return f" No alias of it matched either{extra}."
        return (
            " If Dependency-Track stores this issue under another ID (often a GHSA ID for a CVE), ask with "
            "that ID; alias lookup is off (DT_OSV_ALIAS_LOOKUP=false)."
        )

    # ------------------------------------------------------------------ read tools

    @mcp.tool(annotations=read)
    async def dt_find_projects(
        search: Annotated[
            str | None, Field(default=None, max_length=255, description="Part of a project name, or a whole tag, to search for.")
        ] = None,
        tag: Annotated[str | None, Field(default=None, max_length=255, description="Only projects with this tag.")] = None,
        include_inactive: Annotated[bool, Field(description="Also list inactive (archived) projects.")] = False,
        limit: Annotated[int, Field(ge=1, le=100, description="Maximum projects to return.")] = 25,
    ) -> dict[str, Any]:
        """List or search Dependency-Track projects, with vulnerability counts and risk score for each.

        Use this to find a project's exact name and versions before other calls."""
        client = rt.client()
        search = (search or "").strip().lower()
        tag = (tag or "").strip().lower()  # Dependency-Track stores tags in lower case

        async def find(*, active_only: bool) -> tuple[list[dict[str, Any]], int, str | None]:
            path = f"/v1/project/tag/{quote(tag, safe='')}" if tag else "/v1/project"
            params = {"excludeInactive": active_only, "searchText": search if search and not tag else None}
            found = await client.get_all(path, params, max_items=MAX_PROJECTS)
            # 4.x reads a dot in the search text as "any character", so check the names here too.
            kept = [p for p in found if search in (p.get("name") or "").lower() or (not tag and search in _tags(p))]
            return kept, found.total - (len(found) - len(kept)), found.cut_note("projects")

        projects, total, note = await find(active_only=not include_inactive)
        if not projects and not include_inactive and (archived := (await find(active_only=False))[1]):
            note = f"No active project matches, but {archived} archived (inactive) one(s) do; include_inactive=true lists them."
        rows = [_project_row(p) for p in projects]
        rows.sort(key=lambda r: (r["name"].lower(), str(r["version"] or "")))
        out: dict[str, Any] = {"total": total, "returned": min(len(rows), limit), "projects": rows[:limit]}
        if note:
            out["note"] = note
        return out

    @mcp.tool(annotations=read)
    async def dt_portfolio_overview(
        top: Annotated[int, Field(ge=1, le=50, description="How many of the riskiest projects to list.")] = 10,
    ) -> dict[str, Any]:
        """Security posture across all projects: totals by severity, triage progress, and the riskiest projects.

        Good first call for questions like 'how are we doing?' or 'which apps need attention?'."""
        client = rt.client()
        metrics_task = client.get("/v1/metrics/portfolio/current")
        projects_task = client.get_all("/v1/project", {"excludeInactive": True}, max_items=MAX_PROJECTS)
        metrics, found = await asyncio.gather(metrics_task, projects_task)
        metrics = metrics or {}
        notes = [cut] if (cut := found.cut_note("projects")) else []
        projects = [p for p in found if not is_collection(p)]  # they would count their children twice
        if len(projects) < len(found):
            notes.append(
                f"{len(found) - len(projects)} collection project(s) left out: they only add up their child projects, which are counted."
            )
        newest_bom = max((p.get("lastBomImport") or 0 for p in projects), default=0)
        if projects and (metrics.get("lastOccurrence") or 0) < newest_bom:
            metrics = _sum_project_metrics(projects)
            notes.append(
                "Dependency-Track's portfolio snapshot (refreshed hourly) predates the latest BOM upload, "
                "so these totals were added up from current per-project metrics."
            )
        rows = [_project_row(p) for p in projects]
        rows.sort(key=lambda r: (-(r["risk_score"] or 0), -(r["counts"] or {}).get("critical", 0), r["name"]))
        out = {
            "dependency_track_version": await client.version(),
            "projects": metrics.get("projects", len(projects)),
            "vulnerable_projects": metrics.get("vulnerableProjects"),
            "components": metrics.get("components"),
            "vulnerable_components": metrics.get("vulnerableComponents"),
            "counts": _severity_counts(metrics),
            "suppressed": metrics.get("suppressed"),
            "triage_progress": _triage_progress(metrics),
            "policy_violations": _policy_counts(metrics),
            "risk_score": metrics.get("inheritedRiskScore"),
            "metrics_as_of": iso(metrics.get("lastOccurrence")),
            "riskiest_projects": rows[:top],
        }
        if notes:
            out["note"] = " ".join(notes)
        return out

    @mcp.tool(annotations=read)
    async def dt_project_risk_summary(
        project: ProjectArg,
        version: VersionArg = None,
        top: Annotated[int, Field(ge=1, le=25, description="How many top-priority findings to include.")] = 5,
    ) -> dict[str, Any]:
        """One project's risk at a glance: findings by severity and priority, untriaged count, KEV and
        high-EPSS counts, policy violations, and the top findings to fix first."""
        client = rt.client()
        rp = await resolve_project(client, project, version)
        raw, score_notes = await project_findings_info(rp.uuid, suppressed=False)
        rows = dedupe_aliases([compact_finding(f) for f in raw])
        rows.sort(key=sort_key)
        violations, violations_note = await _violations_or_note(client, rp.uuid)
        out: dict[str, Any] = {
            "project": rp.ref(),
            "last_bom_upload": iso(rp.data.get("lastBomImport")),
            "risk_score": rp.data.get("lastInheritedRiskScore"),
            "open_findings": len(rows),
            "by_severity": count_by(rows, "severity", SEVERITIES),
            "by_priority": count_by(rows, "priority", ["P1", "P2", "P3", "P4"]),
            "by_analysis_state": count_by(rows, "analysis_state", ANALYSIS_STATES),
            "untriaged": sum(1 for r in rows if r["analysis_state"] == "NOT_SET"),
            "known_exploited_kev": _kev_count(rows),
            "high_epss": sum(1 for r in rows if (r["epss"] or 0) >= HIGH_EPSS),
            "policy_violations": violations,
            "top_findings": [_slim(r) for r in rows[:top]],
        }
        collection = is_collection(rp.data)
        if collection:
            children = [_project_row(p) for p in await _children(client, rp.uuid)]
            children.sort(key=lambda r: (-(r["risk_score"] or 0), r["name"]))
            out["child_projects"] = [{k: r[k] for k in ("name", "version", "uuid", "risk_score", "counts")} for r in children[:MAX_CHILDREN]]
        notes = [n for n in (rp.note, violations_note, *score_notes) if n]
        if rows and all(r["epss"] is None for r in rows):
            notes.append(
                "No finding has an EPSS score (Dependency-Track attaches EPSS to CVE records only, so "
                "GHSA/OSV findings have none); priorities rest on severity and KEV alone."
            )
        if collection:
            notes.append(await _collection_note(client, rp, children))
        elif not raw:
            notes.append(
                "No findings. Either the project is clean or no BOM has been analyzed yet "
                f"(last BOM upload: {out['last_bom_upload'] or 'never'})."
            )
        if notes:
            out["notes"] = notes
        return out

    @mcp.tool(annotations=read)
    async def dt_list_findings(
        project: ProjectArg,
        version: VersionArg = None,
        min_severity: Annotated[
            Severity | None, Field(default=None, description="Only findings at or above this severity.")
        ] = None,
        analysis_states: Annotated[
            list[AnalysisStateT] | None,
            Field(default=None, description="Only findings whose triage state is one of these. NOT_SET = untriaged."),
        ] = None,
        untriaged_only: Annotated[bool, Field(description="Shortcut for analysis_states=['NOT_SET'].")] = False,
        include_suppressed: Annotated[bool, Field(description="Include findings that were suppressed.")] = False,
        min_epss: Annotated[
            float | None,
            Field(default=None, ge=0, le=1, description="Only findings with EPSS exploit probability >= this (0-1)."),
        ] = None,
        kev_only: Annotated[
            bool, Field(description="Only findings in CISA's Known Exploited list (needs Dependency-Track 5.x).")
        ] = False,
        component: Annotated[
            str | None, Field(default=None, max_length=255, description="Only components whose name or purl contains this.")
        ] = None,
        vuln_id: Annotated[
            str | None, Field(default=None, max_length=100, description="Only this vulnerability (matches aliases too).")
        ] = None,
        sort_by: Annotated[
            Literal["priority", "severity", "epss", "cvss", "first_seen"], Field(description="Sort order.")
        ] = "priority",
        merge_aliases: Annotated[
            bool, Field(description="Merge duplicate reports of one issue under different IDs (CVE vs GHSA).")
        ] = True,
        limit: Annotated[int, Field(ge=1, le=100, description="Maximum findings to return.")] = 25,
        offset: Annotated[int, Field(ge=0, description="Skip this many findings (for paging).")] = 0,
    ) -> dict[str, Any]:
        """List a project's vulnerability findings with filters, sorted by fix priority by default.

        Each row has the vulnerability, affected component, severity, CVSS, EPSS, KEV flag, priority
        tier with reason, and current triage state."""
        client = rt.client()
        rp = await resolve_project(client, project, version)
        raw, score_notes = await project_findings_info(rp.uuid, suppressed=include_suppressed)
        if kev_only and await _is_v4(client):
            raise ToolError(
                "Dependency-Track 4.x does not track CISA KEV. Filter by min_epss instead, e.g. min_epss=0.1."
            )
        alias_note = None
        if vuln_id:
            raw, alias_note = await match_findings(raw, normalize_vuln_id(vuln_id))
        rows = [compact_finding(f) for f in raw]
        if merge_aliases:
            rows = dedupe_aliases(rows)
        states = {"NOT_SET"} if untriaged_only else set(analysis_states or [])
        if states:
            rows = [r for r in rows if r["analysis_state"] in states]
        if min_severity:
            floor = SEVERITY_RANK[min_severity]
            rows = [r for r in rows if SEVERITY_RANK.get(r["severity"], 0) >= floor]
        if min_epss is not None:
            rows = [r for r in rows if (r["epss"] or 0) >= min_epss]
        if kev_only:
            rows = [r for r in rows if r["kev"]]
        if component:
            needle = component.lower()
            rows = [r for r in rows if needle in r["component"].lower() or needle in (r["purl"] or "").lower()]
        rows.sort(key=_sorter(sort_by))
        page = rows[offset : offset + limit]
        out: dict[str, Any] = {
            "project": rp.ref(),
            "total_matching": len(rows),
            "returned": len(page),
            "offset": offset,
            "findings": [_slim(r) for r in page],
        }
        if offset + limit < len(rows):
            out["next_offset"] = offset + limit
        notes = [n for n in (rp.note, alias_note, *score_notes) if n]
        if is_collection(rp.data):
            notes.append(await _collection_note(client, rp))
        if notes:
            out["note"] = " ".join(notes)
        return out

    @mcp.tool(annotations=read)
    async def dt_explain_finding(
        project: ProjectArg,
        vuln_id: VulnIdArg,
        version: VersionArg = None,
        component: Annotated[
            str | None,
            Field(default=None, max_length=500, description="Affected component, if the vulnerability hits several."),
        ] = None,
    ) -> dict[str, Any]:
        """Everything needed to decide on one finding: full vulnerability details, fixed versions,
        the newest available component version, the triage history with comments, and which other
        projects are affected. Call this before recommending a triage decision."""
        client = rt.client()
        rp = await resolve_project(client, project, version)
        vid = normalize_vuln_id(vuln_id)
        hits, alias_note = await match_findings(await project_findings(rp.uuid, suppressed=True), vid)
        if not hits:
            raise ToolError(f"{await not_a_finding(rp, vid)} Use dt_list_findings to see its findings.")
        hits = _filter_component(hits, component, vid, rp.label, allow_all=True)
        vuln = hits[0]["vulnerability"]
        details = await _vulnerability_details(client, vuln)
        occurrences = []
        for f in hits:
            comp = f["component"]
            occurrences.append(
                {
                    "component": component_label(comp),
                    "purl": comp.get("purl"),
                    "latest_version_available": await _latest_version(client, comp["uuid"]),
                    "analysis": await _get_analysis(client, rp.uuid, comp["uuid"], vuln["uuid"], with_comments=True),
                    "first_seen": iso((f.get("attribution") or {}).get("attributedOn")),
                    "detected_by": (f.get("attribution") or {}).get("analyzerIdentity"),
                }
            )
        others = await _affected_projects(client, vuln.get("source"), vuln.get("vulnId"))
        others = [p for p in others if p["uuid"] != rp.uuid]
        row = compact_finding(hits[0], description_chars=600)
        out = {
            "project": rp.ref(),
            "vulnerability": {
                "vuln_id": vuln.get("vulnId"),
                "source": vuln.get("source"),
                "aliases": row["aliases"],
                "severity": row["severity"],
                "cvss": row["cvss"],
                "cvss_vector": details.get("cvssV3Vector") or details.get("cvssV4Vector") or details.get("cvssV2Vector"),
                "epss": row["epss"],
                "epss_percentile": vuln.get("epssPercentile"),
                "kev": row["kev"],
                "scores_from": vuln.get("_scores_from"),
                "priority": row["priority"],
                "priority_reason": row["priority_reason"],
                "title": details.get("title") or vuln.get("title"),
                "description": _truncate(details.get("description") or vuln.get("description"), 1500),
                "recommendation": _truncate(details.get("recommendation") or vuln.get("recommendation"), 800),
                "cwes": [
                    f"CWE-{c.get('cweId')}: {c.get('name')}" for c in (details.get("cwes") or []) if c.get("cweId")
                ],
                "vulnerable_versions": details.get("vulnerableVersions"),
                "patched_versions": details.get("patchedVersions"),
                "published": iso(details.get("published")),
                "references": _references(details.get("references") or vuln.get("references")),
            },
            "occurrences": occurrences,
            "also_affects_projects": {"count": len(others), "projects": others[:10]},
        }
        notes = [n for n in (rp.note, alias_note) if n]
        if len({f["vulnerability"].get("vulnId") for f in hits}) > 1:
            notes.append(f"Several records match; details are for {vuln.get('vulnId')}.")
        if notes:
            out["note"] = " ".join(notes)
        return out

    @mcp.tool(annotations=read)
    async def dt_check_exploitability(
        project: ProjectArg,
        vuln_id: VulnIdArg,
        version: VersionArg = None,
        component: Annotated[
            str | None,
            Field(default=None, max_length=500, description="Affected component, if the vulnerability hits several libraries."),
        ] = None,
        look_for: Annotated[
            list[Annotated[str, Field(min_length=2, max_length=100)]] | None,
            Field(
                default=None,
                max_length=10,
                description=(
                    "Names of the vulnerable functions or classes, taken from the advisory, e.g. ['StringSubstitutor']. "
                    "Leave out on the first call unless you already know them."
                ),
            ),
        ] = None,
        code_folder: Annotated[
            str | None,
            Field(default=None, max_length=500, description="Folder to search, inside the user's DT_CODE_PATH. Omit to use the project's own."),
        ] = None,
    ) -> dict[str, Any]:
        """Is this vulnerability really exploitable in our code? Gathers the evidence for one finding: how the
        library gets into the project, which functions are vulnerable, and where the project's code uses them
        and who calls that (file and line, if the user allowed a code folder). Says what the evidence does not show. Saves nothing."""
        client = rt.client()
        rp = await resolve_project(client, project, version)
        vid = normalize_vuln_id(vuln_id)
        hits, alias_note = await match_findings(await project_findings(rp.uuid, suppressed=True), vid)
        if not hits:
            raise ToolError(f"{await not_a_finding(rp, vid)} Use dt_list_findings to see its findings.")
        if component or len({_library_key(f["component"]) for f in hits}) > 1:
            hits = _filter_component(hits, component, vid, rp.label, allow_all=False)
        vuln, comp = hits[0]["vulnerability"], hits[0]["component"]
        library = codesearch.parse_purl(comp.get("purl"))
        details, project_data = await asyncio.gather(_vulnerability_details(client, vuln), client.get(f"/v1/project/{rp.uuid}"))
        facts: dict[str, list[str]] = {"fixed_in": [], "functions": [], "packages": []}
        if library:
            facts = await rt.aliases().package_facts(vuln.get("vulnId") or vid, library.ecosystem, library.full_name)

        components, seen, parents = [], set(), []
        for f in hits:
            c = f["component"]
            if c["uuid"] in seen:
                continue
            seen.add(c["uuid"])
            graph = await _dependency_graph(client, rp.uuid, c["uuid"])
            entry = dependency_paths(project_data or {}, graph, c["uuid"])
            components.append({"component": component_label(c), "current_triage": analysis_state(f), **entry})
            parents += [p for purl in parents_in_graph(graph, c["uuid"]) if (p := codesearch.parse_purl(purl)) and p not in parents]
        entry = components[0]

        row = compact_finding(hits[0])
        names = list(dict.fromkeys([*(look_for or []), *facts["functions"]]))
        out: dict[str, Any] = {
            "project": rp.ref(),
            "vulnerability": {
                "vuln_id": vuln.get("vulnId"),
                "severity": row["severity"],
                "priority": row["priority"],
                "priority_reason": row["priority_reason"],
                "description": _truncate(details.get("description") or vuln.get("description"), 1500),
                "fixed_in": details.get("patchedVersions") or facts["fixed_in"] or None,
                "vulnerable_functions": facts["functions"] or None,
                "vulnerable_packages": facts["packages"] or None,
            },
            "how_it_gets_in": components,
        }
        out["vulnerability"] = {k: v for k, v in out["vulnerability"].items() if v is not None}

        result, guessed, imports = None, False, []
        supported = library is not None and library.supported
        if supported:
            imports, guessed = library.import_names()
        root = client.settings.code_path
        why_not = None
        if not supported:
            why_not = "This kind of package can't be searched for by import."
        elif not root:
            why_not = "No code folder is set up (DT_CODE_PATH)."
        else:
            folder = codesearch.choose_folder(Path(root), code_folder, str(rp.data.get("name")))
            if isinstance(folder, list):
                why_not = "The code folder holds several projects. Call again with code_folder."
                out["code_folders"] = folder
            else:
                result = await asyncio.to_thread(codesearch.search, folder, library, imports, names)
        if result is not None:
            inside = [x for p in parents[:4] if (x := await asyncio.to_thread(codesearch.look_inside, folder, result.installed, p, library, names))]
            evidence, meaning = read_evidence(result, names, entry, inside)
            out["code"] = search_view(result, library, imports, names)
            if inside:
                out["inside_libraries"] = inside
            elif parents and library.ecosystem not in ("npm", "pypi", "golang"):
                out["inside_libraries_note"] = "The libraries in between are not kept as source code in the project, so their code wasn't read."
            elif parents:
                out["inside_libraries_note"] = "The libraries in between weren't found installed in this folder, so their code wasn't read."
            own = [x for p in parents[:4] if p != library and (x := codesearch.own_use(result.sources, p))]
            if own:
                out["project_uses_them"] = own
        else:
            evidence, meaning = "NOT_SEARCHED", f"The code was not searched, so nothing is known about use. {why_not}"
            if supported:
                out["search_for"] = {"imports": imports, "names": names, "file_types": sorted(codesearch.EXTENSIONS[library.ecosystem])}
        out["evidence"] = evidence
        out["meaning"] = meaning
        out["still_to_check"] = open_questions(evidence, result, entry, guessed=guessed, imports=imports)
        out["decision_guide"] = DECISION_GUIDE
        out["next_step"] = _next_check(evidence, names, supported, has_root=bool(root))
        notes = [n for n in (rp.note, alias_note) if n]
        if notes:
            out["note"] = " ".join(notes)
        return out

    @mcp.tool(annotations=read)
    async def dt_find_affected_projects(
        vuln_id: VulnIdArg,
        include_inactive: Annotated[bool, Field(description="Also include inactive (archived) projects.")] = False,
    ) -> dict[str, Any]:
        """Which projects in the portfolio are affected by a vulnerability ('are we hit by log4shell?').

        Searches the ID and its known aliases (a GHSA also matches its CVE). Leaves out projects where
        the finding was suppressed."""
        client = rt.client()
        vid = normalize_vuln_id(vuln_id)
        vuln = await lookup_vulnerability(client, vid)
        ids: list[tuple[str | None, str | None]] = []
        if vuln is not None:
            ids.append((vuln.get("source"), vuln.get("vulnId")))
            ids += [a for a in _alias_pairs(vuln) if a not in ids]
        osv_aliases: list[str] = []
        if vuln is None or not _alias_pairs(vuln):
            for alt in await rt.aliases().lookup(vid):
                record = await lookup_vulnerability(client, alt)
                if record is None:
                    continue
                osv_aliases.append(alt)
                vuln = vuln or record
                for pair in [(record.get("source"), record.get("vulnId")), *_alias_pairs(record)]:
                    if pair not in ids:
                        ids.append(pair)
        if vuln is None:
            hint = not_found_hint(vid) if not rt.aliases().enabled or rt.aliases().last_error else ""
            return {
                "vuln_id": vid,
                "known_to_dependency_track": False,
                "affected_projects": [],
                "note": f"Dependency-Track has no record of {vid} or its aliases, so no project is known to be "
                f"affected. If it is very new, the vulnerability feeds may not have it yet.{hint}",
            }
        active: dict[str, dict[str, Any]] = {}
        archived: dict[str, dict[str, Any]] = {}
        for source, alias_id in ids:
            for found, only_archived in ((active, False), (archived, True)):
                for p in await _affected_projects(client, source, alias_id, archived=only_archived):
                    found.setdefault(p["uuid"], {**p, "matched_as": alias_id})
        projects = [*active.values(), *(archived.values() if include_inactive else ())]
        projects.sort(key=lambda p: (p["name"].lower(), str(p["version"] or "")))
        row = compact_finding({"vulnerability": vuln, "component": {}})
        out = {
            "vuln_id": vid,
            "known_to_dependency_track": True,
            "recorded_as": sorted({r for r in [vuln.get("vulnId"), *osv_aliases] if r and r.upper() != vid.upper()}),
            "aliases": sorted(set(row["aliases"]) | set(osv_aliases) - {vid}) or [],
            "severity": row["severity"],
            "epss": row["epss"],
            "kev": row["kev"],
            "affected_project_count": len(projects),
            "affected_projects": projects,
        }
        notes = []
        if osv_aliases:
            notes.append(f"Matched through aliases from osv.dev: {', '.join(osv_aliases)}.")
        elif not active and not archived and not _alias_pairs(vuln):
            notes.append(f"No project has a finding recorded under {vid}." + not_found_hint(vid))
        if archived and not include_inactive:
            notes.append(f"{len(archived)} archived project(s) also have it; include_inactive=true lists them.")
        if archived and await _is_v4(client):
            notes.append("Dependency-Track 4.x counts an archived project even if the finding was suppressed there.")
        if notes:
            out["note"] = " ".join(notes)
        if not out["recorded_as"]:
            del out["recorded_as"]
        return out

    @mcp.tool(annotations=read)
    async def dt_find_component_usage(
        name: Annotated[
            str | None,
            Field(default=None, max_length=255, description="Library name, e.g. 'log4j-core' or 'lodash'. Required unless purl is given."),
        ] = None,
        purl: Annotated[
            str | None,
            Field(
                default=None,
                max_length=1000,
                description="Package URL, with or without a version, e.g. 'pkg:npm/lodash@4.17.20'. Used instead of name and group.",
            ),
        ] = None,
        version: Annotated[str | None, Field(default=None, max_length=255, description="Only this exact version of the library.")] = None,
        group: Annotated[
            str | None, Field(default=None, max_length=255, description="Narrows name to a group or namespace, e.g. 'org.apache.logging.log4j'.")
        ] = None,
    ) -> dict[str, Any]:
        """Find which projects use a library, and in which versions ('where do we use lodash?').

        For questions about a library, whether or not it is vulnerable. To start from a CVE or GHSA, use
        dt_find_affected_projects. Give name or purl. Covers active projects only. Similar names that were
        left out, such as lodash-es for lodash, are listed in also_matched."""
        name, purl, version, group = (v.strip() or None if v else None for v in (name, purl, version, group))
        if not name and not purl:
            raise ToolError("Give a component name or a purl.")
        if purl and not PURL.fullmatch(purl):
            raise ToolError(f"'{purl}' is not a package URL. Use the form pkg:npm/lodash@4.17.20, or give a name instead.")
        if purl:
            name = group = None
        comps, similar, note = await find_components(rt.client(), name=name, group=group, version=version, purl=purl)
        usage: dict[str, dict[str, Any]] = {}
        for c in comps:
            p = c.get("project") or {}
            entry = usage.setdefault(
                p.get("uuid") or "?",
                {"project": p.get("name"), "project_version": p.get("version"), "project_uuid": p.get("uuid"), "components": []},
            )
            label = component_label(c)
            if label not in entry["components"]:
                entry["components"].append(label)
        rows = sorted(usage.values(), key=lambda r: ((r["project"] or "").lower(), str(r["project_version"] or "")))
        out = {
            "query": {k: v for k, v in {"name": name, "purl": purl, "version": version, "group": group}.items() if v},
            "project_count": len(rows),
            "versions_in_use": sorted({c.get("version") for c in comps if c.get("version")}),
            "projects": rows,
        }
        labels = sorted({component_label(c) for c in similar} - {component_label(c) for c in comps})
        if labels:
            out["also_matched"] = labels[:20]
            if len(labels) > 20:
                out["also_matched_total"] = len(labels)
        if note:
            out["note"] = note
        return out

    @mcp.tool(annotations=read)
    async def dt_list_policy_violations(
        project: ProjectArg,
        version: VersionArg = None,
        violation_type: Annotated[
            Literal["SECURITY", "LICENSE", "OPERATIONAL"] | None,
            Field(
                default=None,
                description="Only rules of this kind: LICENSE (licenses), SECURITY (vulnerabilities) or OPERATIONAL (e.g. age or version).",
            ),
        ] = None,
        include_suppressed: Annotated[bool, Field(description="Also list violations someone suppressed.")] = False,
        limit: Annotated[int, Field(ge=1, le=100, description="Maximum violations to return; total still counts them all.")] = 25,
    ) -> dict[str, Any]:
        """List which of the organization's own policies a project breaks, such as a forbidden license.

        Policies are rules set up in Dependency-Track, so an empty list can also mean none are set up. For
        vulnerabilities use dt_list_findings; for just the number of violations, dt_project_risk_summary.
        FAIL comes first, then WARN and INFO. The API key needs VIEW_POLICY_VIOLATION."""
        client = rt.client()
        rp = await resolve_project(client, project, version)
        raw = await client.get_all(
            f"/v1/violation/project/{rp.uuid}", {"suppressed": include_suppressed}, needs="VIEW_POLICY_VIOLATION"
        )
        rows = [_violation_row(v) for v in raw]
        if violation_type:
            rows = [r for r in rows if r["type"] == violation_type]
        order = {"FAIL": 0, "WARN": 1, "INFO": 2}
        rows.sort(key=lambda r: (order.get(r["violation_state"] or "", 3), r["policy"] or "", r["component"]))
        out = {
            "project": rp.ref(),
            "total": len(rows),
            "by_state": count_by(rows, "violation_state", ["FAIL", "WARN", "INFO"]),
            "violations": rows[:limit],
        }
        notes = [n for n in (rp.note, raw.cut_note("violations")) if n]
        if is_collection(rp.data):
            notes.append(await _collection_note(client, rp))
        if notes:
            out["note"] = " ".join(notes)
        return out

    @mcp.tool(annotations=read)
    async def dt_compare_versions(
        project: Annotated[str, Field(min_length=1, max_length=255, description="Project name.")],
        from_version: Annotated[str, Field(min_length=1, max_length=255, description="Older version, e.g. '1.9'.")],
        to_version: Annotated[str, Field(min_length=1, max_length=255, description="Newer version, e.g. '2.0'.")],
        limit: Annotated[int, Field(ge=1, le=100, description="Maximum rows per list.")] = 25,
    ) -> dict[str, Any]:
        """What changed between two versions of a project: findings introduced, fixed, and carried over,
        plus carried-over findings that were triaged in the old version but not yet in the new one."""
        client = rt.client()
        old = await resolve_project(client, project, from_version)
        new = await resolve_project(client, project, to_version)
        old_f = await project_findings(old.uuid, suppressed=True)
        new_f = await project_findings(new.uuid, suppressed=True)

        def key(f: dict[str, Any]) -> tuple[str, str]:
            c = f["component"]
            return (f"{c.get('group') or ''}/{c.get('name')}".lower(), (f["vulnerability"].get("vulnId") or "").upper())

        # A project can hold several versions of one library, each with its own finding and decision.
        old_by: dict[tuple[str, str], list[dict[str, Any]]] = {}
        for f in old_f:
            old_by.setdefault(key(f), []).append(f)
        new_keys = {key(f) for f in new_f}
        introduced = [compact_finding(f) for f in new_f if key(f) not in old_by]
        fixed = [compact_finding(f) for f in old_f if key(f) not in new_keys]
        carried, needs_carry = [], []
        for f in new_f:
            if key(f) not in old_by:
                continue
            row = compact_finding(f)
            row["previous_analysis_state"] = _previous_state(f, old_by[key(f)])
            carried.append(row)
            if row["analysis_state"] == "NOT_SET" and row["previous_analysis_state"] != "NOT_SET":
                needs_carry.append(row)
        for rows in (introduced, fixed, carried, needs_carry):
            rows.sort(key=sort_key)
        out = {
            "project": project,
            "from": old.ref(),
            "to": new.ref(),
            "introduced_count": len(introduced),
            "fixed_count": len(fixed),
            "carried_count": len(carried),
            "introduced": [_slim(r) for r in introduced[:limit]],
            "fixed": [_slim(r) for r in fixed[:limit]],
            "triage_not_carried_over": [
                {**_slim(r), "previous_analysis_state": r["previous_analysis_state"]} for r in needs_carry[:limit]
            ],
        }
        notes = [n for rp in (old, new) for n in (rp.note, await _collection_note(client, rp) if is_collection(rp.data) else None) if n]
        if notes:
            out["note"] = " ".join(notes)
        return out

    # ------------------------------------------------------------------ write tools

    if not read_only:

        @mcp.tool(annotations={"readOnlyHint": True, "openWorldHint": False})
        async def dt_preview_analysis(
            project: ProjectArg,
            targets: Annotated[
                list[AnalysisTarget],
                Field(min_length=1, max_length=50, description="Findings to update: each a vuln_id, plus component if needed."),
            ],
            state: Annotated[
                AnalysisStateT,
                Field(
                    description=(
                        "Triage decision. EXPLOITABLE: affects us. IN_TRIAGE: being investigated. "
                        "FALSE_POSITIVE: the component/vulnerability match is wrong. NOT_AFFECTED: matched "
                        "correctly but not exploitable here (needs justification). RESOLVED: fixed. NOT_SET: clear."
                    )
                ),
            ],
            version: VersionArg = None,
            justification: Annotated[
                Justification | None,
                Field(default=None, description="Why it is NOT_AFFECTED (required for that state, invalid otherwise)."),
            ] = None,
            response: Annotated[
                Response | None,
                Field(default=None, description="Planned response, e.g. UPDATE (upgrade) or WILL_NOT_FIX."),
            ] = None,
            details: Annotated[
                str | None,
                Field(default=None, max_length=4000, description="Explanation saved as the analysis details (replaces any existing)."),
            ] = None,
            comment: Annotated[
                str | None,
                Field(default=None, max_length=4000, description="Comment appended to the audit trail."),
            ] = None,
            suppress: Annotated[
                bool | None,
                Field(default=None, description="true hides the finding from counts, false un-hides; omit to leave as is."),
            ] = None,
            ctx: Context = CurrentContext(),
        ) -> dict[str, Any]:
            """Step 1 of 2 for recording a triage (VEX) decision. Changes nothing: shows each finding's
            current analysis next to the proposed one and returns a confirmation_token. Show the preview
            to the user; only after they approve, call dt_apply_analysis with the token."""
            _validate_decision(state, justification, response, suppress, details, comment)
            client = rt.client()
            rp = await resolve_project(client, project, version, exact=True)
            findings = await project_findings(rp.uuid, suppressed=True, enrich=False)
            resolved: list[dict[str, Any]] = []
            alias_notes: list[str] = []
            asked_as: dict[tuple[str, str], str] = {}  # the ID the user knows, for the approval question
            for t in targets:
                vid = normalize_vuln_id(t.vuln_id)
                hits, alias_note = await match_findings(findings, vid)
                if not hits:
                    raise ToolError(await not_a_finding(rp, vid, ", so it can't be triaged there"))
                if alias_note:
                    alias_notes.append(alias_note)
                for f in _filter_component(hits, t.component, vid, rp.label, allow_all=True):
                    pair = (f["component"]["uuid"], f["vulnerability"]["uuid"])
                    asked_as.setdefault(pair, vid)
                    if pair not in [(r["component_uuid"], r["vulnerability_uuid"]) for r in resolved]:
                        resolved.append(
                            {
                                "vuln_id": f["vulnerability"].get("vulnId"),
                                "component": component_label(f["component"]),
                                "component_uuid": pair[0],
                                "vulnerability_uuid": pair[1],
                            }
                        )
            if len(resolved) > 50:
                raise ToolError(f"That would change {len(resolved)} findings; the limit per change is 50.")
            changes, warnings = [], [*([rp.note] if rp.note else []), *alias_notes]
            for r in resolved:
                before = await _get_analysis(client, rp.uuid, r["component_uuid"], r["vulnerability_uuid"])
                after = {
                    "state": state,
                    "justification": justification if state == "NOT_AFFECTED" else None,
                    "response": response if response is not None else before["response"],
                    "details": details if details is not None else before["details"],
                    "suppressed": suppress if suppress is not None else before["suppressed"],
                }
                if state == "NOT_SET":
                    after["response"] = response
                changed = [k for k in STATE_FIELDS if before[k] != after[k]]
                changes.append(
                    {
                        **r,
                        "before": {k: before[k] for k in STATE_FIELDS},
                        "after": after,
                        "changed_fields": changed,
                        "no_op": not changed and not comment,
                    }
                )
                if before["state"] not in ("NOT_SET", state):
                    warnings.append(f"{r['vuln_id']} on {r['component']} was already {before['state']}; this overrides it.")
            if state in ("FALSE_POSITIVE", "NOT_AFFECTED", "RESOLVED") and suppress is None:
                warnings.append("The findings stay visible in counts; pass suppress=true to hide them.")
            if all(c["no_op"] for c in changes):
                return {
                    "project": rp.ref(),
                    "changes": changes,
                    "summary": "Nothing to change: every finding already has this analysis.",
                    "confirmation_token": None,
                }
            payload = {
                "project_uuid": rp.uuid,
                "project_label": rp.label,
                "comment": comment,
                "changes": [
                    {k: c[k] for k in ("vuln_id", "component", "component_uuid", "vulnerability_uuid", "before", "after")}
                    | {"asked_as": asked_as[c["component_uuid"], c["vulnerability_uuid"]]}
                    for c in changes
                    if not c["no_op"]
                ],
            }
            token, expires = rt.confirmations.issue("analysis", payload)
            to_change = sum(1 for c in changes if not c["no_op"])
            out: dict[str, Any] = {
                "project": rp.ref(),
                "summary": f"Will set {to_change} finding(s) in {rp.label} to {state}"
                + (f" ({justification})" if justification and state == "NOT_AFFECTED" else "")
                + (", suppressed" if suppress else "")
                + (f", with comment: {comment!r}" if comment else "")
                + ".",
                "changes": changes,
                "confirmation_token": token,
                "expires_at": datetime.fromtimestamp(expires, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "next_step": "Show this to the user. If they approve, call dt_apply_analysis with confirmation_token.",
            }
            if client.settings.require_approval and not can_ask(ctx):
                out["approval"] = IN_BROWSER
            if warnings:
                out["warnings"] = warnings
            return out

        @mcp.tool(
            annotations={"readOnlyHint": False, "destructiveHint": True, "idempotentHint": True, "openWorldHint": False}
        )
        async def dt_apply_analysis(
            confirmation_token: Annotated[
                str, Field(min_length=4, max_length=64, description="The token returned by dt_preview_analysis.")
            ],
            ctx: Context = CurrentContext(),
        ) -> dict[str, Any]:
            """Step 2 of 2: write exactly the change shown by dt_preview_analysis. Only call this after the
            user approved that preview. If a finding's analysis changed since the preview (someone else
            edited it), that finding is skipped rather than overwritten."""
            client = rt.client()
            payload = rt.confirmations.peek("analysis", confirmation_token)
            if client.settings.require_approval:
                answer = await ask_user(ctx, payload, confirmation_token.strip())
                if isinstance(answer, InputRequiredResult):
                    return answer  # the client asks the user, then calls again with the answer
                payload = rt.confirmations.redeem("analysis", confirmation_token)  # one answer per preview, yes or no
                if not answer:
                    raise ToolError("Nothing was saved: the user did not approve this change. Don't try again unless they ask.")
            else:
                payload = rt.confirmations.redeem("analysis", confirmation_token)
            results = []
            for c in payload["changes"]:
                current = await _get_analysis(client, payload["project_uuid"], c["component_uuid"], c["vulnerability_uuid"])
                if {k: current[k] for k in STATE_FIELDS} != c["before"]:
                    results.append(
                        {
                            "vuln_id": c["vuln_id"],
                            "component": c["component"],
                            "status": "skipped_changed_since_preview",
                            "current": {k: current[k] for k in STATE_FIELDS},
                        }
                    )
                    continue
                a = c["after"]
                body = {
                    "project": payload["project_uuid"],
                    "component": c["component_uuid"],
                    "vulnerability": c["vulnerability_uuid"],
                    "analysisState": a["state"],
                    "analysisJustification": a["justification"] or "NOT_SET",
                    "analysisResponse": a["response"] or "NOT_SET",
                    "analysisDetails": a["details"],
                    "isSuppressed": bool(a["suppressed"]),
                }
                if payload.get("comment"):
                    body["comment"] = payload["comment"]
                try:
                    saved = await client.put(
                        "/v1/analysis", body, needs="VULNERABILITY_ANALYSIS (on 5.x, VULNERABILITY_ANALYSIS_UPDATE is enough)"
                    )
                except ToolError as exc:
                    results.append({"vuln_id": c["vuln_id"], "component": c["component"], "status": "failed", "error": str(exc)})
                    continue
                results.append(
                    {
                        "vuln_id": c["vuln_id"],
                        "component": c["component"],
                        "status": "applied",
                        "now": _analysis_view(saved or {}),
                    }
                )
            applied = sum(1 for r in results if r["status"] == "applied")
            return {
                "project": payload["project_label"],
                "applied": applied,
                "skipped": sum(1 for r in results if r["status"].startswith("skipped")),
                "failed": sum(1 for r in results if r["status"] == "failed"),
                "results": results,
                "note": "Dependency-Track records each change in the finding's audit trail, attributed to the API key's team.",
            }

    # ------------------------------------------------------------------ helpers needing the client

    async def _get_analysis(
        client: DTClient, project_uuid: str, component_uuid: str, vuln_uuid: str, *, with_comments: bool = False
    ) -> dict[str, Any]:
        try:
            data = await client.get(
                "/v1/analysis",
                {"project": project_uuid, "component": component_uuid, "vulnerability": vuln_uuid},
                needs="VIEW_VULNERABILITY",
            )
        except NotFound:
            data = None
        view = _analysis_view(data or {})
        if with_comments:
            view["comments"] = [
                {"at": iso(c.get("timestamp")), "by": c.get("commenter"), "comment": c.get("comment")}
                for c in (data or {}).get("analysisComments") or []
            ][-15:]
        return view

    return mcp


# ---------------------------------------------------------------------- pure helpers


def _validate_decision(state, justification, response, suppress, details, comment) -> None:
    if state == "NOT_AFFECTED" and not justification:
        raise ToolError(
            "NOT_AFFECTED needs a justification. Pick one: CODE_NOT_PRESENT, CODE_NOT_REACHABLE, "
            "REQUIRES_CONFIGURATION, REQUIRES_DEPENDENCY, REQUIRES_ENVIRONMENT, PROTECTED_BY_COMPILER, "
            "PROTECTED_AT_RUNTIME, PROTECTED_AT_PERIMETER, PROTECTED_BY_MITIGATING_CONTROL."
        )
    if justification and state != "NOT_AFFECTED":
        raise ToolError(f"A justification only applies to NOT_AFFECTED, not {state}. Drop it or change the state.")
    if suppress and state in ("EXPLOITABLE", "IN_TRIAGE"):
        raise ToolError(f"Refusing to suppress a finding marked {state}: that would hide a live risk from counts.")
    if response == "UPDATE" and state in ("FALSE_POSITIVE", "NOT_AFFECTED"):
        raise ToolError(f"Response UPDATE contradicts {state}; use it with EXPLOITABLE or IN_TRIAGE.")
    for label, text in (("details", details), ("comment", comment)):
        if text is not None and any(ord(ch) < 32 and ch not in "\n\r\t" for ch in text):
            raise ToolError(f"The {label} text contains control characters Dependency-Track will reject.")


def _analysis_view(data: dict[str, Any]) -> dict[str, Any]:
    def unset(v):
        return None if v in (None, "NOT_SET") else v

    return {
        "state": data.get("analysisState") or "NOT_SET",
        "justification": unset(data.get("analysisJustification")),
        "response": unset(data.get("analysisResponse")),
        "details": data.get("analysisDetails") or None,
        "suppressed": bool(data.get("isSuppressed")),
    }


def _library_key(comp: dict[str, Any]) -> Any:
    """The library without its version, so two copies of lodash count as one thing to look for."""
    return codesearch.parse_purl(comp.get("purl")) or comp.get("uuid")


def _next_check(evidence: str, names: list[str], supported: bool, *, has_root: bool) -> str:
    steps = []
    if evidence == "NOT_SEARCHED" and supported and not has_root:
        steps.append(
            "If you can read the project's code yourself, search it for search_for. Otherwise tell the user they can set "
            "DT_CODE_PATH (in Claude Desktop: the extension's 'Folder with your code' setting) to let this tool search it."
        )
    if not names:
        steps.append("Take the vulnerable function or class names from the description and call this again with look_for.")
    if evidence in ("VULNERABLE_NAME_FOUND", "NAME_ONLY", "LIBRARY_USED"):
        steps.append("Read code_around, callers and outside_input, and the files themselves if you can, to see where the input comes from.")
    steps.append(
        "Tell the user what was found, with file and line, and what is still unknown. Don't call it safe because nothing was "
        "found. Record a decision only if they ask, with dt_preview_analysis."
    )
    return " ".join(steps)


def _filter_component(
    hits: list[dict[str, Any]], component: str | None, vid: str, label: str, *, allow_all: bool
) -> list[dict[str, Any]]:
    if component and component.strip() == "*" and allow_all:
        return hits
    if component:
        needle = component.strip().lower()
        exact = [
            f
            for f in hits
            if needle
            in {
                (f["component"].get("uuid") or "").lower(),
                (f["component"].get("purl") or "").lower(),
                component_label(f["component"]).lower(),
                (f["component"].get("name") or "").lower(),
                f"{f['component'].get('group') or ''}/{f['component'].get('name')}".lower(),
                f"{f['component'].get('name')}@{f['component'].get('version')}".lower(),
            }
        ]
        found = exact or [f for f in hits if needle in component_label(f["component"]).lower()]
        if not found:
            names = ", ".join(sorted({component_label(f["component"]) for f in hits}))
            raise ToolError(f"{vid} in {label} affects {names}, not '{component}'.")
        if len(found) > 1 and not exact:
            names = ", ".join(sorted({component_label(f["component"]) for f in found}))
            raise ToolError(f"'{component}' matches several components for {vid}: {names}. Be more specific.")
        return found
    if len({f["component"]["uuid"] for f in hits}) > 1:
        names = ", ".join(sorted({component_label(f["component"]) for f in hits}))
        raise ToolError(
            f"{vid} affects {len(hits)} components in {label}: {names}. Say which one with 'component'"
            + (", or use component='*' for all of them." if allow_all else ".")
        )
    return hits


def _tags(p: dict[str, Any]) -> list[str]:
    return [t["name"] for t in p.get("tags") or [] if isinstance(t, dict) and t.get("name")]


def _project_row(p: dict[str, Any]) -> dict[str, Any]:
    m = p.get("metrics") or {}
    return {
        "name": p.get("name") or "",
        "version": p.get("version"),
        "uuid": p.get("uuid"),
        "active": p.get("active", True),
        "is_latest": p.get("isLatest"),
        "classifier": p.get("classifier"),
        "tags": _tags(p),
        "last_bom_upload": iso(p.get("lastBomImport")),
        "risk_score": p.get("lastInheritedRiskScore", m.get("inheritedRiskScore")),
        "counts": _severity_counts(m) if m else None,
        "untriaged": m.get("findingsUnaudited") if m else None,
        "policy_violations": m.get("policyViolationsTotal") if m else None,
    }


def _sum_project_metrics(projects: list[dict[str, Any]]) -> dict[str, Any]:
    """Portfolio totals rebuilt from per-project metrics (same field names as the portfolio snapshot)."""
    total: dict[str, Any] = {}
    for p in projects:
        for k, v in (p.get("metrics") or {}).items():
            if isinstance(v, (int, float)) and not isinstance(v, bool) and k not in ("firstOccurrence", "lastOccurrence"):
                total[k] = total.get(k, 0) + v
    total["projects"] = len(projects)
    total["vulnerableProjects"] = sum(1 for p in projects if (p.get("metrics") or {}).get("vulnerabilities"))
    total["lastOccurrence"] = max(((p.get("metrics") or {}).get("lastOccurrence") or 0 for p in projects), default=0) or None
    return total


def _severity_counts(m: dict[str, Any]) -> dict[str, int]:
    return {k: int(m.get(k) or 0) for k in ("critical", "high", "medium", "low", "unassigned")}


def _triage_progress(m: dict[str, Any]) -> dict[str, Any]:
    total, audited = int(m.get("findingsTotal") or 0), int(m.get("findingsAudited") or 0)
    return {
        "findings_total": total,
        "triaged": audited,
        "untriaged": int(m.get("findingsUnaudited") or max(total - audited, 0)),
        "percent_triaged": round(100 * audited / total, 1) if total else None,
    }


def _policy_counts(m: dict[str, Any]) -> dict[str, int]:
    return {
        "total": int(m.get("policyViolationsTotal") or 0),
        "fail": int(m.get("policyViolationsFail") or 0),
        "warn": int(m.get("policyViolationsWarn") or 0),
        "info": int(m.get("policyViolationsInfo") or 0),
    }


def _kev_count(rows: list[dict[str, Any]]) -> int | str:
    if rows and all(r["kev"] is None for r in rows):
        return "unknown (Dependency-Track 4.x does not track KEV)"
    return sum(1 for r in rows if r["kev"])


def _slim(row: dict[str, Any]) -> dict[str, Any]:
    """Drop empty fields and internal UUIDs from a finding row to keep tool output small."""
    skip = {"component_uuid", "vulnerability_uuid"}
    return {k: v for k, v in row.items() if k not in skip and v not in (None, [], "")}


def _sorter(sort_by: str):
    if sort_by == "severity":
        return lambda r: (-SEVERITY_RANK.get(r["severity"], 0), -(r["cvss"] or 0), r["vuln_id"])
    if sort_by == "epss":
        return lambda r: (-(r["epss"] or 0), r["vuln_id"])
    if sort_by == "cvss":
        return lambda r: (-(r["cvss"] or 0), r["vuln_id"])
    if sort_by == "first_seen":
        return lambda r: (r["first_seen"] or "", r["vuln_id"])
    return sort_key


def _violation_row(v: dict[str, Any]) -> dict[str, Any]:
    cond = v.get("policyCondition") or {}
    policy = cond.get("policy") or {}
    return {
        "type": v.get("type"),
        "policy": policy.get("name"),
        "violation_state": policy.get("violationState"),
        "condition": " ".join(str(x) for x in (cond.get("subject"), cond.get("operator"), cond.get("value")) if x),
        "component": component_label(v.get("component") or {}),
        "occurred": iso(v.get("timestamp")),
        "analysis_state": (v.get("analysis") or {}).get("analysisState") or "NOT_SET",
        "suppressed": bool((v.get("analysis") or {}).get("isSuppressed")),
    }


def _alias_pairs(vuln: dict[str, Any]) -> list[tuple[str, str]]:
    key_source = {
        "cveId": "NVD",
        "ghsaId": "GITHUB",
        "osvId": "OSV",
        "snykId": "SNYK",
        "sonatypeId": "OSSINDEX",
        "vulnDbId": "VULNDB",
        "internalId": "INTERNAL",
        "gsdId": "OSV",
    }
    pairs = []
    for alias in vuln.get("aliases") or []:
        for key, value in (alias or {}).items():
            if key in key_source and isinstance(value, str) and value:
                pairs.append((key_source[key], value))
    return pairs


async def _affected_projects(
    client: DTClient, source: str | None, vuln_id: str | None, *, archived: bool = False
) -> list[dict[str, Any]]:
    """Active projects with an unsuppressed finding, or only the archived ones.

    Asked separately, because 4.x returns suppressed findings too as soon as inactive projects are included."""
    if not source or not vuln_id:
        return []
    try:
        projects = await client.get_all(
            f"/v1/vulnerability/source/{source}/vuln/{vuln_id}/projects",
            {"excludeInactive": not archived},
            max_items=MAX_PROJECTS,
        )
    except NotFound:
        return []
    return [
        {"name": p.get("name"), "version": p.get("version"), "uuid": p.get("uuid")}
        for p in projects
        if not archived or p.get("active") is False
    ]


async def _children(client: DTClient, project_uuid: str) -> list[dict[str, Any]]:
    return await client.get_all(f"/v1/project/{project_uuid}/children", {"excludeInactive": True}, max_items=MAX_PROJECTS)


async def _collection_note(client: DTClient, rp: ResolvedProject, children: list[dict[str, Any]] | None = None) -> str:
    if children is None:
        children = await _children(client, rp.uuid)
    names = [" ".join(x for x in (p.get("name"), p.get("version")) if x) for p in children]
    more = f" and {len(names) - MAX_CHILDREN} more" if len(names) > MAX_CHILDREN else ""
    return (
        f"{rp.label} is a collection project: it only adds up its child projects and has no findings of its own. "
        + (f"Ask about a child project: {', '.join(names[:MAX_CHILDREN])}{more}." if names else "It has no active child projects.")
    )


def _previous_state(finding: dict[str, Any], old: list[dict[str, Any]]) -> str:
    """The decision on the same finding in the older version, from the same library version if it had several."""
    same = [f for f in old if f["component"].get("version") == finding["component"].get("version")]
    states = [analysis_state(f) for f in same or old]
    return next((s for s in states if s != "NOT_SET"), "NOT_SET")


async def _vulnerability_details(client: DTClient, vuln: dict[str, Any]) -> dict[str, Any]:
    try:
        return await client.get(f"/v1/vulnerability/source/{vuln['source']}/vuln/{vuln['vulnId']}") or {}
    except NotFound:
        return {}


async def _dependency_graph(client: DTClient, project_uuid: str, component_uuid: str) -> dict[str, Any] | None:
    try:
        return await client.get(f"/v1/component/project/{project_uuid}/dependencyGraph/{component_uuid}")
    except ToolError:  # only the path is lost, not the answer
        return None


async def _latest_version(client: DTClient, component_uuid: str) -> str | None:
    try:
        comp = await client.get(f"/v1/component/{component_uuid}", {"includeRepositoryMetaData": True})
    except NotFound:
        return None
    return ((comp or {}).get("repositoryMeta") or {}).get("latestVersion")


async def _violations_or_note(client: DTClient, project_uuid: str) -> tuple[dict[str, int] | None, str | None]:
    try:
        raw = await client.get_all(f"/v1/violation/project/{project_uuid}", {"suppressed": False}, needs="VIEW_POLICY_VIOLATION")
    except ToolError as exc:
        if "403" in str(exc):
            return None, "Policy violations not shown: the API key lacks VIEW_POLICY_VIOLATION."
        raise
    rows = [_violation_row(v) for v in raw]
    return {"total": len(rows), **count_by(rows, "violation_state", ["FAIL", "WARN", "INFO"])}, None


async def _is_v4(client: DTClient) -> bool:
    return (await client.version()).startswith("4.")


def _truncate(text: str | None, limit: int) -> str | None:
    if not text:
        return None
    text = text.strip()
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def _references(refs: Any) -> list[str]:
    if not refs:
        return []
    if isinstance(refs, str):
        import re

        return re.findall(r"https?://[^\s)\]]+", refs)[:8]
    return [str(r) for r in refs][:8]

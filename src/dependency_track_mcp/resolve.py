"""Resolve the loose identifiers people type ("webshop", "webshop 2.0", a UUID, "CVE-2021-44228")."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from fastmcp.exceptions import ToolError

from .client import DTClient, NotFound

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
VULN_ID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9._:]+)+$")


def is_uuid(value: str) -> bool:
    return bool(UUID_RE.match(value.strip()))


@dataclass
class ResolvedProject:
    data: dict[str, Any]
    note: str | None = None
    siblings: list[dict[str, Any]] = field(default_factory=list)

    @property
    def uuid(self) -> str:
        return self.data["uuid"]

    @property
    def label(self) -> str:
        v = self.data.get("version")
        return f"{self.data.get('name')} {v}" if v else str(self.data.get("name"))

    def ref(self) -> dict[str, Any]:
        return {"name": self.data.get("name"), "version": self.data.get("version"), "uuid": self.uuid}


def is_collection(project: dict[str, Any]) -> bool:
    """A collection project only adds up its child projects; it has no components or findings itself."""
    return (project.get("collectionLogic") or "NONE") != "NONE"


def _versions(projects: list[dict[str, Any]]) -> str:
    vs = [p.get("version") or f"(no version, UUID {p.get('uuid')})" for p in projects]
    return ", ".join(vs[:15]) + (f" and {len(vs) - 15} more" if len(vs) > 15 else "")


async def resolve_project(
    client: DTClient, project: str, version: str | None = None, *, exact: bool = False
) -> ResolvedProject:
    """Find one project by UUID, by name + version, or by name alone.

    With a name alone and several versions, reads pick the version flagged as latest (and say
    so in ``note``); writes pass ``exact=True`` and get an error listing the versions instead.
    Upper and lower case only matter when two names differ in nothing else.
    """
    found = await _resolve(client, project, version, exact=exact)
    if found.data.get("active") is False:
        archived = f"{found.label} is archived (inactive) in Dependency-Track."
        found.note = f"{found.note} {archived}" if found.note else archived
    return found


async def _resolve(client: DTClient, project: str, version: str | None, *, exact: bool) -> ResolvedProject:
    project = (project or "").strip()
    version = version.strip() if version else None
    if not project:
        raise ToolError("Give a project name or UUID.")

    if is_uuid(project):
        try:
            return ResolvedProject(await client.get(f"/v1/project/{project.lower()}"))
        except NotFound:
            raise ToolError(f"No project has UUID {project}.") from None

    if version:
        try:
            return ResolvedProject(await client.get("/v1/project/lookup", {"name": project, "version": version}))
        except NotFound:
            same_name = await _by_exact_name(client, project)
            same_version = [p for p in same_name if (p.get("version") or "").lower() == version.lower()]
            if len(same_version) == 1:
                return ResolvedProject(same_version[0])
            if same_name:
                raise ToolError(
                    f"Project '{project}' has no version '{version}'. Versions: {_versions(same_name)}."
                ) from None
            raise ToolError(await _not_found_message(client, project)) from None

    matches = await _by_exact_name(client, project)
    if not matches and len(parts := project.rsplit(None, 1)) == 2:  # "webshop 2.0", as shown in answers
        matches = [p for p in await _by_exact_name(client, parts[0]) if (p.get("version") or "").lower() == parts[1].lower()]
    if not matches:
        raise ToolError(await _not_found_message(client, project))
    if len(matches) == 1:
        return ResolvedProject(matches[0])
    if exact:
        raise ToolError(
            f"Project '{project}' has {len(matches)} versions ({_versions(matches)}). "
            "Say which version to change."
        )
    current = [p for p in matches if p.get("active") is not False] or matches
    latest = [p for p in current if p.get("isLatest")]
    chosen = latest[0] if latest else max(current, key=lambda p: p.get("lastBomImport") or 0)
    how = "flagged as latest" if latest else "with the most recent BOM upload"
    return ResolvedProject(
        chosen,
        note=f"'{project}' has {len(matches)} versions; using {chosen.get('version') or 'the one without a version'} ({how}). "
        f"Others: {_versions([p for p in matches if p is not chosen])}.",
        siblings=[p for p in matches if p is not chosen],
    )


async def _by_exact_name(client: DTClient, name: str) -> list[dict[str, Any]]:
    projects = await client.get_all("/v1/project", {"name": name, "excludeInactive": False}, max_items=500)
    exact = [p for p in projects if p.get("name") == name]
    if not exact:  # Dependency-Track compares names exactly, its search doesn't ("WebShop" vs "webshop")
        projects = await client.get_all("/v1/project", {"searchText": name, "excludeInactive": False}, max_items=500)
        exact = [p for p in projects if (p.get("name") or "").lower() == name.lower()]
        names = sorted({p["name"] for p in exact})
        if len(names) > 1:
            raise ToolError(f"Several projects are called that, in different upper and lower case: {', '.join(names)}. Say which one.")
    return exact


async def _not_found_message(client: DTClient, name: str) -> str:
    similar = await client.get_all("/v1/project", {"searchText": name}, max_items=50)
    names = sorted({p.get("name") for p in similar if p.get("name")})
    if names:
        return f"No project named '{name}'. Similar names: {', '.join(names[:10])}."
    return f"No project named '{name}'. Use dt_find_projects to list projects."


def normalize_vuln_id(vuln_id: str) -> str:
    vid = (vuln_id or "").strip()
    if not vid or not VULN_ID_RE.match(vid):
        raise ToolError(
            f"{vuln_id!r} doesn't look like a vulnerability ID. Use forms like CVE-2021-44228, "
            "GHSA-jfh8-c2jp-5v3q or PYSEC-2021-19."
        )
    prefix = vid.split("-", 1)[0].upper()
    if prefix in ("CVE", "GHSA"):
        head, rest = vid.split("-", 1)
        vid = f"{head.upper()}-{rest.upper() if prefix == 'CVE' else rest.lower()}"
    return vid


def candidate_sources(vuln_id: str) -> list[str]:
    prefix = vuln_id.split("-", 1)[0].upper()
    first = {"CVE": "NVD", "GHSA": "GITHUB", "SNYK": "SNYK", "SONATYPE": "OSSINDEX", "INT": "INTERNAL"}.get(prefix)
    order = ["NVD", "GITHUB", "OSV", "OSSINDEX", "SNYK", "VULNDB", "INTERNAL"]
    return [first, *[s for s in order if s != first]] if first else ["OSV", *[s for s in order if s != "OSV"]]


async def lookup_vulnerability(client: DTClient, vuln_id: str) -> dict[str, Any] | None:
    """Fetch a vulnerability by ID, trying the likely source first. None if DT has never seen it."""
    for source in candidate_sources(vuln_id):
        try:
            data = await client.get(f"/v1/vulnerability/source/{source}/vuln/{vuln_id}")
        except NotFound:
            continue
        if data:
            return data
    return None

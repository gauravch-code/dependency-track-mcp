"""Find a library across projects.

Dependency-Track's component search matches any name or version that *contains* the text ("lodash" also
finds "lodash-es", "1.9.0" also finds "11.9.0"), and it ignores the purl as soon as a name, group or version
is sent with it. So it is asked for candidates only, and the exact ones are picked here. What was left out
is reported, never dropped silently.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import unquote

from .client import DTClient

MAX_COMPONENTS = 2000
PURL = re.compile(r"pkg:[a-z][a-z0-9.+-]*/[^/@?#\s]\S*|pkg:[a-z][a-z0-9.+-]*/@[^/\s]+/\S+", re.IGNORECASE)


async def find_components(
    client: DTClient, *, name: str | None, group: str | None, version: str | None, purl: str | None
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], str | None]:
    """The components asked for, similar ones that were left out, and a note if the answer needs one."""
    version, note = _version(version) or None, None
    if purl:
        found = await _search(client, purl=purl)
        matching = [c for c in found if _purl_matches(purl, c.get("purl") or "")]
    else:
        found = await _search(client, name=name, group=group, version=version)
        containing = found
        matching = [c for c in found if _full_name(name) in (_full_name(c.get("name")), _label(c))]
        parts = re.split(r"[/:]", name or "")
        if not matching and not group and len(parts) > 1 and parts[-1]:
            # "@angular/core" and "org.apache.logging.log4j:log4j-core" are usually stored as group + name.
            split = await _search(client, name=parts[-1], group=name[: -len(parts[-1]) - 1], version=version)
            matching = [c for c in split if _label(c) == _full_name(name)]
            found = found + split
        if containing and not matching:
            matching = containing
            note = f"No library named exactly '{name}' was found{' in that version' if version else ''}; these names contain it."
    if version:
        matching = [c for c in matching if _version(c.get("version")) == version]
    if not matching:
        note = "No active project has it, going by the SBOMs in Dependency-Track. A project without an up-to-date SBOM could still use it."
    if len(found) >= MAX_COMPONENTS:
        cut = f"Only the first {MAX_COMPONENTS} matches were read, so projects may be missing. Search by purl, or add a group or version."
        note = f"{note} {cut}" if note else cut
    kept = {id(c) for c in matching}
    return matching, [c for c in found if id(c) not in kept], note


async def _search(client: DTClient, **params: str | None) -> list[dict[str, Any]]:
    return await client.get_all(
        "/v1/component/identity", {**params, "excludeInactiveProjects": True}, max_items=MAX_COMPONENTS
    )


def _full_name(name: str | None) -> str:
    return (name or "").strip().lower().replace(":", "/")


def _label(c: dict[str, Any]) -> str:
    return _full_name(f"{c['group']}/{c.get('name')}" if c.get("group") else c.get("name"))


def _version(version: str | None) -> str:
    return re.sub(r"^v(?=\d)", "", (version or "").strip().lower())


def _purl_matches(wanted: str, purl: str) -> bool:
    """Same package, and same version if one was given. PyPI treats '_' and '-' as the same."""
    a, b = (re.split(r"[?#]", unquote(p).strip().lower().replace("_", "-"))[0] for p in (wanted, purl))
    return a == b or b.startswith(a + "@")

"""The projects on the test servers, and the findings a correct answer has to show for them."""

from __future__ import annotations

from dataclasses import dataclass, field

LOG4SHELL, TEXT4SHELL, TEMPLATE, REDOS = "GHSA-jfh8-c2jp-5v3q", "GHSA-599f-7c49-w659", "GHSA-35jh-r3h4-6jhm", "GHSA-29mw-wpgm-hmr9"
SEVERITY = {LOG4SHELL: "CRITICAL", TEXT4SHELL: "CRITICAL", TEMPLATE: "HIGH", REDOS: "MEDIUM"}

LOG4J = ("maven", "org.apache.logging.log4j", "log4j-core", "2.14.1")
LOG4J_FIXED = ("maven", "org.apache.logging.log4j", "log4j-core", "2.17.1")
COMMONS_TEXT = ("maven", "org.apache.commons", "commons-text", "1.9")
LODASH_ES = ("npm", None, "lodash-es", "4.17.20")
FINDINGS = {LOG4J: [LOG4SHELL], COMMONS_TEXT: [TEXT4SHELL], LODASH_ES: [TEMPLATE], LOG4J_FIXED: []}

COPIES = 120  # of lodash in "big": two findings each, more than twice what Dependency-Track 5 sends at a time
BULK = 110  # projects tagged "bulk": more than one page of projects


def lodash(version: str) -> tuple:
    return ("npm", None, "lodash", version)


@dataclass
class Project:
    name: str
    version: str | None
    components: list[tuple] = field(default_factory=list)
    tags: tuple[str, ...] = ()
    active: bool = True
    parent: str | None = None
    collection: bool = False

    @property
    def findings(self) -> list[tuple[str, str]]:
        """(vulnerability, component) for each finding, worked out from the advisories."""
        return [(v, f"{c[1] + '/' if c[1] else ''}{c[2]}@{c[3]}") for c in self.components for v in FINDINGS.get(c, [TEMPLATE, REDOS])]

    def count(self, severity: str) -> int:
        return sum(SEVERITY[v] == severity for v, _ in self.findings)


PROJECTS = [
    Project("webshop", "1.9", [LOG4J, lodash("4.17.15")]),
    Project("webshop", "2.0", [LOG4J_FIXED, lodash("4.17.20"), lodash("4.17.11"), COMMONS_TEXT], tags=("Team-Storefront", "team a/b")),
    Project("payments-api", "3.2", [LOG4J, LODASH_ES]),
    Project("big", "1.0", [lodash(f"4.0.{i}") for i in range(COPIES)]),
    Project("PetStore", "1.0", [LOG4J_FIXED]),
    Project("PetStore", "2.0-RC1", [COMMONS_TEXT]),
    Project("my-app", "1.0", [LOG4J_FIXED]),
    Project("my.app", "1.0", [LOG4J_FIXED]),
    Project("no-version", None, [COMMONS_TEXT]),
    Project("old-portal", "0.9", [LOG4J], active=False),
    Project("suite", "1.0", collection=True),
    Project("suite-a", "1.0", [LOG4J], parent="suite"),
    Project("suite-b", "1.0", [COMMONS_TEXT], parent="suite"),
    Project("triage", "1.0", [lodash("4.17.20"), COMMONS_TEXT]),
    *[Project(f"bulk-{i:03}", "1.0", tags=("bulk",)) for i in range(BULK)],
]
ACTIVE = [p for p in PROJECTS if p.active and not p.collection]


def label(p: Project) -> tuple[str, str | None]:
    return (p.name, p.version)

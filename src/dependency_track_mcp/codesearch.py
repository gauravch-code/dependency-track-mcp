"""Find where a project's own code uses a vulnerable library.

Off unless DT_CODE_PATH names a folder. Only source files and build files inside that folder are read,
never .env or other settings files, and only matching lines, with a few around the vulnerable names, are returned.

This is a text search, not a call graph. It can show that a library or function is used; finding nothing
does not show that it is unused, because frameworks call libraries the code never imports. Everything that
could make "nothing found" misleading (skipped folders, limits, a guessed import name) is reported.
"""

from __future__ import annotations

import json
import os
import re
import time
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from itertools import islice
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from fastmcp.exceptions import ToolError

from .codeflow import Caller, Function, SourceFile, bindings, excerpt, find_callers, instances, is_comment, outside_input

MAX_FILES = 20_000
MAX_BYTES = 1_000_000
MAX_SECONDS = 20.0
READERS = 12  # files read at the same time
MAX_SHOWN = 8
LINE_CHARS = 200
MAX_KEPT_CHARS = 150_000_000  # source text held in memory while following calls
MAX_LIBRARY_FILES = 2000  # per library in between
MAX_EXCERPTS = 4
MAX_TRACED = 8  # functions to follow; more than that needs a narrower question

SKIP_DIRS = {
    ".git", ".hg", ".svn", ".idea", ".vscode", ".gradle", ".next", ".nuxt", ".tox", ".venv", "venv", "__pycache__",
    "node_modules", "bower_components", "site-packages", "vendor", "target", "build", "dist", "out", "bin", "obj", "coverage",
}  # fmt: skip
QUIET_SKIPS = {".git", ".hg", ".svn", ".idea", ".vscode", ".gradle", "__pycache__", ".tox"}  # never hold project code
TEST_DIRS = {"test", "tests", "__tests__", "spec", "specs", "testdata", "fixtures", "e2e", "androidtest"}
TEST_FILE = re.compile(r"^test_|^conftest\.py$|_test\.\w+$|\.(?:test|spec)\.\w+$|(?:Tests?|IT|Spec)\.(?:java|kt|scala|groovy|cs)$")
MANIFESTS = {
    "maven": {"pom.xml", "build.gradle", "build.gradle.kts", "libs.versions.toml", "build.sbt"},
    "npm": {"package.json"},
    "pypi": {"pyproject.toml", "setup.py", "setup.cfg", "pipfile", "requirements*.txt"},
    "golang": {"go.mod"},
    "cargo": {"cargo.toml"},
    "nuget": {"*.csproj", "*.fsproj", "*.vbproj", "packages.config", "directory.packages.props"},
}
EXTENSIONS = {
    "maven": {".java", ".kt", ".kts", ".scala", ".groovy"},
    "npm": {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts", ".vue", ".svelte"},
    "pypi": {".py"},
    "golang": {".go"},
    "cargo": {".rs"},
    "nuget": {".cs", ".fs", ".vb", ".cshtml", ".razor"},
}

TEMPLATES = {".html", ".htm", ".ejs", ".hbs", ".njk", ".pug", ".mustache", ".jsp", ".jspx", ".ftl", ".jinja", ".jinja2", ".j2", ".twig"}

# PyPI name -> module, where they differ by more than - and _
PYTHON_MODULES = {
    "attrs": ["attr", "attrs"], "beautifulsoup4": ["bs4"], "djangorestframework": ["rest_framework"],
    "gitpython": ["git"], "msgpack-python": ["msgpack"], "mysqlclient": ["MySQLdb"], "opencv-python": ["cv2"],
    "pillow": ["PIL"], "protobuf": ["google.protobuf"], "psycopg2-binary": ["psycopg2"], "pycryptodome": ["Crypto"],
    "pycryptodomex": ["Cryptodome"], "pyjwt": ["jwt"], "pyopenssl": ["OpenSSL"], "python-dateutil": ["dateutil"],
    "python-dotenv": ["dotenv"], "python-jose": ["jose"], "python-multipart": ["multipart", "python_multipart"],
    "pyyaml": ["yaml"], "ruamel.yaml": ["ruamel.yaml"], "scikit-learn": ["sklearn"], "setuptools": ["setuptools", "pkg_resources"],
}  # fmt: skip
# Maven group:artifact (or group) -> Java packages, where the group ID is not the package. Logging
# implementations include the facades people actually import, or Log4Shell would look unused.
JAVA_PACKAGES = {
    "org.apache.logging.log4j:log4j-core": ["org.apache.logging.log4j", "org.slf4j", "lombok.extern"],
    "log4j": ["org.apache.log4j", "org.slf4j"],
    "ch.qos.logback": ["ch.qos.logback", "org.slf4j", "lombok.extern"],
    "com.fasterxml.jackson.core": ["com.fasterxml.jackson"],
    "com.fasterxml.jackson.dataformat": ["com.fasterxml.jackson"],
    "com.google.guava": ["com.google.common"],
    "com.google.code.gson": ["com.google.gson"],
    "com.google.protobuf": ["com.google.protobuf"],
    "com.h2database": ["org.h2"],
    "com.squareup.okhttp3": ["okhttp3"],
    "commons-httpclient": ["org.apache.commons.httpclient"],
    "mysql": ["com.mysql"],
    "org.apache.httpcomponents": ["org.apache.http"],
    "org.apache.httpcomponents.client5": ["org.apache.hc"],
    "org.apache.tomcat.embed": ["org.apache.catalina", "org.apache.tomcat", "org.apache.coyote"],
    "org.bouncycastle": ["org.bouncycastle"],
    "org.codehaus.jackson": ["org.codehaus.jackson"],
    "org.yaml": ["org.yaml.snakeyaml"],
    "org.projectlombok": ["lombok"],
    "junit": ["org.junit", "junit"],
}


@dataclass(frozen=True)
class Library:
    """A package URL, reduced to what a code search needs."""

    ecosystem: str
    namespace: str
    name: str

    @property
    def supported(self) -> bool:
        return self.ecosystem in EXTENSIONS

    @property
    def full_name(self) -> str:
        """The name as advisories and build files write it: lodash, @babel/core, golang.org/x/text."""
        return f"{self.namespace}/{self.name}" if self.namespace else self.name

    def import_names(self) -> tuple[list[str], bool]:
        """What an import of this library looks like, and whether that is a guess from the package name."""
        name, ns = self.name, self.namespace
        if self.ecosystem == "maven":
            for key in (f"{ns}:{name}", ns):
                if key in JAVA_PACKAGES:
                    return JAVA_PACKAGES[key], False
            if ns == "org.apache.commons" or ns.startswith("commons-"):
                return ["org.apache.commons." + name.removeprefix("commons-").replace("-", ".")], False
            return [ns or name], True
        if self.ecosystem == "pypi":
            key = re.sub(r"[-_.]+", "-", name).lower()
            known = PYTHON_MODULES.get(key) or PYTHON_MODULES.get(name.lower())
            return (known, False) if known else ([name.replace("-", "_")], True)
        if self.ecosystem == "cargo":
            return [name.replace("-", "_")], False
        if self.ecosystem == "nuget":
            return [name], True
        return [self.full_name], False


def parse_purl(purl: str | None) -> Library | None:
    m = re.match(r"pkg:/{0,2}([^/]+)/([^?#]+)", purl or "", re.I)
    if not m:
        return None
    path = re.sub(r"@[^@/]*$", "", m[2])  # the version; a scope is written %40, or @ before a slash
    parts = [unquote(p) for p in path.split("/") if p]
    return Library(m[1].lower(), "/".join(parts[:-1]), parts[-1]) if parts else None


def _import_regex(ecosystem: str, names: list[str]) -> re.Pattern[str]:
    alt = "(?:" + "|".join(re.escape(n) for n in names) + ")"
    if ecosystem == "maven":  # import, or a fully qualified use; not the project's own `package` line
        return re.compile(rf"^(?!\s*package\b).*?(?<![\w.]){alt}(?=[.;])", re.M)
    if ecosystem == "npm":
        return re.compile(rf"\b(?:from|import|require(?:\.resolve)?)[ \t]*\(?\s*['\"`]{alt}(?:/[^'\"`\n]*)?['\"`]")
    if ecosystem == "pypi":
        return re.compile(
            rf"^[ \t]*(?:from[ \t]+{alt}(?:\.[\w.]+)?[ \t]+import\b|import[ \t]+(?:[^#\n]*,[ \t]*)?{alt}(?![\w]))"
            rf"|import_module\([ \t]*['\"]{alt}(?![\w])",
            re.M | re.I,
        )
    if ecosystem == "golang":
        return re.compile(rf"\"{alt}(?:/[^\"\n]*)?\"", re.I)  # package URLs are lower case, module paths are not
    if ecosystem == "cargo":
        return re.compile(rf"\bextern[ \t]+crate[ \t]+{alt}\b|\buse[ \t]+(?:::)?{alt}\b|(?<![\w:]){alt}::")
    return re.compile(rf"(?<![\w.]){alt}(?=[.;]|[ \t]*$)", re.M)


def _last_part(name: str) -> str:
    """'SmallVec::insert_many' -> 'insert_many', 'org.x.StringSubstitutor' -> 'StringSubstitutor'."""
    return re.split(r"::|[.#/]", name.strip().removesuffix("()"))[-1]


def _names_regex(names: list[str]) -> re.Pattern[str] | None:
    parts = sorted({_last_part(n) for n in names} - {""})
    return re.compile(rf"(?<![\w$])({'|'.join(map(re.escape, parts))})(?![\w$])") if parts else None


@dataclass
class Hits:
    total: int = 0
    in_tests: int = 0
    files: set[str] = field(default_factory=set)
    shown: list[dict[str, Any]] = field(default_factory=list)

    def add(self, path: str, line_no: int, text: str, in_test: bool, **extra: Any) -> None:
        self.total += 1
        self.in_tests += in_test
        self.files.add(path)
        row = {"at": f"{path}:{line_no}", "line": text.strip()[:LINE_CHARS], **extra}
        if in_test:
            row["in_tests"] = True
        self.shown.append(row)

    @property
    def outside_tests(self) -> int:
        return self.total - self.in_tests

    def view(self) -> dict[str, Any]:
        # product code first, so a cut-off list never shows only tests
        rows = sorted(self.shown, key=lambda r: r.get("in_tests", False))
        out: dict[str, Any] = {"count": self.total, "in_tests": self.in_tests, "lines": rows[:MAX_SHOWN]}
        if self.total > MAX_SHOWN:
            out["not_shown"] = self.total - MAX_SHOWN
        return out


@dataclass
class SearchResult:
    folder: str
    imports: Hits = field(default_factory=Hits)
    names: Hits = field(default_factory=Hits)  # in files that import the library
    names_elsewhere: Hits = field(default_factory=Hits)
    library_uses: Hits = field(default_factory=Hits)  # lines that use what was imported
    templates: Hits = field(default_factory=Hits)
    declared: Hits = field(default_factory=Hits)
    excerpts: list[dict[str, str]] = field(default_factory=list)
    callers: list[Caller] = field(default_factory=list)
    callers_note: str | None = None
    input_lines: list[dict[str, str]] = field(default_factory=list)
    files_read: int = 0
    skipped: set[str] = field(default_factory=set)
    installed: list[str] = field(default_factory=list)  # folders with installed libraries (node_modules, ...)
    incomplete: str | None = None
    sources: list[SourceFile] = field(default_factory=list, repr=False)


def choose_folder(root: Path, folder: str | None, project: str) -> Path | list[str]:
    """The folder to search, or, when that is unclear, the names of the folders to choose from."""
    root = root.expanduser().resolve()
    if not root.is_dir():
        raise ToolError("DT_CODE_PATH is not a folder on this computer. Fix it in this server's settings.")
    if folder:
        chosen = (root / folder.strip()).resolve()
        if not chosen.is_relative_to(root):
            raise ToolError("That folder is outside DT_CODE_PATH. Only folders inside it can be searched.")
        if not chosen.is_dir():
            raise ToolError(f"There is no folder '{folder}' in DT_CODE_PATH. Folders there: {', '.join(_subfolders(root)) or 'none'}.")
        return chosen
    if _looks_like_project(root):
        return root
    children = _subfolders(root)
    for name in children:
        if name.lower() == project.lower():
            return (root / name).resolve()
    if any(_looks_like_project(root / name) for name in children):
        return children  # several projects side by side: searching the wrong one would mislead
    return root


def _subfolders(root: Path) -> list[str]:
    try:
        entries = sorted(e.name for e in os.scandir(root) if e.is_dir() and not e.name.startswith("."))
    except OSError:
        return []
    return [n for n in entries if n not in SKIP_DIRS and (root / n).resolve().is_relative_to(root)][:40]


def _looks_like_project(folder: Path) -> bool:
    try:
        names = [e.name for e in os.scandir(folder)]
    except OSError:
        return False
    return ".git" in names or any(_is_manifest(n, eco) for n in names for eco in MANIFESTS)


def _is_manifest(filename: str, ecosystem: str) -> bool:
    name = filename.lower()
    for pattern in MANIFESTS[ecosystem]:
        head, star, tail = pattern.partition("*")
        if name == pattern or (star and name.startswith(head) and name.endswith(tail)):
            return True
    return False


def search(folder: Path, library: Library, import_names: list[str], names: list[str]) -> SearchResult:
    """Read the project's files once, then work out where the library is used and what leads there."""
    result = SearchResult(folder=folder.name)
    eco = library.ecosystem
    declared_name = library.name if eco == "maven" else library.full_name
    declared_rx = re.compile(rf"(?<![\w.@/-]){re.escape(declared_name)}(?![\w-]|\.\w|/\w)", re.I)
    pages: list[SourceFile] = []
    kept = 0

    for rel, text in _read_all(_walk(folder, eco, result), os.path.realpath(folder)):
        ext = os.path.splitext(rel)[1].lower()
        if text is None:
            result.skipped.add(rel)
            continue
        result.files_read += 1
        filename = rel.rsplit("/", 1)[-1]
        if _is_manifest(filename, eco):
            _add_declarations(result.declared, rel, text, declared_rx)
        kept += len(text)
        if kept > MAX_KEPT_CHARS:
            result.incomplete = f"stopped after {result.files_read} files; search a smaller folder with code_folder"
            break
        if ext in EXTENSIONS[eco]:
            in_test = bool(TEST_DIRS & {p.lower() for p in rel.split("/")[:-1]} or TEST_FILE.search(filename))
            result.sources.append(SourceFile(rel, ext, in_test, text))
        elif ext in TEMPLATES:
            result.files_read -= 1  # not source code: a folder with only pages has no code to judge
            pages.append(SourceFile(rel, ext, False, text))

    uses = _find_uses(result, _import_regex(eco, import_names), names, pages)
    _follow(result, uses)
    return result


def _walk(folder: Path, eco: str, result: SearchResult) -> Iterator[tuple[str, str]]:
    deadline = time.monotonic() + MAX_SECONDS
    real_root = os.path.realpath(folder)
    count = 0
    for current, dirs, files in os.walk(folder):
        keep = []
        for d in sorted(dirs):
            path = os.path.join(current, d)
            if d.lower() in SKIP_DIRS:
                if d.lower() not in QUIET_SKIPS:
                    result.skipped.add(Path(os.path.relpath(path, folder)).as_posix())
                result.installed += [p for p in _library_folders(path, eco) if _inside(p, real_root)]
            elif _inside(path, real_root):
                keep.append(d)
        dirs[:] = keep
        for filename in sorted(files):
            ext = os.path.splitext(filename)[1].lower()
            if not _is_manifest(filename, eco) and (ext not in EXTENSIONS[eco] and ext not in TEMPLATES or ".min." in filename):
                continue
            if count >= MAX_FILES or time.monotonic() > deadline:
                result.incomplete = f"stopped after {count} files; search a smaller folder with code_folder"
                return
            count += 1
            path = os.path.join(current, filename)
            yield path, Path(os.path.relpath(path, folder)).as_posix()


def _matching_lines(rx: re.Pattern[str], src: SourceFile):
    seen = set()
    for m in rx.finditer(src.text):
        n = src.text.count("\n", 0, m.start()) + 1
        if n not in seen and not is_comment(src.lines[n - 1], src.ext):
            seen.add(n)
            yield n, m


def _find_uses(result: SearchResult, import_rx, names: list[str], pages: list[SourceFile]) -> list[tuple[SourceFile, int]]:
    """Fill in the hits; return the product lines worth following: named functions, else any use of the library."""
    names_rx = _names_regex(names)
    named: list[tuple[SourceFile, int]] = []
    used: list[tuple[SourceFile, int]] = []
    exported: set[str] = set()
    for src in result.sources:
        import_lines, bound = set(), set()
        for n, m in _matching_lines(import_rx, src):
            import_lines.add(n)
            bound |= bindings(src.ext, src.text, m)
            result.imports.add(src.path, n, src.lines[n - 1], src.in_test)
        if names_rx:
            target = result.names if import_lines else result.names_elsewhere
            for n, m in _matching_lines(names_rx, src):
                if n in import_lines and src.ext == ".go":  # a Go import path repeats package names
                    continue
                target.add(src.path, n, src.lines[n - 1], src.in_test, name=m[1])
                if import_lines and n not in import_lines and not src.in_test and not _imports_something(src, n):
                    named.append((src, n))
        if bound:
            exported |= bound
            bound |= instances(src.ext, src.text, bound)
            rx = re.compile(rf"(?<![\w$.])({'|'.join(map(re.escape, sorted(bound)))})(?![\w$])")
            for n, _ in _matching_lines(rx, src):
                if n not in import_lines and not _imports_something(src, n):
                    result.library_uses.add(src.path, n, src.lines[n - 1], src.in_test)
                    if not src.in_test:
                        used.append((src, n))
    # Views call helpers that server code handed them, with no import: {{ marked(doc.memo) }}
    wanted = {n for n in exported if len(n) > 3} | {_last_part(n) for n in names} - {""}
    if wanted and result.imports.total:
        rx = re.compile(rf"(?<![\w$])({'|'.join(re.escape(w) for w in sorted(wanted))})\s*\(")
        for page in pages:
            for n, _ in _matching_lines(rx, page):
                if re.search(r"\{\{|\{%|<%|\$\{|#\{|!=", page.lines[n - 1]):
                    result.templates.add(page.path, n, page.lines[n - 1], False)
    # `jwt.verify(...)` says more than another function that happens to be called verify
    lines_used = {(src.path, n) for src, n in used}
    return [u for u in named if (u[0].path, u[1]) in lines_used] or named or used


def _imports_something(src: SourceFile, n: int) -> bool:
    return re.match(r"\s*(?:import\b|from\b|use\s|using\s|package\b)|.*\bfrom\s*['\"]", src.lines[n - 1]) is not None


def _follow(result: SearchResult, uses: list[tuple[SourceFile, int]]) -> None:
    """The code around each use, what calls it, and where outside input enters along the way."""
    functions: dict[tuple[str, int], tuple[SourceFile, Function]] = {}
    shown: set[tuple[str, int]] = set()
    places: list[tuple[SourceFile, int, Function | None]] = []
    for src, n in uses:
        fn = src.function_at(n)
        key = (src.path, fn.start if fn else -(n // 10))
        if fn and fn.name:
            functions.setdefault((src.path, fn.start), (src, fn))
        if key not in shown:
            shown.add(key)
            places.append((src, n, fn))
    places.sort(key=lambda p: not outside_input(*p))  # the ones near an entrance first
    result.excerpts = [excerpt(src, n, fn, width=LINE_CHARS) for src, n, fn in places[:MAX_EXCERPTS]]
    if len(functions) > MAX_TRACED:
        result.callers_note = f"Used in {len(functions)} functions, too many to follow. Give the vulnerable names in look_for."
    elif functions:
        product = [f for f in result.sources if not f.in_test]
        result.callers, finished = find_callers(product, list(functions.values()))
        if not finished:
            result.callers_note = "Following the callers took too long and stopped early, so there may be more."
        elif not result.callers and not any(outside_input(src, n, fn) for src, n, fn in places):
            result.callers_note = "No caller was found by name. A framework may call it, or nothing does."
    # then the helpers in between, which may clean or limit the value, and the callers where input enters
    followed = {c.calls for c in result.callers if c.hop > 1}
    helpers = [c for c in result.callers if c.inside and c.inside.name in followed and c.inside.end - c.inside.start < 30]
    entrances = [c for c in result.callers if c.hop < 3 and outside_input(c.file, c.line, c.inside)]
    for c in [*helpers[:2], *entrances[:2]]:
        piece = excerpt(c.file, c.line, c.inside, whole=30, width=LINE_CHARS)
        if piece not in result.excerpts:
            result.excerpts.append(piece)
    seen = set()
    for src, n, fn in [*places, *[(c.file, c.line, c.inside) for c in result.callers]]:
        for at in outside_input(src, n, fn):
            if (src.path, at) not in seen and len(result.input_lines) < MAX_SHOWN:
                seen.add((src.path, at))
                result.input_lines.append({"at": f"{src.path}:{at}", "line": src.lines[at - 1].strip()[:LINE_CHARS]})


def _add_declarations(hits: Hits, rel: str, text: str, rx: re.Pattern[str]) -> None:
    lines = text.split("\n")
    for i, line in enumerate(lines):
        if rx.search(line):
            if rel.endswith("pom.xml"):  # version and scope are on lines of their own
                rest = "\n".join(lines[i : i + 6]).split("</dependency>")[0]
                line = " ".join([line.strip(), *re.findall(r"<(?:version|scope)>[^<]*</(?:version|scope)>", rest)])
            hits.add(rel, i + 1, line, False)


# ---------------------------------------------------------------------------- installed libraries


def _library_folders(path: str, eco: str) -> list[str]:
    """Folders holding installed libraries' own source, among the ones a project search skips."""
    name = os.path.basename(path).lower()
    if eco == "npm":
        return [path] if name == "node_modules" else []
    if eco == "golang":
        return [path] if name == "vendor" else []
    if eco == "pypi":
        if name == "site-packages":
            return [path]
        if name in ("venv", ".venv"):
            root = Path(path)
            return [str(p) for p in [root / "Lib/site-packages", *root.glob("lib/python*/site-packages")] if p.is_dir()][:1]
    return []


def look_inside(folder: Path, installed: list[str], parent: Library, child: Library, names: list[str]) -> dict[str, Any] | None:
    """Where an installed library calls the vulnerable one, read from its own source. None if it isn't installed here."""
    real_root = os.path.realpath(folder)
    inside_names = parent.import_names()[0]
    for root in installed:
        if parent.ecosystem == "pypi":
            homes = [os.path.join(root, *p.split(".")) for p in inside_names]
        else:
            homes = [os.path.join(root, *parent.full_name.split("/")), *_pnpm_homes(root, parent.full_name)]
        home = next((h for h in homes if os.path.isdir(h) and _inside(h, real_root)), None)
        if home is None:
            continue
        found = SearchResult(folder=parent.full_name)
        files = list(islice(_library_files(home, parent.ecosystem, real_root), MAX_LIBRARY_FILES + 1))
        for rel, text in _read_all(iter(files[:MAX_LIBRARY_FILES]), real_root):
            if text is not None:
                found.sources.append(SourceFile(f"{parent.full_name}/{rel}", os.path.splitext(rel)[1].lower(), False, text))
        uses = _find_uses(found, _import_regex(child.ecosystem, child.import_names()[0]), names, [])
        out: dict[str, Any] = {"library": parent.full_name, "imports": [r["at"] for r in found.imports.shown[:4]]}
        if version := _installed_version(home):
            out["version_in_folder"] = version
        out["uses"] = [f"{src.path}:{n}  {src.lines[n - 1].strip()[:LINE_CHARS]}" for src, n in uses[:6]]
        out["code_around"] = [excerpt(src, n, src.function_at(n), whole=25) for src, n in uses[:2]]
        if len(files) > MAX_LIBRARY_FILES:
            out["incomplete"] = f"only the first {MAX_LIBRARY_FILES} files of this library were read"
        return out
    return None


def _library_files(home: str, eco: str, real_root: str) -> Iterator[tuple[str, str]]:
    for current, dirs, files in os.walk(home):
        dirs[:] = [d for d in sorted(dirs) if d.lower() not in {"node_modules", *TEST_DIRS} and _inside(os.path.join(current, d), real_root)]
        for filename in sorted(files):
            if os.path.splitext(filename)[1].lower() in EXTENSIONS[eco] and ".min." not in filename and not filename.endswith(".d.ts"):
                path = os.path.join(current, filename)
                yield path, Path(os.path.relpath(path, home)).as_posix()


def _pnpm_homes(root: str, name: str) -> list[str]:
    """pnpm keeps libraries of libraries in node_modules/.pnpm/<name>@<version>/node_modules/<name>."""
    store = os.path.join(root, ".pnpm")
    prefix = name.replace("/", "+") + "@"
    try:
        return [os.path.join(store, d, "node_modules", *name.split("/")) for d in sorted(os.listdir(store)) if d.startswith(prefix)]
    except OSError:
        return []


def _installed_version(home: str) -> str | None:
    try:
        with open(os.path.join(home, "package.json"), encoding="utf-8") as fh:
            return str(json.load(fh).get("version") or "") or None
    except (OSError, ValueError, AttributeError):
        return None


def own_use(sources: list[SourceFile], library: Library) -> dict[str, Any] | None:
    """Whether the project's own product code imports a library that brings in the vulnerable one."""
    if not library.supported or "starter" in library.name:  # starters hold no code to import
        return None
    rx = _import_regex(library.ecosystem, library.import_names()[0])
    at = [f"{src.path}:{n}" for src in sources if not src.in_test for n, _ in _matching_lines(rx, src)]
    return {"library": library.full_name, "imported_at": at[:5], "count": len(at)}


def _inside(path: str, real_root: str) -> bool:
    """False for links and junctions that lead out of the folder the user chose."""
    try:
        return os.path.commonpath([os.path.realpath(path), real_root]) == real_root
    except (OSError, ValueError):
        return False


def _read_all(paths: Iterator[tuple[str, str]], real_root: str) -> Iterator[tuple[str, str | None]]:
    """Read several files at once: a virus scanner can take milliseconds per file, which adds up over thousands."""
    with ThreadPoolExecutor(READERS) as pool:
        while batch := list(islice(paths, 200)):
            yield from zip([rel for _, rel in batch], pool.map(lambda p: _read(p[0], real_root), batch), strict=True)


def _read(path: str, real_root: str) -> str | None:
    try:
        if not _inside(path, real_root) or os.path.getsize(path) > MAX_BYTES:
            return None
        with open(path, encoding="utf-8", errors="replace", newline=None) as fh:
            return fh.read()
    except OSError:
        return None

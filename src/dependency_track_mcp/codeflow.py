"""Read just enough of a source file's structure to follow a library call outwards.

Which local names stand for the library, which function a line is in, who calls that function, and where
input from outside enters. Python is parsed; the brace languages are scanned, with strings and comments
skipped. Calls are matched by name, and a file counts as a caller only if it also mentions the module or
class that defines the function. That finds real callers without a compiler, but it is not proof: calls
through interfaces, reflection or dependency injection can be missed.
"""

from __future__ import annotations

import ast
import re
import time
from bisect import bisect_left
from collections.abc import Iterator
from dataclasses import dataclass, field
from functools import cached_property

JS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts", ".vue", ".svelte"}
JVM = {".java", ".kt", ".kts", ".scala", ".groovy"}
DOTNET = {".cs", ".fs", ".vb", ".cshtml", ".razor"}

MAX_HOPS = 3
MAX_SECONDS = 10  # for following calls
MAX_HEADER = 2000  # characters before a brace that can belong to its function
MAX_CALLERS = 12
MAX_COLLECTED = 80  # before the closest ones are picked
MAX_PER_FUNCTION = 6  # a helper called from more places than this is not followed further
CONTROL = {"if", "for", "while", "switch", "catch", "synchronized", "using", "lock", "foreach", "when", "with", "fixed", "else", "do", "try", "return", "new", "match", "await", "async", "function", "typeof", "yield"}
# called by a framework or language, never by name, or too common to follow
UNTRACEABLE = {"get", "set", "then", "catch", "map", "filter", "forEach", "main", "init", "toString", "equals", "hashCode"}

# Where a request, message, file or command line typically enters a program
OUTSIDE_INPUT = {
    "jvm": re.compile(
        r"@(?:RequestParam|RequestBody|RequestHeader|PathVariable|CookieValue|ModelAttribute|QueryParam|PathParam|FormParam|HeaderParam"
        r"|(?:Get|Post|Put|Patch|Delete|Request|Message)Mapping|(?:Kafka|Rabbit|Jms|Sqs)Listener)\b"
        r"|\bHttpServletRequest\b|\.(?:getParameter|getHeader|getQueryString|getInputStream|getReader)\s*\(|\bMultipartFile\b"
    ),
    "js": re.compile(
        r"\b(?:req|request|ctx|ctx\.request)\.(?:body|query|params|headers|cookies|files?|url|ip|get|header)\b"
        r"|@(?:Body|Query|Param|Headers)\s*\(|\bprocess\.argv\b"
    ),
    "py": re.compile(
        r"\brequest\.(?:args|form|json|data|values|files|headers|cookies|GET|POST|body|query_params|get_json|get_data)\b"
        r"|@\w+\.(?:route|get|post|put|patch|delete|websocket)\s*\(|@api_view\b|\bsys\.(?:argv|stdin)\b|\binput\s*\("
    ),
    "go": re.compile(
        r"\*http\.Request\b|\br\.(?:URL|Body|Form|Header|FormValue|PostFormValue)\b|\*gin\.Context\b|\becho\.Context\b|\*fiber\.Ctx\b|\bos\.(?:Args|Stdin)\b"
    ),
    "rs": re.compile(r"\b(?:HttpRequest|web::(?:Json|Query|Path|Form)|extract::\w+|axum::)|\benv::args\b|\bstdin\s*\("),
    "dotnet": re.compile(r"\[From(?:Body|Query|Route|Form|Header)|\[Http(?:Get|Post|Put|Patch|Delete)|\bRequest\.(?:Query|Form|Body|Headers|Cookies)\b|\bIFormFile\b"),
}


# Registering a handler is an entrance only for the handler on that line, not for the whole setup function
ROUTE = {
    "js": re.compile(r"\b(?:app|router|server|fastify)\s*\.\s*(?:get|post|put|patch|delete|all|use)\s*\("),
    "py": re.compile(r"\b(?:re_)?path\s*\(\s*r?['\"]|\.add_(?:url_rule|api_route|route)\s*\("),
    "go": re.compile(r"\.(?:HandleFunc|Handle|GET|POST|PUT|PATCH|DELETE)\s*\(\s*\""),
    "dotnet": re.compile(r"\.Map(?:Get|Post|Put|Patch|Delete)\s*\("),
}


def family(ext: str) -> str:
    if ext in JS:
        return "js"
    if ext in JVM:
        return "jvm"
    if ext in DOTNET:
        return "dotnet"
    return {".py": "py", ".go": "go", ".rs": "rs"}.get(ext, "")


# ---------------------------------------------------------------------------- names bound by an import


def bindings(ext: str, text: str, match: re.Match[str]) -> set[str]:
    """The local names an import creates: `import x as y` -> y, `const {a: b} = require(..)` -> b."""
    kind = family(ext)
    line_end = text.find("\n", match.end())
    rest = text[match.end() : line_end if line_end >= 0 else len(text)]
    line = text[text.rfind("\n", 0, match.start()) + 1 : line_end if line_end >= 0 else len(text)]
    names: set[str] = set()
    if kind == "js":
        before = text[max(0, match.start() - 1500) : match.start()]
        if match[0].startswith("from"):
            clause = re.split(r"\b(?:import|export)\b", before)[-1]
        else:
            m = re.search(r"(?:(?:const|let|var|import)\s+(\{[^{}]*\}|[\w$]+)|(?<![\w$.])([\w$]+))\s*=\s*(?:await\s+)?$", before)
            clause = (m[1] or m[2]).replace(":", " as ") if m else ""
        inside = re.search(r"\{([^{}]*)\}", clause)
        parts = [*(inside[1].split(",") if inside else []), *re.sub(r"\{[^{}]*\}", "", clause).split(",")]
        names |= {m[1] for p in parts if (m := re.search(r"([\w$]+)\s*$", p.split("=")[0])) and m[1] != "type"}
    elif kind == "py":
        statement = line.strip()
        if statement.startswith("from"):
            tail = text[match.end() :].lstrip()
            listed = tail[1:].split(")")[0] if tail.startswith("(") else rest
            for part in re.sub(r"#.*", "", listed).split(","):
                if m := re.search(r"(\w+)\s*$", part):
                    names.add(m[1])
        elif statement.startswith("import"):
            for part in statement.removeprefix("import").split("#")[0].split(","):
                module, _, alias = part.strip().partition(" as ")
                if re.search(rf"(?<![\w.]){re.escape(module.split('.')[0])}[\w.]*\W*$", match[0], re.I):
                    names.add(alias.strip() or module.split(".")[0])
    elif kind == "jvm":
        if m := re.match(r"\s*import\s+(?:static\s+)?([\w.]+?)(?:\.\*)?(?:\s+as\s+(\w+))?\s*;?\s*$", line):
            names.add(m[2] or m[1].rsplit(".", 1)[-1])
        elif m := re.match(r"(?:\.[a-z]\w*)*\.([A-Z]\w*)", rest):  # org.x.Class used without an import
            names.add(m[1])
    elif kind == "go":
        if m := re.search(r"(?:([\w.]+)\s+)?\"([^\"]+)\"", line):
            path = re.sub(r"/v\d+$", "", m[2])
            alias = m[1] if m[1] not in (None, "import") else None
            names.add(alias or re.sub(r"^go-|\.v\d+$|-go$", "", path.rsplit("/", 1)[-1]))
    elif kind == "rs":
        crate = re.search(r"(\w+)(?:::)?$", match[0])
        if re.match(r"\s*(?:pub\s+)?use\b", line):
            clause = re.split(r";", text[match.start() :], maxsplit=1)[0]
            for part in re.split(r"[{},]", clause):
                if m := re.search(r"(\w+)\s*$", part):
                    names.add(m[1])
        elif crate:
            names.add(crate[1])
    return {n for n in names if n and n not in ("_", "self", "default") or n == "_" and kind == "js"}


def instances(ext: str, text: str, names: set[str]) -> set[str]:
    """Variables holding an object of an imported class, so `xstream.fromXML(x)` counts as using XStream."""
    classes = "|".join(re.escape(n) for n in names if n[:1].isupper())
    if not classes:
        return set()
    if family(ext) in ("jvm", "dotnet"):
        rx = rf"(?<![\w$.])(?:{classes})(?:<[^<>;]*>)?\s+(\w+)\s*(?=[=;,)])|(?<!\w)(\w+)\s*(?::[^=\n]{{1,200}})?=\s*(?:new\s+)?(?:{classes})(?:<[^<>;]*>)?\s*\("
    else:
        rx = rf"(?<![\w$])([\w$]+)\s*(?::[^=\n]{{1,200}})?=\s*(?:new\s+)?(?:{classes})\s*\("
    return {g for m in re.finditer(rx, text) for g in m.groups() if g and g not in CONTROL}


# ---------------------------------------------------------------------------- which function a line is in


@dataclass(frozen=True)
class Function:
    name: str
    start: int
    end: int
    container: str | None = None  # the class it belongs to
    also_known_as: tuple[str, ...] = ()  # interfaces and parents a caller may use instead


@dataclass
class SourceFile:
    path: str
    ext: str
    in_test: bool
    text: str
    _functions: list[Function] | None = field(default=None, repr=False)

    @cached_property
    def lines(self) -> list[str]:
        return self.text.split("\n")

    def functions(self) -> list[Function]:
        if self._functions is None:
            self._functions = _python_functions(self.text) if self.ext == ".py" else _brace_functions(self.text, self.ext)
        return self._functions

    def function_at(self, line: int) -> Function | None:
        """The innermost function with a name, or the request handler (name "") the line is in."""
        around = [f for f in self.functions() if f.start <= line <= f.end]
        return min(around, key=lambda f: f.end - f.start) if around else None


def _python_functions(text: str) -> list[Function]:
    out: list[Function] = []

    def visit(node: ast.AST, owner: ast.ClassDef | None) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.FunctionDef | ast.AsyncFunctionDef):
                start = min([child.lineno, *(d.lineno for d in child.decorator_list)])
                parents = tuple(b.id for b in owner.bases if isinstance(b, ast.Name)) if owner else ()
                out.append(Function(child.name, start, child.end_lineno or child.lineno, owner.name if owner else None, parents))
                visit(child, None)
            else:
                visit(child, child if isinstance(child, ast.ClassDef) else owner)

    try:
        visit(ast.parse(text), None)
    except (SyntaxError, ValueError, RecursionError):
        return []
    return out


def _brace_functions(text: str, ext: str) -> list[Function]:
    out: list[Function] = []
    owners: list[tuple[int, int, str, tuple[str, ...]]] = []
    source = text.split("\n")
    for start, end, header in _blocks(text, ext):
        if m := re.search(r"\b(?:class|interface|object|struct|impl|trait|record|enum)\s+(\w+)([^{]*)$", header):
            parents = re.findall(r"\b[A-Z]\w*", re.sub(r"<[^<>]*>", "", m[2]))
            owners.append((start, end, m[1], tuple(parents)))
            continue
        name = _function_name(header, ext)
        if name:
            # the header can include earlier statements (no semicolons), so start at the name, plus annotations
            places = list(re.finditer(rf"(?<![\w$]){re.escape(name)}(?![\w$])\s*(?:<[^>]*>)?\s*[(=:]", header)) or [re.search(re.escape(name), header)]
            first = start + header.count("\n", 0, places[-1].start())
            while first > start and source[first - 2].lstrip().startswith("@"):
                first -= 1
            out.append(Function(name, first, end))
        elif family(ext) == "js" and (route := list(ROUTE["js"].finditer(header))):
            out.append(Function("", start + header.count("\n", 0, route[-1].start()), end))
    if family(ext) == "js":  # arrow functions without braces
        for m in re.finditer(r"^[ \t]*(?:export\s+)?(?:const|let|var)\s+([\w$]+)[^=\n]*=\s*(?:async\s*)?(?:\([^)\n]*\)[^=\n]*|[\w$]+\s*)=>(?!\s*\{)", text, re.M):
            line = text.count("\n", 0, m.start()) + 1
            ends_here = text[m.end() : m.end() + 200].split("\n")[0].strip()
            out.append(Function(m[1], line, line if ends_here else line + 1))
    named = []
    for f in out:
        inside = [o for o in owners if o[0] <= f.start and f.end <= o[1]]
        owner = min(inside, key=lambda o: o[1] - o[0]) if inside else None
        named.append(Function(f.name, f.start, f.end, owner[2], owner[3]) if owner else f)
    return named


def _blocks(text: str, ext: str) -> Iterator[tuple[int, int, str]]:
    """Every {...} block as (first line of its header, last line, header text), skipping strings and comments."""
    # Replace strings and comments by spaces of the same length, so offsets and line numbers stay right.
    quote = r'"""[\s\S]*?(?:"""|\Z)|"(?:\\.|[^"\\\n])*"' + (r"|`(?:\\.|[^`\\])*(?:`|\Z)" if ext in JS or ext == ".go" else "")
    if ext != ".rs":  # in Rust a single quote is mostly a lifetime
        quote += r"|'(?:\\.|[^'\\\n])*'"
    regex_literal = r"|(?<=[(,=:\[!&|?{};\n])[ \t]*/(?![/*])(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\n\[])+/[a-z]*" if ext in JS else ""
    code = re.sub(rf"//[^\n]*|/\*[\s\S]*?(?:\*/|\Z)|{quote}{regex_literal}", lambda m: re.sub(r"[^\n]", " ", m[0]), text)
    newlines = [i for i, ch in enumerate(code) if ch == "\n"]

    def line_of(pos: int) -> int:
        return bisect_left(newlines, pos) + 1

    stack: list[tuple[int, int, bool]] = []  # header start, brace position, inside parentheses
    header_start, parens = 0, 0
    paren_stack: list[int] = []
    for m in re.finditer(r"[(){};]", code):
        ch, pos = m[0], m.start()
        if ch == "(":
            parens += 1
        elif ch == ")":
            parens = max(0, parens - 1)
        elif ch == ";":
            if parens == 0:
                header_start = pos + 1
        elif ch == "{":
            stack.append((header_start, pos, parens > 0))
            paren_stack.append(parens)
            header_start, parens = pos + 1, 0
        elif stack:
            start, brace, in_parens = stack.pop()
            parens = paren_stack.pop()
            shown_from = max(start, brace - MAX_HEADER)
            header = code[shown_from:brace]
            first = shown_from + len(header) - len(header.lstrip())
            yield line_of(first), line_of(pos), header.strip()
            # `({a, b}) => {` and `call(function () {...})`: the statement goes on after the brace
            header_start = start if in_parens else pos + 1


def _function_name(header: str, ext: str) -> str | None:
    kind = family(ext)
    keyword = {"go": r"\bfunc\s+(?:\([^)]*\)\s*)?(\w+)", "rs": r"\bfn\s+(\w+)"}.get(kind)
    if ext in (".kt", ".kts"):
        keyword = r"\bfun\s+(?:<[^>]*>\s*)?(?:[\w<>?]+\.)?(\w+)\s*\("
    elif ext == ".scala":
        keyword = r"\bdef\s+(\w+)"
    if keyword:
        found = re.findall(keyword, header)
        return found[-1] if found else None

    head = header.rstrip()
    arrow = head.endswith("=>")
    if arrow:
        head = head[:-2].rstrip()
    if kind == "jvm":
        head = re.sub(r"\bthrows\s+[\w.,\s]+$", "", head).rstrip()
        if head.endswith("->"):
            return None  # a lambda
    if not head.endswith(")"):
        close = head.rfind(")")
        if close >= 0 and re.fullmatch(r"\s*:\s*[^()=;]*", head[close + 1 :]):  # a TypeScript return type
            head = head[: close + 1]
        elif arrow and (m := re.search(r"([\w$]+)\s*$", head)):  # x => {
            return _assigned_name(head[: m.start()])
        else:
            return None
    depth = 0
    for i in range(len(head) - 1, -1, -1):
        depth += (head[i] == ")") - (head[i] == "(")
        if depth == 0:
            break
    before = re.sub(r"<[^<>()]*>\s*$", "", head[:i]).rstrip()
    if arrow:
        return _assigned_name(re.sub(r"\basync\s*$", "", before))
    if m := re.search(r"\bfunction\s*\*?\s*([\w$]*)$", before):
        return m[1] or _assigned_name(before[: m.start()].removesuffix("async ").rstrip())
    m = re.search(r"([\w$]+)$", before)
    if not m or m[1] in CONTROL or before[: m.start()].rstrip().endswith("."):
        return None
    previous = re.search(r"([\w$]+)\s*$", before[: m.start()])
    if previous and previous[1] in ("new", "return", "else", "await", "throw"):
        return None
    return m[1]


def _assigned_name(before: str) -> str | None:
    """The name a function value gets: `const f =`, `this.f =`, `exports.f =`, `f:`."""
    m = re.search(r"([\w$]+)\s*(?::[^=(){};,\n]{1,300})?=\s*$|([\w$]+)\s*:\s*$", before)
    return (m[1] or m[2]) if m else None


# ---------------------------------------------------------------------------- who calls it


@dataclass
class Caller:
    calls: str
    file: SourceFile
    line: int
    inside: Function | None
    hop: int


def find_callers(files: list[SourceFile], uses: list[tuple[SourceFile, Function]]) -> tuple[list[Caller], bool]:
    """Product code that calls the given functions, then what calls those, up to MAX_HOPS away.

    Following stops where outside input comes in: what lies beyond an entrance adds nothing.
    The second value is False if time ran out."""
    deadline = time.monotonic() + MAX_SECONDS
    found: list[Caller] = []
    seen_lines: set[tuple[str, int]] = set()
    done: set[tuple[str, str]] = set()
    current = uses
    for hop in range(1, MAX_HOPS + 1):
        targets = []
        for src, fn in current:
            name = fn.name
            if name in ("constructor", "__init__") and fn.container:
                name = fn.container
            key = (src.path, name)
            if key in done or name in UNTRACEABLE or len(name) < 3:
                continue
            done.add(key)
            targets.append((src, fn, name))
        current = []
        for src, fn, name in targets:
            # Java and C# need a call or method reference; elsewhere functions are also passed by name
            shape = r"\s*(?:<[^<>()]*>\s*)?\(" if family(src.ext) in ("jvm", "dotnet") else r"(?!\s*\.(?!bind\b|call\b|apply\b))"
            rx = re.compile(rf"(?<![\w$]){re.escape(name)}(?![\w$]){shape}|::{re.escape(name)}\b")
            here: list[Caller] = []
            for f in files:
                if time.monotonic() > deadline:
                    return _closest(found + here), False
                if f.in_test or f.ext not in _same_language(src.ext) or name not in f.text or not _knows(f, src, fn):
                    continue
                lines = f.lines
                for m in rx.finditer(f.text):
                    n = f.text.count("\n", 0, m.start()) + 1
                    line = lines[n - 1]
                    if (f.path, n) in seen_lines or is_comment(line, f.ext) or _is_import(line) or _defines(name, f, n) or _declares(line, name, f.ext):
                        continue
                    if f is src and fn.start <= n <= fn.end and not _calls(line, name):
                        continue
                    seen_lines.add((f.path, n))
                    inside = f.function_at(n)
                    here.append(Caller(name, f, n, inside, hop))
            here.sort(key=lambda c: not outside_input(c.file, c.line, c.inside))
            hub = len(here) > MAX_PER_FUNCTION
            if not hub or hop == 1:
                found += here[:MAX_PER_FUNCTION]
            if not hub:
                current += [(c.file, c.inside) for c in here if c.inside and not outside_input(c.file, c.line, c.inside)]
            if len(found) >= MAX_COLLECTED:
                return _closest(found), True
        if not current:
            break
    return _closest(found), True


def _closest(callers: list[Caller]) -> list[Caller]:
    return sorted(callers, key=lambda c: (c.hop, not outside_input(c.file, c.line, c.inside)))[:MAX_CALLERS]


def _same_language(ext: str) -> set[str]:
    kind = family(ext)
    return {"js": JS, "jvm": JVM, "dotnet": DOTNET}.get(kind, {ext})


def _calls(line: str, name: str) -> bool:
    return re.search(rf"(?<![\w$]){re.escape(name)}\s*\(", line) is not None


def _is_import(line: str) -> bool:
    return re.match(r"\s*(?:import\b|from\s+[\w.]+\s+import\b|export\s*\{|\}\s*from\b|use\s|using\s|module\.exports\s*=\s*\w+\s*;?\s*$)", line) is not None


def _defines(name: str, f: SourceFile, n: int) -> bool:
    """Is this the line that gives the function its name (after any annotations)?"""
    word = re.compile(rf"(?<![\w$]){re.escape(name)}(?![\w$])")
    return any(
        n == next((i for i in range(fn.start, fn.end + 1) if word.search(f.lines[i - 1])), None) for fn in f.functions() if fn.name == name
    )


def _declares(line: str, name: str, ext: str) -> bool:
    """`Object read(String s);` in an interface: a type before the name, so not a call."""
    if family(ext) not in ("jvm", "dotnet"):
        return False
    before = re.search(rf"([\w>\]?]+)\s+{re.escape(name)}\s*\(", line)
    return before is not None and before[1] not in ("return", "await", "throw", "yield", "else", "case", "in", "and", "or", "not")


def _knows(caller: SourceFile, definer: SourceFile, fn: Function) -> bool:
    """Does the calling file refer to where the function is defined? Keeps out unrelated namesakes."""
    if caller is definer:
        return True
    *folders, filename = definer.path.split("/")
    stem = re.sub(r"\.d$", "", filename.rsplit(".", 1)[0])
    kind = family(definer.ext)
    if kind in ("jvm", "dotnet"):
        names = [n for n in (fn.container or stem, *fn.also_known_as) if n]
        return re.search(rf"\b(?:{'|'.join(map(re.escape, names))})\b", caller.text) is not None
    if stem in ("index", "__init__", "mod", "lib") and folders:
        stem = folders[-1]
    if kind == "js":
        return re.search(rf"['\"`](?:[^'\"`\n]*/)?{re.escape(stem)}(?:\.\w+)?['\"`]", caller.text) is not None
    if kind == "go":
        same = caller.path.split("/")[:-1] == folders
        return same or bool(folders and re.search(rf"\"[^\"\n]*\b{re.escape(folders[-1])}\"", caller.text))
    return re.search(rf"\b{re.escape(stem)}\b", caller.text) is not None


# ---------------------------------------------------------------------------- reading lines


def is_comment(line: str, ext: str) -> bool:
    s = line.lstrip()
    return s.startswith("#") if ext == ".py" else s.startswith(("//", "/*", "* ", "*/", "<!--"))


def outside_input(f: SourceFile, line: int, fn: Function | None) -> list[int]:
    """Lines in this function (or right around the line) where input from outside typically enters."""
    rx = OUTSIDE_INPUT.get(family(f.ext))
    if rx is None:
        return []
    lines = f.lines
    route = ROUTE.get(family(f.ext))
    if route and route.search(lines[line - 1]):  # handed to a route here
        return [line]
    first, last = (fn.start, min(fn.end, fn.start + 200)) if fn else (max(1, line - 3), min(len(lines), line + 3))
    found = [n for n in range(first, last + 1) if rx.search(lines[n - 1]) and not is_comment(lines[n - 1], f.ext)]
    if fn and not fn.name:  # inside a route's handler
        found.append(fn.start)
    return sorted(sorted(set(found), key=lambda n: abs(n - line))[:3])


def excerpt(f: SourceFile, line: int, fn: Function | None, *, around: int = 5, whole: int = 40, width: int = 200) -> dict[str, str]:
    """The whole function if it is short, otherwise its first lines and the lines around the use."""
    lines = f.lines
    first, last = max(1, line - around), min(len(lines), line + around)
    numbers = list(range(first, last + 1))
    if fn and fn.end - fn.start < whole:
        first, last = min(fn.start, line), max(fn.end, line)
        numbers = list(range(first, last + 1))
    elif fn and fn.start < first:
        numbers = [n for n in range(fn.start, min(fn.start + 3, first))] + numbers
        first = fn.start
    out, previous = [], None
    for n in numbers:
        if previous and n > previous + 1:
            out.append("...")
        out.append(f"{n}: {lines[n - 1].rstrip()[:width]}")
        previous = n
    return {"at": f"{f.path}:{first}-{last}", "code": "\n".join(out)}

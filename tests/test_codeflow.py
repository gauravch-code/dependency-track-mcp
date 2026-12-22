"""Following a library call through the code: which function it is in, who calls that, and where input comes in."""

from __future__ import annotations

import time

import pytest

from dependency_track_mcp import codeflow, codesearch
from dependency_track_mcp.codeflow import SourceFile, bindings, instances
from dependency_track_mcp.codesearch import parse_purl, search
from dependency_track_mcp.exploitability import parents_in_graph, read_evidence
from tests.test_exploitability import check, find, write

# ---------------------------------------------------------------------------- names an import creates


@pytest.mark.parametrize("purl, ext, code, names", [
    ("pkg:npm/lodash@4", "js", "import _ from 'lodash'", {"_"}),
    ("pkg:npm/lodash@4", "ts", "import _, {\n  template as render,\n  map\n} from 'lodash'", {"_", "render", "map"}),
    ("pkg:npm/lodash@4", "ts", "import a from 'x'\nimport * as lo from 'lodash'", {"lo"}),
    ("pkg:npm/lodash@4", "js", "const { template: t, merge } = require('lodash')", {"t", "merge"}),
    ("pkg:npm/lodash@4", "js", "const a = 1, b = 2\nmod = require('lodash')", {"mod"}),
    ("pkg:npm/lodash@4", "js", "import 'lodash'", set()),
    ("pkg:pypi/pyyaml@5", "py", "import os, yaml as y", {"y"}),
    ("pkg:pypi/pyyaml@5", "py", "from yaml import (\n    load as l,  # old\n    Loader,\n)", {"l", "Loader"}),
    ("pkg:maven/com.thoughtworks.xstream/xstream@1", "java", "import com.thoughtworks.xstream.XStream;", {"XStream"}),
    ("pkg:maven/com.thoughtworks.xstream/xstream@1", "kt", "import com.thoughtworks.xstream.XStream as XS", {"XS"}),
    ("pkg:golang/gopkg.in/yaml.v2@v2.2.1", "go", 'import "gopkg.in/yaml.v2"', {"yaml"}),
    ("pkg:golang/github.com/dgrijalva/jwt-go@v3", "go", 'import j "github.com/dgrijalva/jwt-go"', {"j"}),
    ("pkg:cargo/smallvec@1", "rs", "use smallvec::{SmallVec, smallvec as sv};", {"SmallVec", "sv"}),
])  # fmt: skip
def test_import_names(purl, ext, code, names):
    lib = parse_purl(purl)
    match = codesearch._import_regex(lib.ecosystem, lib.import_names()[0]).search(code)
    assert bindings(f".{ext}", code, match) == names


def test_objects_made_from_an_imported_class():
    assert instances(".java", "XStream xs = new XStream();\nvar b = new XStream();\nYStream c;", {"XStream"}) == {"xs", "b"}
    assert instances(".py", "env: Environment = Environment(x)", {"Environment"}) == {"env"}


# ---------------------------------------------------------------------------- functions


def names_at(ext, code):
    f = SourceFile("a" + ext, ext, False, code)
    return {line.split("HERE:")[1].strip(): (fn.name if (fn := f.function_at(n)) else None) for n, line in enumerate(code.split("\n"), 1) if "HERE:" in line}


@pytest.mark.parametrize("ext, code", [
    (".js", """
function plain (a) {
  if (a) { x() // HERE: plain
  }
}
const arrow = async ({ a, b }) => {
  list.forEach(function (x) { y() // HERE: arrow
  })
}
let key: string | undefined
const typed = (a: string): Promise<void> => {
  z() // HERE: typed
}
const one = a => use(a) // HERE: one
exports.shown = function (req, res) {
  const s = "}{"; const r = /[{]/; w() // HERE: shown
}
class A {
  method (a = {}) {
    v() // HERE: method
  }
}
"""),
    (".java", """
class A {
  @GetMapping(value = {"/a", "/b"})
  public Map<String, List<X>> show(@RequestParam String q) throws IOException, X {
    for (var x : y) { try { a(); } catch (E e) { b(); // HERE: show
    } }
    run(new Runnable() { public void run() {
      c(); // HERE: run
    } });
    run(() -> {
      d(); // HERE: show
    });
  }
}
"""),
    (".go", """
func (s *Server) Handle(w http.ResponseWriter, r *http.Request) {
	go func() { a() // HERE: Handle
	}()
}
"""),
    (".rs", """
impl<'a> S<'a> {
    pub fn parse<'b>(x: &'b str) -> Vec<u8> { a() // HERE: parse
    }
}
"""),
    (".kt", "fun String.render(x: Int): String {\n  a() // HERE: render\n}\n"),
    (".cs", "class A {\n  [HttpPost]\n  public async Task<X> Save([FromBody] X x)\n  {\n    a(); // HERE: Save\n  }\n}\n"),
    (".py", "@app.route('/')\ndef show():\n    return a()  # HERE: show\n\nb()  # HERE: None\n"),
])  # fmt: skip
def test_finds_the_function_around_a_line(ext, code):
    for want, got in names_at(ext, code).items():
        assert str(got) == want


def test_code_that_does_not_parse_is_no_error():
    for ext, code in ((".py", "def broken(:\n"), (".js", "}}}{{{ function ( {"), (".java", 'class A { String s = "'), (".go", "`")):
        SourceFile("a" + ext, ext, False, code).functions()


@pytest.mark.parametrize("code", ["/*" * 200_000, "`" * 200_001, "a:" * 200_000, "x = (" * 80_000, "{" * 200_000, "a" * 400_000 + "{"], ids=["comment", "quote", "colons", "parens", "braces", "word"])
def test_strange_files_do_not_hang_it(code):
    start = time.monotonic()
    SourceFile("a.js", ".js", False, code).functions()
    instances(".js", code, {"Thing"})
    assert time.monotonic() - start < 10


# ---------------------------------------------------------------------------- callers and outside input


def callers(r):
    return [(c.calls, f"{c.file.path}:{c.line}", c.hop) for c in r.callers]


def test_follows_a_wrapper_across_files_to_the_request(tmp_path):
    write(tmp_path, {
        "package.json": "{}",
        "lib/clean.ts": "import lib from 'sanitize-html'\nexport const clean = (html: string) => lib(html)\n",
        "models/user.ts": "import * as c from '../lib/clean'\nexport function rename (name) {\n  return c.clean(name)\n}\n",
        "routes/user.ts": "import { rename } from '../models/user'\nexport function handler (req, res) {\n  rename(req.body.name)\n}\n",
        "other/page.ts": "function clean () {}\nclean()\n",
        "test/user.spec.ts": "import { rename } from '../models/user'\nrename('x')\n",
    })  # fmt: skip
    r = find(tmp_path, "pkg:npm/sanitize-html@1")
    assert callers(r) == [("clean", "models/user.ts:3", 1), ("rename", "routes/user.ts:3", 2)]  # not the namesake, not the test
    assert [x["at"] for x in r.input_lines] == ["routes/user.ts:3"]
    assert [e["at"] for e in r.excerpts] == ["lib/clean.ts:2-2", "models/user.ts:2-4", "routes/user.ts:2-4"]  # every link of the chain


def test_follows_java_through_an_interface(tmp_path):
    write(tmp_path, {
        "Codec.java": "public interface Codec { Object read(String s); }",
        "XmlCodec.java": "import com.thoughtworks.xstream.XStream;\npublic class XmlCodec implements Codec {\n  XStream xs = new XStream();\n  public Object read(String s) {\n    return xs.fromXML(s);\n  }\n}\n",
        "Api.java": "class Api {\n  Codec codec;\n  @PostMapping(\"/x\")\n  Object post(@RequestBody String body) {\n    return codec.read(body);\n  }\n}\n",
        "Other.java": "class Other { void f(File file) { file.read(1); } }",
    })  # fmt: skip
    r = find(tmp_path, "pkg:maven/com.thoughtworks.xstream/xstream@1.4.5")
    assert callers(r) == [("read", "Api.java:5", 1)]
    assert {x["at"] for x in r.input_lines} == {"Api.java:3", "Api.java:4"}


def test_follows_python_and_go(tmp_path):
    write(tmp_path / "py", {
        "conf.py": "import yaml\ndef parse(text):\n    return yaml.load(text)\n",
        "views.py": "import conf\ndef upload(request):\n    return conf.parse(request.body)\n",
        "urls.py": "import views\nurlpatterns = [path('up', views.upload)]\n",
    })  # fmt: skip
    r = find(tmp_path / "py", "pkg:pypi/pyyaml@5", ["yaml.load"])
    assert callers(r) == [("parse", "views.py:3", 1)] and r.input_lines[0]["at"] == "views.py:3"
    write(tmp_path / "go", {
        "conf/conf.go": 'package conf\nimport "gopkg.in/yaml.v2"\nfunc Parse(b []byte) {\n\tyaml.Unmarshal(b, &x)\n}\n',
        "main.go": 'package main\nimport "acme/conf"\nfunc up(w http.ResponseWriter, r *http.Request) {\n\tconf.Parse(read(r.Body))\n}\n',
    })  # fmt: skip
    r = find(tmp_path / "go", "pkg:golang/gopkg.in/yaml.v2@v2.2.1")
    assert callers(r) == [("Parse", "main.go:4", 1)] and [x["at"] for x in r.input_lines] == ["main.go:3", "main.go:4"]


def test_a_handler_passed_to_a_route_counts(tmp_path):
    write(tmp_path, {
        "routes/research.js": "const needle = require('needle')\nfunction R () {\n  this.show = (q, res) => {\n    return needle.get(q.url)\n  }\n}\n",
        "routes/index.js": "const R = require('./research')\nconst r = new R()\napp.get('/other', (req) => { log(req.query.x) })\napp.get('/research', r.show)\n",
    })  # fmt: skip
    r = find(tmp_path, "pkg:npm/needle@2")
    assert callers(r) == [("show", "routes/index.js:4", 1)]
    assert [x["at"] for x in r.input_lines] == ["routes/index.js:4"]  # not the neighbouring route


def test_no_caller_is_said_not_hidden(tmp_path):
    write(tmp_path, {"a.js": "const _ = require('lodash')\nfunction lonely (x) {\n  return _.template(x)\n}\n"})
    r = find(tmp_path, "pkg:npm/lodash@4", ["template"])
    assert r.callers == [] and "No caller was found by name" in r.callers_note


def test_too_many_uses_ask_for_a_narrower_question(tmp_path):
    write(tmp_path, {"a.js": "const _ = require('lodash')\n" + "".join(f"function use{i} (x) {{\n  return _.map(x)\n}}\n" for i in range(20)) + "function t (x) {\n  return _.template(x)\n}\n"})
    assert "Used in 21 functions" in find(tmp_path, "pkg:npm/lodash@4").callers_note
    assert "look_for" in find(tmp_path, "pkg:npm/lodash@4").callers_note
    assert "too many" not in (find(tmp_path, "pkg:npm/lodash@4", ["template"]).callers_note or "")


def test_loops_end_and_running_out_of_time_is_said(tmp_path, monkeypatch):
    write(tmp_path, {"a.js": "const _ = require('lodash')\nfunction ping (x) {\n  _.map(x); pong(x)\n}\nfunction pong (x) {\n  ping(x)\n}\n"})
    assert callers(find(tmp_path, "pkg:npm/lodash@4")) == [("ping", "a.js:6", 1), ("pong", "a.js:3", 2)]
    monkeypatch.setattr(codeflow, "MAX_SECONDS", -1)
    assert "stopped early" in find(tmp_path, "pkg:npm/lodash@4").callers_note


def test_page_templates_that_call_the_library(tmp_path):
    write(tmp_path, {
        "server.js": "const marked = require('marked')\napp.locals.marked = marked\n",
        "views/memo.html": "<p>marked (as read)</p>\n<div>{{ marked(doc.memo) }}</div>\n",
    })  # fmt: skip
    r = find(tmp_path, "pkg:npm/marked@0.3.5")
    assert [x["at"] for x in r.templates.shown] == ["views/memo.html:2"] and r.files_read == 1


# ---------------------------------------------------------------------------- libraries in between

GRID = {
    "package.json": "{}",
    "src/app.js": "const grid = require('old-grid')\ngrid.show()\n",
    "node_modules/old-grid/package.json": '{"version": "0.3.1"}',
    "node_modules/old-grid/index.js": "var _ = require('lodash');\nexports.show = function (html) {\n  return _.template(html);\n};\n",
    "node_modules/old-grid/node_modules/x/x.js": "require('lodash').nested()",
}


async def test_looks_inside_the_library_that_uses_it(tmp_path):
    r = await check(write(tmp_path, GRID), vuln_id="CVE-2021-23337", component="4.17.11", look_for=["template"])
    assert r["evidence"] == "USED_BY_LIBRARY" and "old-grid" in r["meaning"]
    inside = r["inside_libraries"][0]
    assert inside["library"] == "old-grid" and inside["version_in_folder"] == "0.3.1"
    assert inside["uses"] == ["old-grid/index.js:3  return _.template(html);"]
    assert r["project_uses_them"] == [{"library": "old-grid", "imported_at": ["src/app.js:1"], "count": 1}]


def test_a_page_template_is_part_of_the_answer(tmp_path):
    write(tmp_path, {"a.js": "const marked = require('marked')\nmarked.setOptions(x)\n", "v.ejs": "<%- marked(memo) %>"})
    evidence, meaning = read_evidence(find(tmp_path, "pkg:npm/marked@0.3.5", ["marked"]), ["marked"], {"how": "direct"}, [])
    assert evidence == "VULNERABLE_NAME_FOUND" and "page template calls it" in meaning


def test_a_library_read_only_in_part_says_so(tmp_path, monkeypatch):
    monkeypatch.setattr(codesearch, "MAX_LIBRARY_FILES", 1)
    write(tmp_path, GRID | {"node_modules/old-grid/z.js": "x"})
    found = codesearch.look_inside(tmp_path, [str(tmp_path / "node_modules")], parse_purl("pkg:npm/old-grid@0.3.1"), parse_purl("pkg:npm/lodash@4"), [])
    assert found["uses"] and "only the first 1 files" in found["incomplete"]


async def test_says_when_the_library_in_between_is_not_there(tmp_path):
    r = await check(write(tmp_path, {k: v for k, v in GRID.items() if "node_modules" not in k}), vuln_id="CVE-2021-23337", component="4.17.11")
    assert r["evidence"] == "NO_USE_FOUND" and "wasn't read" in r["inside_libraries_note"]


def test_finds_libraries_where_each_tool_puts_them(tmp_path):
    def look(root, parent, child, installed):
        lib = parse_purl(parent)
        r = search(root, lib, lib.import_names()[0], [])
        assert len(r.installed) == installed
        return codesearch.look_inside(root, r.installed, lib, parse_purl(child), [])

    write(tmp_path / "pnpm", {"node_modules/.pnpm/@a+b@1.0.0/node_modules/@a/b/i.js": "require('qs').parse(x)"})
    assert look(tmp_path / "pnpm", "pkg:npm/%40a/b@1.0.0", "pkg:npm/qs@6", 1)["imports"] == ["@a/b/i.js:1"]
    write(tmp_path / "py", {".venv/Lib/site-packages/flask/app.py": "import jinja2\nenv = jinja2.Environment()\n"})
    assert look(tmp_path / "py", "pkg:pypi/flask@1", "pkg:pypi/jinja2@2", 1)["uses"] == ["flask/app.py:2  env = jinja2.Environment()"]
    write(tmp_path / "go", {"vendor/github.com/a/b/x.go": 'package b\nimport "gopkg.in/yaml.v2"\nfunc F() { yaml.Unmarshal(a, b) }\n'})
    assert look(tmp_path / "go", "pkg:golang/github.com/a/b@v1", "pkg:golang/gopkg.in/yaml.v2@v2", 1)["uses"]


def test_a_library_name_cannot_lead_out_of_the_folder(tmp_path):
    write(tmp_path, {"secret/i.js": "require('qs').parse(x)", "app/node_modules/ok/i.js": "", "app/a.js": ""})
    for purl in ("pkg:npm/../../secret@1", "pkg:npm/%2e%2e/%2e%2e/secret@1", "pkg:npm/..%2F..%2Fsecret@1"):
        if parent := parse_purl(purl):
            assert codesearch.look_inside(tmp_path / "app", [str(tmp_path / "app/node_modules")], parent, parse_purl("pkg:npm/qs@6"), []) is None


def test_parents_in_the_graph():
    graph = {"a": {"purl": "pkg:npm/a@1", "dependencyGraph": ["c"]}, "b": {"purl": "pkg:npm/b@1", "dependencyGraph": ["a"]}, "c": {"purl": "pkg:npm/c@1"}}
    assert parents_in_graph(graph, "c") == ["pkg:npm/a@1"] and parents_in_graph(None, "c") == []

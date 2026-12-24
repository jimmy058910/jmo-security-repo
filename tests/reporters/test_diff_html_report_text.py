"""The HTML diff report shows every value of a comparison as text.

The first test reads the page's script. The others run it with `node`, where
there is one, and look at the markup that it builds.
"""

from __future__ import annotations

import html
import json
import re
import shutil
import subprocess
from collections.abc import Callable, Iterator
from html.parser import HTMLParser
from itertools import pairwise, zip_longest
from pathlib import Path
from typing import Any, NamedTuple

import pytest

from scripts.core.diff_engine import (
    DiffResult,
    DiffSource,
    ModifiedFinding,
    UncheckedFinding,
)
from scripts.core.reporters import diff_html_reporter
from scripts.core.reporters.diff_html_reporter import INLINE_THRESHOLD, write_html_diff
from scripts.core.scan_record import NotChecked

NODE = shutil.which("node")
needs_node = pytest.mark.skipif(NODE is None, reason="node is not on PATH")

# How often the comparison holds its new finding: once, with the data in the
# page, or often enough that the page fetches it from diff-data.json.
both_modes = pytest.mark.parametrize(
    "copies",
    [pytest.param(1, id="inline"), pytest.param(INLINE_THRESHOLD + 1, id="fetched")],
)


def _write_page(folder: Path, value: Callable[[str], Any], copies: int = 1) -> Path:
    """The page of a comparison with `value(name)` in each place it shows."""

    def place(kind: str) -> dict[str, Any]:
        return {
            "ruleId": value(f"{kind}-rule"),
            "location": {
                "path": value(f"{kind}-path"),
                "startLine": value(f"{kind}-line"),
            },
        }

    def said(kind: str) -> dict[str, Any]:
        return {
            "severity": value(f"{kind}-severity"),
            "message": value(f"{kind}-message"),
        }

    def finding(kind: str) -> dict[str, Any]:
        return said(kind) | place(kind) | {"tool": {"name": value(f"{kind}-tool")}}

    def modified(
        kind: str, baseline: dict[str, Any], current: dict[str, Any]
    ) -> ModifiedFinding:
        return ModifiedFinding(
            fingerprint=kind,
            changes={value(f"{kind}-change"): []},
            baseline=said(f"{kind}-old") | baseline,
            current=said(f"{kind}-now") | current,
            risk_delta=value(f"{kind}-risk"),
        )

    def source(kind: str) -> DiffSource:
        return DiffSource(
            source_type="directory",
            path=value(f"{kind}-path"),
            timestamp=value(f"{kind}-time"),
            total_findings=value(f"{kind}-total"),
        )

    diff = DiffResult(
        new=[finding("new")] * copies,
        resolved=[finding("gone")],
        unchecked=[
            UncheckedFinding(
                finding("open"),
                [NotChecked(value("row-tool"), "failed", value("row-reason"))],
            )
        ],
        # The baseline's rule and location show when the current side has none.
        modified=[
            modified("mod", {}, place("mod")),
            modified("bare", place("bare"), {}),
        ],
        baseline_source=source("base"),
        current_source=source("head"),
        statistics={
            "total_new": value("sum-new"),
            "total_resolved": value("sum-gone"),
            "total_unchecked": value("sum-open"),
            "total_modified": value("sum-mod"),
            "net_change": value("sum-net"),
            "trend": value("sum-trend"),
            "new_by_severity": {"HIGH": 1},
            "resolved_by_severity": {"LOW": 1},
            "unchecked_by_severity": {},
            "modifications_by_type": {value("sum-type"): value("sum-count")},
        },
    )
    page = folder / "diff.html"
    write_html_diff(diff, page)
    return page


# ---------------------------------------------------------------------------
# Reading the script
# ---------------------------------------------------------------------------

TEXT_FUNCTION = "escapeHtml"
# Gives a class from a fixed set, or none.
CLASS_FUNCTION = "renderClass"

# The attributes that may hold an interpolation, and the one call they take.
ATTRIBUTES = {"class": CLASS_FUNCTION, "data-severity": TEXT_FUNCTION}

# Enough of JavaScript for this script. What it does not match, such as a
# regular expression, stops the test: write that part of the script another way.
_PLAIN = re.compile(
    r"(?P<space>\s+|//[^\n\r\u2028\u2029]*|/\*.*?\*/)"
    r"|(?P<string>'(?:[^'\\\n]|\\.)*'|\"(?:[^\"\\\n]|\\.)*\")"
    r"|(?P<word>[\w$]+)"
    r"|(?P<sign>[^\s\w$'\"`/\\])",
    re.DOTALL,
)


class Token(NamedTuple):
    kind: str
    text: str
    # A template string's interpolations: the source and the tokens of each.
    parts: list[tuple[str, list[Token]]]


def _script(page: Path) -> str:
    """The page's script, with 0 for the data in the line that holds it."""
    text = page.read_text(encoding="utf-8")
    script = text.split("<script>")[1].split("</script>")[0]
    return re.sub(r"(?m)^( *window\.DIFF_DATA = ).*;$", r"\g<1>0;", script)


def _read(code: str, at: int = 0, inside: bool = False) -> tuple[list[Token], int]:
    """The tokens from `at` on: to the end, or to the interpolation's bracket."""
    tokens: list[Token] = []
    depth = 0
    while at < len(code):
        if code[at] == "`":
            token, at = _read_template(code, at)
        else:
            match = _PLAIN.match(code, at)
            assert match, f"the test cannot read the script at {code[at : at + 60]!r}"
            token, at = Token(str(match.lastgroup), match[0], []), match.end()
            depth += {"{": 1, "}": -1}.get(token.text, 0)
            if inside and depth < 0:
                return tokens, at
        if token.kind != "space":
            tokens.append(token)
    assert not inside, "an interpolation does not end"
    return tokens, at


def _read_template(code: str, start: int) -> tuple[Token, int]:
    parts = []
    at = start + 1
    while code[at] != "`":
        if code.startswith("${", at):
            tokens, end = _read(code, at + 2, inside=True)
            parts.append((code[at:end], tokens))
            at = end
        else:
            at += 2 if code[at] == "\\" else 1
    return Token("template", code[start : at + 1], parts), at + 1


def _levels(tokens: list[Token]) -> Iterator[list[Token]]:
    """The script's own tokens, and those of each interpolation at any depth."""
    yield tokens
    for token in tokens:
        for _, inner in token.parts:
            yield from _levels(inner)


def _is_one_call(tokens: list[Token], names: set[str]) -> bool:
    """`name(...)` and nothing before or after it."""
    texts = [t.text for t in tokens]
    if len(texts) < 3 or texts[0] not in names or texts[1] != "(":
        return False
    depth = 0
    for i, text in enumerate(texts[1:], 1):
        depth += (text in ("(", "[", "{")) - (text in (")", "]", "}"))
        if depth == 0:
            return i == len(texts) - 1
    return False


class Tags(HTMLParser):
    """The faults in the tags of a template string, which has `@name@` in place
    of each interpolation that calls `name`."""

    def __init__(self, template: str) -> None:
        super().__init__()
        self.count = 0
        self.faults: list[str] = []
        self.feed(template)
        self.close()
        if self.count != template.count("<"):
            self.faults.append(f"a tag that is not whole: {template[:80]}")

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.count += 1
        source = self.get_starttag_text() or ""
        for name, value in attrs:
            calls = set(re.findall("@(.*?)@", f"{name}{value}"))
            quoted = f'{name}="{value}"' in source
            if calls and not (quoted and calls == {ATTRIBUTES.get(name)}):
                self.faults.append(f"an attribute that takes a value: {source}")
        if tag in ("script", "style"):
            self.faults.append(f"text that is no HTML: {source}")

    def handle_endtag(self, tag: str) -> None:
        self.count += 1


def _tag_faults(template: Token) -> list[str]:
    text = template.text
    for source, tokens in template.parts:
        text = text.replace(source, f"@{tokens[0].text if tokens else ''}@", 1)
    return Tags(text).faults


def _statements(tokens: list[Token]) -> list[str]:
    """The first word of each statement of the script's top level."""
    firsts: list[str] = []
    depth = 0
    ended = True
    for token in tokens:
        if ended and token.text != ";":
            firsts.append(token.text)
        depth += (token.text in ("(", "[", "{")) - (token.text in (")", "]", "}"))
        ends = (";",) if firsts[-1] in ("const", "let") else (";", "}")
        ended = depth == 0 and token.text in ends
    return firsts


# A function named `render...` that passes its argument through would meet every
# rule here: only the tests that run the script see that one.
def _faults(script: str) -> list[str]:
    """Each place where the script could write a value as markup."""
    levels = list(_levels(_read(script)[0]))
    parts = [part for tokens in levels for t in tokens for part in t.parts]
    assert 0 < len(parts) == script.count("${"), "the test missed an interpolation"

    declared = [
        name.text
        for tokens in levels
        for word, name in pairwise(tokens)
        if word.text == "function"
    ]
    names = {n for n in declared if n == TEXT_FUNCTION or n.startswith("render")}
    faults = [f"{n} is declared twice" for n in names if declared.count(n) > 1]
    # A function can be called before its declaration. A const cannot.
    order = [x for x in _statements(levels[0]) if x != "function"]
    kinds = [x in ("const", "let") for x in order]
    if kinds != sorted(kinds, reverse=True):
        faults.append(f"a const after a statement that can throw: {order}")
    faults += [
        f"not one call of {TEXT_FUNCTION} or a render function: {source}"
        for source, tokens in parts
        if not _is_one_call(tokens, names)
    ]

    assigned = 0
    for tokens in levels:
        texts = ["", "", *(t.text for t in tokens), "", "", ""]
        for i, token in enumerate(tokens, 2):
            before, after = texts[i - 1], texts[i + 1]
            near = " ".join(t[:60] for t in texts[i - 2 : i + 3])
            if token.text == "innerHTML":
                assigned += 1
                value = texts[i + 2]
                if after != "=" or not (value[:1] == "`" or value == "''"):
                    faults.append(f"innerHTML gets no template string: {near}")
                elif texts[i + 3] != ";":
                    faults.append(f"innerHTML gets more than one value: {near}")
            elif token.text == "+":
                faults.append(f"joined with +: {near}")
            elif token.text in names and before != "function" and after != "(":
                faults.append(f"a name that is not called: {near}")
            elif token.kind == "template" or (
                # Longer than the '<' that the text function replaces.
                token.kind == "string" and "<" in token.text and len(token.text) > 3
            ):
                whole = before in ("return", ">") or texts[i - 2] == "innerHTML"
                if not whole or after not in (";", ")"):
                    faults.append(f"markup that does not stand alone: {near}")
                faults += _tag_faults(token)
    if assigned != script.count("innerHTML"):
        faults.append("innerHTML is named in a string or a comment")
    faults += [
        f"{name} is used"
        for name in (
            "createElement",
            "insertAdjacentHTML",
            "outerHTML",
            "document.write",
            "setAttribute",
            # Newer than anything else that the page asks of a browser.
            "replaceAll",
            "?.",
            "??",
        )
        if name in script
    ]
    return faults


@both_modes
def test_every_interpolation_in_the_script_is_one_call(tmp_path: Path, copies: int):
    """Each `${...}` is one call of the text function or of a render function,
    an attribute takes one only as `ATTRIBUTES` says, and markup is built in no
    other way."""
    page = _write_page(tmp_path, lambda name: name, copies)

    assert _faults(_script(page)) == []


# ---------------------------------------------------------------------------
# Running the script
# ---------------------------------------------------------------------------

# Runs the page's script with a `document` that keeps what each element gets.
# It knows only the elements that the page has, and only the names that the script
# uses of each: `known` notes any other as an error, which no handler of the
# script can hide. A test puts code of its own at BEFORE the script, at DATA, when
# the page gets its data, and AFTER the script.
STAND_IN = """\
const fs = require('fs'), path = require('path'), vm = require('vm');
const [page, result] = process.argv.slice(2);
const [markup, rest] = fs.readFileSync(page, 'utf8').split('<script>');
const script = rest.split('</script>')[0];
let error = null, data;
const note = text => { error = error || text; };
process.on('unhandledRejection', e => note(String(e)));
const refuse = () => { throw new Error('refused'); };
const known = (name, names) => new Proxy({__proto__: null, ...names}, {
  get(target, key) {
    if (!(key in target)) note(`the script reads ${name}.${String(key)}`);
    return target[key];
  },
  set(target, key, value) {
    if (!(key in target)) note(`the script sets ${name}.${String(key)}`);
    target[key] = value;
    return true;
  },
});
const ids = [...markup.matchAll(/ id="(.*?)"/g)].map(match => match[1]);
const elements = Object.fromEntries(ids.map(id => [id, known(id, {
  innerHTML: '', textContent: '', style: known(`${id}.style`, {display: ''}),
})]));
const element = id => {
  if (!ids.includes(id)) note(`the page has no element ${id}`);
  return elements[id] || null;
};
const classes = new Set(), stored = {};
const classList = known('body.classList', {
  add: name => { classes.add(name); },
  contains: name => classes.has(name),
  toggle: name => { classes.delete(name) || classes.add(name); },
});
let answer = {ok: true, status: 200};
const g = {
  document: known('document', {
    getElementById: element, body: known('body', {classList}),
  }),
  localStorage: {
    getItem: name => stored[name] ?? null,
    setItem: (name, value) => { stored[name] = String(value); },
  },
  fetch: async name => {
    const text = fs.readFileSync(path.join(path.dirname(page), name), 'utf8');
    return {...answer, json: async () => JSON.parse(text)};
  },
  get DIFF_DATA() { return data; },
  set DIFF_DATA(value) {
    data = value;
    /* DATA */
  },
};
g.window = g;
/* BEFORE */
try { vm.runInNewContext(script, g); } catch (e) { note(String(e)); }
const light = !classes.has('dark-mode');
try { /* AFTER */ } catch (e) { note(String(e)); }
// What the text function makes of a value of each type.
const values = [
  `&<>"'`, 5, 0, true, null, undefined, {a: '<'}, ['<', 1], {toString: 1},
  {toJSON: refuse}, Object.assign(() => 1, {toString: refuse}),
];
const texts = values.map(value => {
  try { return g.escapeHtml(value); } catch (e) { return String(e); }
});
process.on('exit', () => {
  const kept = Object.fromEntries(ids.map(id => [id, {...elements[id]}]));
  const dark = [!light, classes.has('dark-mode')];
  fs.writeFileSync(result, JSON.stringify({error, texts, kept, dark, stored}));
});
"""

# What the page says in place of a finding, a part of the page and the data.
NO_CARD = "This finding could not be shown"
NO_PART = "This part of the report could not be shown"
NO_FILE = "The data file of this report could not be read"


def _run(
    page: Path,
    data: str = "",
    *,
    before: str = "",
    after: str = "",
    fallback: str | None = None,
) -> dict[str, Any]:
    """What the page's script wrote in each element. It ended with no error, and
    no part of the page is replaced by a sentence but the one named."""
    assert NODE
    code = STAND_IN
    for name, own in (("DATA", data), ("BEFORE", before), ("AFTER", after)):
        code = code.replace(f"/* {name} */", own)
    stand_in = page.with_name("stand-in.js")
    stand_in.write_text(code, encoding="utf-8")
    result = page.with_name("result.json")
    done = subprocess.run(
        [NODE, str(stand_in), str(page), str(result)],
        capture_output=True,
        encoding="utf-8",
        timeout=30,
    )
    assert done.returncode == 0, done.stderr
    ran: dict[str, Any] = json.loads(result.read_text(encoding="utf-8"))
    assert ran["error"] is None
    shown = json.dumps(ran["kept"])
    said = [text for text in (NO_CARD, NO_PART, NO_FILE) if text in shown]
    assert said == ([fallback] if fallback else [])
    return ran


def _small_page(folder: Path) -> tuple[Path, Any]:
    """A page that fetches its data, and the data with two new findings."""
    page = _write_page(folder, _plain, INLINE_THRESHOLD + 1)
    data = json.loads(page.with_name("diff-data.json").read_text(encoding="utf-8"))
    del data["new"][2:]
    return page, data


def _run_with(page: Path, data: Any, *args: str, **named: Any) -> dict[str, Any]:
    page.with_name("diff-data.json").write_text(json.dumps(data), encoding="utf-8")
    return _run(page, *args, **named)


class Parsed(HTMLParser):
    """The elements with their attributes, and the lines of text."""

    def __init__(self, markup: str) -> None:
        super().__init__()
        self.elements: list[tuple[str, list[tuple[str, str | None]]]] = []
        self.text = ""
        self.feed(markup)
        self.close()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.elements.append((tag, attrs))

    def handle_data(self, data: str) -> None:
        self.text += data

    def lines(self) -> list[str]:
        return [line.strip() for line in self.text.split("\n") if line.strip()]


def _plain(name: str) -> str:
    return f"[{name}]"


def _marked(name: str) -> str:
    """A value with markup in it.

    No capital T, at which a timestamp is cut, no underscore, which a class
    name loses, and fewer than the 100 characters a modified finding shows.
    """
    return f"""{name}" onclick="go()" '&lt;&<i onclick="go()">{name}</i>"""


# A finding's message, path, rule and scanner can hold the text inside a value of
# another type, which the page shows as JSON.
SHAPES: dict[str, Callable[[str], Any]] = {
    "text": lambda text: text,
    "object": lambda text: {"a": text},
    "list": lambda text: [text],
}
SHAPED = ("message", "path", "rule", "tool")


@needs_node
@both_modes
@pytest.mark.parametrize("shape", SHAPES)
def test_markup_in_a_value_is_shown_as_text(tmp_path: Path, copies: int, shape: str):
    """The page of values with markup has the elements and the attributes of
    the page of plain values, and shows each value whole."""
    names: set[str] = set()

    def shaped(name: str, text: str) -> Any:
        names.add(name)
        return SHAPES[shape](text) if name.endswith(SHAPED) else text

    def shown(name: str) -> str:
        """The marker as the page must show it, inside JSON where it is."""
        text = _marked(name)
        nested = shape != "text" and name.endswith(SHAPED)
        return json.dumps(text)[1:-1] if nested else text

    def fill(text: str | None) -> str:
        return re.sub(r"\[([a-z]+-[a-z-]+)\]", lambda m: shown(m[1]), text or "")

    (tmp_path / "plain").mkdir()
    (tmp_path / "marked").mkdir()
    expected = _run(
        _write_page(tmp_path / "plain", lambda n: shaped(n, _plain(n)), copies)
    )
    ran = _run(
        _write_page(tmp_path / "marked", lambda n: shaped(n, _marked(n)), copies)
    )

    fetched = (tmp_path / "marked" / "diff-data.json").exists()
    assert fetched == (copies > INLINE_THRESHOLD)
    assert max(len(f'{{"a":"{shown(name)}"}}') for name in names) < 100
    drawn = " ".join(e["innerHTML"] for e in expected["kept"].values())
    assert set(re.findall(r"\[([a-z]+-[a-z-]+)\]", drawn)) == names
    assert ran["kept"].keys() == expected["kept"].keys()

    differences = []
    for where, element in ran["kept"].items():
        got = Parsed(element["innerHTML"])
        wanted = Parsed(expected["kept"][where]["innerHTML"])
        elements = [
            (tag, [(name, fill(value)) for name, value in attrs])
            for tag, attrs in wanted.elements
        ]
        lines = [fill(line) for line in wanted.lines()]
        # The first difference is enough: the large page has 1,001 like cards.
        for a, b in (
            *zip_longest(got.elements, elements),
            *zip_longest(got.lines(), lines),
        ):
            if a != b:
                differences.append(f"{where}: {a!r} in place of {b!r}")
                break
    assert differences == []


@needs_node
def test_the_text_function_escapes_five_characters_and_takes_any_value(tmp_path: Path):
    """The page has only double-quoted attributes and a parser reads `'` and
    its entity alike, so the function is asked directly."""
    ran = _run(_write_page(tmp_path, _plain))

    assert ran["texts"] == [
        "&amp;&lt;&gt;&quot;&#x27;",
        "5",
        "0",
        "true",
        "",
        "",
        "{&quot;a&quot;:&quot;&lt;&quot;}",
        "[&quot;&lt;&quot;,1]",
        "{&quot;toString&quot;:1}",
        "[unreadable value]",
        "[unreadable value]",
    ]


# An object that neither String() nor a comparison can turn into a value.
STUBBORN = {"toString": 1, "valueOf": 1}
STUBBORN_TEXT = '{"toString":1,"valueOf":1}'
NO_FINDING = "INFO unknown:? • unknown • unknown No message"

# Where the odd value stands, the value, the section that shows it, and a text
# that the section then holds ("" for an empty section).
ODD_VALUES: list[tuple[str, Any, str, str]] = [
    ("meta", None, "diff-meta", "Baseline: (, findings) Current: (, findings)"),
    ("meta.baseline", None, "diff-meta", "Baseline: (, findings) Current: [head-path]"),
    ("meta.baseline.timestamp", None, "diff-meta", "[base-path] (, [base-total]"),
    ("meta.baseline.timestamp", 5, "diff-meta", "[base-path] (5, [base-total]"),
    (
        "meta.current.timestamp",
        STUBBORN,
        "diff-meta",
        f"({STUBBORN_TEXT}, [head-total]",
    ),
    ("statistics", None, "summary", "New Findings ? None ✅ Resolved Findings ?"),
    ("statistics", 5, "summary", "Net Change: Trend: unknown"),
    ("statistics.trend", None, "summary", "Trend: unknown"),
    ("statistics.trend", "sideways", "summary", "Trend: sideways"),
    ("statistics.total_new", None, "summary", "New Findings ? HIGH: 1"),
    ("statistics.total_new", 0, "summary", "New Findings 0 HIGH: 1"),
    ("statistics.total_resolved", "", "summary", "Resolved Findings ? LOW: 1"),
    ("statistics.total_modified", " ", "summary", "Modified Findings ? [sum-type]"),
    ("statistics.total_unchecked", None, "summary", "Not Checked Findings ? None"),
    ("statistics.total_modified", None, "summary", "Modified Findings ? [sum-type]"),
    ("statistics.new_by_severity", 5, "summary", "[sum-new] None"),
    ("statistics.new_by_severity", {"HIGH": STUBBORN}, "summary", "[sum-new] ✅"),
    ("statistics.modifications_by_type", ["x"], "summary", "[sum-mod] None"),
    ("statistics.net_change", STUBBORN, "summary", f"Net Change: {STUBBORN_TEXT}"),
    ("statistics.net_change", 2, "summary", "Net Change: +2 Trend:"),
    ("statistics.net_change", -2, "summary", "Net Change: -2 Trend:"),
    ("new", 5, "new-findings", ""),
    ("unchecked", "text", "unchecked-findings", ""),
    ("resolved", {"length": 1}, "resolved-findings", ""),
    ("modified", True, "modified-findings", ""),
    ("new.0", None, "new-findings", NO_FINDING),
    ("unchecked.0", None, "unchecked-findings", NO_FINDING),
    ("resolved.0", 5, "resolved-findings", NO_FINDING),
    ("modified.0", None, "modified-findings", "unknown unknown:? • Risk: Changes: 📋"),
    ("new.0.severity", STUBBORN, "new-findings", f"{STUBBORN_TEXT} [new-path]"),
    ("new.0.location", None, "new-findings", "unknown:? • [new-tool]"),
    ("new.0.location.startLine", 7, "new-findings", "[new-path]:7 •"),
    ("new.0.tool", "text", "new-findings", "[new-line] • unknown • [new-rule]"),
    ("new.0.message", ["a", 1], "new-findings", '[new-rule] ["a",1]'),
    ("unchecked.0.not_checked", 5, "unchecked-findings", "[open-message] Not checked:"),
    ("unchecked.0.not_checked", [None], "unchecked-findings", "Not checked: :"),
    # A part that two rows give stands once, in the order of first appearance.
    (
        "unchecked.0.not_checked",
        [{"tool": tool, "reason": "<gone>"} for tool in "babc"],
        "unchecked-findings",
        "Not checked: b: <gone>; a: <gone>; c: <gone>",
    ),
    (
        "modified.0.baseline",
        None,
        "modified-findings",
        "Baseline Severity: unknown Message: ...",
    ),
    (
        "modified.0.current.severity",
        None,
        "modified-findings",
        "Current Severity: unknown Message: [mod-now-message]",
    ),
    (
        "modified.0.baseline.severity",
        "",
        "modified-findings",
        "Baseline Severity: unknown Message: [mod-old-message]",
    ),
    ("modified.0.baseline.message", 5, "modified-findings", "Message: 5..."),
    (
        "modified.0.current.message",
        {"a": 1},
        "modified-findings",
        'Message: {"a":1}...',
    ),
    # Cut first and escaped second: no half of an entity.
    ("modified.0.current.message", "a" * 99 + "<b>", "modified-findings", "aa<..."),
    ("modified.0.changes", 5, "modified-findings", "Changes: 📋"),
]


@needs_node
@pytest.mark.parametrize(
    "where,value,section,text",
    ODD_VALUES,
    ids=[f"{where}={json.dumps(value)[:30]}" for where, value, _, _ in ODD_VALUES],
)
def test_a_value_of_another_type_does_not_stop_the_page(
    tmp_path: Path, where: str, value: Any, section: str, text: str
):
    """The section with the odd value is drawn, and so is every other one."""
    page, data = _small_page(tmp_path)
    expected = _run_with(page, data)["kept"]

    *keys, last = [int(key) if key.isdigit() else key for key in where.split(".")]
    holder = data
    for key in keys:
        holder = holder[key]
    holder[last] = value
    ran = _run_with(page, data)

    drawn = " ".join(Parsed(ran["kept"].pop(section)["innerHTML"]).text.split())
    assert text in drawn if text else drawn == ""
    del expected[section]
    assert ran["kept"] == expected


@needs_node
@both_modes
@pytest.mark.parametrize("opening,closing", [('{"a":', "}"), ("[", "]")])
def test_a_value_nested_too_deep_is_one_fixed_text(
    tmp_path: Path, copies: int, opening: str, closing: str
):
    """JSON.stringify has no room for 5,000 levels. The finding keeps its card,
    and every other card and section is as before."""
    page = _write_page(tmp_path, _plain, copies)
    expected = _run(page)["kept"]
    ran = _run(
        page,
        "let deep = 1;"
        f"for (let i = 0; i < 5000; i += 1) deep = {opening}deep{closing};"
        "data.new[0].message = deep;",
    )

    before = expected.pop("new-findings")["innerHTML"]
    # An engine with more room may write the value out.
    whole = html.escape(opening * 5000 + "1" + closing * 5000)
    assert ran["kept"].pop("new-findings")["innerHTML"] in [
        before.replace("[new-message]", text, 1)
        for text in ("[unreadable value]", whole)
    ]
    assert ran["kept"] == expected


@needs_node
@pytest.mark.parametrize("part", ["new", "unchecked", "resolved", "modified"])
def test_a_card_that_cannot_be_drawn_is_one_fixed_line(tmp_path: Path, part: str):
    """The cards after it and the other sections are drawn."""
    page, data = _small_page(tmp_path)
    data[part] = [data[part][0]] * 3
    expected = _run_with(page, data)["kept"]
    ran = _run_with(
        page,
        data,
        f"data.{part}[1] = new Proxy({{}}, {{get: refuse}});",
        fallback=NO_CARD,
    )

    card = '<div class="finding-card'
    start, first, _, third = expected.pop(f"{part}-findings")["innerHTML"].split(card)
    drawn = ran["kept"].pop(f"{part}-findings")["innerHTML"]
    assert "".join(drawn.split()) == "".join(
        f"{start}{card}{first}<p>{NO_CARD}</p>{card}{third}".split()
    )
    assert ran["kept"] == expected


@needs_node
@pytest.mark.parametrize(
    "part",
    [
        "diff-meta",
        "summary",
        "filters",
        "new-findings",
        "unchecked-findings",
        "resolved-findings",
        "modified-findings",
    ],
)
def test_a_part_that_cannot_be_drawn_says_so(tmp_path: Path, part: str):
    """An empty section would read as "no findings". The others are drawn."""
    page, data = _small_page(tmp_path)
    expected = _run_with(page, data)["kept"]
    ran = _run_with(
        page,
        data,
        f"Object.defineProperty(element('{part}'), 'innerHTML', {{set: refuse}});",
        fallback=NO_PART,
    )

    assert ran["kept"].pop(part)["textContent"] == NO_PART
    del expected[part]
    assert ran["kept"] == expected


@needs_node
def test_a_class_comes_from_a_fixed_set(tmp_path: Path):
    """A value gives an element no class but its own, and is shown as text."""
    page, data = _small_page(tmp_path)
    changed = data["modified"][0]
    data["new"][0]["severity"] = "HIGH finding-card"
    data["new"][1]["severity"] = "HIGH"
    changed["baseline"]["severity"] = "LOW"
    changed["current"]["severity"] = "sev-LOW"
    kinds = ["severity", "compliance_added", "cwe2", "x finding-card", "Message", ""]
    changed["changes"] = {kind: [] for kind in kinds}
    data["modified"] = [changed]
    data["statistics"]["trend"] = "stable badge-new"
    ran = _run_with(page, data)

    def classes(part: str, tag: str, own: str) -> list[list[str]]:
        found = Parsed(ran["kept"][part]["innerHTML"]).elements
        names = [
            str(dict(attrs).get("class", "")).split() for t, attrs in found if t == tag
        ]
        return [x for x in names if own in x or not own]

    assert classes("new-findings", "div", "finding-title") == [
        ["finding-title"],
        ["finding-title", "sev-HIGH"],
    ]
    assert classes("modified-findings", "span", "change-badge") == [
        ["change-badge", "change-severity"],
        ["change-badge", "change-compliance-added"],
        ["change-badge", "change-cwe2"],
        ["change-badge"],
        ["change-badge"],
        ["change-badge"],
    ]
    # The rule, the location, the risk, six kinds of change, both severities.
    spans = classes("modified-findings", "span", "")
    assert (spans[0], spans[-2:]) == ([], [["sev-LOW"], []])
    assert classes("summary", "span", "badge") == [["badge"], ["badge"]]
    assert "HIGH finding-card" in Parsed(ran["kept"]["new-findings"]["innerHTML"]).text


@needs_node
@pytest.mark.parametrize("blank", ["", " ", "\t\n", "\u00a0"])
def test_a_blank_severity_is_a_missing_one(tmp_path: Path, blank: str):
    """The filter goes by data-severity: the other side's severity for a modified
    finding, and INFO where there is none."""
    page, data = _small_page(tmp_path)
    data["modified"] *= 2

    def drawn(value: str | None) -> Any:
        first, second = json.loads(json.dumps(data["modified"][:2]))
        first["current"]["severity"] = value
        second["current"]["severity"] = second["baseline"]["severity"] = value
        data["new"][0]["severity"] = value
        return _run_with(page, data | {"modified": [first, second]})["kept"]

    kept = drawn(blank)
    assert kept == drawn(None)
    found = Parsed(kept["modified-findings"]["innerHTML"])
    cards = [dict(attrs).get("data-severity") for _, attrs in found.elements]
    assert [x for x in cards if x is not None] == ["[mod-old-severity]", "INFO"]
    assert "Current Severity: unknown Message:" in " ".join(found.text.split())
    assert Parsed(kept["new-findings"]["innerHTML"]).elements[1] == (
        "div",
        [("class", "finding-card"), ("data-severity", "INFO")],
    )


@needs_node
@pytest.mark.parametrize(
    "before",
    [
        pytest.param("answer = {ok: false, status: 404};", id="not found"),
        pytest.param("answer = {ok: false, status: 500};", id="server error"),
        pytest.param("fs.unlinkSync(path.join(page, '../diff-data.json'));", id="gone"),
        pytest.param(
            "fs.writeFileSync(path.join(page, '../diff-data.json'), '<i>');",
            id="not JSON",
        ),
        pytest.param("g.fetch = refuse;", id="refused"),
        pytest.param("delete g.fetch;", id="no fetch"),
    ],
)
def test_a_data_file_that_cannot_be_read_is_named(tmp_path: Path, before: str):
    """The page stops loading and says what to do, in the same words each time.
    An error's body can be JSON: it is not the report."""
    page, data = _small_page(tmp_path)
    kept = _run_with(page, data, before=before, fallback=NO_FILE)["kept"]

    loading = kept.pop("loading")
    assert loading["textContent"].startswith(f"{NO_FILE}. This page and diff-data.json")
    assert loading["textContent"].endswith("and open the page there.")
    assert loading["style"] == {"display": ""}
    assert {element["innerHTML"] for element in kept.values()} == {""}


@needs_node
def test_a_data_file_read_from_disk_has_no_status(tmp_path: Path):
    """A browser that reads the file from disk can answer with status 0, which
    is not `ok`. The report is drawn."""
    page, data = _small_page(tmp_path)

    from_disk = _run_with(page, data, before="answer = {ok: false, status: 0};")
    assert from_disk == _run_with(page, data)


@needs_node
@both_modes
@pytest.mark.parametrize(
    "before",
    [
        pytest.param("g.localStorage.getItem = refuse;", id="no reading"),
        pytest.param("g.localStorage.setItem = refuse;", id="no writing"),
        pytest.param(
            "Object.defineProperty(g, 'localStorage', {get: refuse});", id="no access"
        ),
        pytest.param("delete g.localStorage;", id="no storage"),
    ],
)
def test_the_report_needs_no_storage(tmp_path: Path, copies: int, before: str):
    """It holds the dark-mode preference and nothing else. Without it the page is
    light, and the button still switches it."""
    page = _write_page(tmp_path, _plain, copies)
    expected = _run(page)
    ran = _run(page, before=before, after="g.toggleDarkMode();")

    assert ran["kept"] == expected["kept"]
    assert ran["dark"] == [False, True]


@needs_node
def test_the_dark_mode_preference_is_kept(tmp_path: Path):
    page = _write_page(tmp_path, _plain)
    toggle = "g.toggleDarkMode();"

    first = _run(page, after=toggle)
    assert (first["dark"], first["stored"]) == ([False, True], {"darkMode": "true"})
    second = _run(page, before="stored.darkMode = 'true';", after=toggle)
    assert (second["dark"], second["stored"]) == ([True, False], {"darkMode": "false"})


# ---------------------------------------------------------------------------
# A healthy report, written out
# ---------------------------------------------------------------------------

# Each part of the page for the comparison below. White space does not count.
HEALTHY = {
    "diff-meta": """
        <strong>Baseline:</strong> old-results (2026-01-02, 3 findings)<br>
        <strong>Current:</strong> new-results (2026-02-03, 2 findings)
    """,
    "summary": """
        <div class="summary-grid">
          <div class="summary-card new">
            <h3>🔴 New Findings</h3>
            <div class="count">1</div>
            <div><span class="sev-CRITICAL">CRITICAL: 1</span></div>
          </div>
          <div class="summary-card resolved">
            <h3>✅ Resolved Findings</h3>
            <div class="count">1</div>
            <div><span class="sev-LOW">LOW: 1</span></div>
          </div>
          <div class="summary-card unchecked">
            <h3>❔ Not Checked Findings</h3>
            <div class="count">1</div>
            <div><span class="sev-MEDIUM">MEDIUM: 1</span></div>
          </div>
          <div class="summary-card modified">
            <h3>🔄 Modified Findings</h3>
            <div class="count">1</div>
            <div>severity: 1, compliance_added: 1</div>
          </div>
        </div>
        <div style="margin-top: 16px;">
          <span class="badge"><strong>Net Change:</strong> NET</span>
          <span class="badge badge-TREND"><strong>Trend:</strong> TREND</span>
        </div>
    """,
    "filters": """
        <div class="filters">
          <input type="text" id="search-input" placeholder="Search findings..."
            onkeyup="filterFindings()">
          <select id="severity-filter" onchange="filterFindings()">
            <option value="">All Severities</option>
            <option value="CRITICAL">CRITICAL</option>
            <option value="HIGH">HIGH</option>
            <option value="MEDIUM">MEDIUM</option>
            <option value="LOW">LOW</option>
            <option value="INFO">INFO</option>
          </select>
        </div>
    """,
    "new-findings": """
        <h2>🔴 New Findings (1)</h2>
        <div class="finding-card" data-severity="CRITICAL">
          <div class="finding-header"><div>
            <div class="finding-title sev-CRITICAL">CRITICAL</div>
            <div class="finding-meta">
              <span class="finding-location">src/db.py:89</span>
              <span> • semgrep</span>
              <span> • CWE-89</span>
            </div>
          </div></div>
          <div>A query is built from a request</div>
        </div>
    """,
    "unchecked-findings": """
        <h2>❔ Not Checked Findings (1)</h2>
        <p>The baseline has these findings and the current scan does not, but a
          scanner that reported them did not check their target again, so they are
          not counted as resolved.</p>
        <div class="finding-card" data-severity="MEDIUM">
          <div class="finding-header"><div>
            <div class="finding-title sev-MEDIUM">MEDIUM</div>
            <div class="finding-meta">
              <span class="finding-location">Dockerfile:3</span>
              <span> • hadolint</span>
              <span> • DL3008</span>
            </div>
          </div></div>
          <div>Pin the versions</div>
          <div class="finding-meta">Not checked: hadolint: it failed</div>
        </div>
    """,
    "resolved-findings": """
        <h2>✅ Resolved Findings (1)</h2>
        <div class="finding-card" data-severity="LOW">
          <div class="finding-header"><div>
            <div class="finding-title sev-LOW">LOW</div>
            <div class="finding-meta">
              <span class="finding-location">run.sh:7</span>
              <span> • shellcheck</span>
              <span> • SC2086</span>
            </div>
          </div></div>
          <div>Quote this</div>
        </div>
    """,
    "modified-findings": """
        <h2>🔄 Modified Findings (1)</h2>
        <div class="finding-card modification-card" data-severity="HIGH">
          <div class="finding-header"><div>
            <div class="finding-title"><span class="sev-HIGH">G101</span></div>
            <div class="finding-meta">
              <span class="finding-location">src/config.py:15</span>
              <span> • Risk: worsened</span>
            </div>
          </div></div>
          <div style="margin-bottom: 12px;">
            <strong>Changes:</strong>
            <span class="change-badge change-severity">severity</span><span
              class="change-badge change-compliance-added">compliance_added</span>
          </div>
          <div class="comparison">
            <div class="comparison-column">
              <h4>📋 Baseline</h4>
              <div><strong>Severity:</strong> <span class="sev-MEDIUM">MEDIUM</span></div>
              <div><strong>Message:</strong> A password in the code...</div>
            </div>
            <div class="comparison-column">
              <h4>📋 Current</h4>
              <div><strong>Severity:</strong> <span class="sev-HIGH">HIGH</span></div>
              <div><strong>Message:</strong> A password in the code...</div>
            </div>
          </div>
        </div>
    """,
}


@needs_node
@pytest.mark.parametrize("threshold", [INLINE_THRESHOLD, 0], ids=["inline", "fetched"])
@pytest.mark.parametrize(
    "trend,net,shown",
    [("worsening", 2, "+2"), ("improving", -2, "-2"), ("stable", 0, "0")],
)
def test_a_healthy_report_holds_every_part(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    threshold: int,
    trend: str,
    net: int,
    shown: str,
):
    def finding(
        severity: str, rule: str, tool: str, path: str, line: int, message: str
    ) -> dict[str, Any]:
        return {
            "severity": severity,
            "ruleId": rule,
            "tool": {"name": tool},
            "location": {"path": path, "startLine": line},
            "message": message,
        }

    password = ("G101", "gosec", "src/config.py", 15, "A password in the code")
    hadolint = finding(
        "MEDIUM", "DL3008", "hadolint", "Dockerfile", 3, "Pin the versions"
    )
    query = "A query is built from a request"
    diff = DiffResult(
        new=[finding("CRITICAL", "CWE-89", "semgrep", "src/db.py", 89, query)],
        resolved=[finding("LOW", "SC2086", "shellcheck", "run.sh", 7, "Quote this")],
        unchecked=[
            UncheckedFinding(hadolint, [NotChecked("hadolint", "failed", "it failed")])
        ],
        modified=[
            ModifiedFinding(
                fingerprint="m",
                changes={"severity": ["MEDIUM", "HIGH"], "compliance_added": [[], []]},
                baseline=finding("MEDIUM", *password),
                current=finding("HIGH", *password),
                risk_delta="worsened",
            )
        ],
        baseline_source=DiffSource("directory", "old-results", "2026-01-02T03:04Z", 3),
        current_source=DiffSource("directory", "new-results", "2026-02-03T04:05Z", 2),
        statistics={
            "total_new": 1,
            "total_resolved": 1,
            "total_unchecked": 1,
            "total_modified": 1,
            "net_change": net,
            "trend": trend,
            "new_by_severity": {"CRITICAL": 1, "HIGH": 0},
            "resolved_by_severity": {"LOW": 1},
            "unchecked_by_severity": {"MEDIUM": 1},
            "modifications_by_type": {"severity": 1, "compliance_added": 1},
        },
    )
    monkeypatch.setattr(diff_html_reporter, "INLINE_THRESHOLD", threshold)
    page = tmp_path / "diff.html"
    write_html_diff(diff, page)
    assert (tmp_path / "diff-data.json").exists() == (threshold == 0)
    kept = _run(page)["kept"]

    assert kept.pop("loading") == {
        "innerHTML": "",
        "textContent": "",
        "style": {"display": "none"},
    }
    assert kept.keys() - {"app"} == HEALTHY.keys()
    for part, markup in HEALTHY.items():
        got = Parsed(kept[part]["innerHTML"])
        wanted = Parsed(markup.replace("TREND", trend).replace("NET", shown))
        assert got.elements == wanted.elements, part
        assert got.text.split() == wanted.text.split(), part

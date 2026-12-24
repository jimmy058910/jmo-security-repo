"""The Markdown diff report shows every value of a comparison as text.

The first tests ask the three functions that write a text as code. The next two
read the reporter's source, and prove that reader. The others write a report, and
most of them read it with a CommonMark parser.
"""

from __future__ import annotations

import ast
import html
import re
from collections.abc import Callable, Iterable, Iterator
from itertools import product
from pathlib import Path
from typing import Any

import pytest
from markdown_it import MarkdownIt
from markdown_it.token import Token

from scripts.core.diff_engine import (
    DiffResult,
    DiffSource,
    ModifiedFinding,
    UncheckedFinding,
)
from scripts.core.jmo_version import get_jmo_version
from scripts.core.reporters import diff_md_reporter, markdown_text
from scripts.core.reporters.diff_md_reporter import write_markdown_diff
from scripts.core.reporters.markdown_text import code_block, code_span, html_code
from scripts.core.scan_record import NotChecked
from tests.scan_records import Scans, the_issues_scans

MARKDOWN = MarkdownIt("commonmark").enable("table")

# The report writes each of them as a space, as it does a control character.
SEPARATORS = ("\u0085", "\u2028", "\u2029")

# What a reader sees of a value: the kind of code it stands in, and its text.
Shown = tuple[str, str]


def _short_runs(text: str) -> str:
    """The text with 8 backticks in place of each longer run."""
    while "`" * 9 in text:
        text = text.replace("`" * 9, "`" * 8)
    return text


def _with_spaces(text: str, keep: str = "") -> str:
    """The text with a space for each character from U+0000 to U+001F, for U+007F
    and for those of `SEPARATORS`, but for those of `keep`."""
    spaced = {*map(chr, range(32)), "\x7f", *SEPARATORS} - {*keep}
    return "".join(" " if c in spaced else c for c in text)


def _on_one_line(value: Any) -> str:
    """The text that a span shows."""
    return _with_spaces(_short_runs(str(value)))


def _on_lines(value: Any) -> str:
    """The text that a block shows, each line with its line break. It is empty
    where there is no block."""
    lines = [_with_spaces(x, keep="\t") for x in re.split("\r\n|\r|\n", str(value))]
    for end in (0, -1):
        while lines and not lines[end].strip(" \t"):
            del lines[end]
    return "".join(line + "\n" if line.strip(" ") else "\n" for line in lines)


# ---------------------------------------------------------------------------
# The three functions
# ---------------------------------------------------------------------------


def _in_a_paragraph(markdown: str) -> list[Shown]:
    """The type and content of everything in a text that is one paragraph."""
    tokens = MARKDOWN.parse(markdown)
    types = [token.type for token in tokens]
    assert types == ["paragraph_open", "inline", "paragraph_close"], markdown
    return [(t.type, t.content) for t in tokens[1].children or []]


def _blocks(markdown: str) -> list[Shown]:
    return [
        (token.type, token.info + token.content)
        for token in MARKDOWN.parse(markdown)
        if token.type not in ("paragraph_open", "paragraph_close")
    ]


def _short_texts(characters: str) -> list[str]:
    """Every text of no more than five of these characters."""
    return ["".join(t) for n in range(6) for t in product(characters, repeat=n)]


def _assert_one_block(text: str) -> None:
    """Between two paragraphs, the text is one block with nothing beside it, and
    every line stands after four spaces. A text without a filled line is nothing."""
    block, shown = code_block(text), _on_lines(text)
    if not shown:
        assert block == "", repr(text)
        return
    assert _blocks(f"left\n{block}right\n") == [
        ("inline", "left"),
        ("code_block", shown),
        ("inline", "right"),
    ], repr(text)
    starts = {line[:4] for line in block.split("\n") if line}
    assert starts == {"    "}, repr(text)


def test_a_span_shows_every_short_text():
    """Of a backtick, a space, a line break, `a`, `|` and `~`."""
    texts = _short_texts("` \na|~")
    assert len(texts) == 1 + 6 + 6**2 + 6**3 + 6**4 + 6**5

    for text in filter(None, texts):
        span = _in_a_paragraph(code_span(text))
        assert span == [("code_inline", _on_one_line(text))], repr(text)


def test_a_block_shows_every_short_text():
    """Of a backtick, a space, a line break, `a`, `~`, a tab and `/`."""
    texts = _short_texts("` \na~\t/")
    assert len(texts) == 1 + 7 + 7**2 + 7**3 + 7**4 + 7**5

    for text in texts:
        _assert_one_block(text)


LINK = "[x](https://example.test/a)"
RUNS = ["`" * n for n in range(1, 6)]
HARD_TEXTS = [
    *RUNS,
    *(f"{run}a" for run in RUNS),
    *(f"a{run}" for run in RUNS),
    *(f"a{run}b" for run in RUNS),
    *(" ", "   ", " a ", " a", "a ", " `a` "),
    *("\\", "a\\", "a`\\"),
    *("a\r\nb", "a\rb", "a\n\nb", "a\0b", "a\tb", "\ta", "\x1b[1ma\x7f"),
    *("```\na", "a\n```\nb", "a\n````\nb\n", "~~~\na\n~~~", "~~~~\na"),
    *("\na", "\n \t\n  a", "a\n  \n\n\t\nb", "a\n\tb", "\u00a0\na\n\u2028"),
    *("a\u2028b", "a\n\u0085\nb", "\u2029\n\ta\u2029", "\u2028`a`\u0085"),
    *("</code>", "</summary>", "</details>", "<!--", "&amp;", "&lt;", "a'b\"c"),
    *("`" * 10_000, "`" * 80 + LINK, "`" * 255 + LINK),
    *("`" * 8, "`" * 9, f"{'`' * 9}a{'`' * 10}"),
]


@pytest.mark.parametrize("text", HARD_TEXTS, ids=range(len(HARD_TEXTS)))
def test_a_hard_text_stays_inside_its_code(text: str):
    """A span does, alone and between two other texts, and a block between two
    paragraphs. The inside of a title has no markup of its own. No delimiter is
    longer than 9 backticks."""
    span, title = code_span(text), html_code(text)

    code = ("code_inline", _on_one_line(text))
    assert _in_a_paragraph(span) == [code]
    assert _in_a_paragraph(f"left {span} right {code_span('`')} *end*") == [
        ("text", "left "),
        code,
        ("text", " right "),
        ("code_inline", "`"),
        ("text", " "),
        ("em_open", ""),
        ("text", "end"),
        ("em_close", ""),
    ]

    _assert_one_block(text)

    inside = title.removeprefix("<code>").removesuffix("</code>")
    assert title == f"<code>{inside}</code>"
    assert not re.search(r"[<>\"'\n]|&(?!(amp|lt|gt|quot|#x27);)", inside)
    assert html.unescape(inside) == _on_one_line(text)

    # The parser takes a delimiter of any length, so this asks the text itself.
    assert "`" * 10 not in span + title


def test_what_the_functions_write():
    """The text itself: the parser reads more than one form of it alike."""
    assert code_span("a") == "`a`"
    assert code_span("a`b") == "`` a`b ``"
    assert code_span(" a ") == "`  a  `"
    assert code_span(" a") == "` a`"
    assert code_span("  ") == "`  `"
    # A text of only spaces gets no padding. U+00A0 does not count as a space.
    assert code_span(" \u2028 ") == "`   `"
    assert code_span(" \u00a0 ") == "`  \u00a0  `"
    assert code_block("a") == code_block("\n \t\na\r\n\n") == "\n    a\n\n"
    assert code_block("  a\n\tb ") == "\n      a\n    \tb \n\n"
    assert code_block("a\n\nb\n  \nc") == "\n    a\n    \n    b\n    \n    c\n\n"
    assert code_block("a\n\t\nb") == "\n    a\n    \t\n    b\n\n"
    assert code_block("\u2028\na\n\u2029\nb\n\u0085") == code_block("a\n\nb")
    assert code_block(f"```\n{'`' * 10}") == f"\n    ```\n    {'`' * 10}\n\n"
    assert html_code("<&>\"'") == "<code>&lt;&amp;&gt;&quot;&#x27;</code>"


def test_an_empty_text_gives_nothing():
    assert code_span("") == html_code("") == ""
    for text in ("", " ", "\t", "\n", "\r\n \n\t\n", "\0", *SEPARATORS):
        assert code_block(text) == "", repr(text)


@pytest.mark.parametrize("before,behind", [("a", "b"), ("", "/x"), ("", "@x")])
@pytest.mark.parametrize("character", SEPARATORS, ids=ascii)
def test_a_separator_is_written_as_a_space(character: str, before: str, behind: str):
    """So `str.splitlines` finds the lines that end with a line feed, and no more."""
    text, shown = f"{before}{character}{behind}", f"{before} {behind}"
    span, block, title = code_span(text), code_block(text), html_code(text)

    assert (span, title) == (f"`{shown}`", f"<code>{shown}</code>")
    assert block == f"\n    {shown}\n\n"
    for result in (span, block, title):
        assert not {*SEPARATORS} & {*result}
        assert not [x for x in result.splitlines() if x.startswith(behind)]
    lines = block.split("\n")
    assert {line[:4] for line in lines if line} == {"    "}
    assert block.splitlines() == lines[:-1]


def test_no_other_character_is_written_as_a_space():
    """The neighbours of those that are, and other Unicode spaces, stay."""
    text = "a\u0080\u0084\u0086\u009f\u00a0\u2003\u2027\u202f\u3000b"
    assert code_span(text) == f"`{text}`"
    assert code_block(text) == f"\n    {text}\n\n"
    assert html_code(text) == f"<code>{text}</code>"


@pytest.mark.parametrize("value", [5, 0, None, True, ["a", "`"], {"a": "b"}])
def test_a_value_that_is_no_text_is_shown_in_its_text_form(value: Any):
    assert _in_a_paragraph(code_span(value)) == [("code_inline", str(value))]
    assert _blocks(code_block(value)) == [("code_block", f"{value}\n")]
    assert html.unescape(html_code(value)) == f"<code>{value}</code>"


# ---------------------------------------------------------------------------
# Reading the reporter's source
# ---------------------------------------------------------------------------

TEXT_FUNCTIONS = {"code_span", "code_block", "html_code"}
# Writes the five severities and `unknown severity` as they are, and any other
# value as code.
SEVERITY_FUNCTION = "_severity"

COUNT = "a count"
WORD = "a word or a sign of JMo's own"
SCORE = "a number, by its format"
CODE = "a call of a text function, or a fixed text where it gives nothing"

# What the report writes in no such call: the function it stands in, the
# expression and the reason.
OWN_VALUES = {
    "_write_summary": {
        "stats['total_new']": COUNT,
        "stats['total_resolved']": COUNT,
        "stats['total_modified']": COUNT,
        "stats['net_change']": COUNT,
        "unchecked": COUNT,
        "len(findings)": COUNT,
        "net_sign": WORD,
        "trend_emoji": WORD,
        "stats['trend'].capitalize()": WORD,
        "emoji": WORD,
    },
    "_write_new_findings": {
        "stats['total_new']": COUNT,
        "len(findings)": COUNT,
        "emoji": WORD,
    },
    "_write_unchecked_findings": {
        "len(diff.unchecked)": COUNT,
        "len(findings)": COUNT,
        "emoji": WORD,
    },
    "_write_resolved_findings": {
        "stats['total_resolved']": COUNT,
        "len(findings)": COUNT,
        "emoji": WORD,
    },
    "_write_modified_findings": {
        "stats['total_modified']": COUNT,
        "len(added)": COUNT,
        "len(change_value)": COUNT,
        "len(old)": COUNT,
        "len(new)": COUNT,
        "old_pri:.1f": SCORE,
        "new_pri:.1f": SCORE,
        "old:.1f": SCORE,
        "new:.1f": SCORE,
        "heading": WORD,
        "sign": WORD,
        "direction": WORD,
    },
    "_write_finding_details": {
        "html_code(message[:100]) or '(no message)'": CODE,
        "code_block(message) or '\\n'": CODE,
        "code_block(remediation) or '\\n'": CODE,
        "', '.join(map(code_span, owasp))": "each id is a call of a text function",
    },
    "_write_footer": {"get_jmo_version()": "JMo's own version"},
}


# The one call that writes the document to its file.
THE_WRITE = (
    "atomic_write_text(out_path, md.getvalue()"
    ".encode('utf-8', 'backslashreplace').decode('utf-8'))"
)


def _is_one_call(part: ast.AST) -> bool:
    """`{name(...)}` of a text function or of the severity function, with no
    format and no conversion."""
    return (
        isinstance(part, ast.FormattedValue)
        and (part.format_spec, part.conversion) == (None, -1)
        and isinstance(part.value, ast.Call)
        and isinstance(part.value.func, ast.Name)
        and part.value.func.id in {*TEXT_FUNCTIONS, SEVERITY_FUNCTION}
    )


def _expression(part: ast.AST) -> str:
    """The source of an interpolation without its braces, or of anything else."""
    if not isinstance(part, ast.FormattedValue):
        return ast.unparse(part)
    form = getattr(part.format_spec, "values", [])
    return ":".join([ast.unparse(part.value), *(piece.value for piece in form)])


def _other_values(source: str) -> Iterator[tuple[int, str, str]]:
    """Line, function and expression of all that is written in another way than
    as a fixed text or as one call, and of each other use of `md`."""
    tree = ast.parse(source)
    for function in tree.body:
        name = getattr(function, "name", "")
        written = set()
        for node in ast.walk(function):
            if not isinstance(node, ast.Call):
                continue
            called = ast.unparse(node.func)
            if called == "md.write":
                written.add(node.func.value)
                for argument in (*node.args, *node.keywords):
                    is_template = isinstance(argument, ast.JoinedStr)
                    for part in argument.values if is_template else [argument]:
                        fixed = isinstance(part, ast.Constant)
                        if not fixed and not _is_one_call(part):
                            yield node.lineno, name, _expression(part)
            elif called.startswith("_write_"):
                written.update(node.args[:1])
            elif called.endswith((".write", ".writelines", "print")):
                yield node.lineno, name, ast.unparse(node)
            elif ast.unparse(node) == THE_WRITE:
                written.update(x for x in ast.walk(node) if isinstance(x, ast.Name))
        for node in ast.walk(function):
            is_md = isinstance(node, ast.Name) and node.id == "md"
            if is_md and isinstance(node.ctx, ast.Load) and node not in written:
                yield node.lineno, name, "another use of md"


def test_every_value_in_the_source_is_written_by_a_text_function():
    """Each `{...}` of the report is one call of a text function or of the
    severity function, or it is in the list above with its reason."""
    source = Path(diff_md_reporter.__file__).read_text(encoding="utf-8")
    found = list(_other_values(source))

    unlisted = [
        f"line {line}: {expression}"
        for line, function, expression in found
        if expression not in OWN_VALUES.get(function, {})
    ]
    assert unlisted == []
    listed = {(name, own) for name, values in OWN_VALUES.items() for own in values}
    assert listed == {(function, expression) for _, function, expression in found}
    for name in TEXT_FUNCTIONS:
        assert getattr(diff_md_reporter, name) is getattr(markdown_text, name)
    assert source.count("\n    md = StringIO()\n") == 1


@pytest.mark.parametrize(
    "statement",
    [
        "md.write(rule)",
        "md.write(f'**Rule:** {rule}')",
        "md.write('**Rule:** ' + rule)",
        "md.write('**Rule:** %s' % rule)",
        "md.write('**Rule:** {}'.format(rule))",
        "md.write(', '.join(rule))",
        "md.write(f'{code_span(rule) + rule}')",
        "md.write(f'{code_span(rule):.5}')",
        "md.write(f'{code_span(rule)!r}')",
        "md.write(f'{code_span(rule)[:5]}')",
        "md.write(f'{str(rule)}')",
        "md.writelines([rule])",
        "print(rule, file=md)",
        "out = md",
    ],
)
def test_the_reader_of_the_source_names_a_value_written_another_way(statement: str):
    source = "def _write_x(md, rule):\n    md.write(f'{code_span(rule)}')\n"
    assert list(_other_values(source)) == []

    lines = [line for line, _, _ in _other_values(f"{source}    {statement}\n")]
    assert set(lines) == {3}


# ---------------------------------------------------------------------------
# Reading a report
# ---------------------------------------------------------------------------


def _comparison(value: Callable[[str], str]) -> DiffResult:
    """A comparison that has every section, with `value(name)` for each value that
    the report shows as code, and for the severities of the finding that was not
    checked and of the changed one, which it can show as code."""

    def place(kind: str) -> dict[str, Any]:
        path, line = value(f"{kind}-path"), value(f"{kind}-line")
        location = {"path": path, "startLine": line}
        return {"ruleId": value(f"{kind}-rule"), "location": location}

    def finding(kind: str, severity: str) -> dict[str, Any]:
        said = {"severity": severity, "message": value(f"{kind}-message")}
        return said | place(kind) | {"tool": {"name": value(f"{kind}-tool")}}

    new = finding("new", "HIGH")
    new["tool"]["version"] = value("new-version")
    new["remediation"] = value("new-remediation")
    new["compliance"] = {
        "owaspTop10_2021": [value("new-owasp-1"), value("new-owasp-2")],
        "cweTop25_2024": [{"id": value("new-cwe"), "rank": value("new-rank")}],
    }

    def source(kind: str) -> DiffSource:
        return DiffSource("directory", value(f"{kind}-path"), value(f"{kind}-time"), 1)

    return DiffResult(
        new=[new],
        resolved=[finding("gone", "LOW")],
        unchecked=[
            UncheckedFinding(
                finding("open", value("open-severity")),
                [
                    NotChecked(value("row-tool-1"), "failed", value("row-reason-1")),
                    NotChecked(value("row-tool-2"), None, value("row-reason-2")),
                ],
            )
        ],
        modified=[
            ModifiedFinding(
                fingerprint="mod",
                changes={
                    "severity": [value("mod-old-severity"), value("mod-new-severity")],
                    "priority": [45.2, 78.9],
                    "cwe": [[value("mod-old-cwe")], value("mod-new-cwe")],
                    "message": ["old", "newer"],
                    "compliance_added": ["one"],
                },
                baseline={},
                current=place("mod"),
                risk_delta="worsened",
            )
        ],
        baseline_source=source("base"),
        current_source=source("head"),
        statistics={
            "total_new": 1,
            "total_resolved": 1,
            "total_unchecked": 1,
            "total_modified": 1,
            "net_change": 0,
            "trend": "stable",
            "new_by_severity": {"HIGH": 1},
        },
    )


def _expected(value: Callable[[str], str]) -> list[Shown]:
    """Each of those values as the report shows it, from top to bottom."""

    def span(text: str) -> Shown:
        return "span", _on_one_line(text)

    def place(kind: str) -> Shown:
        return span(f"{value(f'{kind}-path')}:{value(f'{kind}-line')}")

    def item(kind: str) -> list[Shown]:
        message = span(value(f"{kind}-message")[:80])
        by = [span(value(f"{kind}-tool")), span(value(f"{kind}-rule"))]
        return [message, place(kind), *by]

    severities = [span(value("mod-old-severity")), span(value("mod-new-severity"))]
    reasons = [f"{value(f'row-tool-{n}')}: {value(f'row-reason-{n}')}" for n in (1, 2)]
    return [
        *(span(value("base-path")), span(value("base-time")[:10])),
        *(span(value("head-path")), span(value("head-time")[:10])),
        ("title", _on_one_line(value("new-message")[:100])),
        span(value("new-rule")),
        place("new"),
        span(f"{value('new-tool')} v{value('new-version')}"),
        ("block", _on_lines(value("new-message"))),
        ("block", _on_lines(value("new-remediation"))),
        *(span(value("new-owasp-1")), span(value("new-owasp-2"))),
        *(span(value("new-cwe")), span(value("new-rank"))),
        # A part that both scanners give stands once.
        span("; ".join(dict.fromkeys(reasons))),
        *(span(value("open-severity")), *item("open")),
        *item("gone"),
        *severities,
        *(span(value("mod-rule")), place("mod")),
        *severities,
        *(span(str([value("mod-old-cwe")])), span(value("mod-new-cwe"))),
    ]


def _report(folder: Path, diff: DiffResult) -> str:
    path = folder / "diff.md"
    write_markdown_diff(diff, path)
    return path.read_text(encoding="utf-8")


def _all(tokens: Iterable[Token]) -> Iterator[Token]:
    for token in tokens:
        yield token
        yield from _all(token.children or [])


def _shape(tokens: Iterable[Token]) -> list[tuple[Any, ...]]:
    """The report without its values: every token, and the text outside code."""
    return [
        (t.type, t.tag, t.nesting, t.level, t.content if t.type == "text" else "")
        for t in tokens
    ]


TITLE = re.compile(
    r"<details>\n<summary>(?:<code>([^<>\n]+)</code>|\(no message\))</summary>\n"
)


def _shown(tokens: Iterable[Token]) -> list[Shown]:
    """What stands in code, from top to bottom."""
    shown = []
    for token in tokens:
        if token.type == "code_inline":
            shown.append(("span", token.content))
        elif token.type == "code_block":
            shown.append(("block", token.content))
        elif token.type == "html_block" and token.content != "</details>\n":
            title = TITLE.fullmatch(token.content)
            assert title, f"more than a title: {token.content!r}"
            if title[1]:
                shown.append(("title", html.unescape(title[1])))
    return shown


MARKUP = {
    "link": LINK,
    "image": "![x](https://example.test/a.png)",
    "bare-link": "https://example.test/a",
    "bare-host": "www.example.test",
    "image-tag": '<img src="https://example.test/a.png">',
    "script-tag": "<script>a</script>",
    "link-tag": '<a href="https://example.test/a">x</a>',
    "details-end-tag": "</details>",
    "summary-end-tag": "</summary><h1>x</h1>",
    "code-end-tag": "</code>",
    "comment": "<!--",
    "name": "@x",
    "number": "#1",
    "number-with-prefix": "GH-1",
    "number-with-repository": "x/y#1",
    "commit-id": "0123456789abcdef0123456789abcdef01234567",
    "emoji": ":smile:",
    "heading": "x\n# heading",
    "item": "x\n- item",
    "quote": "x\n> quote",
    "rule": "x\n---",
    "line-with-slash": "x\n/a",
    "blank-line": "x\n\ny",
    "first-line-empty": "\nx",
    "fence": "x\n```\ny",
    "fence-and-slash": "```\nx\n```\n/a",
    "line-with-end-tag": "x\n</details>\ny",
    "line-starts": "/a\n# b\n> c\n- d\n<e>\n    f",
    "pipe": "a|b",
    "star": "*x*",
    "underscore": "_x_",
    "bold": "**x**",
    "code": "`x`",
    "backticks": "`x` y `z`",
    "backslash": "x\\",
    "entity": "&amp;",
}


@pytest.mark.parametrize("text", MARKUP.values(), ids=MARKUP)
def test_markup_in_a_value_is_shown_as_text(tmp_path: Path, text: str):
    """The report of values with markup is built as the report of plain values
    is, and shows each value, cut where the report cuts it, in its place and
    nowhere else."""
    written: list[str] = []
    looked_for: list[str] = []

    def plain(name: str) -> str:
        written.append(name)
        return name

    def looked(name: str) -> str:
        looked_for.append(name)
        return name

    expected = list(_all(MARKDOWN.parse(_report(tmp_path, _comparison(plain)))))
    tokens = list(_all(MARKDOWN.parse(_report(tmp_path, _comparison(lambda _: text)))))

    assert _shown(expected) == _expected(looked)
    assert set(looked_for) == set(written)
    assert _shown(tokens) == _expected(lambda _: text)
    assert _shape(tokens) == _shape(expected)
    types = {token.type for token in tokens}
    assert not types & {"link_open", "image", "html_inline"}


# The report's own text before a value on its line. The four spaces are those of
# a block.
STARTS = (
    *(
        "**Baseline:** `",
        "**Current:** `",
        "<summary><code>",
        "### `",
        "- ❓ `",
        "- ✅ `",
    ),
    *("**Rule:** `", "**File:** `", "**Tool:** `", "    "),
    *("- OWASP Top 10 2021: `", "- CWE Top 25 2024: `", "### 🔄 Severity Changed: `"),
    *("- **Severity:** `", "- **CWE:** `"),
)


@pytest.mark.parametrize("text", MARKUP.values(), ids=MARKUP)
def test_every_line_of_a_value_stands_after_text_of_the_report(
    tmp_path: Path, text: str
):
    """After one of `STARTS`, and each of them has such a line."""
    marked = re.sub("(?m)(?<=.)$", "MARK", text)
    lines = _report(tmp_path, _comparison(lambda _: marked)).split("\n")
    starts = {
        next((start for start in STARTS if line.startswith(start)), line)
        for line in lines
        if "MARK" in line
    }
    assert starts == set(STARTS)


@pytest.mark.parametrize("text", MARKUP.values(), ids=MARKUP)
def test_markup_in_an_unknown_severity_of_a_listed_finding_is_shown_as_text(
    tmp_path: Path, text: str
):
    """In the summary, and in the heading of its group in both sections."""

    def shown(severity: str) -> tuple[list[tuple[Any, ...]], list[Shown]]:
        diff = _comparison(lambda name: name)
        diff.new[0]["severity"] = diff.resolved[0]["severity"] = severity
        tokens = list(_all(MARKDOWN.parse(_report(tmp_path, diff))))
        return _shape(tokens), _shown(tokens)

    span = ("span", _on_one_line(text))
    expected = _expected(lambda name: name)
    gone = expected.index(("span", "gone-message"))
    expected[gone:gone] = [span]
    expected[4:4] = [span, span]
    assert shown(text) == (shown("unknown")[0], expected)


@pytest.mark.parametrize("text", MARKUP.values(), ids=MARKUP)
def test_markup_in_a_part_of_a_remediation_is_shown_as_text(tmp_path: Path, text: str):
    """All parts stand in one block, and nothing of them outside it."""

    def tokens(part: str) -> list[Token]:
        diff = _comparison(lambda name: name)
        lists = {"steps": [part, part], "references": [part, part]}
        diff.new[0]["remediation"] = {"summary": part, "fix": part} | lists
        diff.new[0]["remediation"][f"{part} key"] = part
        return list(_all(MARKDOWN.parse(_report(tmp_path, diff))))

    written = [
        *(text, f"Fix:\n{text}", f"Steps:\n1. {text}\n2. {text}"),
        *(f"References:\n{text}\n{text}", f"{text} key: {text}"),
    ]
    expected = _expected(lambda name: name)
    remediation = expected.index(("block", "new-remediation\n"))
    expected[remediation] = ("block", _on_lines("\n\n".join(written)))
    assert _shown(tokens(text)) == expected
    assert _shape(tokens(text)) == _shape(tokens("part"))


@pytest.mark.parametrize("character", SEPARATORS, ids=ascii)
def test_a_separator_in_a_value_ends_no_line_of_the_report(
    tmp_path: Path, character: str
):
    """With one in each value, `str.splitlines` finds the report's own lines."""
    text = f"x{character}/x"
    report = _report(tmp_path, _comparison(lambda _: text))

    lines = report.splitlines()
    assert lines == report.split("\n")[:-1]
    assert not [line for line in lines if line.startswith("/x")]
    assert _shown(_all(MARKDOWN.parse(report))) == _expected(lambda _: text)


@pytest.mark.parametrize(
    "message",
    [
        pytest.param(f"{'a' * 78}````{'b' * 16}``````c", id="backticks"),
        pytest.param(f"{'a' * 78}&amp;{'b' * 15}&amp;c", id="entity"),
        pytest.param(f"{'a' * 79}<b>{'b' * 17}<b>c", id="tag"),
        pytest.param("`" * 120, id="only-backticks"),
        # A run that is made shorter first lets `b` and `d` in before the cuts.
        pytest.param(f"{'`' * 9}{'a' * 71}b{'c' * 19}d", id="nine-backticks"),
    ],
)
def test_a_message_is_cut_before_it_is_written_as_code(tmp_path: Path, message: str):
    """So no cut falls inside a delimiter or an entity, and the characters of the
    message itself are counted."""

    def value(name: str) -> str:
        return message if name.endswith("-message") else name

    tokens = list(_all(MARKDOWN.parse(_report(tmp_path, _comparison(value)))))
    assert _shown(tokens) == _expected(value)
    assert ("title", _short_runs(message[:100])) in _shown(tokens)
    assert ("span", _short_runs(message[:80])) in _shown(tokens)


# ---------------------------------------------------------------------------
# What stays, and the fixed texts
# ---------------------------------------------------------------------------

PLAIN_REPORT = """\
# 🔍 Security Diff Report

**Baseline:** `base-path` (`base-time`)
**Current:** `head-path` (`head-time`)

---

## 📊 Summary

| Metric | Count | Change |
|--------|-------|--------|
| **New Findings** | 1 | 🔴 +1 |
| **Resolved Findings** | 1 | ✅ -1 |
| **Not Checked Findings** | 1 | ❔ 1 |
| **Modified Findings** | 1 | ⚠️ 1 |
| **Net Change** | 0 | ➖ Stable |

### New Findings by Severity
- 🔴 **HIGH**: 1

---

## ⚠️ New Findings (1)

### 🔴 HIGH (1)

<details>
<summary><code>new-message</code></summary>

**Rule:** `new-rule`
**File:** `new-path:new-line`
**Tool:** `new-tool vnew-version`

**Message:**

    new-message

**Remediation:**

    new-remediation

**Compliance:**
- OWASP Top 10 2021: `new-owasp-1`, `new-owasp-2`
- CWE Top 25 2024: `new-cwe`, Rank #`new-rank`

</details>


---

## ❔ Not Checked Findings (1)

The baseline has these findings and the current scan does not, but a scanner that \
reported them did not check their target again, so they are not counted as resolved.

### `row-tool-1: row-reason-1; row-tool-2: row-reason-2` (1)

- 🟡 MEDIUM `open-message` in `open-path:open-line` (`open-tool`, `open-rule`)

---

## ✅ Resolved Findings (1)

### 🟢 LOW (1)

- ✅ `gone-message` in `gone-path:gone-line` (`gone-tool`, `gone-rule`)

---

## 🔄 Modified Findings (1)

### 🔄 Severity Changed: MEDIUM → MEDIUM

**Rule:** `mod-rule`
**File:** `mod-path:mod-line`

**What changed:**
- **Severity:** MEDIUM → **MEDIUM**
- **Priority:** 45.2 → 78.9 (⚠️ worsened)
- **CWE:** `['mod-old-cwe']` → `mod-new-cwe`
- **Message:** Changed (3 → 5 chars)
- **Compliance:** +1 framework mappings

---

**Generated by JMo Security v{version}**
"""


def _with_severity(severity: str) -> Callable[[str], str]:
    return lambda name: severity if name.endswith("-severity") else name


def test_the_report_of_plain_values(tmp_path: Path):
    """The section headings, the counts, the table and the footer stand as they did."""
    text = _report(tmp_path, _comparison(_with_severity("MEDIUM")))
    assert text == PLAIN_REPORT.replace("{version}", get_jmo_version())


@pytest.mark.parametrize(
    "severity,shown",
    [
        *((name, name) for name in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")),
        ("", "unknown severity"),
        ("unknown severity", "unknown severity"),
        ("BLOCKER", "`BLOCKER`"),
        ("high", "`high`"),
        ("**HIGH**", "`**HIGH**`"),
    ],
)
def test_the_five_severities_and_unknown_severity_are_plain_and_any_other_is_code(
    tmp_path: Path, severity: str, shown: str
):
    text = _report(tmp_path, _comparison(_with_severity(severity)))
    (item,) = re.findall(r"^- \S+ (.*) `open-message` in ", text, re.MULTILINE)
    assert item == shown
    if severity:
        assert f"### 🔄 Severity Changed: {shown} → {shown}\n" in text
        assert f"- **Severity:** {shown} → **{shown}**\n" in text


@pytest.mark.parametrize("missing", [False, True])
def test_a_new_finding_without_a_message_has_a_fixed_title(
    tmp_path: Path, missing: bool
):
    """Outside code, since the finding does not say it. The message has no block."""
    diff = _comparison(lambda name: name)
    diff.new[0]["message"] = ""
    if missing:
        del diff.new[0]["message"]
    text = _report(tmp_path, diff)

    assert "<details>\n<summary>(no message)</summary>\n\n**Rule:** `new-rule`" in text
    assert "\n\n**Message:**\n\n**Remediation:**\n\n    new-rem" in text
    expected = _expected(lambda name: name)
    without = [x for x in expected if x not in (expected[4], expected[8])]
    assert len(without) == len(expected) - 2
    assert _shown(_all(MARKDOWN.parse(text))) == without


@pytest.mark.parametrize("blank", ["\n\n", "   ", "\r\n \t\n"], ids=repr)
def test_a_message_and_a_remediation_of_blank_lines_have_no_block(
    tmp_path: Path, blank: str
):
    """Each label has its blank line, and the report is built as with an empty
    message."""
    diff = _comparison(lambda name: name)
    diff.new[0] |= {"message": "", "remediation": blank}
    empty = _report(tmp_path, diff)
    diff.new[0]["message"] = blank
    text = _report(tmp_path, diff)

    assert "\n\n**Message:**\n\n**Remediation:**\n\n**Compliance:**\n- " in text
    shape = _shape(_all(MARKDOWN.parse(text)))
    assert shape == _shape(_all(MARKDOWN.parse(empty)))
    assert "code_block" not in {kind for kind, *_ in shape}


def test_an_owasp_id_that_is_a_number_is_code(tmp_path: Path):
    """Before ids were written as code, the report of such a finding ended with an
    error. That it is written now is an accepted change."""
    diff = _comparison(lambda name: name)
    diff.new[0]["compliance"]["owaspTop10_2021"] = ["A03:2021", 3]
    text = _report(tmp_path, diff)

    assert "\n- OWASP Top 10 2021: `A03:2021`, `3`\n" in text
    assert ("span", "3") in _shown(_all(MARKDOWN.parse(text)))


def test_the_report_on_stdout_is_the_text_of_the_file(tmp_path: Path, capsys):
    scans = the_issues_scans(Scans(tmp_path, "folders"))
    path = tmp_path / "diff.md"
    assert scans.diff("--format", "md", "--output", str(path)) == 0
    capsys.readouterr()
    assert scans.diff("--format", "md") == 0

    text = path.read_text(encoding="utf-8")
    assert capsys.readouterr().out == text
    assert "### `hadolint: unaccepted exit code` (3)" in text

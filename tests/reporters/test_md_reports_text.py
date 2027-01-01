"""SUMMARY.md and POLICY_REPORT.md show every value from outside as text.

The first tests ask `cell_span`, which writes a text as code in a cell of a table.
The next three read source: one finds each value that the two writers write in another
way than as text, one says which functions that covers, and one proves the reader. The
others write the two reports, and two of them read a report with a CommonMark parser.
"""

from __future__ import annotations

import ast
import json
import re
from collections.abc import Callable, Collection, Iterable, Iterator
from functools import partial
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from scripts.core.policy_engine import PolicyResult
from scripts.core.reporters import basic_reporter, markdown_text, policy_reporter
from scripts.core.reporters.basic_reporter import to_markdown_summary, write_markdown
from scripts.core.reporters.markdown_text import cell_span, code_span
from scripts.core.reporters.policy_reporter import write_policy_report
from tests.reporters.test_diff_md_report_text import (
    MARKDOWN,
    _all,
    _on_one_line,
    _shape,
    _short_texts,
)

# What a reader sees of a value: the kind of code it stands in, and its text.
Shown = tuple[str, str]
# Gives the value of a kind and a number: the same one for the same two.
Value = Callable[[str, int], str]


# ---------------------------------------------------------------------------
# A text in a cell
# ---------------------------------------------------------------------------


def _in_a_cell(value: Any) -> str:
    """The text that a cell shows: that of a span, with one backslash more before
    a `|` that has an odd run of them before it."""
    shown, run = "", 0
    for character in _on_one_line(value):
        if character == "|" and run % 2:
            shown += "\\"
        run = run + 1 if character == "\\" else 0
        shown += character
    return shown


def test_a_cell_shows_every_short_text():
    """Of a backtick, a space, `|`, a backslash, `a` and a line break. The cell
    holds one span, and the cells beside it hold what they held."""
    texts = _short_texts("` |\\a\n")
    assert len(texts) == 1 + 6 + 6**2 + 6**3 + 6**4 + 6**5

    for text in filter(None, texts):
        row = f"| left | {cell_span(text)} | right |"
        tokens = MARKDOWN.parse(f"| a | b | c |\n| --- | --- | --- |\n{row}\n")
        types = [token.type for token in tokens]
        assert (types.count("tr_open"), types[-1]) == (2, "table_close"), repr(text)
        cells = [
            [(part.type, part.content) for part in token.children or []]
            for token in tokens[types.index("tbody_open") :]
            if token.type == "inline"
        ]
        assert cells == [
            [("text", "left")],
            [("code_inline", _in_a_cell(text))],
            [("text", "right")],
        ], repr(text)

        # The parser asks only for one backslash before a `|`, so this asks the
        # row itself: the run is odd before each `|` of the text, and the four of
        # the row have none.
        runs = [len(run) for run in re.findall(r"(\\*)\|", row)]
        assert len(runs) == text.count("|") + 4, repr(text)
        assert runs.count(0) == 4, repr(text)
        assert all(run % 2 for run in runs if run), repr(text)


def test_what_a_cell_holds():
    """The text itself. Where there is no `|`, it is that of a span."""
    assert cell_span("a|b") == r"`a\|b`"
    assert cell_span(r"a\|b") == r"`a\\\|b`"
    assert cell_span(r"a\\|b") == r"`a\\\|b`"
    assert cell_span(r"a\\\|b") == r"`a\\\\\|b`"
    assert cell_span("||") == r"`\|\|`"
    assert cell_span("`|`") == r"`` `\|` ``"
    assert cell_span(" | ") == r"`  \|  `"
    assert cell_span("a\u2028|\n|") == r"`a \| \|`"
    assert cell_span(["|"]) == r"`['\|']`"
    for value in ("a", "a\\", "\\\\`", "  ", "`" * 20, "a\tb", None, 5):
        assert cell_span(value) == code_span(value)


def test_an_empty_text_leaves_a_cell_empty():
    assert cell_span("") == ""


# ---------------------------------------------------------------------------
# Reading the source of the two writers
# ---------------------------------------------------------------------------

# The function of a row of a table, and those of every other line.
IN_A_ROW = {"cell_span"}
IN_A_LINE = {"code_span", "code_block"}
# What it returns stands in a row.
RETURNS_A_CELL = "_get_top_issue_summary"
# The keys of this dict are texts of the report.
KEYED = "categories"

COUNT = "a count"
NUMBER = "a number, by its format"
WORD = "a word or a sign of JMo's own"
SEVERITY = "one of the five severities: any other ends the report with an error"
READ = "texts that this reader reads where they are made"
CUT = "a piece of a path, and each caller writes the result by a text function"

# What the reports write in no call of a text function: the function it stands in,
# the expression and the reason.
OWN_VALUES = {
    "write_markdown": {"atomic_write_text(p, body)": READ},
    "to_markdown_summary": {
        "UNFINISHED_NOTICE": "a sentence of JMo's own",
        "_unread_notice(unread_outputs)": READ,
        "_unread_notice(damaged, could_not_be_read=True)": READ,
        "_failed_targets_notice(failed_targets)": READ,
        "'\\n'.join(lines)": READ,
        "' | '.join(severity_badges)": READ,
        "', '.join(sev_parts)": READ,
        "sev_str": READ,
        "priority": READ,
        "top_issue": "`cell_span` of a rule with a count or without, or N/A",
        "', '.join(map(code_span, tool_names))": "each is a call of a text function",
        "_get_category_summary(findings)": READ,
        "categories.items": READ,
        "category": WORD,
        "emoji": WORD,
        "sev": SEVERITY,
        "max_sev": SEVERITY,
        "severity": SEVERITY,
        "total": COUNT,
        "count": COUNT,
        "i": COUNT,
        "total_tool": COUNT,
        "critical_priority": COUNT,
        "high_priority": COUNT,
        "medium_priority": COUNT,
        "low_priority": COUNT,
        "len(kev_findings)": COUNT,
        "len(high_epss_findings)": COUNT,
        "len(consensus_findings)": COUNT,
        "'s' if len(consensus_findings) > 1 else ''": WORD,
        "'s' if total_tool > 1 else ''": WORD,
        "'s' if count > 1 else ''": WORD,
        "priority_score:.0f": NUMBER,
        "epss * 100:.1f": NUMBER,
        "percentile * 100:.0f": NUMBER,
        "percentage:.0f": NUMBER,
    },
    "_unread_notice": {
        "', '.join(tools)": READ,
        "count": COUNT,
        "'s' if count > 1 else ''": WORD,
    },
    "_failed_targets_notice": {"', '.join(names)": READ},
    "_get_severity_emoji": {"SEV_EMOJI.get(severity, '⚪')": WORD},
    "_truncate_path": {"path": CUT, "path[:keep]": CUT, "path[-keep:]": CUT},
    "_get_top_issue_summary": {"count": COUNT},
    "_get_remediation_priorities": {
        "priorities[:5]": READ,
        "len(priorities)": COUNT,
        "count": COUNT,
        "'s' if count > 1 else ''": WORD,
        "high_secrets[0].get('severity', 'HIGH')": SEVERITY,
    },
    "_get_category_summary": {
        "defaultdict(int)": "no text yet",
        "dict(sorted(categories.items(), key=lambda x: x[1], reverse=True))": READ,
        "categories.items": READ,
    },
    "_unanalysed_section": {
        "'\\n'.join(lines)": READ,
        "len(files) or len(unanalysed)": COUNT,
        "cell_span(path) if path else '(run-level)'": "a call, or a fixed text for no path",
    },
    "write_policy_report": {
        "'\\n'.join(lines)": READ,
        "FRAMEWORK_TAGS_NOTICE": "two sentences of JMo's own",
        "status": WORD,
        "violations": COUNT,
        "warnings": COUNT,
        "i": COUNT,
        "len(policy_results)": COUNT,
        "result.violation_count": COUNT,
        "len(result.warnings)": COUNT,
    },
}


def _with_helpers(source: str, writer: str) -> dict[str, ast.FunctionDef]:
    """The function of this name, and each function of the source that it names or
    that one of them names."""
    parts = [x for x in ast.parse(source).body if isinstance(x, ast.FunctionDef)]
    functions = {function.name: function for function in parts}
    read: dict[str, ast.FunctionDef] = {}
    names = [writer]
    while names:
        name = names.pop()
        if name in functions and name not in read:
            read[name] = functions[name]
            found = ast.walk(functions[name])
            names += [node.id for node in found if isinstance(node, ast.Name)]
    return read


def _is_one_call(part: ast.AST, functions: set[str]) -> bool:
    """`name(...)` of one of these functions, or `{name(...)}` with no format and
    no conversion."""
    if isinstance(part, ast.FormattedValue):
        if (part.format_spec, part.conversion) != (None, -1):
            return False
        part = part.value
    called = part.func if isinstance(part, ast.Call) else None
    return isinstance(called, ast.Name) and called.id in functions


def _expression(part: ast.AST) -> str:
    """The source of an interpolation without its braces, or of anything else."""
    if not isinstance(part, ast.FormattedValue):
        return ast.unparse(part)
    form = getattr(part.format_spec, "values", [])
    return ":".join([ast.unparse(part.value), *(piece.value for piece in form)])


def _name_of(node: ast.AST | None) -> str | None:
    return node.id if isinstance(node, ast.Name) else None


def _appended_to(node: ast.AST) -> str | None:
    """`x` for the call `x.append(...)`."""
    called = node.func if isinstance(node, ast.Call) else None
    is_append = isinstance(called, ast.Attribute) and called.attr == "append"
    return _name_of(called.value) if is_append else None


def _holders(function: ast.FunctionDef) -> set[str]:
    """The names that hold texts of the report: `x` of each `x.append(...)` and of
    each `x += ...`."""
    nodes = list(ast.walk(function))
    added = [node.target for node in nodes if isinstance(node, ast.AugAssign)]
    return {*map(_appended_to, nodes), *map(_name_of, added)} - {None}


def _returned(function: ast.FunctionDef) -> list[ast.expr]:
    """What the function itself returns, and not a function inside it."""
    inside: list[ast.AST] = [*function.body]
    found = []
    while inside:
        node = inside.pop()
        if isinstance(node, ast.Return) and node.value:
            found.append(node.value)
        elif not isinstance(node, (ast.FunctionDef, ast.Lambda)):
            inside += ast.iter_child_nodes(node)
    return found


def _return_their_lines(functions: Iterable[ast.FunctionDef]) -> set[str]:
    """Those that return nothing but the lines they build, joined by line breaks.

    The reader judges each of these lines where it is built, so a call of such a
    function gives a text that is judged. A call of another function, one that
    is read too among them, gives a text that nobody has judged: `_truncate_path`
    returns a piece of a path as it is."""
    return {
        function.name
        for function in functions
        if (returned := {*map(ast.unparse, _returned(function))})
        and returned <= {f"'\\n'.join({name})" for name in _holders(function)}
    }


def _other_values(
    function: ast.FunctionDef, judged: Collection[str] = ()
) -> Iterator[tuple[int, str]]:
    """Line and expression of all that a function gives to a report in another way
    than as a fixed text, as one call of a text function or as one call of a
    function of `judged`.

    A text is what the function returns, what it appends to a list, each part of a
    list that it starts such a list with or adds to it, what it adds to a text, and
    a key of `KEYED`. Each other use of a name that holds such texts is named too."""
    parents = {
        child: node
        for node in ast.walk(function)
        for child in ast.iter_child_nodes(node)
    }
    holders = {KEYED, *_holders(function)}

    texts: list[ast.AST] = [*_returned(function)]
    for node in parents:
        if _appended_to(node):
            texts += [*node.args, *node.keywords]
        elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if node.value and holders & {*map(_name_of, targets)}:
                is_list = isinstance(node.value, ast.List)
                texts += node.value.elts if is_list else [node.value]
        elif isinstance(node, ast.Subscript) and _name_of(node.value) == KEYED:
            texts.append(node.slice)

    for text in texts:
        if isinstance(text, ast.Call) and _name_of(text.func) in judged:
            continue
        parts = text.values if isinstance(text, ast.JoinedStr) else [text]
        start = parts[0].value if isinstance(parts[0], ast.Constant) else ""
        is_row = function.name == RETURNS_A_CELL or str(start).startswith("|")
        for part in parts:
            fixed = isinstance(part, ast.Constant) and isinstance(part.value, str)
            if not fixed and not _is_one_call(part, IN_A_ROW if is_row else IN_A_LINE):
                yield text.lineno, _expression(part)

    for node, use in parents.items():
        if _name_of(node) in holders and isinstance(node.ctx, ast.Load):
            is_test = isinstance(use, (ast.If, ast.IfExp)) and use.test is node
            is_read = isinstance(use, ast.Subscript) and node.id == KEYED
            is_attribute = isinstance(use, ast.Attribute)
            is_append = is_attribute and _appended_to(parents[use]) == node.id
            if not (is_test or is_read or is_append):
                yield node.lineno, ast.unparse(use)


@pytest.mark.parametrize(
    "module,writer",
    [(basic_reporter, "write_markdown"), (policy_reporter, "write_policy_report")],
    ids=["SUMMARY.md", "POLICY_REPORT.md"],
)
def test_every_value_in_the_source_is_written_by_a_text_function(
    module: ModuleType, writer: str
):
    """Each `{...}` of a report is one call of a text function, that of a cell in a
    row of a table, or it is in the list above with its reason."""
    source = Path(module.__file__).read_text(encoding="utf-8")
    functions = _with_helpers(source, writer)
    judged = _return_their_lines(functions.values())
    found = [
        (name, line, expression)
        for name, function in functions.items()
        for line, expression in _other_values(function, judged)
    ]

    unlisted = [
        f"line {line}: {expression}"
        for name, line, expression in found
        if expression not in OWN_VALUES.get(name, {})
    ]
    assert unlisted == []
    listed = {(name, own) for name in functions for own in OWN_VALUES.get(name, {})}
    assert listed == {(name, expression) for name, _, expression in found}
    for name in IN_A_ROW | IN_A_LINE:
        own = getattr(markdown_text, name)
        assert getattr(module, name, own) is own


def test_the_list_names_the_functions_that_write_the_two_reports_and_no_other():
    """And of these, two return a text that is judged where it is built."""
    read: set[str] = set()
    judged: set[str] = set()
    for module, writer in (
        (basic_reporter, "write_markdown"),
        (policy_reporter, "write_policy_report"),
    ):
        source = Path(module.__file__).read_text(encoding="utf-8")
        functions = _with_helpers(source, writer)
        read |= {*functions}
        judged |= _return_their_lines(functions.values())
    assert read == {*OWN_VALUES}
    assert judged == {"to_markdown_summary", "_unanalysed_section"}


READABLE = """\
def built(rule):
    lines = [code_span(rule)]
    lines += ['a', f'- {code_span(rule)}', f'| {cell_span(rule)} |']
    return '\\n'.join(lines)
def cut(rule):
    return rule[:5]
def unread(rule):
    parts = [rule]
    return '\\n'.join(parts)
def half(rule):
    lines = []
    lines.append('a')
    if rule:
        return rule
    return '\\n'.join(lines)
def write(rule):
    lines = ['a', code_span(rule), f'- {code_span(rule)}', f'| {cell_span(rule)} |']
    lines.append(code_block(rule))
    lines += [code_span(rule), 'a', f'- {code_span(rule)}', f'| {cell_span(rule)} |']
    if lines:
        categories['a'] += 1
    text = built(rule)
    text += f'**a {code_span(rule)}**'
    text += built(rule)
    def order(rule):
        return rule
"""


def _others_in_write(source: str) -> list[tuple[int, str]]:
    functions = {x.name: x for x in ast.parse(source).body}
    judged = _return_their_lines(functions.values())
    return list(_other_values(functions["write"], judged))


@pytest.mark.parametrize(
    "statement",
    [
        "lines.append(rule)",
        "lines.append(f'- {rule}')",
        "lines.append('- ' + rule)",
        "lines.append('- %s' % rule)",
        "lines.append('- {}'.format(rule))",
        "lines.append(', '.join(rule))",
        "lines.append(f'- {code_span(rule) + rule}')",
        "lines.append(f'- {code_span(rule):.5}')",
        "lines.append(f'- {code_span(rule)!r}')",
        "lines.append(f'- {code_span(rule)[:5]}')",
        "lines.append(f'- {str(rule)}')",
        "lines.append(f'- {cell_span(rule)}')",
        "lines.append(f'| {code_span(rule)} |')",
        "lines.append(f'| {code_block(rule)} |')",
        "lines.append(f'| {rule} |')",
        "lines += [rule]",
        "lines += [f'- {rule}']",
        "lines += [code_span(rule), 'a', rule]",
        "lines += [f'| {code_span(rule)} |']",
        "lines += [NOTICE]",
        "lines += (rule,)",
        "lines += rule",
        "lines = lines + [rule]",
        "lines = [rule]",
        "lines = [*lines, rule]",
        "lines: list[str] = [rule]",
        "lines[0] = rule",
        "lines.extend([rule])",
        "lines.insert(0, rule)",
        "add = lines.append",
        "lines.append(lines.append)",
        "out = lines",
        "text += rule",
        "text += cut(rule)",
        "text += unread(rule)",
        "text += half(rule)",
        "text += order(rule)",
        "text += rule.built()",
        "text += built(rule) + rule",
        "text += built(rule)[:5]",
        "text += f'{built(rule)}'",
        "text = text + rule",
        "categories[rule] += 1",
        "categories = {rule: 1}",
        "categories.update({rule: 1})",
        "return rule",
        "return f'{rule}: {code_span(rule)}'",
    ],
)
def test_the_reader_of_the_source_names_a_value_written_another_way(statement: str):
    assert _others_in_write(READABLE) == []

    source = f"{READABLE}    {statement}\n"
    lines = {line for line, _ in _others_in_write(source)}
    assert lines == {source.count("\n")}


# ---------------------------------------------------------------------------
# Writing the two reports
# ---------------------------------------------------------------------------

# A rule that starts with this is longer than 40 characters, and is cut after it.
LONG = "L" * 41 + "."


def _findings(value: Value) -> list[dict[str, Any]]:
    """Findings that fill every section of SUMMARY.md, with `value(kind, n)` for
    each value of a finding that it shows as code."""

    def finding(severity: str, tags: str, rule: str, **others: Any) -> dict[str, Any]:
        return {"severity": severity, "tags": tags.split(), "ruleId": rule} | others

    def at(path: int, tool: int) -> dict[str, Any]:
        place = {"path": value("path", path), "startLine": 1}
        return {"location": place, "tool": {"name": value("tool", tool)}}

    known = {"is_kev": True, "kev_due_date": value("date", 1), "epss": 0.9}
    likely = {"priority": 50, "epss": 0.8, "epss_percentile": 0.9}
    long_rule = LONG + value("rule", 3)
    tools = [{"name": value("tool", n)} for n in (1, 3)]
    return [
        finding(
            "CRITICAL",
            "sast",
            value("rule", 1),
            **at(1, 1),
            priority={"priority": 95} | known,
        ),
        finding("HIGH", "dependency", value("rule", 2), **at(2, 2), priority=likely),
        finding("HIGH", "container iac", long_rule, **at(3, 2)),
        finding("HIGH", "container iac", long_rule, **at(3, 2)),
        finding("MEDIUM", "sast", value("rule", 4), **at(1, 1), detected_by=tools),
    ]


def _unanalysed(value: Value) -> list[tuple[str, str, str]]:
    """Two files that a tool could not read, and one item without a path."""
    paths = (value("path", 1), value("path", 2), "")
    return [(value("tool", n), paths[n - 1], value("reason", n)) for n in (1, 2, 3)]


def _unread(value: Value) -> list[dict[str, str]]:
    """Three files of two tools that no adapter reads."""
    return [{"tool": value("unread", n)} for n in (2, 1, 1)]


def _summary(folder: Path, value: Value, left_out: bool = False) -> str:
    """With `left_out`, the summary of a scan that left out two folders of an
    earlier one."""
    path = folder / "SUMMARY.md"
    if left_out:
        write_markdown(
            _findings(value),
            path,
            unanalysed=_unanalysed(value),
            left_out_folders=[value("folder", 1), value("folder", 2)],
            unread_outputs=_unread(value),
        )
    else:
        # Without the folders, so that the writer's own default is tested too.
        write_markdown(
            _findings(value),
            path,
            unanalysed=_unanalysed(value),
            unread_outputs=_unread(value),
        )
    return path.read_text(encoding="utf-8")


def _span(text: str) -> Shown:
    return "span", _on_one_line(text)


def _cell(text: str) -> Shown:
    return "span", _in_a_cell(text)


def _expected_summary(value: Value, left_out: bool = False) -> list[Shown]:
    """Each of those values as the summary shows it, from top to bottom."""
    folders = [value("folder", n) for n in (1, 2)] if left_out else []
    command = ["jmo report <results dir>"] if left_out else []

    def path(n: int) -> str:
        """A path of more than 50 characters has three dots in its middle."""
        text = value("path", n)
        return text if len(text) <= 50 else f"{text[:23]}...{text[-23:]}"

    def rule(n: int) -> str:
        return value("rule", n)

    def last_part(n: int) -> str:
        return rule(n).rpartition(".")[2]

    tools = {n: value("tool", n) for n in (1, 2, 3)}
    reasons = {n: value("reason", n) for n in (1, 2, 3)}
    return [
        *(_span(value("unread", 1)), _span(value("unread", 2))),
        *(_cell(path(1)), _cell(last_part(1))),
        *(_cell(path(3)), _cell(last_part(3))),
        *(_cell(path(2)), _cell(last_part(2))),
        *(_span(rule(1)), _span(value("date", 1)), _span(path(1))),
        *(_span(rule(2)), _span(path(2))),
        *(_span(rule(4)), _span(tools[1]), _span(tools[3]), _span(path(1))),
        *(_span(tools[2]), _span(tools[1]), _span(tools[3])),
        _span(last_part(3)),
        *(_span(last_part(3)), _span(LONG + rule(3))),
        *(_span(rule(1)), _span(rule(2)), _span(rule(4))),
        *(_span(text) for text in command + folders),
        *(_cell(tools[1]), _cell(value("path", 1)), _cell(reasons[1])),
        *(_cell(tools[2]), _cell(value("path", 2)), _cell(reasons[2])),
        *(_cell(tools[3]), _cell(reasons[3])),
    ]


def _violations(value: Value) -> list[dict[str, Any]]:
    names = [value("name", 1), value("name", 2)]
    nested = {"names": names, value("field", 1): {"line": 1}}
    return [{"path": value("place", 1), "in": nested}, {"path": value("place", 2)}]


def _policy_report(folder: Path, value: Value) -> str:
    """Of one policy with two violations and one with two warnings, with
    `value(kind, n)` for each value of a result that the report shows as code."""
    path = folder / "POLICY_REPORT.md"
    failed, passed = value("policy", 1), value("policy", 2)
    warnings = [value("warning", 1), value("warning", 2)]
    results = {
        passed: PolicyResult(
            passed, True, warnings=warnings, message=value("message", 2)
        ),
        failed: PolicyResult(
            failed, False, _violations(value), message=value("message", 1)
        ),
    }
    write_policy_report(results, path)
    return path.read_text(encoding="utf-8")


def _expected_policy_report(value: Value) -> list[Shown]:
    """Each of those values as the report shows it, from top to bottom."""
    blocks = [json.dumps(violation, indent=2) for violation in _violations(value)]
    return [
        *(_cell(value("policy", 1)), _cell(value("message", 1))),
        *(_cell(value("policy", 2)), _cell(value("message", 2))),
        _span(value("policy", 1)),
        *(("block", f"{block}\n") for block in blocks),
        _span(value("policy", 2)),
        *(_span(value("warning", 1)), _span(value("warning", 2))),
    ]


REPORTS = {
    "SUMMARY.md": (_summary, _expected_summary),
    "SUMMARY.md-folders-left-out": (
        partial(_summary, left_out=True),
        partial(_expected_summary, left_out=True),
    ),
    "POLICY_REPORT.md": (_policy_report, _expected_policy_report),
}


def _shown(markdown: str) -> list[Shown]:
    """What stands in code, from top to bottom."""
    kinds = {"code_inline": "span", "code_block": "block"}
    tokens = _all(MARKDOWN.parse(markdown))
    return [(kinds[t.type], t.content) for t in tokens if t.type in kinds]


def _ends_of_cells(markdown: str) -> list[int]:
    """How many `|` end a cell in each row, for a reader that takes a backslash
    and the character after it as a pair."""
    rows = [line for line in markdown.split("\n") if line.startswith("|")]
    return [re.sub(r"\\.", "", row).count("|") for row in rows]


def _plain(kind: str, n: int) -> str:
    return f"{kind}{n}"


MARKUP = {
    "link": "[x](https://example.test/a)",
    "image": "![x](https://example.test/a.png)",
    "bare-link": "https://example.test/a",
    "bare-host": "www.example.test",
    "image-tag": '<img src="https://example.test/a.png">',
    "script-tag": "<script>a</script>",
    "link-tag": '<a href="https://example.test">x</a>',
    "details-end-tag": "</details>",
    "code-end-tag": "</code>",
    "comment": "<!--",
    "name": "@name",
    "number": "#1",
    "number-with-prefix": "GH-1",
    "number-with-repository": "owner/repo#1",
    "commit-id": "0123456789abcdef0123456789abcdef01234567",
    "emoji": ":smile:",
    "heading": "x\n# heading",
    "item": "x\n- item",
    "quote": "x\n> quote",
    "rule": "x\n---",
    "line-with-slash": "x\n/x",
    "blank-line": "x\n\ny",
    "fence": "x\n```\ny",
    "all-lines": "x\n# heading\n- item\n> quote\n---\n/x\n\n```\n",
    "pipe": "a|b",
    "pipe-after-backslash": "a\\|b",
    "pipe-after-two-backslashes": "a\\\\|b",
    "last-backslash": "a\\",
    "star": "*x*",
    "underscore": "_x_",
    "bold": "**x**",
    "code": "`x`",
    "backticks": "`x` y `z`",
    "entity": "&amp;",
    "many-backticks": "`" * 10_000,
}


@pytest.mark.parametrize("text", MARKUP.values(), ids=MARKUP)
@pytest.mark.parametrize("report", REPORTS)
def test_markup_in_a_value_is_shown_as_text(tmp_path: Path, report: str, text: str):
    """The report of values with markup is built as the report of plain values is,
    and shows each value, cut where the report cuts it, in its place and nowhere
    else."""
    write, expected = REPORTS[report]
    written: set[tuple[str, int]] = set()
    looked_for: set[tuple[str, int]] = set()

    def markup(kind: str, n: int) -> str:
        """Another text for another number: findings are grouped by their values."""
        return text if n == 1 else f"{text}{n}"

    def noted(notes: set[tuple[str, int]]) -> Value:
        return lambda kind, n: notes.add((kind, n)) or _plain(kind, n)

    plain, marked = write(tmp_path, noted(written)), write(tmp_path, markup)

    assert _shown(plain) == expected(noted(looked_for))
    assert looked_for == written
    assert _shown(marked) == expected(markup)
    tokens = list(_all(MARKDOWN.parse(marked)))
    assert _shape(tokens) == _shape(_all(MARKDOWN.parse(plain)))
    types = {token.type for token in tokens}
    assert not types & {"link_open", "image", "html_inline", "html_block"}

    # The text itself: the lines, the ends of the cells and the delimiters.
    assert marked.count("\n") == plain.count("\n")
    assert _ends_of_cells(marked) == _ends_of_cells(plain)
    lines = [line for line in marked.split("\n") if not line.startswith("    ")]
    assert "`" * 10 not in "\n".join(lines)


@pytest.mark.parametrize(
    "left_out", [False, True], ids=["nothing-left-out", "folders-left-out"]
)
@pytest.mark.parametrize(
    "kind,n,text",
    [
        pytest.param("path", 1, f"{'a' * 20}{'`' * 6}b{'`' * 6}{'c' * 20}", id="path"),
        pytest.param("path", 1, f"{'a' * 22}``{'b' * 9}``{'c' * 22}", id="path-end"),
        # A run that is made shorter first lets another piece of the path in.
        pytest.param("path", 1, f"{'`' * 9}{'a' * 14}{'b' * 40}", id="path-long-run"),
        pytest.param("path", 1, f"{'a' * 22}\\|{'b' * 40}", id="path-backslash"),
        pytest.param("path", 1, f"{'a' * 40}\\|{'b' * 22}", id="path-pipe"),
        pytest.param("rule", 1, "a`.b`c", id="rule"),
        pytest.param("rule", 3, "a``.`b", id="long-rule"),
    ],
)
def test_a_value_is_cut_before_it_is_written_as_code(
    tmp_path: Path, kind: str, n: int, text: str, left_out: bool
):
    """So no cut falls inside a delimiter, and the characters of the value itself
    are counted."""

    def value(*place: Any) -> str:
        return text if place == (kind, n) else _plain(*place)

    summary = _summary(tmp_path, value, left_out)
    assert _shown(summary) == _expected_summary(value, left_out)
    assert _shown(summary) != _expected_summary(_plain, left_out)


# ---------------------------------------------------------------------------
# What stays, and the values that are no text
# ---------------------------------------------------------------------------

PLAIN_SUMMARY = """\
# Security Summary

> **Not every tool output could be read**, so this summary lacks what these hold: \
`unread1` (2 files), `unread2` (1 file). JMo has no adapter that reads them; scan again \
into a new results directory for a report of the scanners it has now.

Total findings: 5 | 🔴 1 CRITICAL | 🔴 3 HIGH | 🟡 1 MEDIUM

## Top Risks by File

| File | Findings | Severity | Top Issue |
|------|----------|----------|-----------|
| `path1` | 2 | 🔴 CRITICAL | `rule1` |
| `path3` | 2 | 🔴 HIGH | `rule3` (2×) |
| `path2` | 1 | 🔴 HIGH | `rule2` |

## By Severity

- 🔴 CRITICAL: 1
- 🔴 HIGH: 3
- 🟡 MEDIUM: 1
- ⚪ LOW: 0
- 🔵 INFO: 0

## Priority Analysis (EPSS/KEV)

Real-world exploit intelligence to focus on actual threats:

### ⚠️ CISA KEV: 1 Actively Exploited

These CVEs are being exploited in the wild **right now**:

- 🔴 `rule1` (Priority: 95/100, Due: `date1`)
  - File: `path1`

### 📊 High Exploit Probability: 1 CVEs

CVEs with >50% probability of being exploited in the next 30 days:

- 🔴 `rule2` (EPSS: 80.0%, 90th percentile)
  - File: `path2`

### Priority Distribution

- 🔴 Critical Priority (≥80): 1
- 🟠 High Priority (60-79): 0
- 🟡 Medium Priority (40-59): 1
- ⚪ Low Priority (<40): 0

## Cross-Tool Consensus

Found 1 issue confirmed by multiple tools (Phase 2 deduplication):

- 🟡 `rule4` (MEDIUM) - detected by 2 tools: `tool1`, `tool3`
  - File: `path1`

## By Tool

- `tool2`: 3 findings (🔴 3 HIGH)
- `tool1`: 2 findings (🔴 1 CRITICAL, 🟡 1 MEDIUM)
- `tool3`: 1 finding (🟡 1 MEDIUM)

## Remediation Priorities

1. **Fix `rule3`** (2 findings) → Review container security best practices
2. **Harden IaC configurations** (2 findings) → Apply security templates
3. **Address 1 code security issue** → Review SAST findings
4. **Update vulnerable dependencies** (1 CRITICAL/HIGH CVE) → Run package updates

## By Category

- 🔧 Code Quality: 2 findings (40% of total)
- 🐳 IaC/Container: 2 findings (40% of total)
- 🛡️ Vulnerabilities: 1 finding (20% of total)

## Top Rules

- `rule3`: 2 (full: `{long}rule3`)
- `rule1`: 1
- `rule2`: 1
- `rule4`: 1

## Files that could not be analysed

2 item(s) a tool reported it could not read. These are **not** clean results - they \
were never scanned, and any finding they contain is absent from this report.

| Tool | Path | Reason |
| --- | --- | --- |
| `tool1` | `path1` | `reason1` |
| `tool2` | `path2` | `reason2` |
| `tool3` | (run-level) | `reason3` |
"""

PLAIN_POLICY_REPORT = """\
# Policy-as-Code Evaluation Report

Evaluated 2 policies against security findings.

Framework tags are a reference to help you find related requirements. They are not \
an official compliance assessment or certification.

## Summary

| Policy | Status | Violations | Warnings | Message |
|--------|--------|-----------|----------|---------|
| `policy1` | ❌ FAILED | 2 | 0 | `message1` |
| `policy2` | ✅ PASSED | 0 | 2 | `message2` |

## `policy1`

### Violations (2)

#### Violation 1

    {
      "path": "place1",
      "in": {
        "names": [
          "name1",
          "name2"
        ],
        "field1": {
          "line": 1
        }
      }
    }


#### Violation 2

    {
      "path": "place2"
    }


## `policy2`

### Warnings (2)

- `warning1`
- `warning2`
"""


def test_the_reports_of_plain_values(tmp_path: Path):
    """The headings, the counts, the order of the sections and JMo's own sentences
    stand as they did, and the summary on disk is what its two functions return."""
    summary = _summary(tmp_path, _plain)
    assert summary == PLAIN_SUMMARY.replace("{long}", LONG)
    unanalysed = basic_reporter._unanalysed_section(_unanalysed(_plain))
    body = to_markdown_summary(_findings(_plain), unread_outputs=_unread(_plain))
    assert summary == body + unanalysed
    assert _policy_report(tmp_path, _plain) == PLAIN_POLICY_REPORT


NEXT_HEADING = "## Files that could not be analysed\n"
PLAIN_SUMMARY_WITH_FOLDERS_LEFT_OUT = PLAIN_SUMMARY.replace(
    NEXT_HEADING,
    """\
## Results folders left out

An earlier scan wrote these folders, and what it found there is not in this summary. \
`jmo report <results dir>` reports every folder. Delete a folder that you no longer need.

- `folder1`
- `folder2`

"""
    + NEXT_HEADING,
)


def test_the_reports_of_plain_values_with_folders_left_out(tmp_path: Path):
    """The section of the folders comes between two others, and changes neither."""
    summary = _summary(tmp_path, _plain, left_out=True)
    assert summary == PLAIN_SUMMARY_WITH_FOLDERS_LEFT_OUT.replace("{long}", LONG)
    unanalysed = basic_reporter._unanalysed_section(_unanalysed(_plain))
    body = to_markdown_summary(
        _findings(_plain),
        left_out_folders=["folder1", "folder2"],
        unread_outputs=_unread(_plain),
    )
    assert summary == body + unanalysed
    assert _policy_report(tmp_path, _plain) == PLAIN_POLICY_REPORT


SUMMARY_WITH_FOLDERS_LEFT_OUT = """\
# Security Summary

Total findings: 0

## By Severity

- 🔴 CRITICAL: 0
- 🔴 HIGH: 0
- 🟡 MEDIUM: 0
- ⚪ LOW: 0
- 🔵 INFO: 0

## Top Rules


## Results folders left out

An earlier scan wrote these folders, and what it found there is not in this summary. \
`jmo report <results dir>` reports every folder. Delete a folder that you no longer need.

- `individual-repos/unknown`
- `` individual-repos/a`<b> ``

## Files that could not be analysed

1 item(s) a tool reported it could not read. These are **not** clean results - they \
were never scanned, and any finding they contain is absent from this report.

| Tool | Path | Reason |
| --- | --- | --- |
| `tool1` | `path1` | `reason1` |
"""


def test_the_summary_with_two_folders_left_out(tmp_path: Path):
    """Its section comes last, before the one of the files not analysed, and shows
    each name as text."""
    path = tmp_path / "SUMMARY.md"
    write_markdown(
        [],
        path,
        unanalysed=_unanalysed(_plain)[:1],
        left_out_folders=["individual-repos/unknown", "individual-repos/a`<b>"],
    )
    assert path.read_text(encoding="utf-8") == SUMMARY_WITH_FOLDERS_LEFT_OUT


REMOVE_ONE = (
    "1. **Remove 1 known malicious package** → Remove it and replace every secret its "
    "machines held"
)
MALWARE = {"ruleId": "MAL-2024-1", "severity": "CRITICAL", "tags": ["vulnerability"]}
VULNERABLE = {"ruleId": "CVE-1", "severity": "HIGH", "tags": ["vulnerability"]}


def _priorities(*findings: dict[str, Any]) -> list[str]:
    """The lines of the summary's list of what to do first."""
    summary = to_markdown_summary([*findings])
    section = summary.partition("## Remediation Priorities\n\n")[2]
    return section.partition("\n\n")[0].split("\n")


def test_a_malicious_package_is_to_be_removed_and_not_updated():
    """Also when only an alias says that it is one (#1984)."""
    assert _priorities(MALWARE) == [REMOVE_ONE]
    by_alias = VULNERABLE | {"dependency": {"aliases": ["MAL-2024-1"]}}
    assert _priorities(by_alias) == [REMOVE_ONE]


def test_a_vulnerable_package_beside_a_malicious_one_is_still_to_be_updated():
    assert _priorities(VULNERABLE, MALWARE) == [
        REMOVE_ONE,
        "2. **Update vulnerable dependencies** (1 CRITICAL/HIGH CVE) → Run package "
        "updates",
    ]


def test_two_malicious_packages_are_counted():
    assert _priorities(MALWARE, MALWARE | {"ruleId": "MAL-2024-2"}) == [
        "1. **Remove 2 known malicious packages** → Remove them and replace every "
        "secret their machines held"
    ]


def test_a_malicious_package_comes_first_in_a_full_list():
    """The last of the five lines makes room, and no other."""
    tags = ["secret", "docker", "terraform", "sast", "vulnerability"]
    others = [{"ruleId": t, "severity": "HIGH", "tags": [t]} for t in tags]
    before = _priorities(*others)
    assert len(before) == 5
    kept = [f"{n}{line[1:]}" for n, line in enumerate(before[:4], start=2)]
    assert _priorities(*others, MALWARE) == [REMOVE_ONE, *kept]


@pytest.mark.parametrize("severity", ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"])
def test_each_of_the_five_severities_is_plain(severity: str):
    finding = _findings(_plain)[-1] | {"severity": severity}
    lines = to_markdown_summary([finding]).split("\n")
    emoji = basic_reporter.SEV_EMOJI[severity]
    assert f"| `path1` | 1 | {emoji} {severity} | `rule4` |" in lines
    assert (
        f"- {emoji} `rule4` ({severity}) - detected by 2 tools: `tool1`, `tool3`"
        in lines
    )
    assert f"- `tool3`: 1 finding ({emoji} 1 {severity})" in lines


@pytest.mark.parametrize("severity", ["BLOCKER", "high", "", None, "a|b"])
def test_another_severity_still_ends_the_summary_with_an_error(severity: Any):
    """So no other value stands where the summary writes a severity."""
    finding = _findings(_plain)[-1] | {"severity": severity}
    with pytest.raises(ValueError, match="not in list"):
        to_markdown_summary([finding])


def test_a_finding_without_a_severity_is_written_as_info():
    finding = _findings(_plain)[-1]
    del finding["severity"]
    summary = to_markdown_summary([finding])
    assert "| `path1` | 1 | 🔵 INFO | `rule4` |" in summary.split("\n")
    assert summary == to_markdown_summary([finding | {"severity": "INFO"}])


@pytest.mark.parametrize("path", ["", None], ids=repr)
def test_an_item_without_a_path_is_run_level(tmp_path: Path, path: Any):
    """And the count above the table counts only the item that has one."""
    file = tmp_path / "SUMMARY.md"
    write_markdown([], file, unanalysed=[("t", path, "a"), ("u", "p", "b")])
    summary = file.read_text(encoding="utf-8")
    rows = [line for line in summary.split("\n") if line.startswith("| `")]
    assert rows == ["| `t` | (run-level) | `a` |", "| `u` | `p` | `b` |"]
    assert "\n1 item(s) a tool reported it could not read." in summary


@pytest.mark.parametrize("value", [None, 5, ["a|b"]], ids=str)
def test_a_value_that_is_no_text_is_written_in_its_text_form(
    tmp_path: Path, value: Any
):
    """A policy's message, the reason of an item that was not analysed and the name
    of a tool under "Cross-Tool Consensus". Before they were written as code, each of
    these reports ended with an error. That they are written now is an accepted
    change."""
    text = str(value).replace("|", "\\|")
    path = tmp_path / "report.md"

    write_policy_report({"p": PolicyResult("p", True, message=value)}, path)
    rows = path.read_text(encoding="utf-8").split("\n")
    assert f"| `p` | ✅ PASSED | 0 | 0 | `{text}` |" in rows

    write_markdown([], path, unanalysed=[("t", "", value)])
    rows = path.read_text(encoding="utf-8").split("\n")
    assert f"| `t` | (run-level) | `{text}` |" in rows

    # The name is a key of a dict, too, so one that is a list still ends the report.
    if not isinstance(value, list):
        finding = _findings(_plain)[-1]
        finding["detected_by"] = [{"name": value}, {"name": "t"}]
        assert f"by 2 tools: `{text}`, `t`\n" in to_markdown_summary([finding])

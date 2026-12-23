"""The diff examples read what the product writes, and none of them changes unseen.

Users copy these gates into their pipelines, and `jq` does not fail on a key that an
object lacks: it prints `null`, or the default after `//`. The Jenkins gate read
`.statistics.new.CRITICAL // 0`, a key `jmo diff` has never written, so it counted 0
new findings in every build and nobody saw it. (A path through an array that is
missing, such as `.findings[].id`, would have been seen: there `jq` stops with an
error.) The guide's release gate read a `diff.json` that its own command did not write
(#1995).

Guarantees 2 and 3 are about the five files as #1995 left and pinned them. After a pin
is renewed, the same checks run on the new text as help, and can miss a fault in it.

What this test guarantees:

1. No change to one of the five files gets through unseen: the test fails until
   someone renews the file's pin. The five are fixed: they are named a second time,
   apart from `PINS`, so a row that is missing there fails too. (Whether the lines of a
   file end in LF or CRLF is no change, so that a Windows checkout has the same pins.)
2. On the five files as pinned, every plain path of every `jq` filter exists in a
   document that the product's code built, of the kind its writer writes. There are
   three kinds: the `findings.json` of a scan, a comparison of two results directories,
   and a comparison of two stored scans.
3. On the five files as pinned, the reader finds for every file a `jq` call reads a
   command above it that writes that file as JSON of that kind, and it finds no tool
   name that the product rejects. The product's parser accepts every `jmo history`
   command in the shell examples of `diff-workflows.md`, and each query there runs on a
   database that the product's code made.

What it does not do:

- It does not judge a changed example. Its reader knows the common forms of shell, YAML,
  Groovy and a Python argument list, and is not one of those languages: after a change
  it can miss a fault. That is why a change needs a person, and the pin makes sure that
  there is one.
- It does not run the examples, in Jenkins, GitHub Actions, GitLab or anywhere else, and
  it runs no `jq`.
- It does not see whether a path that exists holds the number the example's words say.

Checklist for a changed example, which a failing pin prints. For each `jq` call that the
change touches or could affect:

- the file it reads is written above it, in the same example, by a command that runs
  before it and writes JSON (`--format json`, or a scan's `findings.json`);
- each path exists in what that command writes (a comparison of stored scans has fewer
  fields than one of directories);
- every tool after `--tools` is one that `jmo scan` accepts today;
- the number read is the one that the example's words and its gate mean;
- nothing between the writer and the read moves or replaces the file, or changes the
  folder;
- each `jmo history` command is one that the product accepts;
- the Python that the example runs in is one that the product supports
  (`requires-python` in `pyproject.toml`).

Then run this test, and only then replace the digest.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import re
import shlex
import sqlite3
from collections.abc import Iterator
from contextlib import closing
from itertools import takewhile
from pathlib import Path
from posixpath import normpath
from typing import Any, NamedTuple
from unittest.mock import patch

import pytest
import yaml

from scripts.cli import diff_commands, jmo
from scripts.cli.scan_orchestrator import ScanConfig, ScanOrchestrator
from scripts.core.compliance_mapper import enrich_finding_with_compliance
from scripts.core.diff_engine import DiffEngine
from scripts.core.history_db import init_database, store_scan
from scripts.core.reporters.basic_reporter import write_json
from scripts.core.reporters.diff_json_reporter import write_json_diff
from scripts.core.scan_timings import Reason
from tests.scan_records import TARGET, failed, ran, write_scan

DOCS = Path(__file__).resolve().parents[2] / "docs"
PARSER = jmo.build_parser()

# The SHA-256 of each file, with CRLF read as LF. Renew one only after the checklist.
PINS = {
    "examples/Jenkinsfile": "2c230778423c84451a655d9b9d400b8f1f3e8036fa97a779d77ec8a3df91202c",
    "examples/github-actions-diff.yml": "9e76b877805460cc8cfa1bb2e2f2859de5daa96c03dcc7eafd465e2b1c2fcce1",
    "examples/gitlab-ci-diff.yml": "b40ec2b1b72d2eff430be828c36b4095d8385e61057d4e97144082911c2c1ba2",
    "examples/diff-workflows.md": "e8120ba95086f6cfe3d4e90c9eee42ecaa81aea3a8f9815ebbeee77d6c9bc512",
    "DIFF_GUIDE.md": "5fdb5c6f407f73df789e69bc47ea6eed9f63e876dc2b386de482f65120494806",
}
CHECKLIST = "Checklist" + (__doc__ or "").partition("\nChecklist")[2]

# The line that starts an example: a GitLab job, a use case, a section of the guide. The
# other two files are one example each. Per example and not per file, because three
# other examples of the guide do write a `diff.json`.
EXAMPLE_STARTS = {
    "examples/gitlab-ci-diff.yml": r"[\w-]+:$",
    "examples/diff-workflows.md": r"## ",
    "DIFF_GUIDE.md": r"#{2,3} ",
}

# Commands with the word `jq` that read no JSON file, and why.
NOT_A_READ = {
    "apt-get install -y git curl jq": "installs jq",
    "jq -Rs .": "turns the Markdown report into a JSON string",
}

# Filters that `paths_of` does not take apart, because they select from a list, with
# the path each one reads. That path is looked up like any other.
_NEW_OWASP = "[.new_findings[] | select(.compliance.owaspTop10_2021 != null)]"
READ_BY_HAND = {
    _NEW_OWASP: [".new_findings[].compliance.owaspTop10_2021"],
    f"{_NEW_OWASP} | length": [".new_findings[].compliance.owaspTop10_2021"],
}

FINDINGS = "summaries/findings.json"  # `jmo scan` writes it into its --results-dir

# `.a.b`, `.a.b // 0`, a sum of paths or of defaults in brackets, and such a sum
# compared with a number.
_NUMBER = r"-?\d+(?:\.\d+)?"
_PATH = r"\.[A-Za-z_]\w*(?:\[\])?(?:\.[A-Za-z_]\w*(?:\[\])?)*"
_DEFAULTED = rf'{_PATH} // (?:{_NUMBER}|"[^"]*"|null)'
_TERM = rf"(?:{_PATH}|\({_DEFAULTED}\))"
_SUM = rf"{_TERM}(?: \+ {_TERM})*(?: (?:[<>]=?|[!=]=) {_NUMBER})?"
_PLAIN = re.compile(rf"{_DEFAULTED}|{_SUM}")

_FENCED = re.compile(r"^```(bash|python)\n(.*?)^```$", re.MULTILINE | re.DOTALL)
_YAML_SCRIPTS = {"run", "script", "before_script", "after_script"}
# A string first, so that the `/*` of a pattern such as 'results/**/*' opens no comment.
_GROOVY = re.compile(
    r'"""(?:\\.|[^\\])*?"""'
    r'|"(?:\\.|[^"\\\n])*"'
    r"|'(?:\\.|[^'\\\n])*'"
    r"|//[^\n]*|/\*.*?\*/",
    re.DOTALL,
)
# The words of a shell that stand before a command and are no part of it.
_KEYWORDS = {"if", "while", "until", "then", "do", "else", "elif", "!"}
# Not `-n`, `-R` or `-s`: with those, `jq` does not read each file as one document.
_JQ_FLAG = re.compile(r"-[acCejMrS]+|--(?:raw-output|compact-output|exit-status)")


class Script(NamedTuple):
    first: int  # its first line, or the one it is folded from
    text: str
    folded: bool = False  # by YAML: no line of the text is known to be one of the file


class Command(NamedTuple):
    number: int
    where: str
    words: list[str]


class Read(NamedTuple):
    where: str
    filter: str
    file: str
    written_as: str | None  # a kind of `documents`, or None: not as JSON, or not at all


def paths_of(jq_filter: str) -> list[str] | None:
    """The paths a filter reads, or None for a filter of a form this does not know."""
    if jq_filter in READ_BY_HAND:
        return READ_BY_HAND[jq_filter]
    if not _PLAIN.fullmatch(jq_filter):
        return None
    return re.findall(
        _PATH, re.sub(r'"[^"]*"', "", jq_filter)
    )  # not in a quoted default


def yaml_scripts(node: yaml.Node | None, key: str = "") -> Iterator[Script]:
    """The scripts of a YAML document. The YAML parser itself folds the lines of a
    plain or `>` scalar into one, and keeps those of a `|` scalar apart."""
    if isinstance(node, yaml.MappingNode):
        for name, value in node.value:
            yield from yaml_scripts(value, name.value)
    elif isinstance(node, yaml.SequenceNode):
        for item in node.value:
            yield from yaml_scripts(item, key)
    elif isinstance(node, yaml.ScalarNode) and key in _YAML_SCRIPTS:
        start, literal = node.start_mark.line + 1, node.style == "|"
        folded = not literal and node.end_mark.line >= start
        yield Script(start + literal, node.value, folded)


def fenced(language: str, text: str) -> Iterator[Script]:
    """The blocks of a guide in one language, each with its first line."""
    for block in _FENCED.finditer(text):
        if block[1] == language:
            yield Script(text.count("\n", 0, block.start(2)) + 1, block[2])


def groovy_strings(text: str, *, scripts: bool) -> Iterator[Script]:
    """The strings of a Jenkinsfile that stand in no comment: the `sh` scripts, or
    all the others."""
    for match in _GROOVY.finditer(text):
        quotes = 3 if match[0].startswith('"""') else 1
        before = text[max(0, match.start() - 20) : match.start()]
        is_script = quotes == 3 and re.search(r"\b(?:sh[\s(]+|script:\s*)\Z", before)
        if not match[0].startswith("/") and bool(is_script) is scripts:
            first = text.count("\n", 0, match.start()) + 1
            yield Script(first, match[0][quotes:-quotes])


def scripts_of(name: str, text: str) -> Iterator[Script]:
    """Each shell script of a file."""
    if name.endswith(".md"):
        return fenced("bash", text)
    if name.endswith(".yml"):
        return yaml_scripts(yaml.compose(text))
    return groovy_strings(text, scripts=True)


def plain_shell(line: str) -> str:
    """The line without its comment, and with each `$( )` moved out of the double
    quotes around it, so that the command inside can be read: `"a $(b) c"` becomes
    `"a "$(b)" c"`. To a shell the two differ: it splits the output of the second."""
    code, inside = "", [""]
    for part in re.findall(r"\\.|\$\(|[^\\$#\"'()]+|.", line):
        within = inside[-1]
        if within == "'":
            if part.endswith("'"):
                inside.pop()
        elif part == '"':
            if within == '"':
                inside.pop()
            else:
                inside.append('"')
        elif part == "$(":
            inside.append('$("' if within == '"' else "$(")
            part = '"$(' if within == '"' else part
        elif within != '"':
            if part == "#" and (not code or code[-1] in " \t;&|()"):
                break
            if part in ("'", "("):
                inside.append(part)
            elif part == ")" and len(inside) > 1 and inside.pop() == '$("':
                part = ')"'
        code += part
    return code


def split(code: str) -> Iterator[list[str]]:
    """The words of each command on a line."""
    code = re.sub(r"(?<!\S)\d(?=[<>])", "", code)  # the 2 of `2>`
    lexer = shlex.shlex(code, posix=True, punctuation_chars=True)
    lexer.whitespace_split, lexer.commenters = True, ""
    try:
        tokens = iter([*lexer, ";"])
    except ValueError:  # a quotation that goes on in the next line
        return
    words: list[str] = []
    for token in tokens:
        if not token or set(token) - set("();<>|&"):
            if words or token not in _KEYWORDS:
                words.append(token)
        elif set(token) & set("<>"):
            next(tokens, None)  # what it reads from or writes to
        elif words:
            yield words
            words = []


def commands_of(name: str, text: str) -> Iterator[Command]:
    """Each command with `jq` or `jmo` in it. Only a `\\` at its end carries a line on."""
    for script in scripts_of(name, text):
        lines = enumerate(script.text.split("\n"), script.first)
        for number, line in lines:
            while (code := plain_shell(line)).endswith("\\"):
                line = line[:-1] + next(lines, (0, ""))[1]
            if re.search(r"\b(?:jq|jmo)\b", code):
                number = script.first if script.folded else number
                where = f"docs/{name}:{number}"
                if script.folded:
                    where += ", inside the YAML text that is folded from this line on"
                for words in split(code):
                    yield Command(number, where, words)


class _Starts(Exception):
    """`jmo diff` has passed its own checks and starts to compare."""


def has_its_inputs(args: argparse.Namespace) -> bool:
    """Whether the product finds in a command what it needs before it writes: its own
    checks, stopped where the work would start."""
    if args.cmd == "scan":
        # A target that is not on this machine is none, so an example that names one
        # fails here though it is right. The examples scan `.` alone.
        scan = ScanOrchestrator(ScanConfig(tools=["trivy"], results_dir=Path("r")))
        return not scan.discover_targets(args).is_empty()
    with patch.object(diff_commands, "DiffEngine", side_effect=_Starts):
        try:
            diff_commands.cmd_diff(args)
        except _Starts:
            return True
    return False


def output_of(where: str, words: list[str]) -> dict[str, str | None]:
    """The file that a `jmo scan` or `jmo diff` writes, and what it holds. A word that
    jmo's parser does not know may only be a variable, such as `${toolsArg}`."""
    try:
        args, unknown = PARSER.parse_known_args(words[1:])
    except SystemExit:
        return {}
    if args.cmd not in ("scan", "diff"):
        return {}
    # To discover its targets, the product makes the `--dest` folder and clones into it.
    assert not getattr(args, "tsv", None), (
        f"{where}: this test does not judge a scan with `--tsv`, because it would clone. "
        "Show the scan with `--repo`, or teach the test to judge it (`output_of`)."
    )
    if not has_its_inputs(args):
        return {}
    if any(not word.startswith("$") for word in unknown):
        return {}
    if args.cmd == "scan":
        return {normpath(f"{args.results_dir}/{FINDINGS}"): "findings"}
    kind = "diff" if args.directories else "stored diff"
    holds_json = args.format == "json"  # without --format it is Markdown
    return {normpath(args.output): kind if holds_json else None} if args.output else {}


def jq_call(words: list[str]) -> tuple[str, list[str]] | None:
    """The filter of a `jq` command and every file it reads. None for a call of any
    other form, such as one that reads standard input."""
    plain, rest = [], words[1:]
    while rest:
        word = rest.pop(0)
        if word in ("--arg", "--argjson"):
            if len(rest) < 2:
                return None
            del rest[:2]  # a name and a value
        elif not word.startswith("-"):
            plain.append(word)
        elif not _JQ_FLAG.fullmatch(word):
            return None
    return (plain[0], plain[1:]) if words[0] == "jq" and len(plain) > 1 else None


def reads_in(name: str, text: str, starts: str | None = None) -> list[Read]:
    """Every file that a `jq` call reads. A call that cannot be read stops the test."""
    lines = list(enumerate(text.split("\n"), 1))
    begins = [number for number, line in lines if starts and re.match(starts, line)]
    unread = (
        "{}: this test does not read the syntax around this `jq`. Write the call more "
        "plainly, or teach the test to read it (`split`, `jq_call`)."
    )

    found: list[Read] = []
    unseen = [n for n, line in lines for _ in re.findall(r"\bjq\b", line)]
    example, written = -1, {}
    for number, where, words in commands_of(name, text):
        if example != (example := sum(begin <= number for begin in begins)):
            written = {}
        if words[0] == "jmo":
            written |= output_of(where, words)
        for _ in range(words.count("jq")):
            unseen.remove(min(n for n in unseen if n >= number))
        if "jq" in words and " ".join(words) not in NOT_A_READ:
            call = jq_call(words)
            assert call, unread.format(where)
            for file in call[1]:
                found.append(Read(where, call[0], file, written.get(normpath(file))))

    # The word anywhere else: in a comment, or in a script of another kind.
    assert not unseen, unread.format(f"docs/{name}:{unseen[0]}")
    return found


def reads_of(name: str) -> list[Read]:
    found = reads_in(name, text_of(name), EXAMPLE_STARTS.get(name))
    assert found, f"no `jq` call found in docs/{name}: a check of nothing passes"
    return found


def tool_lists(name: str, text: str) -> list[tuple[str, list[str]]]:
    """Every list of tools after a `--tools`, with the place its command starts."""
    texts = [(command.where, command.words) for command in commands_of(name, text)]
    if name.endswith("Jenkinsfile"):
        for string in groovy_strings(text, scripts=False):
            texts.append((f"docs/{name}:{string.first}", string.text.split()))
    for block in fenced("python", text):
        if "--tools" in block.text:
            for node in ast.walk(ast.parse(block.text)):
                if isinstance(node, ast.List):
                    items = [ast.unparse(item).strip("'") for item in node.elts]
                    texts.append(
                        (f"docs/{name}:{block.first + node.lineno - 1}", items)
                    )
    found = [
        (where, list(takewhile(lambda word: word[:1] != "-", words[at + 1 :])))
        for where, words in texts
        for at, word in enumerate(words)
        if word == "--tools"
    ]
    count = len(re.findall(r"--tools\b(?!`)", text))
    assert len(found) == count, f"docs/{name}: {count} `--tools`, and read {found}"
    return found


def text_of(name: str) -> str:
    return (DOCS / name).read_text(encoding="utf-8")


def holds(document: Any, path: str) -> bool:
    """Whether the document has the path; `[]` stands for every item of a list."""
    values = [document]
    for step in re.findall(r"\w+|\[\]", path):
        if step == "[]" and all(isinstance(value, list) for value in values):
            values = [item for value in values for item in value]
        elif all(isinstance(value, dict) and step in value for value in values):
            values = [value[step] for value in values]
        else:
            return False
    return bool(values)


@pytest.fixture(scope="module")
def documents(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    """The three kinds of document the examples read, written by the product: the
    `findings.json` of a scan, and the comparison of two scans, each with a finding of
    every category, once from their directories and once from the history database."""

    def finding(name: str, severity: str, tool: str = "opengrep") -> dict[str, Any]:
        return enrich_finding_with_compliance(
            {
                "id": name,
                "severity": severity,
                "ruleId": name,
                "tool": {"name": tool, "version": "1.0.0"},
                "location": {"path": "app.py", "startLine": 1},
                "message": name,
                "risk": {"cwe": ["CWE-79"]},
                "target": TARGET,
            }
        )

    root = tmp_path_factory.mktemp("diff")
    first = [finding("gone", "HIGH"), finding("changed", "LOW")]
    first.append(finding("not-looked-for", "HIGH", tool="trivy"))
    second = [finding("changed", "HIGH"), finding("added", "CRITICAL")]
    for name, findings, tools in (
        ("first", first, [ran("opengrep"), ran("trivy")]),
        ("second", second, [ran("opengrep"), failed("trivy", Reason.TIMED_OUT)]),
    ):
        write_scan(root / name, findings, {"app": tools})
        write_json(findings, root / name / FINDINGS)

    database = root / "history.db"
    ids = [
        store_scan(root / name, [], db_path=database) for name in ("first", "second")
    ]
    comparisons = {
        "diff": DiffEngine().compare_directories(root / "first", root / "second"),
        "stored diff": DiffEngine().compare_scans(ids[0], ids[1], database),
    }
    files = {"findings": root / "first" / FINDINGS}
    for kind, comparison in comparisons.items():
        files[kind] = root / f"{kind}.json"
        write_json_diff(comparison, files[kind])
    written = {
        k: json.loads(file.read_text(encoding="utf-8")) for k, file in files.items()
    }
    for kind in comparisons:
        for category in ("new", "resolved", "modified", "unchecked"):
            assert len(written[kind][f"{category}_findings"]) == 1, (kind, category)
    return written


def test_the_pins_are_those_of_the_five_files() -> None:
    """These are the files that show how to read the comparison. The other tests take
    their files from PINS, so a row that goes would take its file out of all of them."""
    assert set(PINS) == {
        "examples/Jenkinsfile",
        "examples/github-actions-diff.yml",
        "examples/gitlab-ci-diff.yml",
        "examples/diff-workflows.md",
        "DIFF_GUIDE.md",
    }


@pytest.mark.parametrize("name", PINS)
def test_no_example_changes_unseen(name: str) -> None:
    content = (DOCS / name).read_bytes().replace(b"\r\n", b"\n")
    digest = hashlib.sha256(content).hexdigest()
    if digest != PINS[name]:
        pytest.fail(
            f"docs/{name} is not the text that this test has pinned. Look at the change: "
            f"`git diff -- docs/{name}`. The digest of the new text is\n\n    {digest}\n\n"
            "Put it into PINS only after you have done the checklist, because the other "
            f"tests here can miss a fault in a changed example.\n\n{CHECKLIST}",
            pytrace=False,
        )


@pytest.mark.parametrize("name", PINS)
def test_every_jq_path_is_in_the_document(name: str, documents: dict[str, Any]) -> None:
    faults = []
    for read in reads_of(name):
        paths = paths_of(read.filter)
        if paths is None:
            faults.append(
                f"{read.where}: this test does not read the filter {read.filter!r}. Write "
                "it more plainly, or add it to READ_BY_HAND with the paths it reads."
            )
        for path in paths or []:
            # A file that nothing wrote is the next test's.
            if read.written_as and not holds(documents[read.written_as], path):
                faults.append(f"{read.where}: the {read.written_as} JSON has no {path}")
    assert not faults, "\n".join(faults)


@pytest.mark.parametrize("name", PINS)
def test_every_file_jq_reads_is_written_as_json_by_its_example(name: str) -> None:
    faults = [
        f"{read.where}: no command above it in this example writes {read.file} as JSON"
        for read in reads_of(name)
        if read.written_as is None
    ]
    assert not faults, "\n".join(faults)


def test_a_comparison_of_stored_scans_has_fewer_fields(
    documents: dict[str, Any],
) -> None:
    """The history keeps columns of a finding, not the finding. So the two kinds are
    two documents, and a path of the one says nothing about the other."""
    for path in (".new_findings[].target.name", ".new_findings[].compliance"):
        assert holds(documents["diff"], path)
        assert not holds(documents["stored diff"], path)


def test_every_tool_the_examples_name_is_one_jmo_has() -> None:
    """`semgrep` left in v2.0.0, and a scan that names it exits 2 before it starts."""
    lists = [
        (where, tools)
        for name in PINS
        for where, tools in tool_lists(name, text_of(name))
    ]
    assert lists, "no `--tools` found: a check of nothing passes"
    rejected = []
    for where, tools in lists:
        try:
            assert PARSER.parse_args(["scan", "--tools", *tools]).tools, where
        except SystemExit:
            rejected.append(f"{where}: jmo rejects --tools {' '.join(tools)}")
    assert not rejected, "\n".join(rejected)


def test_the_history_commands_are_ones_jmo_accepts(tmp_path: Path) -> None:
    """The example asked a database that nothing writes for a column `severity_counts`,
    which the history has never had."""
    name, queries = "examples/diff-workflows.md", []
    for _, where, words in commands_of(name, text_of(name)):
        if words[:2] == ["jmo", "history"]:
            try:
                args = PARSER.parse_args(words[1:])
            except SystemExit:
                pytest.fail(f"{where}: jmo rejects `{' '.join(words)}`")
            if args.history_command == "query":
                queries.append(args.query)
    assert queries, "no `jmo history query` found: a check of nothing passes"
    init_database(tmp_path / "history.db")
    with closing(sqlite3.connect(tmp_path / "history.db")) as database:
        for query in queries:
            database.execute(query)  # raises on a table or column it lacks


@pytest.mark.parametrize(
    ("jq_filter", "paths"),
    [
        (".a.b", [".a.b"]),
        (".a.b // 0", [".a.b"]),
        ('.a // "n.a."', [".a"]),
        (".a // null", [".a"]),
        (".a[].b", [".a[].b"]),
        (".a.b + .c", [".a.b", ".c"]),
        ("(.a // 0) + (.b // 0)", [".a", ".b"]),
        (".a.b <= 0", [".a.b"]),
        ("(.a // 0) + .b > 5", [".a", ".b"]),
        # jq reads this as `.a // ((0 + .b) // 0)`: it leaves .b out when .a is there.
        (".a // 0 + .b // 0", None),
        (".a // 0 > 5", None),  # and this as `.a // (0 > 5)`
        (".a // O", None),
        (".a | length", None),
        (".", None),
    ],
)
def test_which_filters_are_read(jq_filter: str, paths: list[str] | None) -> None:
    assert paths_of(jq_filter) == paths


JSON = "--format json --output d.json"
SCANNED = f"r/{FINDINGS}"


@pytest.mark.parametrize(
    ("script", "file", "kind"),
    [
        (f"jmo diff a b {JSON}", "./d.json", "diff"),
        (f"jmo diff --scan a --scan b {JSON}", "d.json", "stored diff"),
        (f"jmo diff a {JSON}", "d.json", None),
        (f"jmo diff --scan a {JSON}", "d.json", None),
        (f"jmo diff a b \\\n  {JSON}", "d.json", "diff"),
        (f"jmo diff a b\n  {JSON}", "d.json", None),  # two commands
        (f"jmo diff a b && jmo diff a b {JSON} 2>/dev/null", "d.json", "diff"),
        ("jmo diff a b --format html --output d.json", "d.json", None),
        ("jmo diff a b --output d.json", "d.json", None),
        (f"jmo diff a b {JSON}\njmo diff a b --output d.json", "d.json", None),
        (f"jmo diff a b {JSON} --no-such-option", "d.json", None),
        (f"jmo diff a b {JSON}\n```\n## Next\n```bash", "d.json", None),
        (f"# jmo diff a b {JSON}", "d.json", None),
        (f"# a note \\\njmo diff a b {JSON}", "d.json", "diff"),
        (f"jmo diff a b {JSON}  # it's a note \\", "d.json", "diff"),
        (f"echo a#b; jmo diff a b {JSON}", "d.json", "diff"),
        (f"if ! jmo diff a b {JSON}; then exit 1; fi", "d.json", "diff"),
        (f'echo "it\'s $(jmo diff a b {JSON})"', "d.json", "diff"),
        (f'echo "; jmo diff a b {JSON}"', "d.json", None),
        (f"echo '$(jmo diff a b {JSON})'", "d.json", None),
        ("jmo scan --repo . --results-dir r/", SCANNED, "findings"),
        ("jmo scan --repo . ${toolsArg} --results-dir ./r", SCANNED, "findings"),
        ("jmo scan --api-spec openapi.json --results-dir r", SCANNED, None),
        ("jmo scan --image nginx:1.27 --results-dir r", SCANNED, "findings"),
        ("jmo scan --results-dir r/", SCANNED, None),
        ("jmo scan --repo .", f"results/{FINDINGS}", "findings"),
        ("jmo scan --repo .", SCANNED, None),
        ("jmo scan --repo . --results-dir r/temp/", SCANNED, None),
        ("# jmo scan --repo . --results-dir r/", SCANNED, None),
        ("jmo scan --repo . --tools semgrep --results-dir r/", SCANNED, None),
        (f"jmo diff a b --format json --output {SCANNED}", f"./{SCANNED}", "diff"),
    ],
)
def test_what_counts_as_written(script: str, file: str, kind: str | None) -> None:
    text = f"```bash\n{script}\njq '.x' {file}\n```\n"
    assert [r.written_as for r in reads_in("x.md", text, r"## ")] == [kind]


def test_a_scan_of_a_folder_that_is_not_there_writes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """In a folder of its own, whose path is not in the text: it may hold a `jq`."""
    monkeypatch.chdir(tmp_path)
    for folder, kind in ((".", "findings"), ("gone", None)):
        scan = f"jmo scan --repo {folder} --results-dir r"
        text = f"```bash\n{scan}\njq '.x' {SCANNED}\n```\n"
        assert [read.written_as for read in reads_in("x.md", text)] == [kind]


def test_a_scan_that_would_clone_is_not_judged() -> None:
    scan = "jmo scan --tsv repos.tsv --dest clones --results-dir r"
    with pytest.raises(AssertionError, match=r"docs/x\.md:2: this test does not judge"):
        reads_in("x.md", f"```bash\n{scan}\n```\n")


SH = f'sh """\njmo diff a b {JSON}\n"""\n'


@pytest.mark.parametrize(
    ("name", "text", "kind"),
    [
        ("x.yml", f"- jmo diff a b\n      {JSON}\n  - jq '.x' d.json", "diff"),
        ("x.yml", f"- >\n    jmo diff a b\n    {JSON}\n  - jq '.x' d.json", "diff"),
        ("x.yml", f"- |\n    jmo diff a b\n    {JSON}\n  - jq '.x' d.json", None),
        ("x.yml", f"- |\n    jmo diff a b \\\n    {JSON}\n  - jq '.x' d.json", "diff"),
        ("x.yml", f"# - jmo diff a b {JSON}\n  - jq '.x' d.json", None),
        ("Jenkinsfile", SH, "diff"),
        ("Jenkinsfile", SH.replace("a b ", "a b \\\n"), "diff"),
        ("Jenkinsfile", SH.replace("a b ", "a b\n"), None),
        ("Jenkinsfile", f"/* {SH} */", None),
        ("Jenkinsfile", "// " + SH.replace("\n", " ") + "\n", None),
        ("Jenkinsfile", f"filter: 'r/**/*'\n{SH}x = 'r/**/*'", "diff"),
    ],
)
def test_what_the_files_language_says(name: str, text: str, kind: str | None) -> None:
    if name == "x.yml":
        text = f"job:\n  script:\n  {text}"
    else:
        text += '\nsh(script: """\njq .x d.json\n""")'
    assert [r.written_as for r in reads_in(name, text)] == [kind]


@pytest.mark.parametrize(
    ("call", "files"),
    [
        ("jq '.x' d.json unwritten.json", ["d.json", "unwritten.json"]),
        ("X=$(jq -r --arg a b '.x' d.json)", ["d.json"]),
        ("jq '.x' --argjson a 1 d.json | head -5", ["d.json"]),
        ("NET=\"$(jq -r '.x' d.json)\"", ["d.json"]),
        ('echo "New: $(jq -r ".x" d.json) (all)"', ["d.json"]),
        ("if jq -e '.x' d.json > /dev/null; then", ["d.json"]),
    ],
)
def test_every_input_of_a_call_is_read(call: str, files: list[str]) -> None:
    found = reads_in("x.md", f"```bash\n{call}\n```\n")
    assert [(r.filter, r.file) for r in found] == [(".x", file) for file in files]


@pytest.mark.parametrize(
    "call",
    [
        "cat d.json | jq '.x'",
        "jq '.x' < d.json",
        "jq -s '.x' d.json",
        "jq '.x' d.json --arg k",
        "jq '.x' d.json --argjson k",
        "X=`jq '.x' d.json`",
        "echo 'one\njq .x d.json two'",
        "# jq '.x' d.json",
        "```\n`jq '.x' d.json`\n```bash",
    ],
)
def test_a_jq_call_it_cannot_read_is_a_failure(call: str) -> None:
    text = f"```bash\ntrue && \\\n  jq '.x' d.json\n{call}\n```\n"
    line = 5 if "\n" in call else 4  # not 3, where the call that can be read goes on
    with pytest.raises(AssertionError, match=rf"docs/x\.md:{line}: this test does not"):
        reads_in("x.md", text)


@pytest.mark.parametrize(
    "script", [">\n    true\n\n    jq -s '.x' d.json", "true &&\n    jq -s '.x' d.json"]
)
def test_a_call_in_folded_yaml_is_placed_where_the_text_starts(script: str) -> None:
    """The line it stands on is not known, so the message does not name one."""
    with pytest.raises(AssertionError, match=r"docs/x\.yml:2, inside the YAML text"):
        reads_in("x.yml", f"script:\n  - {script}\n")


@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("x.yml", "run: jmo scan --tools a\n  b c --repo ."),
        ("x.yml", "run: |\n  jmo scan --tools a \\\n    b c --repo ."),
        ("x.md", "```bash\njmo scan --repo . --tools a b c\n```\nIts `--tools` list"),
        ("x.md", '```python\nrun(["--tools", "a", "b",\n  "c", "--repo", "."])\n```\n'),
        ("Jenkinsfile", "def x = y ? '' : '--tools a b c'"),
    ],
)
def test_a_tool_list_is_read_whole(name: str, text: str) -> None:
    assert [tools for _, tools in tool_lists(name, text)] == [["a", "b", "c"]]

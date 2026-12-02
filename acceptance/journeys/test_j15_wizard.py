"""The J15 rows: the wizard does what its guide says.

docs/CLI_REFERENCE.md, jmo wizard, describes its flags. Each row here is one open
issue. Every run uses `--yes`, which needs no answers, and has nothing to read
from. Some things can only be judged in a real terminal, and no row fakes one:
whether `--yes --auto-fix` waits for an answer there (#1697), and whether
`--policy` is used when the wizard asks its questions (#1775). What the wizard says after Ctrl-C
(#1760) is not judged either.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from pathlib import Path

import pytest
from jmo_gate.guides import decode, guides, read_text
from jmo_gate.policies import OWN, Bench, names, said
from jmo_gate.process import Command
from jmo_gate.product import Run
from jmo_gate.promised import MUST_RUN, PROGRAMS, lay_out
from jmo_gate.record import RowRecord

YES = ("wizard", "--yes", "--native")
URL = ("--target-type", "url", "--target", "http://127.0.0.1:9/")
REPO = ("--target-type", "repo", "--target", "project")
# The tools that a scan of each kind runs, and JMo must install (docs/TOOLS.md).
NEEDS = {
    "repo": (*(tool for tool in MUST_RUN if tool != "jmo-native"), "osv-scanner"),
    "url": ("zap", "nuclei"),
}
_COLOUR = re.compile(r"\x1b\[[0-9;]*m")
_QUESTION = re.compile(
    r"EOF when reading a line|\bChoice\b.*[:\]]\s*$|\[[Yy]/[Nn]\]|Press Enter",
    re.MULTILINE,
)
# An install that takes whatever version is newest.
_UNPINNED = re.compile(
    r"\b(?:curl|wget)\b|install\.sh|releases/latest|@latest|"
    r"\b(?:pip3?|pipx|apt|apt-get|brew|go|npm|choco|winget|scoop) install\b"
)
# JMo does not install Java, unless `--install-deps` is given.
_JAVA = re.compile(r"\b(?:java|jre|jdk|openjdk)", re.IGNORECASE)
_INSTALL_ALL = re.compile(r"\bjmo tools install\b\s*(?:$|[`'\".,)])")


def text_of(command: Command) -> str:
    """What the wizard itself printed, without its colours. The scan that it
    starts logs to stderr, and that names tools too."""
    return _COLOUR.sub("", command.stdout)


def summary_of(command: Command) -> str:
    """The wizard's own summary: what it printed from its last "Summary" heading
    on, or all that it printed if it has none."""
    text = text_of(command)
    at = text.rfind("Summary\n")
    return text[at:] if at >= 0 else text


@pytest.mark.row("J15.1697")
def test_yes_auto_fix_asks_nothing_and_installs_every_tool(
    run: Run, row: RowRecord, folder: Path, jmo: Callable[..., Command]
) -> None:
    """For a repository, where the question today is about YARA's rules, and for
    a URL, where it is about Java. There is no Java here, as on a clean machine.
    Nothing listens at the URL."""
    run.need_platform("linux", "Linux")
    hidden = run.host_without("java")
    lay_out(folder / "project")
    for kind, target in (("repo", REPO), ("url", URL)):
        home = folder / f"{kind}-home"
        done = row.run(
            ["jmo", *YES, "--auto-fix", *target, "--results-dir", kind],
            cwd=folder,
            env=run.env(home) | {"PATH": f"{run.bin}:{hidden}"},
            timeout=1800,
        )
        asked = _QUESTION.search(_COLOUR.sub("", done.stdout + done.stderr))
        if asked:
            row.problem(
                f"{kind}-asked",
                f"{kind}: `jmo wizard --yes --auto-fix` asked a question: "
                f"{asked.group().strip()}",
                detail=asked.group().strip(),
                command=done,
            )
        row.expect_no_crash(done, f"{kind}-crash")
        there = run.installed(home, [t for t in NEEDS[kind] if t in PROGRAMS])
        absent = [t for t in NEEDS[kind] if t in PROGRAMS and t not in there]
        bin_dir = home / ".jmo" / "bin"
        if "zap" in NEEDS[kind] and not list((bin_dir / "zap").glob("zap-*.jar")):
            absent.append("zap")
        rules = home / ".jmo" / "yara-rules"
        if "yara-x" in NEEDS[kind] and not any(rules.rglob("*.yar*")):
            absent.append("yara-x's rules")
        if absent:
            row.problem(
                f"{kind}-not-installed",
                f"{kind}: `jmo wizard --yes --auto-fix` did not install "
                f"{', '.join(absent)}",
                detail=sorted(absent),
                command=done,
            )


@pytest.mark.row("J15.1698")
def test_a_missing_tools_hint_is_jmo_tools_install(
    row: RowRecord, folder: Path, jmo: Callable[..., Command]
) -> None:
    lay_out(folder / "project")
    for kind, target in (("repo", REPO), ("url", URL)):
        done = jmo(*YES, *target, "--results-dir", kind)
        row.expect_no_crash(done, f"{kind}-crash")
        lines = [line.strip() for line in text_of(done).splitlines()]
        unpinned = sorted(
            {
                line
                for line in lines
                if _UNPINNED.search(line) and not _JAVA.search(line)
            }
        )
        if unpinned:
            row.problem(
                f"{kind}-unpinned",
                f"{kind}: the wizard suggests installs that are not pinned: "
                + "; ".join(unpinned),
                detail=unpinned,
                command=done,
            )
        hints = [line for line in lines if "jmo tools install" in line]
        unhinted = [
            tool
            for tool in NEEDS[kind]
            if not any(names(line, tool) or _INSTALL_ALL.search(line) for line in hints)
        ]
        if unhinted:
            row.problem(
                f"{kind}-no-hint",
                f"{kind}: no `jmo tools install` is suggested for "
                f"{', '.join(unhinted)}",
                detail=sorted(unhinted),
                command=done,
            )


@pytest.mark.row("J15.1760")
def test_an_earlier_scans_findings_are_not_this_ones(
    row: RowRecord,
    folder: Path,
    jmo: Callable[..., Command],
    project: Callable[[str], Path],
) -> None:
    """The first run is also the control: its findings are its own, so the
    wizard must count them."""
    project("vulnerable")
    target = ("--target-type", "repo", "--target")
    results = ("--results-dir", "results")
    first = jmo(*YES, *target, "vulnerable", *results)
    row.expect_exit(first, 0, "first-control")
    with row.reading("results/summaries/findings.json"):
        summary = folder / "results" / "summaries" / "findings.json"
        count = len(json.loads(summary.read_text(encoding="utf-8"))["findings"])
    if not count:
        row.stop("no-findings", "the first run found nothing, so nothing can be judged")
    shown = re.compile(rf"\b{count} findings?\b")
    if not shown.search(text_of(first)):
        row.problem(
            "first-uncounted",
            f"the wizard's first run has {count} findings, and it does not say so",
            command=first,
        )

    second = jmo(*YES, *target, "no-such-folder", *results)
    row.expect_exit(second, 2, "nothing-exit")
    if shown.search(text_of(second)):
        row.problem(
            "stale-findings",
            f"the second run scanned nothing, and the wizard says that it found "
            f"the {count} findings of the first",
            command=second,
        )
    # The wizard's own summary must say it. The scan that the wizard starts logs
    # its own error to stderr, and the summary under it can still count findings.
    if not re.search(r"nothing\b.*\bscanned", summary_of(second), re.IGNORECASE):
        row.problem(
            "nothing-unsaid",
            "the second run scanned nothing, and the wizard's summary does not say so",
            command=second,
        )


@pytest.mark.row("J15.1775")
def test_wizard_policy_is_used_or_refused(
    run: Run,
    row: RowRecord,
    folder: Path,
    bench: Bench,
    project: Callable[[str], Path],
) -> None:
    """Either the policy that `--policy` names is evaluated, and a name that is no
    policy's is reported. Or the wizard refuses the flag, and no guide teaches it.

    The project has findings. JMo may skip the policies where it has none."""
    bench.own_policy("allow := false")
    target = ("--target-type", "repo", "--target", str(project("vulnerable")))

    def wizard(name: str, *args: str, **options: object) -> tuple[Command, bool]:
        place = bench.step(name)
        done = bench.run(*YES, *target, *args, place=place, **options)
        row.expect_no_crash(done, f"{name}-crash")
        reports = [
            p for p in (place / "results").rglob("*") if "polic" in p.name.lower()
        ]
        evaluated = any(
            OWN in p.read_text(encoding="utf-8", errors="replace")
            for p in reports
            if p.is_file()
        )
        return done, evaluated

    variable = {"JMO_POLICY_DEFAULT_POLICIES": OWN}
    control, evaluated = wizard("control", setting=variable)
    if not evaluated:
        row.problem(
            "control-not-evaluated",
            "JMO_POLICY_DEFAULT_POLICIES names the policy, and the wizard did not "
            "evaluate it, so --policy cannot be judged",
            command=control,
        )
    done, evaluated = wizard("named", "--policy", OWN)
    if done.exit_code == 2:
        if not any("--policy" in one.text for one in said(done)):
            row.problem("refused-unnamed", "nothing says why it exited 2", command=done)
        source = run.source_copy(folder / "source")
        taught, broken = [], []
        for name in guides(source):
            text, valid = decode((source / name).read_bytes())
            if not valid:
                broken.append(name)
            taught += [
                f"{command.file}:{command.line}"
                for command in read_text(name, text)[0]
                if command.argv[:1] == ("wizard",) and "--policy" in command.argv
            ]
        if broken:
            row.problem(
                "guide-not-utf8",
                f"these guides are not valid UTF-8: {', '.join(broken)}",
                detail=broken,
            )
        reference = run.build.committed.get("docs/CLI_REFERENCE.md", "")
        section = reference.partition("\n### jmo wizard\n")[2].partition("\n### ")[0]
        if "`--policy" in section:
            taught.append("docs/CLI_REFERENCE.md, jmo wizard")
        if taught:
            row.problem(
                "refused-but-taught",
                f"the wizard refuses --policy, and these teach it: {', '.join(taught)}",
                detail=sorted({place.partition(":")[0] for place in taught}),
                command=done,
            )
        return
    if not evaluated:
        row.problem(
            "not-evaluated",
            f"`jmo wizard --yes --policy {OWN}` exited {done.exit_code}, and did "
            "not evaluate the policy",
            command=done,
        )
    unknown, _ = wizard("unknown", "--policy", "no-such-policy")
    if not any(names(one.text, "no-such-policy") for one in said(unknown)):
        row.problem(
            "unknown-unnamed",
            "--policy names a policy that does not exist, and nothing says so",
            command=unknown,
        )

"""What makes JMo run checkov on a repository (#2002).

A repository with only files that checkov reads and the trigger does not look for
is skipped, and the row says only `no IaC files`. So every name that ends in
`.hcl` counts, and a CloudFormation marker counts wherever it stands in its file.
A file is searched to its first marker or its end for that, so these tests also
hold how it is read, and what the trigger never opens: a FIFO, which can block
without end, and the JSON of a repository that has a Terraform file. The same
trigger is tested through a repository scan in
`tests/cli/test_repository_scanner.py`.
"""

from __future__ import annotations

import builtins
import io
import itertools
import os
from pathlib import Path

import pytest

from scripts.cli.scan_jobs.tool_loop import iter_repo_files
from scripts.core import tool_descriptors
from scripts.core.scan_timings import Reason
from scripts.core.tool_descriptors import DESCRIPTORS, ScanContext

TEMPLATE = b"Resources: {Q: {Type: AWS::SQS::Queue}}\n"
FORMS = ["utf-8", "utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be"]
PIECE = 128  # longer than any marker, 24 letters of 4 bytes

each_marker = pytest.mark.parametrize(
    "marker",
    [
        pytest.param(text.encode(form), id=f"{text}-{form}")
        for text in ("AWSTemplateFormatVersion", "AWS::")
        for form in FORMS
    ],
)

needs_fifo = pytest.mark.skipif(
    not hasattr(os, "mkfifo"), reason="this platform has no FIFO in a folder"
)


def asked(root: Path) -> Reason | None:
    """checkov's trigger on this repository: None when checkov is to run."""
    trigger = DESCRIPTORS["checkov"].trigger
    assert trigger is not None
    return trigger(
        ScanContext(
            tool="checkov",
            target_type="repo",
            target=root,
            out_dir=root,
            iter_files=lambda: iter_repo_files(root),
        )
    )


def link(path: Path, target: Path) -> Path:
    try:
        path.symlink_to(target)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"no symbolic links here: {exc}")
    return path


class Opens:
    """Every file opened to be read, and what opening a path in `instead` does."""

    def __init__(self) -> None:
        self.paths: list[Path] = []
        self.instead: dict[Path, BaseException | io.BytesIO] = {}

    def through(self, real):
        def stand_in(file, mode="r", *args, **kwargs):
            if "r" not in mode or isinstance(file, int):
                return real(file, mode, *args, **kwargs)
            self.paths.append(Path(file))
            answer = self.instead.get(Path(file))
            if isinstance(answer, BaseException):
                raise answer
            return answer or real(file, mode, *args, **kwargs)

        return stand_in


@pytest.fixture
def opens(monkeypatch) -> Opens:
    """No test here may open a FIFO: it can hang, and the time limit then ends
    the whole run. So the FIFO test puts an error in `instead` for its path."""
    seen = Opens()
    monkeypatch.setattr(Path, "open", seen.through(Path.open))
    monkeypatch.setattr(builtins, "open", seen.through(builtins.open))
    return seen


# --- one path, by its name ----------------------------------------------------


@pytest.mark.parametrize(
    ("name", "counts"),
    [
        ("main.tf", True),
        ("main.tf.json", True),
        ("main.hcl", True),
        (".terraform.lock.hcl", True),
        (".tf", True),  # the whole name, which `Path.suffix` calls no suffix
        (".tf.json", True),
        (".hcl", True),
        ("a.tf.bak", False),
        ("a.tf.json.bak", False),
        ("a.hcl.bak", False),
        ("x.tfvars", False),
        ("main.hclx", False),
        ("tf", False),
        ("tf.json", False),
        ("hcl", False),
        ("MAIN.TF", False),
        ("x.HCL", False),
        ("package.json", False),
    ],
)
def test_the_name_alone_makes_a_file_terraform(name, counts):
    """No such file is there: the answer asks nothing of the file system."""
    assert tool_descriptors._is_terraform(Path("nowhere") / name) is counts


# --- one path, by its contents ------------------------------------------------


@pytest.mark.parametrize("piece", [PIECE, 5], ids=["one-border", "many-borders"])
@each_marker
def test_a_marker_across_the_border_of_two_pieces_is_found(tmp_path, marker, piece):
    """Every split point: `first` of its bytes end the first piece of 128. In
    pieces of 5 bytes it can lie across several borders."""
    path = tmp_path / "stack.yaml"
    for first in range(len(marker) + 1):
        path.write_bytes(b"x" * (PIECE - first) + marker + b"x" * PIECE)
        assert tool_descriptors._is_cloudformation(path, piece), first


@each_marker
def test_a_file_of_exactly_one_piece(tmp_path, marker):
    path = tmp_path / "stack.yaml"
    path.write_bytes(marker.rjust(PIECE, b"x"))
    assert tool_descriptors._is_cloudformation(path, PIECE)
    path.write_bytes(b"x" * PIECE)
    assert not tool_descriptors._is_cloudformation(path, PIECE)
    path.write_bytes(b"")
    assert not tool_descriptors._is_cloudformation(path, PIECE)


@pytest.mark.parametrize("mark", ["", "\ufeff"], ids=["no-mark", "byte-order-mark"])
@pytest.mark.parametrize("end", ["\n", "\r\n"], ids=["lf", "crlf"])
@pytest.mark.parametrize("form", FORMS)
def test_a_template_is_found_in_every_unicode_form(tmp_path, form, end, mark):
    """Checkov detects the encoding of a file that is not UTF-8. Windows
    PowerShell 5.1 writes one with `>`: UTF-16-LE, a byte-order mark, and CRLF."""
    path = tmp_path / "stack.yaml"
    text = f"{mark}Resources:{end}  Q:{end}    Type: AWS::SQS::Queue{end}"
    path.write_bytes(text.encode(form))
    assert asked(tmp_path) is None
    assert tool_descriptors._is_cloudformation(path)

    path.write_bytes(text.replace("AWS::", "AWS: ").encode(form))
    assert asked(tmp_path) is Reason.NO_IAC
    assert not tool_descriptors._is_cloudformation(path)


def test_a_marker_after_many_pieces_is_found(tmp_path):
    """There is no limit on the size of a file, or on how much of it is read."""
    (tmp_path / "stack.yaml").write_bytes(b"x" * (16 << 20) + b"AWS::")
    assert asked(tmp_path) is None


class ShortReads(io.BytesIO):
    """A file that gives less than it is asked for, and that refuses to be asked
    for everything or for more than `most` bytes."""

    def __init__(self, data: bytes, lengths: list[int], most: int = PIECE) -> None:
        super().__init__(data)
        self.most = most
        self.lengths = itertools.cycle(lengths)
        self.requests: list[int | None] = []
        self.given: list[int] = []

    def read(self, size=None):
        self.requests.append(size)
        assert size is not None and 0 < size <= self.most, f"read({size})"
        data = super().read(min(size, next(self.lengths)))
        self.given.append(len(data))
        return data


@pytest.mark.parametrize("lengths", [[1], [7, 1, 90, 3, 2]], ids=["one-byte", "mixed"])
@each_marker
def test_reads_are_bounded_and_may_be_short(tmp_path, opens, marker, lengths):
    path = tmp_path / "stack.yaml"
    path.touch()
    marked = b"x" * 300 + marker
    opens.instead[path] = file = ShortReads(marked + b"x" * 300, lengths)
    assert tool_descriptors._is_cloudformation(path, PIECE), file.requests
    # The read that completed the marker was the last one.
    *before, last = file.given
    assert sum(before) < len(marked) <= sum(before) + last


def test_the_trigger_itself_reads_at_most_one_mebibyte_at_once(tmp_path, opens):
    """By the default piece size. The number is not taken from the module."""
    path = tmp_path / "stack.yaml"
    path.touch()
    data = b"x" * 3_000_000 + b"AWS::"
    opens.instead[path] = file = ShortReads(data, [700_000], most=1_048_576)
    assert asked(tmp_path) is None
    assert sum(file.given) == len(data)


# --- what is opened -----------------------------------------------------------


def test_a_terraform_name_is_looked_for_before_any_file_is_opened(tmp_path, opens):
    """The walk goes top-down, so it meets the JSON file first."""
    data = tmp_path / "data.json"
    data.write_bytes(b'{"a": 1}\n' * 100_000)
    assert asked(tmp_path) is Reason.NO_IAC
    assert opens.paths == [data]

    opens.paths.clear()
    (tmp_path / "infra").mkdir()
    (tmp_path / "infra" / "main.tf").touch()
    assert asked(tmp_path) is None
    assert opens.paths == []


@needs_fifo
def test_a_fifo_is_never_opened(tmp_path, opens):
    fifo = tmp_path / "stack.yaml"
    os.mkfifo(fifo)
    to_it = link(tmp_path / "link.yaml", fifo)
    for path in (fifo, to_it):
        opens.instead[path] = AssertionError(f"{path.name} was opened")
    plain = tmp_path / "plain.yaml"
    plain.write_bytes(b"a: 1\n")

    assert asked(tmp_path) is Reason.NO_IAC
    assert opens.paths == [plain]


def test_a_link_to_a_template_is_read(tmp_path):
    """The walk hands on a link to a file, and checkov reads through it."""
    (tmp_path / "repo").mkdir()
    (tmp_path / "shared").write_bytes(TEMPLATE)
    link(tmp_path / "repo" / "stack.yaml", tmp_path / "shared")
    assert asked(tmp_path / "repo") is None


def test_a_broken_link_counts_by_its_name_only(tmp_path, opens):
    link(tmp_path / "x.yaml", tmp_path / "gone")
    assert asked(tmp_path) is Reason.NO_IAC
    assert opens.paths == []
    link(tmp_path / "x.hcl", tmp_path / "gone")
    assert asked(tmp_path) is None


# --- a file that cannot be read: not IaC, and the scan goes on ----------------


class Unreadable(io.BytesIO):
    def read(self, *args):
        raise OSError(5, "Input/output error")


@pytest.mark.parametrize(
    "answer",
    [PermissionError(13, "Permission denied"), Unreadable(TEMPLATE)],
    ids=["open", "read"],
)
def test_a_file_that_cannot_be_opened_or_read_does_not_count(tmp_path, opens, answer):
    path = tmp_path / "stack.yaml"
    path.write_bytes(TEMPLATE)
    opens.instead[path] = answer
    assert asked(tmp_path) is Reason.NO_IAC
    assert opens.paths == [path]


def test_a_file_that_cannot_be_asked_about_does_not_count(tmp_path, monkeypatch):
    """`Path.is_file()` raises this itself on Python 3.12 and 3.13 (#1747)."""

    def refuse(self, *args, **kwargs):
        raise PermissionError(13, "Permission denied")

    (tmp_path / "stack.yaml").write_bytes(TEMPLATE)
    assert asked(tmp_path) is None
    monkeypatch.setattr(Path, "is_file", refuse)
    assert asked(tmp_path) is Reason.NO_IAC

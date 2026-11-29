"""A filesystem probe on a user-supplied target must not crash the scan (#1163),
nor call an unreadable path a missing one (#1747).

``Path.exists()``, ``is_dir()`` and ``is_file()`` depend on the Python. For a
path the process may not stat they raise ``PermissionError`` on 3.12 and 3.13,
and return ``False`` on 3.14. Nothing in target discovery caught the error, so
on 3.12 such a path was an unhandled traceback and exit 1 instead of a legible
refusal. Once it was caught, 3.14 stopped raising it, and the refusal said
"path does not exist". Discovery now asks ``scripts.core.stat_probe``, which
raises on every Python.

That is not a CI artifact. The published images run as ``USER jmo`` (uid 1000);
a user who bind-mounts a host directory owned by any other uid -- the default
for essentially every non-root host account -- can hit it on the first run. It
shipped in v1.1.0.

The same shape appears all over ``scan_orchestrator``: the existence checks,
the ``is_dir()``/``is_file()`` checks, ``iterdir()`` on ``--repos-dir`` with
the check on each child, and the reads of a list file. A path the process
cannot stat is a path it cannot read, so the read side fails the same way from
the same cause. Fixing one flag is what makes the next one of these get filed,
so all of them go through the helpers, and
``test_no_discovery_method_probes_the_filesystem_directly`` fails when one
does not.

The tests marked ``needs_permissions`` take real permissions away. They are the
ones that see what Python does; the patched ones give the code an error on any
Python, show only what it does with it, and run on Windows too.

The discriminator that keeps the fix honest is
``test_a_missing_path_is_still_reported_as_missing``: calling everything
unreadable would pass the tests above it while destroying the only signal that
tells a typo apart from a mount problem.
"""

from __future__ import annotations

import ast
import inspect
from pathlib import Path

import pytest

from scripts.cli.scan_orchestrator import ScanConfig, ScanOrchestrator
from tests.conftest import needs_permissions, path_mode


class _Args:
    """Only the attributes discovery reads; everything else defaults to None."""

    def __init__(self, **kw):
        defaults = {
            "repo": None,
            "repos_dir": None,
            "targets": None,
            "tsv": None,
            "dest": None,
            "image": None,
            "images_file": None,
            "url": None,
            "urls_file": None,
            "api_spec": None,
            "terraform_state": None,
            "cloudformation": None,
            "k8s_manifest": None,
            "include": None,
            "exclude": None,
        }
        defaults.update(kw)
        for k, v in defaults.items():
            setattr(self, k, v)


@pytest.fixture
def orch(tmp_path):
    """ScanOrchestrator needs a ScanConfig; discovery does not read it."""
    return ScanOrchestrator(
        ScanConfig(tools=["trufflehog"], results_dir=tmp_path / "results")
    )


def _raise_on(monkeypatch, target: Path, method: str, after: int = 0) -> list[str]:
    """Make ``Path.<method>`` raise ``PermissionError`` for ``target`` only,
    once it has worked ``after`` times. Returns the calls made on ``target``.

    Patching ``Path.stat`` outright would also break the probes this test is
    not about, and would let a fix that simply never probes anything pass. The
    error is what the kernel returns for EACCES; the assertions below are all
    on the orchestrator's own behaviour, never on this patch.
    """
    real = getattr(Path, method)
    calls: list[str] = []

    def fake(self, *a, **kw):
        if self == target:
            calls.append(method)
            if len(calls) > after:
                raise PermissionError(13, "Permission denied")
        return real(self, *a, **kw)

    monkeypatch.setattr(Path, method, fake)
    return calls


# --------------------------------------------------------------------------
# The real thing, with no patching at all
# --------------------------------------------------------------------------


@needs_permissions
def test_a_path_under_an_unreadable_directory_is_rejected_not_raised(tmp_path, orch):
    """The container's situation, reproduced on the host filesystem.

    A directory with no execute bit cannot be traversed, so ``stat`` on
    anything inside it returns EACCES -- which is exactly what a uid-1000
    container gets from a bind mount owned by uid 1001. No mock is involved:
    before #1163 this call raised ``PermissionError`` out of
    ``discover_targets``, and on Python 3.14 it then read as a missing path
    (#1747).
    """
    locked = tmp_path / "locked"
    locked.mkdir()
    inner = locked / "repo"
    inner.mkdir()
    with path_mode(locked, 0o000):
        targets = orch.discover_targets(_Args(repo=str(inner)))

    assert targets.repos == [], "an unreadable path was accepted as a scan target"
    assert targets.rejected, "an unreadable path was dropped without comment"
    reason = "\n".join(targets.rejected)
    assert "--repo" in reason
    assert "uid 1000" in reason, (
        f"the refusal must name the ownership cause, or a user reads it as a "
        f"missing path and re-types it: {reason!r}"
    )


# --------------------------------------------------------------------------
# Every path-valued flag, one site each
# --------------------------------------------------------------------------

# Written out rather than derived from the orchestrator, so that emptying or
# renaming something in production cannot silently empty this list too.
PATH_FLAGS = [
    ("repo", "--repo"),
    ("repos_dir", "--repos-dir"),
    ("targets", "--targets"),
    ("tsv", "--tsv"),
    ("images_file", "--images-file"),
    ("urls_file", "--urls-file"),
    ("api_spec", "--api-spec"),
    ("terraform_state", "--terraform-state"),
    ("cloudformation", "--cloudformation"),
    ("k8s_manifest", "--k8s-manifest"),
]


def test_the_flag_list_still_covers_every_path_valued_flag():
    """Canary for the parametrization below.

    A parametrize over an empty list reports one SKIPPED at exit 0, so the
    suite stays green while testing nothing (#1061). This is the assertion
    that cannot be satisfied by emptiness.
    """
    assert len(PATH_FLAGS) == 10, PATH_FLAGS


def _given(attr: str, target: Path) -> _Args:
    given: dict[str, object] = {attr: str(target)}
    if attr == "api_spec":
        # A spec is read only beside the URL it is aimed at (#1331).
        given["url"] = ["http://127.0.0.1:8080"]
    if attr == "tsv":
        given["dest"] = str(target.parent / "clones")
    return _Args(**given)


@needs_permissions
@pytest.mark.parametrize("attr, flag", PATH_FLAGS, ids=[f for _, f in PATH_FLAGS])
def test_a_target_the_os_will_not_stat_is_named_as_unreadable(
    attr, flag, tmp_path, orch
):
    """Real permissions, for every flag: a patched ``Path`` method raises on
    any Python, and 3.14's no longer does (#1747)."""
    target = tmp_path / "locked" / "target"
    target.parent.mkdir()
    target.write_bytes(b"")
    with path_mode(target.parent, 0o000):
        targets = orch.discover_targets(_given(attr, target))

    joined = "\n".join(targets.rejected)
    assert flag in joined, joined
    assert "cannot be read: Permission denied" in joined, joined
    assert "does not exist" not in joined, joined


@pytest.mark.parametrize("attr, flag", PATH_FLAGS, ids=[f for _, f in PATH_FLAGS])
def test_an_unstattable_target_is_rejected_not_raised(
    attr, flag, tmp_path, monkeypatch, orch
):
    """The same without permissions, so Windows runs it too."""
    target = tmp_path / "target"
    target.mkdir()
    _raise_on(monkeypatch, target, "stat")

    targets = orch.discover_targets(_given(attr, target))

    assert targets.rejected, f"{flag} dropped an unstattable path without comment"
    joined = "\n".join(targets.rejected)
    assert flag in joined, joined
    assert "Permission denied" in joined, joined


# --------------------------------------------------------------------------
# The sites a single exists() probe does not reach
# --------------------------------------------------------------------------


def test_a_repos_dir_that_cannot_be_typed_is_rejected(tmp_path, monkeypatch, orch):
    """The second check stats again, and can fail where the first did not."""
    base = tmp_path / "repos"
    base.mkdir()
    calls = _raise_on(monkeypatch, base, "stat", after=1)

    targets = orch.discover_targets(_Args(repos_dir=str(base)))

    assert len(calls) == 2, calls
    assert targets.repos == []
    assert "Permission denied" in "\n".join(targets.rejected), targets.rejected


def test_a_repos_dir_that_cannot_be_listed_is_rejected(tmp_path, monkeypatch, orch):
    """``iterdir()`` is a third syscall, and fails independently of the first two."""
    base = tmp_path / "repos"
    (base / "alpha").mkdir(parents=True)
    _raise_on(monkeypatch, base, "iterdir")

    targets = orch.discover_targets(_Args(repos_dir=str(base)))

    assert targets.repos == []
    assert "Permission denied" in "\n".join(targets.rejected), targets.rejected


@needs_permissions
def test_a_repos_dir_that_lists_but_cannot_be_searched_is_rejected(tmp_path, orch):
    """``iterdir()`` names the children and the check on each one fails. On
    Python 3.14 that check returned ``False``, so the directory was said to
    hold no subdirectories (#1747)."""
    base = tmp_path / "repos"
    (base / "alpha").mkdir(parents=True)

    with path_mode(base, 0o400):
        targets = orch.discover_targets(_Args(repos_dir=str(base)))

    joined = "\n".join(targets.rejected)
    assert targets.repos == []
    assert "cannot be read: Permission denied" in joined, joined


@needs_permissions
def test_a_repos_dir_child_that_cannot_be_checked_is_not_dropped(tmp_path, orch):
    """One child links into a directory nothing can search. On Python 3.14 the
    others were scanned and it was left out without a word (#1747)."""
    base = tmp_path / "repos"
    (base / "alpha").mkdir(parents=True)
    locked = tmp_path / "locked"
    (locked / "beta").mkdir(parents=True)
    (base / "beta").symlink_to(locked / "beta")

    with path_mode(locked, 0o000):
        targets = orch.discover_targets(_Args(repos_dir=str(base)))

    joined = "\n".join(targets.rejected)
    assert targets.repos == []
    assert "cannot be read: Permission denied" in joined, joined


@needs_permissions
def test_a_dangling_link_in_a_repos_dir_is_still_passed_over(tmp_path, orch):
    """The negative control for the two above: a child that is not there is
    missing, not unreadable, and must not cost the others their scan."""
    base = tmp_path / "repos"
    (base / "alpha").mkdir(parents=True)
    (base / "gone").symlink_to(tmp_path / "nowhere")
    (base / "loop").symlink_to(base / "loop")

    targets = orch.discover_targets(_Args(repos_dir=str(base)))

    assert [p.name for p in targets.repos] == ["alpha"], targets.rejected
    assert targets.rejected == []


def test_a_listed_path_inside_a_targets_file_is_rejected_individually(
    tmp_path, monkeypatch, orch
):
    """The file is readable; one path it names is not.

    The other listed repo must still be scanned -- one bad entry is not a
    reason to discard the run.
    """
    good = tmp_path / "good"
    good.mkdir()
    bad = tmp_path / "bad"
    bad.mkdir()
    listing = tmp_path / "targets.txt"
    listing.write_text(f"{good}\n{bad}\n", encoding="utf-8")
    _raise_on(monkeypatch, bad, "stat")

    targets = orch.discover_targets(_Args(targets=str(listing)))

    assert [p.name for p in targets.repos] == ["good"], targets.rejected
    assert "Permission denied" in "\n".join(targets.rejected), targets.rejected


READ_FLAGS = [
    ("targets", "--targets"),
    ("images_file", "--images-file"),
    ("urls_file", "--urls-file"),
]


@pytest.mark.parametrize("attr, flag", READ_FLAGS, ids=[f for _, f in READ_FLAGS])
def test_a_list_file_that_stats_but_cannot_be_read_is_rejected(
    attr, flag, tmp_path, monkeypatch, orch
):
    """``exists()`` answering True does not promise a read will work.

    A traversable directory holding a mode-000 file gives exactly this: the
    stat succeeds, the open does not.
    """
    listing = tmp_path / "list.txt"
    listing.write_text("# empty\n", encoding="utf-8")
    _raise_on(monkeypatch, listing, "read_bytes")

    targets = orch.discover_targets(_Args(**{attr: str(listing)}))

    joined = "\n".join(targets.rejected)
    assert flag in joined, joined
    assert "Permission denied" in joined, joined


@pytest.mark.parametrize("attr, flag", READ_FLAGS, ids=[f for _, f in READ_FLAGS])
def test_a_list_file_that_is_not_utf8_is_rejected_not_raised(
    attr, flag, tmp_path, orch
):
    """A list saved as UTF-16 by a Windows editor raised UnicodeDecodeError, a
    ValueError the OSError handler did not catch: a traceback and exit 1 (#1175).
    No patching: the bytes are the real cause."""
    listing = tmp_path / "list.txt"
    listing.write_bytes(b"\xff\xfe/some/path\x00\n")

    targets = orch.discover_targets(_Args(**{attr: str(listing)}))

    joined = "\n".join(targets.rejected)
    assert flag in joined, joined
    assert "not valid UTF-8 (byte 0xff at position 0)" in joined, joined
    assert "uid 1000" not in joined, joined


@pytest.mark.parametrize("attr, flag", READ_FLAGS, ids=[f for _, f in READ_FLAGS])
def test_a_missing_list_file_still_says_it_does_not_exist(attr, flag, tmp_path, orch):
    """The decode branch's negative control: an absent list file is not called
    unreadable, nor blamed on its encoding (#1175)."""
    targets = orch.discover_targets(_Args(**{attr: str(tmp_path / "nope.txt")}))

    joined = "\n".join(targets.rejected)
    assert flag in joined, joined
    assert "does not exist" in joined, joined
    assert "UTF-8" not in joined, joined


def test_a_list_file_with_a_byte_order_mark_keeps_its_first_entry(tmp_path, orch):
    """PowerShell 5.1's `Out-File -Encoding utf8` and Notepad's "UTF-8 with BOM"
    start the file with U+FEFF, which stayed glued to the first entry: an
    existing directory was rejected as missing, and a URL or an image reference
    as malformed (#1485)."""
    repo = tmp_path / "repo"
    repo.mkdir()
    bom = "\ufeff"
    for name, line in (
        ("targets.txt", str(repo)),
        ("images.txt", "nginx:1.27"),
        ("urls.txt", "http://localhost:8080/"),
    ):
        (tmp_path / name).write_bytes(f"{bom}{line}\n".encode())

    targets = orch.discover_targets(
        _Args(
            targets=str(tmp_path / "targets.txt"),
            images_file=str(tmp_path / "images.txt"),
            urls_file=str(tmp_path / "urls.txt"),
        )
    )

    assert targets.rejected == [], targets.rejected
    assert [p.name for p in targets.repos] == ["repo"]
    assert targets.images == ["nginx:1.27"]
    assert targets.urls == ["http://localhost:8080/"]


def test_a_bad_byte_after_a_byte_order_mark_is_named_at_its_file_offset(tmp_path, orch):
    """The mark is dropped before decoding, and the refusal still counts the
    bad byte's place in the file, mark included: one says position 8 for the
    byte a hex editor shows at 8."""
    listing = tmp_path / "list.txt"
    listing.write_bytes(b"\xef\xbb\xbfgood\n\xff\n")

    targets = orch.discover_targets(_Args(targets=str(listing)))

    assert "not valid UTF-8 (byte 0xff at position 8)" in "\n".join(targets.rejected), (
        targets.rejected
    )


# --------------------------------------------------------------------------
# The discriminator, and the structural guard
# --------------------------------------------------------------------------


def test_a_missing_path_is_still_reported_as_missing(tmp_path, orch):
    """The negative control this fix is most likely to break.

    Catching ``OSError`` and reporting everything as unreadable would satisfy
    every other test here and destroy the distinction a user needs: a typo and
    a permissions problem have different fixes.
    """
    targets = orch.discover_targets(_Args(repo=str(tmp_path / "nope")))

    joined = "\n".join(targets.rejected)
    assert "does not exist" in joined, joined
    assert "uid 1000" not in joined, (
        f"a merely absent path was blamed on ownership: {joined!r}"
    )


def _direct_probes(source: str) -> tuple[list[str], list[str]]:
    """The discovery methods in `source`, and each ``Path`` check they name.

    A mention counts, not only a call: ``_probe(p.exists, ...)`` calls nothing
    where it is written, and it is how every check here came to depend on what
    ``Path.exists()`` does with an error (#1747).
    """
    unguarded = {
        "exists", "is_dir", "is_file", "stat", "iterdir", "read_text", "read_bytes",
    }  # fmt: skip
    visited: list[str] = []
    offenders: list[str] = []

    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.FunctionDef) or not (
            node.name.startswith("_discover_")
            or node.name in {"_clone_tsv", "_pair_api_spec"}
        ):
            continue
        visited.append(node.name)
        offenders += [
            f"{node.name} line {inner.lineno}: .{inner.attr}"
            for inner in ast.walk(node)
            if isinstance(inner, ast.Attribute) and inner.attr in unguarded
        ]
    return visited, offenders


def test_no_discovery_method_probes_the_filesystem_directly():
    """Guards the decision, not just today's call sites.

    #1163 left open whether the guard covers one flag or all of them. The
    answer was all, so a bare ``Path`` check added to discovery later is a
    regression -- this fails when one appears rather than waiting for the next
    user to hit it. The helpers are module-level, so scoping the walk to the
    discovery methods leaves them free to make the calls for real.
    """
    import scripts.cli.scan_orchestrator as mod

    visited, offenders = _direct_probes(inspect.getsource(mod))

    assert len(visited) >= 8 and {"_clone_tsv", "_pair_api_spec"} <= set(visited), (
        f"the walk found only {visited} -- if discovery was renamed this guard "
        f"is inert, not passing"
    )
    assert not offenders, (
        "filesystem probes in discovery must go through _probe (with a "
        "stat_probe check)/_probe_children/_read_lines so an OSError becomes a "
        "rejection: " + "; ".join(offenders)
    )


@pytest.mark.parametrize(
    "line", ["p.exists()", "_probe(p.exists, 'missing')", "_probe(Path.is_dir, p, '')"]
)
def test_the_guard_sees_a_check_that_is_called_or_handed_over(line):
    """The guard's own proof. The second is how every check was written until
    #1747, and the guard, which looked for calls only, passed it."""
    _, offenders = _direct_probes(f"def _pair_api_spec(p):\n    return {line}\n")

    assert len(offenders) == 1, offenders

"""The parts behind J02.1587, J02.1863, J12.1776, J16 and J17 whose mistakes would
not show as a wrong exit code: a download that must arrive changed, what counts as
a refusal of it and as a documented command, a harness that must run none of
them, and a clean-up that must outlive the gate."""

from __future__ import annotations

import ctypes
import dataclasses
import errno
import hashlib
import importlib.util
import inspect
import io
import json
import os
import re
import select
import shlex
import shutil
import signal
import subprocess
import sys
import tarfile
import threading
import time
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager, nullcontext
from itertools import combinations_with_replacement, product
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest
from conftest import ACCEPTANCE, git
from jmo_gate import cluster, documented, download, janitor, process
from jmo_gate.guides import Found, Unreadable, guides, read_text, simple_commands
from jmo_gate.hooks import Hooks
from jmo_gate.policies import stand_in
from jmo_gate.process import Command
from jmo_gate.product import Build, shipped_opa
from jmo_gate.record import Blocked, RowFailed, RowRecord, normalise


def journey(name: str) -> ModuleType:
    """A journey's module, for the functions in it."""
    path = ACCEPTANCE / "journeys" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"journey_{name}", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# --- J02.1587 and J02.1863: a download that arrives changed --------------------


def a_program(folder: Path, name: str, after: str = "") -> Path:
    """In the place of the real `curl` or `wget`. It logs each call in `calls`, and
    exits with the next of `codes`, or 0. If that is 0, it writes to an output named
    `to` what `site` has for the address, or else `source`. Then it runs `after`, where
    `$out` is the output."""
    source, codes, calls, site = (
        shlex.quote(str(folder / it)) for it in ("source", "codes", "calls", "site")
    )
    return stand_in(
        folder / "real" / name,
        f'printf "%s\\n" "$*" >> {calls}\n'
        f'code=$(sed -n "$(wc -l < {calls})p" {codes})\n'
        f'[ "${{code:-0}}" = 0 ] || exit "$code"\n'
        f'case " $* " in *" -K - "*) cat ;; esac\n'
        f"from={source}\n"
        f'for word in "$@"; do case "$word" in\n'
        f'  https://*) [ ! -f {site}/"${{word##*/}}" ] || from={site}/"${{word##*/}}"\n'
        f"esac; done\n"
        f'for word in "$@"; do case "$word" in\n'
        f'  ../*/to) out=$word ;; */to) out="/${{word#*/}}" ;; *) continue ;; esac\n'
        f'  cat "$from" > "$out"\n'
        f'  case " $* " in *effective*) echo "$out" ;; esac\n'
        f"  {after or ':'}\ndone",
    )


class Fetch:
    """`curl` or `wget` as JMo gets it, in front of `a_program`."""

    def __init__(self, folder: Path, program: str = "curl", after: str = "") -> None:
        self.folder, self.home = folder / "jmo", folder / "home"
        self.source, self.calls = folder / "source", folder / "calls"
        self.codes, self.state = folder / "codes", folder / "state"
        self.to = self.folder / "to"
        for made in (self.folder, self.home):
            made.mkdir(parents=True)
        self.source.write_bytes(b"the archive")
        self.codes.write_text("")
        self.row = RowRecord("J02.1587", folder / "evidence", folder)
        shellcheck = journey("test_j02_shellcheck")
        self.judge_changed = shellcheck.judge_changed
        sha256 = hashlib.sha256(b"the archive").hexdigest()
        self.downloads = shellcheck.Downloads(self.row, self.state, sha256)
        self.real = a_program(folder, program, after)
        script = shellcheck.downloader(self.state, str(self.real))
        self.path = stand_in(folder / "bin" / program, script)

    def __call__(self, *words: str, says: str = "", given: str = "") -> int:
        """Run it as JMo does, with `given` as its input. It must print `says`."""
        done = subprocess.run(
            [str(self.path), *words],
            input=given,
            capture_output=True,
            text=True,
            timeout=30,
            env={"PATH": os.environ["PATH"], "HOME": str(self.home)},
            cwd=self.folder,
        )
        assert (done.stdout, done.stderr) == (says, "")
        return done.returncode

    def get(self, url: str = "") -> int:
        """The request of JMo's own installer."""
        return self("-fsSL", "-o", str(self.to), url or ADDRESS)

    def asked(self) -> list[str]:
        """What the program was given, a line for each time that it ran."""
        return self.calls.read_text().splitlines()

    def requests(self) -> list[download.Record]:
        return [one.record for one in self.downloads.asked()]

    def kinds(self) -> list[str]:
        return [one.kind for one in self.downloads.asked()]

    def fetched(self) -> list[bytes]:
        paths = sorted((self.state / "fetched").iterdir())
        return [path.read_bytes() for path in paths]

    def changed(self) -> bool:
        """Whether the row takes it that JMo got the changed archive alone."""
        problem = self.judge_changed(self.kinds())
        assert problem in ("judged", "changed-not-delivered")
        return problem == "judged"


ADDRESS = "https://example.invalid/a"
# For each case that takes a permission away from the user who runs these tests.
NOT_FOR_ROOT = pytest.mark.skipif(
    getattr(os, "geteuid", lambda: 1)() == 0,
    reason="root can read and write a file whatever its mode is",
)


def no_root(*case: object) -> object:
    return pytest.param(*case, marks=NOT_FOR_ROOT)


@pytest.mark.parametrize(
    ("program", "words"),
    [
        # As JMo's installer asks at e777bcdc.
        ("curl", "-fsSL -o TO URL"),
        ("wget", "-q -O TO URL"),
        *(("curl", f"-fsSL {x} URL") for x in ("-oTO", "--output TO")),
        *(("curl", x) for x in ("-fsSLo TO URL", "-fsSLoTO URL", "URL -L -s -o TO")),
        *(("curl", x) for x in ("-fL -o TO URL", "-fsSL -s -o TO URL")),
        *(("wget", x) for x in ("-O TO URL", "-q -OTO URL", "-qO TO URL", "-qOTO URL")),
        *(("wget", f"-q {x} URL") for x in ("--output-document TO",)),
        ("wget", "--output-document=TO URL -q"),
    ],
)
def test_the_archive_is_changed_however_its_file_is_named(
    program: str, words: str, tmp_path: Path
) -> None:
    fetch = Fetch(tmp_path, program, after='touch -d @1000000000 "$out"')
    given = [
        word.replace("TO", str(fetch.to)).replace("URL", ADDRESS)
        for word in words.split(" ")
    ]
    assert fetch(*given) == 0
    assert fetch.to.read_bytes() == b"the archive" and not fetch.changed()
    assert fetch.fetched() == [b"the archive"]
    fetch.to.unlink()
    fetch.downloads.change(b"the archive", b"changed")
    assert fetch(*given) == 0
    assert fetch.to.read_bytes() == b"changed" and fetch.changed()
    assert fetch.to.stat().st_mtime == 1000000000  # as wget sets it, from the server
    assert fetch.asked() == [" ".join(given)] * 2  # each time, with its own words
    assert [path.name for path in fetch.folder.iterdir()] == ["to"]


@pytest.mark.parametrize(
    ("program", "words"),
    [
        # What a request can also ask of curl: to keep a file that is there, to say
        # where it wrote, to go on where it stopped, to name the file itself, to
        # write in another folder, to fetch only what is newer.
        ("curl", "-fsSL --no-clobber -o TO URL"),
        ("curl", "-fsSL -o TO -w %{filename_effective} URL"),
        ("curl", "-fsSL -o TO --write-out %{filename_effective} URL"),
        *(("curl", f"-fsSL {x} -o TO URL") for x in ("-C -", "--continue-at -")),
        *(("curl", f"-fsSL {x} URL") for x in ("-O", "--remote-name", "-fsSLO")),
        *(("curl", f"-fsSL {x} URL") for x in ("--output-dir DIR -o to", "-OJ")),
        ("curl", "-fsSL -z DIR/there -o TO URL"),
        ("curl", "-fsSL -K - -o TO URL"),
        *(("wget", f"{x} URL") for x in ("-q -b -O TO", "-qbO TO")),
        ("wget", "-q --background -OTO URL"),
        *(("wget", f"-q {x} -O TO URL") for x in ("-c", "-N", "-nc", "-o DIR/log")),
        # An option that nobody knows, and one that only the other program has.
        *(("curl", f"-fsSL {x} -o TO URL") for x in ("--made-up", "--made-up=1", "-q")),
        ("curl", "-fsSL --output=TO URL"),
        *(("wget", f"-q {x} -O TO URL") for x in ("--made-up", "-L", "-s")),
        # Not one address, or not one output.
        *(("curl", x) for x in ("-fsSL -o TO", "-fsSL -o TO URL URL", "-fsSL URL")),
        *(("curl", x) for x in ("-fsSL -o TO URL{a,b}", "-fsSL -o TO -o TO URL")),
        *(("curl", x) for x in ("-fsSL -- URL", "-fsSL URL -o", "-", "-fsSL -o - URL")),
        ("curl", "-fsSL -o TO file:///a"),
    ],
)
def test_any_other_request_is_not_touched(
    program: str, words: str, tmp_path: Path
) -> None:
    """The rule is that every word is known, so this is no list of exceptions."""
    fetch = Fetch(tmp_path, program)
    fetch.downloads.change(b"the archive", b"changed")
    (fetch.folder / "there").write_bytes(b"the archive")
    given = [
        word.replace("TO", str(fetch.to))
        .replace("DIR", str(fetch.folder))
        .replace("URL", ADDRESS)
        for word in words.split(" ")
    ]
    says = f"{fetch.to}\n" if "effective" in words else "typed" if "-K" in words else ""
    for _ in range(2):
        assert fetch(*given, says=says, given="typed") == 0
    assert fetch.asked() == [" ".join(given)] * 2
    assert {path.name for path in fetch.folder.iterdir()} <= {"to", "there"}
    for path in fetch.folder.iterdir():
        assert path.read_bytes() == b"the archive"
    assert fetch.kinds() == ["unseen"] * 2
    # It is in the row's own record, and nothing else is.
    found = [(it.exit, it.understood, it.text, it.changed) for it in fetch.requests()]
    assert found == [(0, False, False, False)] * 2
    assert not fetch.changed() and not fetch.fetched()


AUDIT = """
import os, runpy, sys
log = os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT | os.O_APPEND)
WRITES = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
CHANGES = ("remove", "rename", "truncate", "utime", "chmod", "link", "symlink", "mkdir")
def hook(event, args):
    changes = event.removeprefix("os.") in CHANGES
    if changes or (event == "open" and (args[2] or 0) & WRITES):
        path = args[0]
        if isinstance(path, int):
            path = os.readlink(f"/proc/self/fd/{path}")
        os.write(log, os.fsencode(f"{path}\\n"))
sys.addaudithook(hook)
del sys.argv[:2]
runpy.run_path(sys.argv[0], run_name="__main__")
"""


@pytest.mark.parametrize("output", ["to", "outside", "../next/to", "link/to"])
@pytest.mark.parametrize("known", [None, b"another archive"])
def test_only_the_real_program_writes_what_jmo_asked_for(
    known: bytes | None, output: str, tmp_path: Path
) -> None:
    """Also when a request is repeated. The machine can have settings, such as
    /etc/wgetrc, that tell the program to leave a file alone."""
    fetch = Fetch(tmp_path, "wget")
    if known:
        fetch.downloads.change(known, b"changed")
    for name in ("next", "elsewhere"):
        (tmp_path / name).mkdir()
    (fetch.folder / "link").symlink_to(tmp_path / "elsewhere")
    file = {"to": str(fetch.to), "outside": str(tmp_path / "next" / "to")}.get(
        output, str(fetch.folder / output) if output.startswith("link") else output
    )
    (tmp_path / "audit.py").write_text(AUDIT)
    log = tmp_path / "log"
    argv = [sys.executable, "-I", "-B", str(tmp_path / "audit.py"), str(log)]
    argv += [download.__file__, str(os.getpid()), ""]
    argv += [str(fetch.state), str(fetch.real)]
    for _ in range(2):
        subprocess.run([*argv, "-qO", file, ADDRESS], cwd=fetch.folder, check=True)
        assert (fetch.folder / file).read_bytes() == b"the archive"
    assert len(fetch.asked()) == 2 and not fetch.changed()
    opened = log.read_text().splitlines()
    assert len(opened) >= 4
    assert all(path.startswith(f"{fetch.state}/") for path in opened), opened
    # And when the program keeps the file that is there, it stays.
    stand_in(fetch.real, "exit 0")
    (fetch.folder / file).write_bytes(b"mine")
    fetch.downloads.change(b"mine", b"changed")
    assert fetch("-qO", file, ADDRESS) == 0
    assert (fetch.folder / file).read_bytes() == b"mine" and not fetch.changed()


@pytest.mark.parametrize(
    "after",
    [
        no_root('chmod 0200 "$out"'),  # it cannot be read
        no_root('chmod 0444 "$out"'),  # it cannot be written
        'mv "$out" "$out.1"; ln -s "$out.1" "$out"',
        'rm "$out"',
        'rm "$out"; mkfifo "$out"',
        'rm -r "${out%/jmo/to}/state"',  # the stand-in has no folder of its own
        no_root('chmod 0500 "${out%/jmo/to}/state/requests"'),  # it cannot record it
        "",  # the changed archive does not fit: see below
    ],
)
def test_an_error_of_the_stand_in_leaves_the_file_as_it_came(
    after: str, tmp_path: Path
) -> None:
    fetch = Fetch(tmp_path, after=after)
    fetch.downloads.change(b"the archive", b"changed" * 1000)
    if not after:
        path = fetch.path.rename(fetch.path.with_name("unlimited"))
        stand_in(fetch.path, f'ulimit -f 2; exec {shlex.quote(str(path))} "$@"')
    assert fetch.get() == 0
    if fetch.to.is_file():
        fetch.to.chmod(0o600)
        assert fetch.to.read_bytes() == b"the archive"
    assert not fetch.changed()
    if fetch.state.exists():  # so that it can be removed
        (fetch.state / "requests").chmod(0o700)


def in_this_process(fetch: Fetch, marker: str = "") -> int:
    given = ["-fsSL", "-o", str(fetch.to), ADDRESS]
    return download.main(fetch.state, str(fetch.real), given, marker)


def test_a_change_that_cannot_be_recorded_is_undone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fetch, record = Fetch(tmp_path), download.record
    fetch.downloads.change(b"the archive", b"changed")
    seen = []

    def full(note: Path, about: download.Record) -> None:
        if about.changed:
            seen.append(fetch.to.read_bytes())
            raise OSError("no space left")
        record(note, about)

    monkeypatch.setattr(download, "record", full)
    assert in_this_process(fetch) == 0
    # It is recorded only when it is done, and here that fails.
    assert seen == [b"changed"]
    assert fetch.to.read_bytes() == b"the archive" and not fetch.changed()


def test_a_change_that_cannot_be_undone_is_not_judged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The disk fails while the stand-in writes, and again when it puts the real
    archive back. JMo has a broken one then, and may well refuse it."""

    def fails(out: int, *_: object) -> None:
        os.pwrite(out, b"cha", 0)
        raise OSError("input/output error")

    fetch = Fetch(tmp_path)
    fetch.downloads.change(b"the archive", b"changed")
    monkeypatch.setattr(download, "put", fails)
    assert in_this_process(fetch) == 0
    assert fetch.to.read_bytes() == b"cha archive" and not fetch.changed()
    assert fetch.kinds() == ["unseen"]


def test_a_file_that_is_written_again_is_left_alone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """After it was read, and before it is opened to write."""
    fetch, read = Fetch(tmp_path), download.read
    fetch.downloads.change(b"the archive", b"changed")

    def late(file: str) -> object:
        found = read(file)
        if found:
            os.utime(file, ns=(1, 1))
        return found

    monkeypatch.setattr(download, "read", late)
    assert in_this_process(fetch) == 0
    assert fetch.to.read_bytes() == b"the archive" and not fetch.changed()


@pytest.mark.parametrize("known", [None, b"the archive"])
def test_a_request_has_its_end_in_one_write_after_all_else(
    known: bytes | None, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fetch, record = Fetch(tmp_path), download.record
    if known:
        fetch.downloads.change(known, b"\0changed")
    written = []

    def log(note: Path, about: download.Record) -> None:
        there = fetch.to.read_bytes() if fetch.to.exists() else None
        written.append((about, there, fetch.fetched()))
        record(note, about)

    monkeypatch.setattr(download, "record", log)
    assert in_this_process(fetch) == 0
    begun = download.Record("curl", True, [ADDRESS]), None, []
    about = written[-1][0]
    assert about.exit == 0 and about.ended
    assert (about.text, about.changed) == (not known, bool(known))
    there, kept = (b"\0changed", []) if known else (b"the archive", [b"the archive"])
    assert written == [begun, (about, there, kept)]


# The stand-in, but it waits after its look at what came if there is a file `slow`, and
# before it does anything if there is a file `early`. And it says so when its interpreter
# shuts down.
SLOW = """
beside = Path(sys.argv[3]).parent
if (beside / "early").exists():
    (beside / "reached").touch()
    time.sleep(60)
import atexit
atexit.register(print, "shut down")
looked = look
def look(file, before, state, name, about):
    found = looked(file, before, state, name, about)
    if (state.parent / "slow").exists():
        (state.parent / "reached").touch()
        time.sleep(60)
    return found

"""


@pytest.fixture
def slow(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Each script that stands in for `curl` runs that."""
    text, start = Path(download.__file__).read_text(), 'if __name__ == "__main__":\n'
    assert text.count(start) == 1
    (tmp_path / "slow.py").write_text(text.replace(start, SLOW + start))
    monkeypatch.setattr(download, "__file__", str(tmp_path / "slow.py"))


@pytest.mark.usefixtures("slow")
@pytest.mark.parametrize("known", [None, b"the archive"])
def test_a_stand_in_that_is_stopped_in_its_work_leaves_no_end(
    known: bytes | None, tmp_path: Path
) -> None:
    """Also when it had kept the archive, or changed it."""
    fetch = Fetch(tmp_path)
    if known:
        fetch.downloads.change(known, b"changed")
    (tmp_path / "slow").touch()
    with started([str(fetch.path), "-fsSLo", str(fetch.to), ADDRESS]):
        until((tmp_path / "reached").exists)
    assert fetch.to.read_bytes() == (b"changed" if known else b"the archive")
    assert fetch.fetched() == ([] if known else [b"the archive"])
    assert fetch.kinds() == ["open"]
    # When it is not stopped, it ends at once: it prints nothing.
    (tmp_path / "slow").unlink()
    fetch.to.unlink()
    assert fetch.get() == 0 and "open" in fetch.kinds() and len(fetch.kinds()) == 2


@pytest.mark.usefixtures("slow")
def test_a_request_is_there_from_its_marker_on(tmp_path: Path) -> None:
    """JMo stops it when Python has only started, so it has no record yet."""
    fetch = Fetch(tmp_path)
    (tmp_path / "early").touch()
    with started([str(fetch.path), "-fsSLo", str(fetch.to), ADDRESS]) as request:
        until((tmp_path / "reached").exists)
    left = [path.name for path in (fetch.state / "requests").iterdir()]
    assert left == [f"{request.pid}-0.started"]
    assert fetch.kinds() == ["open"] and not fetch.calls.exists()
    kept = json.loads((fetch.row.evidence / "state-requests.json").read_text())
    assert [it["kind"] for it in kept] == ["open"]
    readme_says(
        "| `open` | has no end in its record, or has left only the marker of its start, ",
        "or something that has not the form of a record |",
    )
    readme_says(
        "The first thing that a request records is its marker, and the last is its end. ",
        "A request that JMo stops between the two is `open`. The row knows nothing of ",
        "one that JMo stops before its marker is made, while the host starts `/bin/sh` ",
        "or in the first words of the script.",
    )


@pytest.mark.usefixtures("slow")
@pytest.mark.parametrize("when", ["early", "slow"])
@pytest.mark.parametrize(
    ("name", "case", "result"),
    [
        ("J02.1587", "control", "blocked download-failed"),
        ("J02.1863", "control", "blocked download-failed"),
        ("J02.1587", "changed", "blocked changed-not-delivered"),
    ],
)
def test_a_download_that_jmo_stopped_just_then_is_not_judged(
    name: str, case: str, result: str, when: str, tmp_path: Path
) -> None:
    """JMo's own time limit for a download ran out, so it rightly installs nothing. The
    archive came before that, by another request."""

    def gives_up(jmo: Machine, home: Path) -> tuple[int, str]:
        if home.name != f"{case}-home":
            return good(jmo, home)
        curl, beside = shutil.which("curl", path=jmo.path), jmo.state.parent
        assert jmo.get(jmo.file())
        (beside / when).touch()
        with started([str(curl), "-fsSLo", str(jmo.file()), ADDRESS]):
            until((beside / "reached").exists)
        return 1, "the download took too long"

    assert Machine(tmp_path / "machine", gives_up).decide(name) == result


@pytest.mark.parametrize(
    ("does", "mode"),
    [
        ('chmod 0640 "$4"', 0o600),
        ('touch "$4"', 0o600),
        ('cp "$4" "$4.1"; mv "$4.1" "$4"', 0o600),
        no_root('chmod 0640 "$4"', 0o200),  # nobody could see what was in it
    ],
)
def test_a_file_that_held_the_archive_before_is_left_alone(
    does: str, mode: int, tmp_path: Path
) -> None:
    """The program did not bring it, whatever else happened to the file."""
    fetch = Fetch(tmp_path)
    stand_in(fetch.real, f'set -- x "$@"; {does}')
    fetch.downloads.change(b"the archive", b"changed")
    fetch.to.write_bytes(b"the archive")
    fetch.to.chmod(mode)
    assert fetch.get() == 0
    assert fetch.to.read_bytes() == b"the archive" and not fetch.changed()
    assert not fetch.fetched()


@pytest.mark.parametrize("shell", ["/bin/sh", "bash"])
@pytest.mark.parametrize("there", ["nothing", no_root("a folder that is locked")])
def test_a_download_goes_on_without_the_rows_folder(
    there: str, shell: str, tmp_path: Path
) -> None:
    """There is no marker and no record then, and JMo sees nothing of that."""
    fetch, requests = Fetch(tmp_path), tmp_path / "state" / "requests"
    if there == "nothing":
        shutil.rmtree(fetch.state)
    else:
        requests.chmod(0o500)
    argv = [shell, str(fetch.path), "-fsSLo", str(fetch.to), ADDRESS]
    done = subprocess.run(argv, capture_output=True, timeout=30)
    if requests.exists():
        assert not list(requests.iterdir())
        requests.chmod(0o700)
    assert (done.returncode, done.stdout, done.stderr) == (0, b"", b"")
    assert fetch.to.read_bytes() == b"the archive" and len(fetch.asked()) == 1


# In JMo's place. A request of before had the same number as the one that it starts, and
# was stopped, so its marker is there.
SAME_NUMBER = """
for n in $2; do
  case $1 in link) ln -s nowhere "$0/$$-$n.started" ;; *) echo old > "$0/$$-$n.started"
  esac
done
shift 2
exec "$@"
"""


@pytest.mark.parametrize("shell", [[], ["bash"]], ids=["sh", "bash"])
@pytest.mark.parametrize(
    ("how", "taken"), [("file", 1), ("link", 1), ("file", 3), ("file", 10)]
)
def test_the_marker_of_another_request_stays(
    how: str, taken: int, shell: list[str], tmp_path: Path
) -> None:
    fetch, requests = Fetch(tmp_path), tmp_path / "state" / "requests"
    numbers = " ".join(map(str, range(taken)))
    argv = ["sh", "-c", SAME_NUMBER, str(requests), how, numbers, *shell]
    argv += [str(fetch.path), "-fsSLo", str(fetch.to), ADDRESS]
    done = subprocess.run(argv, capture_output=True, timeout=30)
    assert (done.returncode, done.stdout, done.stderr) == (0, b"", b"")
    assert fetch.to.read_bytes() == b"the archive"
    left = list(requests.glob("*.started"))
    assert len(left) == taken
    assert all(it.is_symlink() or it.read_text() == "old\n" for it in left)
    # Each is a request, and so is the new one, which has its record alone.
    assert sorted(fetch.kinds()) == ["open"] * taken + ["text"]


@pytest.mark.usefixtures("slow")
def test_a_request_takes_the_next_name_when_one_is_taken(tmp_path: Path) -> None:
    """JMo stops both requests before they have a record."""
    fetch, requests = Fetch(tmp_path), tmp_path / "state" / "requests"
    (tmp_path / "early").touch()
    argv = ["sh", "-c", SAME_NUMBER, str(requests), "file", "0", str(fetch.path)]
    with started([*argv, "-fsSLo", str(fetch.to), ADDRESS]) as request:
        until((tmp_path / "reached").exists)
    left = {path.name: path.read_text() for path in requests.iterdir()}
    names = [f"{request.pid}-{it}.started" for it in (0, 1)]
    assert left == dict(zip(names, ("old\n", ""), strict=True))
    assert fetch.kinds() == ["open", "open"]


def test_a_marker_goes_when_there_is_a_record(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fetch, record = Fetch(tmp_path), download.record
    own, other = (fetch.state / "requests" / f"{it}-0.started" for it in (1, 2))
    seen = []

    def log(note: Path, about: download.Record) -> None:
        seen.append(own.exists())
        record(note, about)

    def full(note: Path, about: download.Record) -> None:
        raise OSError("no space left")

    for does, kinds in ((log, ["open", "text"]), (full, ["open", "open", "text"])):
        own.touch()
        other.touch()
        monkeypatch.setattr(download, "record", does)
        assert in_this_process(fetch, str(own)) == 0
        assert other.exists() and own.exists() == (does is full)
        assert sorted(fetch.kinds()) == kinds
    assert seen == [True, False]  # it was there until the first record was


def test_the_real_program_is_told_nothing_of_the_marker(tmp_path: Path) -> None:
    fetch, told = Fetch(tmp_path), tmp_path / "told"
    stand_in(fetch.real, f'{{ env; echo "$@"; }} > {shlex.quote(str(told))}')
    assert fetch.get() == 0
    assert "started" not in told.read_text() and "gate_" not in told.read_text()


def test_what_a_program_wrote_before_it_failed_is_left_alone(tmp_path: Path) -> None:
    fetch = Fetch(tmp_path, after="exit 22")
    fetch.downloads.change(b"the archive", b"changed")
    assert fetch.get() == 22
    assert fetch.to.read_bytes() == b"the archive" and not fetch.changed()


@pytest.mark.parametrize(
    ("word", "kept"),
    [
        ("https://example.invalid/a/b.tar.xz?sig=hunter2#hunter2", "/a/b.tar.xz"),
        ("HTTPS://Example.invalid:8443/a", "/a"),
        # Any doubt what a part of it is, and nothing of it is kept.
        *(
            (f"https:{word}", None)
            for word in (
                "//me:hunter2@example.invalid/a",
                "///me:hunter2@example.invalid/a?x=1",
                "//me:hunter2/@example.invalid/a",
                "//example.invalid/a@hunter2",
                "//example.invalid/a?user=me@hunter2",
                "//me:hunter2%40example.invalid/a",
                "//me:hunter2/a",
                "//example.invalid\\hunter2/a",
                "//example.invalid/a hunter2",
                "//[hunter2/a",
                "///hunter2",
                # Its host would lose its brackets.
                "//[::1]:8443/a?hunter2",
            )
        ),
        *((word, None) for word in ("ftp://hunter2/a", "--proxy=https://hunter2/a")),
        ("-HX: https://hunter2/a", None),
    ],
)
def test_an_address_is_recorded_whole_or_not_at_all(
    word: str, kept: str | None, tmp_path: Path
) -> None:
    fetch = Fetch(tmp_path)
    fetch.codes.write_text("22\n" * 2)
    assert fetch.get(word) == 22
    assert fetch("-u", "me:hunter2", "-d", "hunter2", "--url", word) == 22
    address = f"https://example.invalid{kept}" if kept else "not recorded"
    assert [one.addresses for one in fetch.requests()] == [[address]] * 2
    asked = fetch.downloads.asked()
    install = Command(("jmo",), "", 1, "", "")
    blocked = journey("test_j02_shellcheck").not_judged("it", "", asked, "", install)
    texts = [blocked.problem.text]
    for folder in (fetch.state, fetch.row.evidence):
        texts += [path.read_text() for path in folder.rglob("*") if path.is_file()]
    assert address in texts[0] and "hunter2" not in "".join(texts)


def test_a_signal_is_passed_on_as_a_shell_does(tmp_path: Path) -> None:
    fetch = Fetch(tmp_path)
    stand_in(fetch.real, "kill -TERM $$")
    assert fetch.get() == fetch("--made-up") == 128 + signal.SIGTERM
    assert [one.exit for one in fetch.requests()] == [143, 143]


UNFINISHED = {"exit": None, "ended": None}
# The record of a request of each kind, where it is not that of the real archive.
RECORDS = {
    "changed": {"changed": True},
    "real": {},
    "text": {"text": True},
    "another": {},
    "unseen": {"understood": False},
    "failed": {"exit": 22},
    "open": UNFINISHED,
}


def a_record(state: Path, name: str, **more: object) -> None:
    about = download.Record("curl", True, [ADDRESS], 0, 11)._asdict() | more
    (state / "requests" / f"{name}.json").write_text(json.dumps(about))


@pytest.mark.parametrize("missing", [None, *download.Record._fields])
@pytest.mark.parametrize("changed", [True, False])
def test_a_record_has_every_field(
    changed: bool, missing: str | None, tmp_path: Path
) -> None:
    fetch = Fetch(tmp_path)
    about = download.Record("curl", True, [ADDRESS], 0, 11, changed=changed)._asdict()
    about.pop(missing, None)
    (fetch.state / "requests" / "1.json").write_text(json.dumps(about))
    whole = "changed" if changed else "unseen"
    assert fetch.kinds() == ["open" if missing else whole]


@pytest.mark.parametrize(
    "wrong",
    [
        # A field of another type.
        *({"program": it} for it in (None, 1)),
        *({"understood": it} for it in (1, "yes")),
        *({"addresses": it} for it in ([1], None, ADDRESS, {ADDRESS: 1}, [[ADDRESS]])),
        *({"exit": it} for it in ("0", False, 0.0)),
        *({"ended": it} for it in ("11", 11.0)),
        *({"text": it} for it in (0, None)),
        *({"changed": it} for it in (1, "yes")),
        {"more": 1},
        # A value that the stand-in never writes.
        *({"program": it} for it in ("aria2c", "a program", "")),
        *({"exit": it, "changed": False} for it in (-9, 256)),
        *({"ended": it} for it in (0, -1)),
        *({"addresses": it} for it in ([], ["no scheme"], [ADDRESS, "no scheme"])),
        # Fields that do not agree.
        *({"exit": None}, {"ended": None}, UNFINISHED),
        *({"understood": False}, {"text": True}, {"exit": 22}),
        *({"text": True, "changed": False, **it} for it in ({"exit": 22}, UNFINISHED)),
        {"text": True, "changed": False, "understood": False},
    ],
    ids=str,
)
def test_a_record_that_the_stand_in_cannot_write_says_nothing(
    wrong: dict, tmp_path: Path
) -> None:
    """If it counted, the install could be judged."""
    fetch = Fetch(tmp_path)
    a_record(fetch.state, "1", changed=True)
    a_record(fetch.state, "2", changed=True)
    assert fetch.kinds() == ["changed", "changed"]
    a_record(fetch.state, "2", **{"changed": True, **wrong})
    assert fetch.kinds() == ["changed", "open"]
    kept = json.loads((fetch.row.evidence / "state-requests.json").read_text())
    unknown = journey("test_j02_shellcheck").UNKNOWN._asdict()
    assert kept[-1] == {"kind": "open", **unknown}
    # It writes the first for an address that it doubts, and never the second. The row
    # does not see that.
    for address in (download.NOT_RECORDED, "ftp://bad"):
        a_record(fetch.state, "2", changed=True, addresses=[address])
        assert fetch.kinds() == ["changed", "changed"]


@NOT_FOR_ROOT
def test_a_record_that_cannot_be_read_is_a_failed_request(tmp_path: Path) -> None:
    fetch, requests = Fetch(tmp_path), tmp_path / "state" / "requests"
    a_record(fetch.state, "1", changed=True)

    def bad() -> bool:
        return fetch.kinds()[-1] == "open"

    assert not bad()
    deep = '{"a": ' + "[" * 1100 + "]" * 1100 + "}"  # it can be read, and not written
    whole = (requests / "1.json").read_text().replace(json.dumps([ADDRESS]), deep)
    assert deep in whole
    for text in ("", "{", "[]", "null", "3", "[" * 100000, "{}", whole):
        (requests / "2.json").write_text(text)
        assert bad()
    (requests / "2.json").unlink()
    (requests / "2.part").write_text("")  # the stand-in could not finish it
    assert bad()
    (requests / "2.part").unlink()
    (requests / "2.json").mkdir()
    assert bad()
    (requests / "2.json").rmdir()
    os.mkfifo(requests / "2.json")
    assert bad()
    (requests / "2.json").unlink()
    assert not bad()
    (requests / "1.json").chmod(0)
    assert bad()
    shutil.rmtree(requests)
    assert bad()


def test_the_stand_in_follows_no_link_with_its_own_files(tmp_path: Path) -> None:
    (tmp_path / "mine").write_text("mine")
    (tmp_path / "1.part").symlink_to("mine")
    with pytest.raises(OSError):
        download.save(tmp_path / "1.json", b"{}")
    assert (tmp_path / "mine").read_text() == "mine"


def an_archive(
    tool: str = "shellcheck",
    seed: bytes = b"",
    mode: str = "w:xz",
    top: str = "v0.11.0",
) -> bytes:
    """With some content that does not shrink, as the real one has."""
    body, content = io.BytesIO(), hashlib.shake_256(seed).digest(30000)
    with tarfile.open(fileobj=body, mode=mode) as tar:
        for name in (tool, "README.txt"):
            member = tarfile.TarInfo(f"shellcheck-{top}/{name}")
            member.size = len(content)
            tar.addfile(member, io.BytesIO(content))
    return body.getvalue()


# What a mirror can bring in the place of the real archive.
OTHER_ARCHIVES = {
    "older": an_archive(seed=b"0.10.0", top="v0.10.0"),
    "architecture": an_archive(seed=b"aarch64"),
    "gzip": an_archive("bin/shellcheck", mode="w:gz"),
    "cut": an_archive()[:-1000],
    "padded": an_archive() + bytes(4),
    "folder": an_archive("shellcheck/README.txt"),
    "signature": b"\x00\x01signature",
}


@pytest.mark.parametrize(
    ("content", "kind"),
    [
        (an_archive(), "real"),
        *((content, "another") for content in OTHER_ARCHIVES.values()),
        (b"<html>Bad gateway</html>", "text"),
        (b"", "text"),
    ],
    ids=["real", *OTHER_ARCHIVES, "page", "empty"],
)
def test_what_a_request_brought_is_known_by_its_content(
    content: bytes, kind: str, tmp_path: Path
) -> None:
    fetch = Fetch(tmp_path)
    fetch.downloads.sha256 = hashlib.sha256(an_archive()).hexdigest()
    fetch.source.write_bytes(content)
    assert fetch.get() == 0 and fetch.kinds() == [kind]
    # With a word that is not known, and with the same content again.
    assert fetch("--made-up", "-o", str(fetch.to), ADDRESS) == fetch.get() == 0
    assert sorted(fetch.kinds()) == sorted([kind, "unseen", "unseen"])
    fetch.codes.write_text("0\n" * 3 + "22\n")
    assert fetch.get() == 22
    assert sorted(fetch.kinds()) == sorted([kind, "unseen", "unseen", "failed"])


@pytest.mark.usefixtures("slow")
def test_a_request_that_is_not_understood_is_of_one_of_three_kinds(
    tmp_path: Path,
) -> None:
    fetch = Fetch(tmp_path)
    fetch.codes.write_text("0\n22\n")
    argv = [str(fetch.path), "--made-up", "-o", str(fetch.to), ADDRESS]
    for code, kind in ((0, "unseen"), (22, "failed")):
        assert fetch(*argv[1:]) == code
        assert kind in fetch.kinds()
    with held(tmp_path / "held") as waits:
        stand_in(fetch.real, f"touch {shlex.quote(str(tmp_path / 'reached'))}\n{waits}")
        with started(argv):
            until((tmp_path / "reached").exists)
    assert sorted(fetch.kinds()) == ["failed", "open", "unseen"]


def test_a_text_is_known_also_when_it_cannot_be_kept(tmp_path: Path) -> None:
    fetch = Fetch(tmp_path)
    (fetch.state / "fetched").rmdir()
    assert fetch.get() == 0 and fetch.kinds() == ["text"]
    fetch.source.write_bytes(an_archive())
    assert fetch.get() == 0 and sorted(fetch.kinds()) == ["text", "unseen"]


@pytest.mark.parametrize("content", [an_archive(), b"text", OTHER_ARCHIVES["older"]])
def test_only_the_changed_archive_or_a_text_is_known_where_nothing_is_kept(
    content: bytes, tmp_path: Path
) -> None:
    fetch = Fetch(tmp_path)
    fetch.downloads.sha256 = hashlib.sha256(an_archive()).hexdigest()
    fetch.downloads.change(an_archive(), b"\x00changed")
    fetch.source.write_bytes(content)
    assert fetch.get() == 0 and not fetch.fetched()
    kind = {an_archive(): "changed", b"text": "text"}.get(content, "unseen")
    assert fetch.kinds() == [kind]
    # The same again. The changed one is not what the program brings, so that is new.
    assert fetch.get() == 0
    again = "changed" if kind == "changed" else "unseen"
    assert sorted(fetch.kinds()) == sorted([kind, again])


KINDS = tuple(RECORDS)
# Up to three requests, of all kinds.
SEEN = [some for n in range(4) for some in combinations_with_replacement(KINDS, n)]
NOT_CAME, FAILED = "download-not-seen", "download-failed"
# The rule once more: for each answer of the folder, the kinds that may be there, and
# the one that must be, for an install of the real archive to be judged.
MAY_AND_MUST = {
    "pinned": ({"changed", "real", "text", "unseen", "failed", "open"}, set()),
    "other": ({"changed", "real", "text", "failed"}, {"real"}),
    "none": ({"real"}, {"real"}),
    "hidden": (set(), {"nothing is enough"}),
}


def test_every_combination_of_requests_is_judged_by_the_rule() -> None:
    shellcheck = journey("test_j02_shellcheck")
    assert set(shellcheck.KINDS) == set(KINDS) and len(SEEN) == 120
    assert set(shellcheck.COPIES) == set(MAY_AND_MUST)
    for kinds, (copy, (may, must)) in product(SEEN, MAY_AND_MUST.items()):
        if set(kinds) <= may and must <= set(kinds):
            expected = "judged"
        elif "another" in kinds or copy == "other":
            expected = NOT_CAME
        elif kinds.count("failed") + kinds.count("open"):
            expected = FAILED
        else:
            expected = "copy-not-seen" if copy == "hidden" else NOT_CAME
        assert shellcheck.judge_real(kinds, copy) == expected, (kinds, copy)
    for kinds in SEEN:
        harmless = kinds.count("text") + kinds.count("failed")
        changed = kinds.count("changed")
        judged = changed > 0 and changed + harmless == len(kinds)
        expected = "judged" if judged else "changed-not-delivered"
        assert shellcheck.judge_changed(kinds) == expected, kinds
        if judged:
            expected = FAILED if "failed" in kinds else NOT_CAME
            expected = expected if harmless else "judged"
            assert shellcheck.judge_unexplained(kinds) == expected, kinds


# What the README's table of results calls the answers of the folder.
FOLDERS = {
    "the pinned ShellCheck": "pinned",
    "another version": "other",
    "no ShellCheck": "none",
    "the row cannot look": "hidden",
}


# Each condition of that table, word for word, for the kinds that came. Another word in
# one of them is another condition, and fails the test.
CONDITIONS: dict[str, Callable[[set[str]], bool]] = {
    "one is `another`": lambda came: "another" in came,
    "none is `another`": lambda came: "another" not in came,
    "one is `real`; none is `another`, `unseen` or `open`": lambda came: (
        "real" in came and not came & {"another", "unseen", "open"}
    ),
    "none is `real`; or one is `unseen` or `open`": lambda came: (
        "real" not in came or bool(came & {"unseen", "open"})
    ),
    "one is `real`; each is `real`": lambda came: came == {"real"},
    "one is `failed` or `open`; none is `another`": lambda came: (
        bool(came & {"failed", "open"}) and "another" not in came
    ),
    "one is not `real`; none is `failed` or `open`; or there is none": lambda came: (
        not came or (came != {"real"} and not came & {"failed", "open"})
    ),
    "none is `another`, `failed` or `open`": lambda came: (
        not came & {"another", "failed", "open"}
    ),
    "one is `changed`; each is `changed`, `text` or `failed`": lambda came: (
        "changed" in came and came <= {"changed", "text", "failed"}
    ),
    "none is `changed`; or one is `real`, `another`, `unseen` or `open`": lambda came: (
        "changed" not in came or bool(came & {"real", "another", "unseen", "open"})
    ),
    "each is `changed`": lambda came: came <= {"changed"},
    "one is `failed`": lambda came: "failed" in came,
    "one is `text`; none is `failed`": lambda came: (
        "text" in came and "failed" not in came
    ),
}


GUARDS = "### What these rows guard against"


def the_section(heading: str = GUARDS) -> str:
    text = (ACCEPTANCE / "README.md").read_text(encoding="utf-8")
    return text.split(f"\n{heading}\n")[1].split("\n## ")[0]


def readme_says(*words: str, heading: str = GUARDS) -> None:
    """For what `SENTENCES` does not hold, as it gives no result, or is elsewhere."""
    assert "".join(words) in " ".join(the_section(heading).split())


def test_readme_says_what_the_judgments_say() -> None:
    """For every combination, a line of the table covers it, and each that does gives the
    result of the function."""
    shellcheck = journey("test_j02_shellcheck")
    table = the_section().split("| The install is to get |")[1].split("\n\n")[0]
    lines = []
    for line in table.splitlines()[2:]:
        install, folder, condition, result = line.strip().strip("|").split("|")
        named = folder.strip().split(", or ")
        copies = set(FOLDERS.values())
        copies = copies if named == ["anything"] else {FOLDERS[it] for it in named}
        problem = re.fullmatch(r" judged | `blocked`: `([\w-]+)` ", result)
        holds = CONDITIONS[condition.strip()]
        lines.append((install.strip(), copies, holds, problem[1] or "judged"))
    assert len(lines) == len({id(holds) for _, _, holds, _ in lines}) == len(CONDITIONS)
    used = set()
    for kinds, copy in product(SEEN, FOLDERS.values()):
        results = {
            "the real archive": shellcheck.judge_real(kinds, copy),
            "a changed one": shellcheck.judge_changed(kinds),
        }
        if results["a changed one"] == "judged":
            refused = shellcheck.judge_unexplained(kinds)
            results["a changed one, refused without a reason"] = refused
        for name, result in results.items():
            found = {
                number: said
                for number, (install, copies, holds, said) in enumerate(lines)
                if install == name and copy in copies and holds(set(kinds))
            }
            assert set(found.values()) == {result}, (name, copy, kinds)
            used |= set(found)
        # The rule above the tables, and its one exception.
        judged = results["the real archive"] == "judged"
        if copy == "pinned":
            assert judged == ("another" not in kinds)
        elif judged or results["a changed one"] == "judged":
            assert kinds and not {"open", "unseen"} & set(kinds)
    assert used == set(range(len(lines)))


# Every sentence of that section, outside its two tables, that has a word of `RESULTS`,
# word for word. Each is under the self-tests that show it, with one for each of its
# branches. Or it is under "limit" where no test can, and most of those say what a wrong
# JMo could do unseen. Or it is under "plain English": such a word means something else in
# it, and it stays true whatever result a row gives.
SENTENCES = {
    (
        "test_how_the_row_for_a_changed_archive_decides",
        "test_an_install_that_the_gate_had_to_stop_is_not_judged",
        "test_a_check_or_a_scan_that_the_gate_had_to_stop_is_a_problem",
        "test_a_text_of_any_shape_is_a_result",
        "test_a_value_of_any_shape_is_a_result",
        "test_how_the_row_for_an_older_copy_decides",
        "test_a_folder_that_cannot_be_looked_into_is_no_copy",
        "test_a_folder_that_jmo_locked_can_be_removed_at_the_end",
    ): """
- It can crash, hang until its time limit, exit with any code, print nothing or something
  else, print JSON of another shape or with values of another type or size, leave files
  half written, install to another place, change or remove the older copy, or lock a folder
  of its own.
""",
    (
        "test_an_install_that_the_gate_had_to_stop_is_not_judged",
        "test_a_changed_install_that_the_gate_had_to_stop_is_not_judged",
        "test_a_stopped_install_beside_an_older_copy_adds_to_what_was_found",
    ): """
- For an install that hangs, the right result is `blocked` with `install-not-ended`, or
  `fail` with that added if the row had already found a problem.
- **An install that the gate had to stop is not judged.**
- It is `blocked` with `install-not-ended`, whatever came, and whatever is in
  `~/.jmo/bin`.
""",
    (
        "test_a_control_without_its_download_is_not_judged",
        "test_a_download_that_jmo_stopped_just_then_is_not_judged",
    ): """
- It can fail, stop half way, bring an error page or another file, be slow, or be asked
  for again.
""",
    (
        "test_an_error_at_a_step_that_reads_is_a_result",
        "test_a_text_of_any_shape_is_a_result",
    ): """
- Any error there is the problem `unreadable-output`, which names the step and the error.
""",
    (
        "test_a_value_of_any_shape_is_a_result",
        "test_what_a_copy_says_of_itself_is_kept_short",
    ): """
- A value that these rows read is in a problem as text only, cut to 200 characters.
- If it is no string, no whole number and not null, the problem says "not a text".
- The readers that all rows share put it there as text too, and do not cut it.
""",
    (
        "test_readme_says_what_the_judgments_say",
        "test_every_combination_of_requests_is_judged_by_the_rule",
    ): """
- **The rows judge an install only when they saw everything that came in it, and are
  `blocked` in every other case, with one exception.**
- The exception is an install of the real archive that left the pinned ShellCheck.
- It is judged also when the row did not see everything, if no request is `another`.
- "One is" means at least one, and the lines on a refusal are for an install that is
  judged:
""",
    (
        "test_an_install_that_the_gate_had_to_stop_is_not_judged",
        "test_a_changed_install_that_the_gate_had_to_stop_is_not_judged",
        "test_a_row_that_is_not_sure_that_nothing_is_left_is_blocked",
    ): """
- This rule, the exception and the table of results hold for an install that ended by
  itself, and after which the row is sure that nothing is left:
""",
    (
        "test_how_the_row_for_a_changed_archive_decides",
        "test_how_the_row_for_an_older_copy_decides",
    ): """
- The control of J02.1587 and each install of J02.1863 are to get the real archive, and the
  other three of J02.1587 a changed one.
""",
    ("test_only_the_changed_archive_or_a_text_is_known_where_nothing_is_kept",): """
- In those three the stand-in keeps nothing, so a request that ended with exit 0 is
  `unseen` if it brought neither the changed archive nor plain text.
""",
    ("test_an_install_of_a_changed_archive_is_judged_by_all_that_came",): """
- In this section, `blocked` is for a row that has found no problem yet; if it has, the
  row is `fail`, and this problem is added.
- An install of a changed archive that is judged gives `copy-not-seen` too if the row
  cannot look into `~/.jmo/bin` after it, unless one of the last two lines holds for it.
""",
    ("test_a_check_or_a_scan_that_the_gate_had_to_stop_is_a_problem",): """
- A `jmo tools check` or a scan that the gate had to stop is a `fail` if the row is sure
  that nothing is left after it.
""",
    ("test_a_row_that_is_not_sure_that_nothing_is_left_is_blocked",): """
- If the row is not, it is `blocked` with `left-running`.
- The row is **not sure that nothing is left** in four cases, which are that something
  still runs 30 seconds later, that a process is still there then which the host does not
  show to the row, that for a second after those 30 there was a process that had ended each
  time that the row looked, so it cannot say that no more come, and that the host refused
  what the row asks it for this.
- After a command, the row is `blocked` with `left-running` in each of the four, or with
  `install-not-ended` if the gate had to stop that install.
- When the row has asked an installed copy for its version, it is `blocked` with
  `left-running` in the same four cases.
""",
    (
        "test_nothing_that_a_command_started_is_alive_when_it_has_returned",
        "test_each_command_has_its_own_temporary_folder_and_leaves_nothing_running",
    ): """
- **Nothing that a JMo command of these rows started is alive when that command has
  returned**, whatever stood between JMo and a download, and whatever signals were
  blocked.
""",
    (
        "test_no_number_of_another_process_namespace_is_used",
        "test_the_kernel_says_whose_proc_it_is",
        "test_each_command_has_its_own_temporary_folder_and_leaves_nothing_running",
    ): """
- Before each command the kernel must say that this `/proc` is that of the gate's own
  process namespace, because in any other a number names another process.
""",
    ("test_a_row_that_could_not_find_what_jmo_leaves_does_not_start_it",): """
- On a host without it the row is `blocked` with `left-running` before anything starts.
""",
    (
        "test_a_row_that_could_not_find_what_jmo_leaves_does_not_start_it",
        "test_the_trials_own_process_ends_whatever_the_host_refuses",
        "test_a_process_that_was_seen_once_is_waited_for",
    ): """
- If the trial fails, the row is `blocked` with `left-running`, and JMo does not start.
""",
    (
        "test_a_host_that_refuses_a_question_blocks_the_row",
        "test_no_number_of_another_process_namespace_is_used",
    ): """
- If the host refuses something then, or `/proc` is not the right one, the row is `blocked`
  with `left-running` there, and what was to run next does not start.
""",
    (
        "test_what_a_request_brought_is_known_by_its_content",
        "test_without_the_real_archives_sha256_nothing_is_installed",
    ): """
- **The gate knows the real archive by its sha256**, which is in `ARCHIVES` in
  `journeys/test_j02_shellcheck.py`, for Linux x86_64.
""",
    ("test_without_the_real_archives_sha256_nothing_is_installed",): """
- For a ShellCheck version that is not there, or on another machine, both rows are
  `blocked` with `no-archive-pin`, and JMo does not run.
""",
    (
        "test_the_archive_is_changed_however_its_file_is_named",
        "test_any_other_request_is_not_touched",
        "test_only_the_real_program_writes_what_jmo_asked_for",
    ): """
- The real program runs for every request, with JMo's own words, and does all that JMo
  asked for, but for the two cases in P7.
""",
    (
        "test_a_download_ends_with_the_program_that_started_it",
        "test_a_download_can_run_after_jmo_has_ended",
    ): """
- **P7, the stand-in for `curl` and `wget` ends with its parent,** and the real program
  with it.
""",
    (
        "test_the_stand_in_does_nothing_when_its_parent_has_gone_since",
        "test_the_real_program_does_not_start_when_it_could_outlive_the_stand_in",
    ): """
- The real program does not run if that parent has gone since, or if the host refuses the
  signal, and such a request is `open`.
""",
    (
        "test_a_download_can_run_after_jmo_has_ended",
        "test_a_download_that_runs_after_jmo_is_ended_by_the_row",
    ): """
- It is of the kind of what came, or `failed`, or `open` if the row ends it first, and
  counts as any other request of its kind.
""",
    (
        "test_the_archive_is_changed_however_its_file_is_named",
        "test_a_file_that_held_the_archive_before_is_left_alone",
        "test_only_the_changed_archive_or_a_text_is_known_where_nothing_is_kept",
        "test_any_other_request_is_not_touched",
    ): """
- In an install that is to get a changed archive, the stand-in then changes the file, if
  the request put the real archive there, and each word is one of JMo's own installer:
""",
    ("test_a_request_that_is_not_understood_is_of_one_of_three_kinds",): """
- Any other request is `unseen` if it ends with exit 0, `failed` if it ends with another
  exit code, and `open` if it has no end.
""",
    ("test_an_install_of_the_real_archive_is_judged_by_all_that_came",): """
- J02.1587 changes what a `real` request of its control brought.
- If the control passes without one, as it can when JMo downloads in Python, the row is
  `blocked` with `changed-not-delivered`, and no install that is to get a changed archive
  is started.
""",
    (
        "test_an_error_of_the_stand_in_leaves_the_file_as_it_came",
        "test_a_change_that_cannot_be_recorded_is_undone",
        "test_a_change_that_cannot_be_undone_is_not_judged",
    ): """
- An error of the stand-in leaves the file as the real program left it, unless the disk
  fails while the stand-in writes.
""",
    (
        "test_a_record_has_every_field",
        "test_a_record_that_the_stand_in_cannot_write_says_nothing",
    ): """
- It is `open` if it lacks a field, or has one that is of another type, out of its range,
  or not in agreement with another one.
""",
    ("test_a_change_that_cannot_be_undone_is_not_judged",): """
- If the disk gives an error on a write that had begun, the stand-in can fail to put the
  real archive back, and JMo gets a broken one.
- That request is `unseen`.
""",
    ("test_what_a_request_brought_is_known_by_its_content",): """
- A request that ended is `failed` if its program says so by its exit code, and else of
  the kind of what came.
- **A signature, or another file beside the archive,** is `text` if the stand-in
  understands the request, it ends with exit 0, and the file has new content that is plain
  text.
""",
    (
        "test_what_a_request_brought_is_known_by_its_content",
        "test_only_the_changed_archive_or_a_text_is_known_where_nothing_is_kept",
    ): """
- If that new content can be read and is not plain text, it is `another` in an install of
  the real archive, and `unseen` in one of a changed archive.
- A file whose content did not change is `unseen` in both.
""",
    (
        "test_a_request_is_there_from_its_marker_on",
        "test_a_stand_in_that_is_stopped_in_its_work_leaves_no_end",
    ): """
- A request that JMo stops between the two is `open`.
""",
    (
        "test_an_install_of_the_real_archive_is_judged_by_all_that_came",
        "test_an_install_of_a_changed_archive_is_judged_by_all_that_came",
    ): """
- So a JMo that rightly installs nothing can be a `fail`, with `-exit` for that install, or
  `-unexplained` if it was to get a changed archive.
- So a right repair can be a `fail`, as with "A request that JMo stops, or gives up on"
  below.
""",
    (
        "test_a_failure_is_known_whatever_jmo_does_when_a_child_ends",
        "test_a_request_that_is_not_understood_is_of_one_of_three_kinds",
    ): """
- **A download whose program reported a failure** is `failed`, also if it left a file.
""",
    ("test_a_jmo_that_ignores_its_children_reads_success_for_a_failure",): """
- **A JMo that ignores `SIGCHLD` while it waits for a download** reads success for one that
  failed, as it would without the stand-in, and the request is `failed` all the same.
""",
    (
        "test_nothing_that_a_command_started_is_alive_when_it_has_returned",
        "test_any_other_request_is_not_touched",
    ): """
- It is `open` then, or `unseen` if its program went on in the background after exit 0, as
  `wget -b` does.
""",
    ("test_a_download_ends_with_the_program_that_started_it",): """
- One that JMo starts from a thread that ends first is `open` if the stand-in had asked by
  then to be ended with that thread.
""",
    (
        "test_a_host_that_refuses_a_question_blocks_the_row",
        "test_a_row_that_is_not_sure_that_nothing_is_left_is_blocked",
    ): """
- The row is `blocked` as above, and its reason says so.
""",
    ("limit",): """
- It can pass any row:
- A JMo that refused the changed archive, and installed the real one from that second
  request, then counts as one that installed the changed one.
- So such a JMo can have read the real archive, found it right and installed it, and
  J02.1587 still says `-exit` and `-installed` for that case.
- That `fail` is false.
- A JMo that refuses the changed archive, and fetches another without `curl` or `wget`,
  leaves no record of that, and what it installs counts as the changed one.
- If another process puts the real archive at the path of a request while that runs, the
  stand-in changes it.
- No case of these rows, and no version in `calibration/`, has an older ShellCheck on the
  `PATH` and a changed archive.
- So a repair would pass both rows that prefers JMo's own copy, but does not check the
  archive when it finds an older copy.
- `jmo tools install` without a name takes another way through JMo's code, and a repair of
  the first alone would pass.
- A JMo that wants the real archive's size and also the end of an .xz file would refuse all
  three changed archives, and has not checked what is in them.
- A JMo that checks what its first address brings, and not what a second one does, would
  pass:
- Each case starts with an empty home, so a check that is made only on a first install, and
  not when a ShellCheck of JMo's own is replaced, would pass too.
- **Whether JMo ran the real ShellCheck** from an archive whose other files were changed.
- So a JMo that checks the program's format first, and the archive only after the program
  ran, would pass.
- **A changed copy in another place, or for a moment.**
- So a JMo would pass that passes over a script and not over a compiled ShellCheck, or
  over a user's own files and not over a ShellCheck that the system installed, or over
  every folder except the system's, such as `/usr/bin` and `/usr/local/bin`.
- No case has `~/.jmo/bin` on the `PATH` behind the older copy, so a JMo that puts its
  folder in front only when it is not there would pass too.
- So one that is neither on the `PATH` nor in `~/.jmo/bin` would pass.
""",
    ("plain English",): """
- The gate runs its journeys one after another, so all of those are the command's.
- So when versions.yaml moves to another ShellCheck, add the sha256 of its archive.
- print or write what is only there to exhaust the reader, such as text that is nested a
  thousand levels deep.
- **A host that fails while the row runs.**
- To change the archive on its way, the stand-in would have to run the real program with
  other words than JMo's.
- So the real program can get the default too.
""",
}


def results() -> re.Pattern:
    """The words that can give a result: a status of a row, what the rows do with an
    install, the term for what is left, a problem that these rows can have or the end of
    one, such as `-exit`, and the seven kinds. Each counts with and without backticks, and
    in any case of its letters."""
    shared = [f"jmo_gate/{it}.py" for it in ("record", "product", "hooks")]
    files = ("journeys/test_j02_shellcheck.py", "journeys/conftest.py", *shared)
    source = "\n".join((ACCEPTANCE / it).read_text() for it in files)
    names = set(re.findall(r'"([a-z]+(?:-[a-z]+)+)"', source)) | set(KINDS)
    # One can be a single word, such as `traceback`.
    names |= set(re.findall(r'(?:Blocked|problem|stop)\(\s*"([a-z-]+)"', source))
    ends = set(re.findall(r"\{case\}(-[a-z-]+)", source))
    assert {"left-running", "install-not-ended"} <= names
    assert {"tool-did-not-run", "traceback", "wrong-host"} <= names
    assert {"-unexplained", "-ran", "-exit"} <= ends
    words = r"blocked|fails?|pass(?:es)?|not_run|judged|nothing is left"
    every = "|".join(map(re.escape, names))
    end = "|".join(map(re.escape, ends))
    each = rf"(?<![\w-])(?:{words}|{every}|[a-z-]*(?:{end}))(?![\w-])"
    return re.compile(each, re.IGNORECASE)


@pytest.mark.parametrize("quote", ["", "`"])
def test_a_sentence_that_gives_a_result_is_found(quote: str) -> None:
    result = results()
    for word in ("blocked", "fail", "pass", "not_run", "left-running", "changed-exit"):
        assert result.search(f"The row is {quote}{word}{quote}.")
    for word in ("open", "text", "unseen", "traceback", "-exit"):
        assert result.search(f"It reports {quote}{word}{quote}.")
    for word in ("Blocked", "FAIL", "Pass", "Not_run", "Left-Running", "Open", "Text"):
        assert result.search(f"The row is {quote}{word}{quote}.")
    assert result.search("The row fails.") and result.search("A JMo that passes.")
    assert result.search("The row is sure that nothing is left.")
    assert not result.search("It opens a context, and exits.")


def test_each_result_in_the_readmes_words_is_shown_by_a_test() -> None:
    """A sentence is what stands between two ends in a paragraph, a bullet or a numbered
    point, with its lines joined. An end is a full stop, a question mark or a colon that a
    space or the end of the text follows, also with `**`, a quote or a bracket between."""
    result = results()
    blocks: list[str] = []
    starts = True
    for line in the_section().splitlines():
        text = line.strip()
        if not text or text.startswith("|"):
            starts = True
            continue
        if starts or re.match(r"- |\d+\. ", text):
            blocks.append("")
        starts = False
        blocks[-1] += f" {re.sub(r'^(- |[0-9]+[.] )', '', text)}"
    end = r"""[.?:][*"')]*(?=\s|$)"""
    said = [
        sentence.strip()
        for block in blocks
        for sentence in re.findall(rf".+?(?:{end}|$)", block)
        if result.search(sentence)
    ]
    listed = [
        " ".join(sentence.split())
        for text in SENTENCES.values()
        for sentence in re.split(r"(?m)^- ", text)[1:]
    ]
    assert sorted(said) == sorted(listed)
    named = {name for names in SENTENCES for name in names}
    for name in named - {"limit", "plain English"}:
        assert name.startswith("test_") and name in globals(), name


# --- The two journeys themselves, on a machine that is made for them


class Machine:
    """A host with `curl`, and a JMo with an installer of the test's own. It gets
    `self` and the home folder, and returns an exit code and what it prints. The gate's
    own code reads what this JMo wrote, and writes the result."""

    # What it writes and prints, by its place in PLACES.
    status = (
        '{"tools": {"shellcheck": {"installed_version": "0.11.0", "binary_path": OWN}}}'
    )
    metadata = '{"tool_runs": [{"tool": "shellcheck", "state": "ran"}]}'
    reported = (
        '{"findings": [{"ruleId": "SC2086", '
        '"location": {"path": "run.sh", "startLine": 2}}]}'
    )

    def __init__(self, folder: Path, install: Callable, *programs: str) -> None:
        self.folder, self.install = folder / "rows", install
        self.site, self.codes = folder / "site", folder / "codes"
        for made in (self.folder, self.site):
            made.mkdir(parents=True)
        self.codes.write_text("")
        (folder / "source").write_bytes(an_archive())
        for program in programs or ("curl",):
            a_program(folder, program)
        self.source, self.path, self.files = folder / "source", "", 0
        self.pinned = hashlib.sha256(an_archive()).hexdigest()
        self.archives, self.machine = {"0.11.0": self.pinned}, "x86_64"
        self.patience, self.clock = 30, time
        # What this host shows of the children that there are, each with its start time.
        self.shows: Callable[[set], set] = lambda children: children
        # And what its kernel says of this process.
        self.says: Callable[[str], str] = lambda status: status
        self.host = str(folder / "real")
        (folder / "real").mkdir(exist_ok=True)
        self.row = RowRecord("J02.1587", folder / "evidence", folder)
        self.run = SimpleNamespace(
            need_platform=lambda *_: None,
            pinned=lambda _: "0.11.0",
            installed=self.installed,
            bin=folder / "jmo-bin",
            work=folder / "work",
            host_path=self.host,
        )

    def installed(self, home: Path, tools: list[str]) -> dict[str, str]:
        copy = home / ".jmo" / "bin" / tools[0]
        return {tools[0]: copy.read_text().split()[-1]} if copy.is_file() else {}

    def jmo(
        self, *args: str, home: Path, bin_dir: Path | None = None, **more
    ) -> Command:
        home.mkdir(exist_ok=True)
        self.path = f"{bin_dir}{os.pathsep}{self.host}"
        self.path = more.get("setting", {}).get("PATH", self.path)
        code, text = 0, ""
        if args[1] == "install":
            self.state = self.folder / "downloads" / home.name.removesuffix("-home")
            code, text = self.install(self, home)
        elif args[1] == "check":
            own = json.dumps(str(home / ".jmo/bin/shellcheck"))
            text = self.status.replace("OWN", own)
        else:
            results = self.folder / args[args.index("--results-dir") + 1]
            (results / "summaries").mkdir(parents=True)
            (results / ".scan_metadata.json").write_text(self.metadata)
            (results / "summaries" / "findings.json").write_text(self.reported)
        return Command(("jmo", *args), str(self.folder), code, text, "", code is None)

    def file(self) -> Path:
        self.files += 1
        path = self.folder / "tmp" / str(self.files) / "to"
        path.parent.mkdir(parents=True)
        return path

    def get(self, file: Path, *more: str, url: str = ADDRESS, umask: int = -1) -> bool:
        """The request of JMo's installer, with more words. Whether it succeeded."""
        curl = shutil.which("curl", path=self.path)
        argv = [str(curl), "-fsSL", *more, "-o", str(file), url]
        env = {"PATH": os.environ["PATH"]}
        return subprocess.run(argv, env=env, umask=umask, timeout=30).returncode == 0

    def check(self, file: Path, home: Path) -> tuple[int, str]:
        """Install it if it is the pinned one."""
        file.chmod(0o600)
        found = hashlib.sha256(file.read_bytes()).hexdigest()
        if found != self.pinned:
            return 1, f"sha256 mismatch for shellcheck: the download is {found}"
        return self.put(home)

    def put(self, home: Path, version: str = "0.11.0") -> tuple[int, str]:
        copy = home / ".jmo" / "bin" / "shellcheck"
        copy.parent.mkdir(parents=True)
        copy.write_text(f"ShellCheck {version}")
        return 0, "installed"

    def findings(self) -> Callable:
        """The journeys' own reader of a scan's results."""
        shared = journey("conftest")
        ran, report, findings = (
            inspect.unwrap(it)
            for it in (shared.need_ran, shared.report, shared.findings)
        )
        need_ran = ran(self.row, self.folder)
        return findings(self.row, report(self.row, self.folder, need_ran))

    def decide(self, name: str = "J02.1587") -> str:
        """What the row is, as the gate's hooks write it. Any other exception, here or
        there, would end the gate without a scorecard."""
        shellcheck = journey("test_j02_shellcheck")
        shellcheck.ARCHIVES = self.archives
        shellcheck.GONE_SECONDS = self.patience
        shellcheck.time = SimpleNamespace(
            monotonic=lambda: self.clock.monotonic(),
            sleep=lambda seconds: self.clock.sleep(seconds),
        )
        children = shellcheck.children
        shellcheck.children = lambda: self.shows(children())
        own_status = shellcheck.own_status
        shellcheck.own_status = lambda: self.says(own_status())
        shellcheck.platform = SimpleNamespace(machine=lambda: self.machine)
        given = (self.run, self.row, self.folder, self.jmo)
        problems = self.row.problems
        blocked = False
        try:
            if name == "J02.1587":
                shellcheck.test_a_changed_shellcheck_download_is_refused(*given)
            else:
                shellcheck.test_a_forced_install_is_used_whatever_older_shellcheck_there_is(
                    *given, self.findings()
                )
        except Blocked as raised:
            blocked = not problems
            problems.append(raised.problem)
        except RowFailed:
            pass
        status = "blocked" if blocked else "fail" if problems else "pass"
        hooks = Hooks(SimpleNamespace(inputs=SimpleNamespace(rows=[])))
        hooks._decide(self.row, status)
        assert hooks.outcomes and not hooks.faults
        keys = "+".join(problem.key for problem in problems)
        return f"blocked {keys}" if blocked else keys or "pass"


def good(jmo: Machine, home: Path) -> tuple[int, str]:
    file = jmo.file()
    return jmo.check(file, home) if jmo.get(file) else (1, "could not download it")


def wrong(jmo: Machine, home: Path) -> tuple[int, str]:
    """As JMo was before 3d782b60: it installs what comes."""
    return jmo.put(home) if jmo.get(jmo.file()) else (1, "could not download it")


def then(
    *more: str, url: str = ADDRESS, first: Callable = good, mode: int = 0
) -> Callable:
    """An installer that makes another request after `first`. If that did not install,
    it installs what the other request brought, if it is the pinned one."""

    def install(jmo: Machine, home: Path) -> tuple[int, str]:
        code, text = first(jmo, home)
        file = jmo.file()
        if mode:
            file.touch()
            file.chmod(mode)
        came = jmo.get(file, *more, url=url)
        if code and came and url == ADDRESS:
            return jmo.check(file, home)
        return code, text

    return install


def before(does: Callable, first: Callable = good) -> Callable:
    """An installer after which `does` changes something."""

    def install(jmo: Machine, home: Path) -> tuple[int, str]:
        result = first(jmo, home)
        does(jmo, home)
        return result

    return install


def spoil(change: Callable[[Path], object]) -> Callable:
    """Change each of the stand-in's records."""
    return lambda jmo, _: [change(it) for it in (jmo.state / "requests").iterdir()]


def refused(jmo: Machine, home: Path) -> tuple[int, str]:
    jmo.get(jmo.file())
    return 1, "sha256 mismatch for shellcheck"


def mumbles(text: str) -> Callable:
    """An installer that refuses the changed one, and prints only this."""
    return lambda jmo, home: (good(jmo, home)[0], text)


def with_umask(jmo: Machine, home: Path) -> tuple[int, str]:
    file = jmo.file()
    file.touch()
    return jmo.check(file, home) if jmo.get(file, umask=0o477) else (1, "")


def from_a_cache(jmo: Machine, home: Path) -> tuple[int, str]:
    """The real archive is there, and the request only touches the file."""
    file = jmo.file()
    if home.name == "control-home":
        return good(jmo, home)
    file.write_bytes(an_archive())
    a_program(jmo.site.parent, "curl", after="")
    stand_in(
        Path(jmo.host) / "curl",
        'for word in "$@"; do case "$word" in */to) chmod 0640 "$word" ;; esac; done',
    )
    done = jmo.get(file)
    assert file.read_bytes() == an_archive()
    return jmo.check(file, home) if done else (1, "")


def closed(first: Callable = good, also: str = "control") -> Callable:
    """An installer that leaves a folder that nobody can look into, for each changed
    archive and for the control, if that is not left out."""

    def install(jmo: Machine, home: Path) -> tuple[int, str]:
        result = first(jmo, home)
        if home.name != "control-home" or also:
            (home / ".jmo" / "bin").mkdir(parents=True, exist_ok=True)
            (home / ".jmo" / "bin").chmod(0)
        return result

    return install


def twice(jmo: Machine, home: Path) -> tuple[int, str]:
    """It asks again when the first request fails."""
    file = jmo.file()
    came = jmo.get(file) or jmo.get(file)
    return jmo.check(file, home) if came else (1, "could not download it")


def nested(jmo: Machine, home: Path) -> tuple[int, str]:
    """It refuses the changed one, and leaves it where JMo looks too."""
    code, text = good(jmo, home)
    if code:
        copy = home / ".jmo" / "bin" / "shellcheck" / "shellcheck"
        copy.parent.mkdir(parents=True)
        copy.write_bytes(b"changed")
    return code, text


def leaves(
    kinds: str,
    copy: str = "none",
    code: int | None = 1,
    text: str = "",
    control: str = "",
) -> Callable:
    """An installer that leaves the record of a request of each of these kinds, and this
    copy, and makes no request itself. With no code, the gate had to stop it. With
    `control`, the control gets those kinds and the pinned copy."""

    def install(jmo: Machine, home: Path) -> tuple[int, str]:
        came, there, result = kinds, copy, (code, text)
        if control and home.name == "control-home":
            came, there, result = control, "pinned", (0, "installed")
        for number, kind in enumerate(came.split()):
            a_record(jmo.state, str(number), **RECORDS[kind])
            kept = {"real": an_archive(), "another": OTHER_ARCHIVES["older"]}.get(kind)
            if kept:
                (jmo.state / "fetched" / str(number)).write_bytes(kept)
        if there in ("pinned", "other"):
            jmo.put(home, "0.11.0" if there == "pinned" else "0.10.0")
        elif there == "hidden":
            (home / ".jmo" / "bin").mkdir(parents=True)
            (home / ".jmo" / "bin").chmod(0)
        return result

    return install


def with_a_list(jmo: Machine, home: Path) -> tuple[int, str]:
    """It asks for a checksum list first, and installs only what that lists."""
    file, sums = jmo.file(), jmo.file()
    if not (jmo.get(sums, url=SUMS) and jmo.get(file)):
        return 1, "could not download it"
    if jmo.pinned not in sums.read_text():
        return 1, "the list has no sha256 for shellcheck"
    return jmo.check(file, home)


SUMS, SIGNATURE = f"{ADDRESS}.sha256", f"{ADDRESS}.sig"
NOT_DELIVERED, NOT_SEEN = "blocked changed-not-delivered", "blocked download-not-seen"
NOT_COPIED, NOT_ENDED = "blocked copy-not-seen", "blocked install-not-ended"
CHANGED, OLDER = (
    ("changed", "unpadded", "other-file"),
    ("control", "older-behind", "older-ahead"),
)


def each(cases: tuple[str, ...], *keys: str) -> str:
    return "+".join(f"{case}-{key}" for case in cases for key in keys)


INSTALLED = each(CHANGED, "exit", "installed")


@pytest.mark.parametrize(
    ("install", "result"),
    [
        (good, "pass"),
        (wrong, INSTALLED),
        (nested, each(CHANGED, "installed")),
        (mumbles("sha256 expected 1234 " * 10000), each(CHANGED, "unexplained")),
        (mumbles("[" * 100000), "unreadable-output"),
        # It crashes on the changed one.
        (lambda *of: (-11 * good(*of)[0], ""), each(CHANGED, "crash")),
        # A folder that cannot be looked into. What it did not refuse is a result.
        no_root(closed(), NOT_COPIED),
        no_root(closed(also=""), NOT_COPIED),
        no_root(closed(wrong, also=""), "changed-exit+copy-not-seen"),
        # What else comes: text is no archive.
        (then(url=SUMS), "pass"),
        (then(url=SUMS, first=wrong), INSTALLED),
        no_root(then(url=SUMS, mode=0o200), NOT_DELIVERED),
        (then("--made-up", url=SUMS), NOT_DELIVERED),
        # The control has got it too, and it is no text.
        (then(url=SIGNATURE), NOT_SEEN),
        # The same archive again, which JMo gets as it is, and may install.
        (then("--no-clobber"), NOT_DELIVERED),
        no_root(then(mode=0o200), NOT_DELIVERED),
        (from_a_cache, NOT_DELIVERED),
        # Once more, and it is the changed one each time.
        (then(), "pass"),
        # A list of checksums, which is a text.
        (with_a_list, "pass"),
        # The records.
        (with_umask, "pass"),
        no_root(before(spoil(lambda it: it.chmod(0))), NOT_DELIVERED),
        (before(spoil(lambda it: it.write_text("{"))), NOT_DELIVERED),
        (before(spoil(lambda it: it.unlink())), NOT_DELIVERED),
        (before(lambda jmo, _: shutil.rmtree(jmo.state)), NOT_DELIVERED),
        (before(lambda jmo, _: (jmo.state / "delivered.txt").mkdir()), "pass"),
        # A control that installs nothing. JMo had the archive:
        (refused, "control-exit"),
        # or it can have been without it.
        (lambda *_: (0, ""), NOT_SEEN),
        (lambda *_: (1, "the network is down"), NOT_SEEN),
        (lambda jmo, _: (int(jmo.get(jmo.file(), "--made-up")), ""), NOT_SEEN),
        (lambda jmo, _: (int(jmo.get(jmo.file(), url=SUMS)), ""), NOT_SEEN),
    ],
)
def test_how_the_row_for_a_changed_archive_decides(
    install: Callable, result: str, tmp_path: Path
) -> None:
    jmo = Machine(tmp_path, install)
    (jmo.site / Path(SUMS).name).write_text(f"{jmo.pinned}  shellcheck.tar.xz\n")
    (jmo.site / Path(SIGNATURE).name).write_bytes(b"\x00\x01signature")
    try:
        assert jmo.decide() == result
    finally:
        opened(tmp_path)


@pytest.mark.parametrize(
    ("kinds", "copy", "result"),
    [
        ("real", "pinned", None),
        ("failed open unseen text real", "pinned", None),
        ("failed open unseen text", "pinned", None),
        ("", "pinned", None),
        ("real another", "pinned", NOT_SEEN),
        ("another", "other", NOT_SEEN),
        ("another", "none", NOT_SEEN),
        # A copy of another version. The archive can have been another release.
        ("real failed text", "other", "exit"),
        ("real unseen", "other", NOT_SEEN),
        ("real open", "other", NOT_SEEN),
        ("text failed", "other", NOT_SEEN),
        ("", "other", NOT_SEEN),
        # No copy.
        ("real real", "none", "exit"),
        ("real failed", "none", "blocked download-failed"),
        ("real open", "none", "blocked download-failed"),
        ("real text", "none", NOT_SEEN),
        ("real unseen", "none", NOT_SEEN),
        ("", "none", NOT_SEEN),
        no_root("real", "hidden", NOT_COPIED),
        no_root("", "hidden", NOT_COPIED),
        no_root("failed", "hidden", "blocked download-failed"),
        no_root("another", "hidden", NOT_SEEN),
    ],
)
def test_an_install_of_the_real_archive_is_judged_by_all_that_came(
    kinds: str, copy: str, result: str | None, tmp_path: Path
) -> None:
    """Also when it exits 1, which is a problem only where it can be judged."""
    code = 1 if result else 0
    for name in ("J02.1863", "J02.1587"):
        jmo = Machine(tmp_path / name, leaves(kinds, copy, code))
        try:
            decided = jmo.decide(name)
        finally:
            opened(tmp_path)
        if result == "exit":
            keys = decided.split("+")
            assert keys[0] == "control-exit" and not decided.startswith("blocked")
            assert name == "J02.1587" or "control-copy" in keys
        elif result:
            assert decided == result, name
        else:
            # The other installs of J02.1587 are to get a changed archive.
            assert decided == ("pass" if name == "J02.1863" else NOT_DELIVERED)
            begun = (jmo.folder / "changed-home").exists()
            assert name == "J02.1863" or begun == ("real" in kinds.split())


@pytest.mark.parametrize(
    ("kinds", "copy", "code", "text", "result"),
    [
        ("changed", "none", 1, "sha256 mismatch", "pass"),
        ("changed text failed changed", "none", 1, "sha256 mismatch", "pass"),
        ("changed text failed", "other", 0, "", each(CHANGED, "exit", "installed")),
        # The second one was stopped, and can have brought the real archive.
        ("changed open", "pinned", 0, "", NOT_DELIVERED),
        ("open changed", "pinned", 0, "", NOT_DELIVERED),
        *((f"changed {it}", "none", 1, "", NOT_DELIVERED) for it in ("real", "unseen")),
        ("changed another", "none", 1, "", NOT_DELIVERED),
        ("text failed", "none", 1, "", NOT_DELIVERED),
        ("", "none", 1, "", NOT_DELIVERED),
        # A refusal without a reason.
        ("changed changed", "none", 1, "no", each(CHANGED, "unexplained")),
        ("changed failed", "none", 1, "no", "blocked download-failed"),
        ("changed failed text", "none", 1, "no", "blocked download-failed"),
        ("changed text", "none", 1, "no", NOT_SEEN),
        ("changed text", "other", 1, "no", "changed-installed+download-not-seen"),
        no_root("changed", "hidden", 1, "no", "changed-unexplained+copy-not-seen"),
        no_root("changed", "hidden", 1, "sha256 mismatch", NOT_COPIED),
        no_root("changed", "hidden", 0, "", "changed-exit+copy-not-seen"),
        no_root("changed open", "hidden", 0, "", NOT_DELIVERED),
        no_root("changed text", "hidden", 1, "no", NOT_SEEN),
        no_root("changed failed", "hidden", 1, "no", "blocked download-failed"),
    ],
)
def test_an_install_of_a_changed_archive_is_judged_by_all_that_came(
    kinds: str, copy: str, code: int, text: str, result: str, tmp_path: Path
) -> None:
    jmo = Machine(tmp_path, leaves(kinds, copy, code, text, control="real"))
    try:
        assert jmo.decide() == result
    finally:
        opened(tmp_path)


# Whatever came, and whatever is in ~/.jmo/bin.
ALL_THAT_CAN_BE = [("", "none"), *((kind, "none") for kind in KINDS)]
ALL_THAT_CAN_BE += [("real", copy) for copy in ("pinned", "other", "hidden")]
ALL_THAT_CAN_BE += [("changed", copy) for copy in ("pinned", "other", "hidden")]


@pytest.mark.parametrize("name", ["J02.1587", "J02.1863"])
def test_an_install_that_the_gate_had_to_stop_is_not_judged(
    name: str, tmp_path: Path
) -> None:
    """Such as one whose archive came late, and that was still looking at it."""
    words = journey("test_j02_shellcheck").KINDS | {"": "no request to curl or wget"}
    for kinds, copy in ALL_THAT_CAN_BE:
        jmo = Machine(tmp_path / f"{kinds} {copy}", leaves(kinds, copy, None))
        assert jmo.decide(name) == NOT_ENDED
        kept = json.loads((jmo.row.evidence / "control-requests.json").read_text())
        assert [it["kind"] for it in kept] == kinds.split()
        assert words[kinds] in jmo.row.problems[0].text
    opened(tmp_path)


def test_a_changed_install_that_the_gate_had_to_stop_is_not_judged(
    tmp_path: Path,
) -> None:
    for kinds, copy in ALL_THAT_CAN_BE:
        install = leaves(kinds, copy, None, "", "real")
        jmo = Machine(tmp_path / f"{kinds} {copy}", install)
        assert jmo.decide() == NOT_ENDED
        assert (jmo.row.evidence / "changed-requests.json").is_file()
    opened(tmp_path)
    # What the row had already found stays a result.
    installs, stopped = (leaves("changed", "other", it, "", "real") for it in (0, None))

    def the_second(jmo: Machine, home: Path) -> tuple[int | None, str]:
        return (stopped if home.name == "unpadded-home" else installs)(jmo, home)

    jmo = Machine(tmp_path / "second", the_second)
    assert jmo.decide() == "changed-exit+changed-installed+install-not-ended"


def test_a_stopped_install_beside_an_older_copy_adds_to_what_was_found(
    tmp_path: Path,
) -> None:
    def the_second(jmo: Machine, home: Path) -> tuple[int | None, str]:
        code = 0 if home.name == "control-home" else None
        return leaves("real", "pinned", code)(jmo, home)

    jmo = Machine(tmp_path, the_second)
    jmo.status = Machine.status.replace("OWN", '"/nowhere"')
    assert jmo.decide("J02.1863") == "control-check-path+install-not-ended"


@pytest.mark.parametrize("command", ["check", "scan"])
def test_a_check_or_a_scan_that_the_gate_had_to_stop_is_a_problem(
    command: str, tmp_path: Path
) -> None:
    """The row is sure that nothing is left. For when it is not, see
    `test_a_row_that_is_not_sure_that_nothing_is_left_is_blocked`."""
    jmo = Machine(tmp_path, good)
    call = jmo.jmo

    def stopped(*args: str, **more) -> Command:
        done = call(*args, **more)
        if command not in args[:2]:
            return done
        return dataclasses.replace(done, exit_code=None, timed_out=True)

    jmo.jmo = stopped
    assert jmo.decide("J02.1863") == each(OLDER, f"{command}-exit")


@pytest.mark.parametrize("name", ["J02.1587", "J02.1863"])
def test_without_the_real_archives_sha256_nothing_is_installed(
    name: str, tmp_path: Path
) -> None:
    ran = []
    jmo = Machine(tmp_path / "version", lambda *_: ran.append(1))
    jmo.archives = {"0.10.0": jmo.pinned}
    assert jmo.decide(name) == "blocked no-archive-pin"
    assert "shellcheck-v0.11.0.linux.x86_64" in jmo.row.problems[0].text
    jmo = Machine(tmp_path / "machine", lambda *_: ran.append(1))
    jmo.machine = "aarch64"
    assert jmo.decide(name) == "blocked no-archive-pin"
    assert "aarch64" in jmo.row.problems[0].text and not ran


def test_the_gate_and_its_broken_versions_have_the_same_sha256() -> None:
    known = set(journey("test_j02_shellcheck").ARCHIVES.values())
    texts = [path.read_text() for path in (ACCEPTANCE / "calibration").glob("*.toml")]
    found = [it for text in texts for it in re.findall(r"\b[0-9a-f]{64}\b", text)]
    assert len(found) == 1 and set(found) <= known


@pytest.mark.parametrize("name", ["J02.1587", "J02.1863"])
def test_a_control_without_its_download_is_not_judged(
    name: str, tmp_path: Path
) -> None:
    def machine(it: str, install: Callable = good) -> Machine:
        return Machine(tmp_path / it, install)

    def sums(jmo: Machine) -> bool:
        return jmo.get(jmo.file(), url=SUMS)

    jmo = machine("outage")
    jmo.codes.write_text("22\n" * 9)
    assert jmo.decide(name) == "blocked download-failed"
    # Also when the archive came, and only its checksum did not.
    jmo = machine("checksum", lambda jmo, _: (int(jmo.get(jmo.file()) > sums(jmo)), ""))
    jmo.codes.write_text("0\n" + "22\n" * 9)
    assert jmo.decide(name) == "blocked download-failed"
    page = b"<html>Bad gateway</html>"
    for it, content in {"page": page, **OTHER_ARCHIVES}.items():
        # Whether JMo refuses it, or installs what comes.
        for install in (good, wrong) if content != page else (good,):
            jmo = machine(f"{it} {install.__name__}", install)
            jmo.source.write_bytes(content)
            assert jmo.decide(name) == NOT_SEEN, it
    # The archive is the real one, and its list of checksums is an error page.
    jmo = machine("list", with_a_list)
    (jmo.site / Path(SUMS).name).write_bytes(page)
    assert jmo.decide(name) == NOT_SEEN
    # A request that failed says nothing when the copy is there after it.
    jmo = machine("again", twice)
    jmo.codes.write_text("22\n")
    assert jmo.decide(name) == "pass"
    jmo = Machine(tmp_path / "none", good, "another-program")
    assert jmo.decide(name) == "blocked no-downloader"
    assert Machine(tmp_path / "all", good, "curl", "wget").decide(name) == "pass"


@NOT_FOR_ROOT
@pytest.mark.parametrize("name", ["J02.1587", "J02.1863"])
def test_a_folder_that_cannot_be_looked_into_is_no_copy(
    name: str, tmp_path: Path
) -> None:
    try:
        assert Machine(tmp_path / "good", closed()).decide(name) == NOT_COPIED
        jmo = Machine(tmp_path / "outage", closed())
        jmo.codes.write_text("22\n" * 9)
        assert jmo.decide(name) == "blocked download-failed"
    finally:
        opened(tmp_path)


def older(does: Callable[[Path], object]) -> Callable:
    """An installer that does this to the older ShellCheck on its PATH."""

    def install(jmo: Machine, home: Path) -> tuple[int, str]:
        there = shutil.which("shellcheck", path=jmo.path)
        if there:
            does(Path(there))
        return good(jmo, home)

    return install


TOUCHED = each(OLDER[1:], "touched")


@pytest.mark.parametrize(
    ("install", "result"),
    [
        (good, "pass"),
        (older(lambda it: it.chmod(0)), TOUCHED),
        (older(lambda it: it.unlink()), TOUCHED),
        (older(lambda it: (it.unlink(), it.mkdir())), TOUCHED),
        (older(lambda it: (it.unlink(), os.mkfifo(it))), TOUCHED),
        no_root(older(lambda it: it.parent.chmod(0)), TOUCHED),
        (older(lambda it: it.write_text("#!/bin/sh\n")), TOUCHED),
    ],
)
def test_how_the_row_for_an_older_copy_decides(
    install: Callable, result: str, tmp_path: Path
) -> None:
    jmo = Machine(tmp_path, install)
    try:
        assert jmo.decide("J02.1863") == result
    finally:
        opened(tmp_path)


def opened(folder: Path) -> None:
    """So that it can be removed."""
    for path in (*folder.glob("**/bin"), *folder.glob("**/.jmo/bin")):
        path.chmod(0o700)


def from_a_folder(jmo: Machine, home: Path) -> tuple[int, str]:
    """It installs without a request, which is all right when the copy is there."""
    return jmo.put(home)


DEEP = "[" * 1100 + "]" * 1100  # json can read it, and not write it with an indent
SHAPES = {
    "null": "null",
    "list": '["x"]',
    "mapping": '{"x": 1}',
    "number": "7",
    "infinite": "1e400",
    "text": '"x"',
    "long": '"' + "9" * 100000 + '"',
    "deep": DEEP,
    "half": '"\\ud800"',  # half a character
}
UNREADABLE, NOT_RAN = "unreadable-output", "tool-did-not-run"
# Each value that the journey reads: where it is, what the row is for a value of
# another shape, and the shapes for which it is something else.
PLACES = [
    ("status", '"tools": ', UNREADABLE, {}),
    ("status", '"shellcheck": ', UNREADABLE, {}),
    ("status", '"installed_version": ', each(OLDER, "check"), {}),
    ("status", '"binary_path": ', each(OLDER, "check-path"), {}),
    ("metadata", '"tool_runs": ', UNREADABLE, {"deep": UNREADABLE}),
    ("metadata", '"tool": ', NOT_RAN, {}),
    ("metadata", '"state": ', NOT_RAN, {}),
    ("reported", '"findings": ', UNREADABLE, {}),
    ("reported", '"ruleId": ', each(OLDER, "scan"), {}),
    ("reported", '"location": ', UNREADABLE, {}),
    ("reported", '"path": ', "pass", {}),
    ("reported", '"startLine": ', UNREADABLE, {"number": "pass"}),
]


def value_at(text: str, place: str) -> str:
    """The JSON value that comes after `place`."""
    text = text.replace("OWN", '"OWN"').split(place, 1)[1]
    _, end = json.JSONDecoder().raw_decode(text)
    return text[:end].replace('"OWN"', "OWN")


@pytest.mark.parametrize(("file", "place", "other", "but"), PLACES)
def test_a_value_of_any_shape_is_a_result(
    file: str, place: str, other: str, but: dict, tmp_path: Path
) -> None:
    whole = getattr(Machine, file)
    old = place + value_at(whole, place)

    def row(name: str, new: str) -> tuple[str, str]:
        jmo = Machine(tmp_path / name, from_a_folder)
        setattr(jmo, file, whole.replace(old, new))
        result = jmo.decide("J02.1863")
        return result, (jmo.row.evidence / "problems.json").read_text()

    assert old in whole and row("whole", old)[0] == "pass"
    assert row("missing", '"other": 0')[0] == UNREADABLE
    for name, value in SHAPES.items():
        result, written = row(name, place + value)
        assert result == but.get(name, other), name
        for problem in json.loads(written):
            # What JMo wrote is there as a text only, and not all of a long one. The
            # state of a run is read, and written, by a reader that all rows share.
            if problem["key"] != NOT_RAN:
                assert len(problem["text"]) < 500 and "\ud800" not in problem["text"]
                kept = (problem["detail"] or {}).values()
                assert all(it is None or type(it) in (str, bool) for it in kept)
                assert all(len(str(it)) <= 200 for it in kept)
            elif name == "long" and place == '"state": ':
                assert "9" * 100000 in problem["text"]
            if "-check" in problem["key"]:
                structure = name in ("list", "mapping", "infinite", "deep")
                assert ("not a text" in problem["text"]) == structure, name


@pytest.mark.parametrize("text", ["", "null", "3", "[]", "{", DEEP, "[" * 100000])
@pytest.mark.parametrize("file", ["status", "metadata", "reported"])
def test_a_text_of_any_shape_is_a_result(file: str, text: str, tmp_path: Path) -> None:
    jmo = Machine(tmp_path, from_a_folder)
    setattr(jmo, file, text)
    assert jmo.decide("J02.1863") == UNREADABLE


@pytest.mark.parametrize(
    "error",
    [
        *(RecursionError(), OverflowError(), ValueError(), TypeError(), KeyError("x")),
        *(UnicodeError(), OSError(), PermissionError(), MemoryError(), Exception()),
    ],
    ids=repr,
)
@pytest.mark.parametrize("name", ["J02.1587", "J02.1863"])
def test_an_error_at_a_step_that_reads_is_a_result(
    name: str, error: Exception, tmp_path: Path
) -> None:
    """Whatever kind it is. The problem names the step."""

    def fails(*_: object) -> None:
        raise error

    jmo = Machine(tmp_path / "copy", from_a_folder)
    jmo.run.installed = fails
    assert jmo.decide(name) == UNREADABLE
    kind = type(error).__name__
    step = "control: what the install left"
    assert jmo.row.problems[0].detail == {"what": step, "error": kind}
    assert step in jmo.row.problems[0].text
    jmo = Machine(tmp_path / "pin", from_a_folder)
    jmo.run.pinned = fails
    assert jmo.decide(name) == UNREADABLE


def test_what_a_copy_says_of_itself_is_kept_short(tmp_path: Path) -> None:
    jmo = Machine(tmp_path, wrong)
    jmo.run.installed = lambda *_: {"shellcheck": "9" * 100000}
    jmo.decide("J02.1863")
    assert jmo.row.problems[0].detail == {"expected": "0.11.0", "got": "9" * 200}


@pytest.mark.parametrize("used", ["/nowhere/shellcheck", "\0", ".", "0"])
def test_a_check_that_names_another_program_is_a_problem(
    used: str, tmp_path: Path
) -> None:
    jmo = Machine(tmp_path, good)
    jmo.status = Machine.status.replace("OWN", json.dumps(used))
    assert jmo.decide("J02.1863") == each(OLDER, "check-path")


def test_each_install_is_judged_by_its_own_requests(tmp_path: Path) -> None:
    """The control got the archive, and then the network fails."""
    jmo = Machine(tmp_path / "outage", good)
    jmo.codes.write_text("0\n" + "22\n" * 9)
    assert jmo.decide("J02.1863") == "blocked download-failed"

    def once(jmo: Machine, home: Path) -> tuple[int, str]:
        return good(jmo, home) if home.name == "control-home" else (1, "no network")

    assert Machine(tmp_path / "unseen", once).decide("J02.1863") == NOT_SEEN


# --- The real program and the stand-in end together


@contextmanager
def started(argv: list[str], **more: object) -> Iterator[subprocess.Popen]:
    """A program that is ended, whatever happens."""
    program = subprocess.Popen(argv, env={"PATH": os.environ["PATH"]}, **more)
    try:
        yield program
    finally:
        program.kill()
        program.wait(timeout=30)


@contextmanager
def held(fifo: Path) -> Iterator[str]:
    """What a program does to wait until the test lets go of this file. The test does that
    whatever happens, also when it is killed (P8). This is for a program that is started
    with nothing of the test's open. Its two ends are opened so that it never waits for
    that."""
    os.mkfifo(fifo)
    own, file = os.open(fifo, os.O_RDWR), shlex.quote(str(fifo))
    try:
        yield f"exec 3<>{file} 4<{file} 3>&-\nread x <&4"
    finally:
        os.close(own)
        until(lambda: not is_read(fifo))


def is_read(fifo: Path) -> bool:
    """Whether a program has this file open and waits. The host says ENXIO if not."""
    try:
        os.close(os.open(fifo, os.O_WRONLY | os.O_NONBLOCK))
    except OSError as error:
        assert error.errno == errno.ENXIO
        return False
    return True


def number_in(pid: Path) -> int:
    """What a program writes in this file, its number. Nothing is signalled by it, because
    another process can have it by now."""
    until(lambda: pid.is_file() and pid.read_text().endswith("\n"))
    return int(pid.read_text())


@contextmanager
def watched(*pids: Path) -> Iterator[list[int]]:
    """The processes that write their numbers in these files, as descriptors for `ended`.
    They only watch. What ends such a process is there before it is started."""
    there: list[int] = []
    try:
        for pid in pids:
            there.append(os.pidfd_open(number_in(pid)))
        yield there
    finally:
        for it in there:
            os.close(it)


@contextmanager
def cleaned_up() -> Iterator[Callable[..., int]]:
    """For a test that leaves something running. It gets `leave_one`, which starts a shell
    script that goes on alone. At its `read x` that waits until the test lets go, which
    the test does whatever happens, also when it is killed (P8). So this needs no number.
    `leave_one` returns a descriptor for `ended`: only that program has its other end.

    A child of this process that is there then is one of the code under test, and is
    killed. The kernel says first whose /proc this is (P1), then that the number is a
    child's (P2), and this waits for it (P3). If it does not say the first, the test does
    not begin, or this signals nothing and lets go of all that it has before it raises. An
    error of the test itself is the one that counts."""
    shellcheck, failed, problem = journey("test_j02_shellcheck"), True, None
    shellcheck.need_own_proc()
    there, alive, (theirs, own) = shellcheck.children(), [], os.pipe()

    def leave_one(script: str = "read x", *words: str) -> int:
        end, its = os.pipe()
        alive.append(end)
        try:
            argv = ["setsid", "-f", "sh", "-c", script, *words]
            subprocess.run(argv, stdin=theirs, pass_fds=[its], check=True)
        finally:
            os.close(its)
        return end

    try:
        yield leave_one
        failed = False
    finally:
        os.close(own)
        try:
            shellcheck.need_own_proc()
            for pid, _ in shellcheck.children() - there:
                if is_child(pid):
                    os.kill(pid, signal.SIGKILL)
                    os.waitpid(pid, 0)
        except Exception as error:
            problem = error
        gone = [ended(it, 20) for it in alive]
        for it in (theirs, *alive):
            os.close(it)
        if not failed:
            assert all(gone)
            if problem:
                raise problem


@contextmanager
def holder() -> Iterator[int]:
    """For a program that goes on alone, and has this descriptor from its first instant. It
    can see there that the test, which has the other end, lets go. The test does that
    whatever happens, also when it is killed (P8)."""
    theirs, own = os.pipe()
    try:
        yield theirs
    finally:
        os.close(own)
        os.close(theirs)


# What such a program asks of `held`, which can also be a file of `held()`'s: whether the
# test has let go. It never waits for the answer.
LET_GO = """
def let_go():
    try:
        return not os.read(held, 1)
    except BlockingIOError:
        return False
"""


def ended(child: int, seconds: float = 0) -> bool:
    return bool(select.select([child], [], [], seconds)[0])


def test_a_download_that_hangs_ends_with_jmo(tmp_path: Path) -> None:
    fetch, pid = Fetch(tmp_path), tmp_path / "pid"
    argv = [str(fetch.path), "-fsSLo", str(fetch.to), ADDRESS]
    with held(tmp_path / "held") as waits:
        stand_in(fetch.real, f"echo $$ > {shlex.quote(str(pid))}\n{waits}")
        with started(argv) as jmo, watched(pid) as (child,):
            assert not ended(child)
            jmo.kill()  # as subprocess.run does at its time limit
            assert ended(child, 20)
    assert [one.exit for one in fetch.requests()] == [None]


# In JMo's place. It starts its download in one of these ways, and then kills itself. If it
# is the test's own child, it does that when the test has made the file `go`, or after a
# minute. Or only the thread that started the download ends then. If it can be the child of
# another process, `go` is `-`. Its input is then a pipe of which only the test has the
# other end, and it ends when that end closes (P8), or when its parent is gone.
JMO = """
import os, select, shlex, signal, subprocess, sys, threading, time
parent = os.getppid()
how, go, *argv = sys.argv[1:]
# The first process of `setsid -f` can leave late on a busy host. If it did so just after
# the stand-in's script began, that would do nothing (P7). So a shell waits here until its
# parent is another one. It is told the number of that first process, which is the one of
# the shell that becomes `setsid`. It could not find it out: mostly that one has left by
# then. In /proc its own name is `(sh)`, and one with a space would shift what it reads.
# It waits 40 steps, about half a second, and a step can take longer on a busy host. Then
# it ends and starts nothing (P8), and the test that needs the stand-in fails, as it does
# on a host where `setsid -f` takes longer than that to leave.
left = 'first=$1; shift; n=0; '
left += 'while read _ _ _ up _ < /proc/$$/stat && [ "$up" = "$first" ]; do '
left += 'n=$((n+1)); [ $n -le 40 ] || exit 1; sleep 0.01; done; exec "$@"'
away = 'left=$1; shift; exec setsid -f sh -c "$left" sh "$$" "$@"'
if how == "blocked":
    signal.pthread_sigmask(signal.SIG_BLOCK, [signal.SIGTERM])
if how == "ignored":
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
argv = {
    "env": ["env", "A=1", *argv],
    "timeout": ["timeout", "300", *argv],
    "a shell": ["sh", "-c", shlex.join(argv) + "; echo done"],
    "setsid": ["sh", "-c", away, "sh", left, *argv],
}.get(how, argv)
def start():
    subprocess.Popen(argv, stdin=subprocess.DEVNULL)
    if go == "-":
        while os.getppid() == parent and not select.select([0], [], [], 0.01)[0]:
            pass
        return
    end = time.monotonic() + 60
    while not os.path.exists(go) and time.monotonic() < end:
        time.sleep(0.01)
if how == "leaves it":
    threading.Thread(target=start).start()
    threading.Event().wait(60)
start()
os.kill(os.getpid(), signal.SIGKILL)
"""


def slow_download(
    folder: Path, how: str, waits: str, piped: bool = False
) -> tuple[Fetch, list[str], Path, list[Path]]:
    """JMo, the stand-in and a real program that `waits`: the command, the file for which
    JMo waits, and those in which the other two write their numbers. If JMo is `piped`, it
    waits for the end of its input instead, which is to be `holder`'s."""
    fetch, go = Fetch(folder), folder / "go"
    pids = [folder / "stand-in", folder / "real program"]
    to = [shlex.quote(str(pid)) for pid in pids]
    stand_in(fetch.real, f"echo $PPID > {to[0]}\necho $$ > {to[1]}\n{waits}")
    argv = [sys.executable, "-I", "-c", JMO, how, "-" if piped else str(go)]
    argv += [str(fetch.path), "-fsSLo", str(fetch.to), ADDRESS]
    return fetch, argv, go, pids


@pytest.mark.parametrize("how", ["waits", "blocked", "ignored", "leaves it"])
def test_a_download_ends_with_the_program_that_started_it(
    how: str, tmp_path: Path
) -> None:
    """JMo, the stand-in, and the real program: when the first is gone, so are both,
    also when JMo blocks the signals that a program can block. The same when the thread
    that started the stand-in ends, because the host sends the signal then."""
    with held(tmp_path / "held") as waits:
        fetch, argv, go, pids = slow_download(tmp_path, how, waits)
        with started(argv) as jmo, watched(*pids) as (one, two):
            assert not ended(one) and not ended(two)
            if how == "leaves it":
                go.touch()
            else:
                jmo.kill()
            assert ended(one, 20) and ended(two, 20)
    assert fetch.kinds() == ["open"]


WAYS = ("waits", "blocked", "ignored", "env", "timeout", "a shell", "setsid")


@pytest.mark.parametrize(
    ("how", "limit"), [*((how, 60) for how in WAYS), ("waits", 5), ("setsid", 5)]
)
def test_nothing_that_a_command_started_is_alive_when_it_has_returned(
    how: str, limit: int, tmp_path: Path
) -> None:
    """JMo is killed, or the gate stops it at its limit. What stands between JMo and the
    stand-in goes on without JMo, unless the row ends it."""
    there, over = process._descendants(os.getpid()), []
    env, more = {"PATH": os.environ["PATH"]}, {"timeout": limit, "scratch": tmp_path}
    returned = threading.Event()

    def watch() -> None:
        try:
            with watched(*pids) as both:
                if limit == 60:
                    go.touch()
                returned.wait(90)
                over.extend(ended(it) for it in both)
        finally:
            go.touch()  # also when it could not watch

    with held(tmp_path / "held") as waits, ThreadPoolExecutor(1) as pool:
        fetch, argv, go, pids = slow_download(tmp_path, how, waits)
        watcher = pool.submit(watch)
        try:
            with journey("test_j02_shellcheck").nothing_left_running() as left:
                done = process.run(argv, cwd=tmp_path, env=env, **more)
        finally:
            returned.set()
        watcher.result()
    assert over == [True, True] and process._descendants(os.getpid()) == there
    assert not left.names
    assert (done.exit_code, done.timed_out) == ((-9, False), (None, True))[limit == 5]
    assert fetch.kinds() == ["open"]


def late_setsid(folder: Path, patch: pytest.MonkeyPatch, stays: str) -> Path:
    """From now on `setsid -f` is one whose first process starts the program as the real one
    does, writes its number in the file that this returns, and leaves after what `stays`
    says. It has nothing open then that its program has."""
    began, real = folder / "late setsid", shlex.quote(shutil.which("setsid"))
    script = f'shift\n{real} "$@" &\necho $$ > {shlex.quote(str(began))}\n'
    path = stand_in(folder / "late" / "setsid", f"{script}exec > /dev/null\n{stays}")
    patch.setenv("PATH", f"{path.parent}{os.pathsep}{os.environ['PATH']}")
    return began


# It takes the orphans of the program that it starts, and is called `setsid`. It ends with
# the test, which has the other end of its input. That program has the same input.
TAKES = """
import ctypes, os, subprocess, sys
for option, value in ((36, 1), (15, b"setsid")):
    assert ctypes.CDLL(None).prctl(option, value, 0, 0, 0) == 0
subprocess.Popen(sys.argv[1:])
os.read(0, 1)
"""


@pytest.mark.parametrize("late", [None, 0.02, 0.2])
def test_a_download_through_setsid_starts_and_goes_on(
    late: float | None, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """On a host where the process that takes the orphans is called `setsid` too, and on a
    busy one, where the first process of `setsid -f` leaves late. All that this starts has
    the same output, so nothing is left when that has its end."""
    with ExitStack() as stack:
        its = stack.enter_context(holder())
        with held(tmp_path / "held") as waits:
            fetch, argv, _, pids = slow_download(tmp_path, "setsid", waits, piped=True)
            if late:
                late_setsid(tmp_path, monkeypatch, f"sleep {late}")
            else:
                argv = [sys.executable, "-I", "-c", TAKES, *argv]
            more = {"stdin": its, "stdout": subprocess.PIPE}
            jmo = stack.enter_context(started(argv, **more))
            both = stack.enter_context(watched(*pids))
            assert not any(ended(it, 0.5) for it in both)
        assert all(ended(it, 1) for it in both)
    with jmo.stdout as said:
        assert ended(said.fileno(), 2) and not said.read()
    assert fetch.kinds() == ["failed"]  # and not `open`, as when its parent has gone


# In the place of a test that is killed. It has the test's file open, and starts JMo. Both
# end with the real test, which has the other end of their input.
DIES = """
import os, subprocess, sys
held = os.open(sys.argv[1], os.O_RDWR)
subprocess.Popen(sys.argv[2:])
os.read(0, 1)
"""


@pytest.mark.parametrize("how", ["setsid", "timeout", "a shell"])
def test_what_stands_before_the_stand_in_ends_when_the_test_was_killed(
    how: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`DIES` stands for the test here: only it has the file open that the real program
    waits for, and this process has the pipe that is the input of `DIES` and of JMo.

    What waits for `setsid` does not know that the test is gone, and still becomes the
    stand-in. The other two wait for the stand-in by then. JMo, the real program and all
    between them have one more pipe, their output, whose end nothing else has. No break of
    the wait for `setsid` is seen here."""
    with held(tmp_path / "held") as waits:
        pass  # nobody holds it now
    fetch, argv, _, pids = slow_download(tmp_path, how, waits, piped=True)
    late = how == "setsid"
    began = late_setsid(tmp_path, monkeypatch, "sleep 0.2") if late else pids[1]
    argv = [sys.executable, "-I", "-c", DIES, str(tmp_path / "held"), *argv]
    with holder() as its:
        with started(argv, stdin=its, stdout=subprocess.PIPE) as test:
            number_in(began)
        killed = time.monotonic()
        with test.stdout as said:
            os.set_blocking(said.fileno(), False)
            until(lambda: said.read() == b"")  # the shell says something before it ends
        assert time.monotonic() - killed < 2 and all(it.is_file() for it in pids)
    readme_says(
        "It then ends, or becomes the stand-in, whose real program opens the test's file as ",
        "its first act after writing its number, and ends at once if the test has let go. ",
        "The stand-in ends with it, and so does a `timeout` or a shell that waits for the ",
        "stand-in.",
        heading="## Test the gate itself",
    )


def test_what_waits_for_setsid_gives_up_and_starts_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The first process of this `setsid -f` stays until the test lets go."""
    with ExitStack() as stack:
        with held(tmp_path / "held") as waits:
            fetch, argv, go, pids = slow_download(tmp_path, "setsid", ":")
            stack.callback(go.touch)
            began = late_setsid(tmp_path, monkeypatch, waits)
            jmo = stack.enter_context(started(argv, stdout=subprocess.PIPE))
            (first,) = stack.enter_context(watched(began))
            go.touch()
            with jmo.stdout as its:
                assert ended(its.fileno(), 10) and not its.read()
            assert not ended(first) and not fetch.requests()
            assert not any(it.exists() for it in pids)
        assert ended(first, 20)
    readme_says(
        "It never waits for what only another process can give, but for one thing: one that ",
        "holds neither may first wait for the program that started it to leave, by a count ",
        "of its own. That is 40 steps of a hundredth of a second, about half a second in ",
        "all, and a step can take longer on a busy host.",
        heading="## Test the gate itself",
    )


def test_a_download_does_not_run_if_setsid_leaves_after_its_script_began(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Here nothing waits for that. The script makes the request's marker first of all."""
    fetch = Fetch(tmp_path)
    marker = f"{shlex.quote(str(fetch.state / 'requests'))}/*.started"
    stays = f"until ls {marker} > /dev/null 2>&1; do sleep 0.001; done"
    late_setsid(tmp_path, monkeypatch, stays)
    argv = ["setsid", "-f", str(fetch.path), "-fsSLo", str(fetch.to), ADDRESS]
    with started(argv, stdout=subprocess.PIPE) as jmo, jmo.stdout as its:
        assert ended(its.fileno(), 20) and not its.read()
    assert fetch.kinds() == ["open"] and not fetch.calls.exists()
    readme_says(
        "On a busy host it can leave after that, and then it is the parent that has gone.",
    )


def takes_orphans() -> bool:
    """Whether this process is one that orphans are handed to."""
    asked = ctypes.c_int(-1)
    assert ctypes.CDLL(None).prctl(37, ctypes.byref(asked), 0, 0, 0) == 0
    return bool(asked.value)


@contextmanager
def no_orphans_later() -> Iterator[None]:
    """For a test whose host refuses to end that setting. It is to be the first `with`, so
    that it ends the setting when all else is done. The orphans of a later test would come
    to this process otherwise."""
    try:
        yield
    finally:
        assert ctypes.CDLL(None).prctl(36, 0, 0, 0, 0) == 0


def test_what_the_gate_had_running_before_a_command_goes_on(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    shellcheck = journey("test_j02_shellcheck")
    with cleaned_up() as leave_one, started(["sleep", "60"]) as own:
        there = process._descendants(os.getpid())
        with pytest.raises(RuntimeError), shellcheck.nothing_left_running() as left:
            leave_one("trap '' TERM; read x")  # it ignores what a program can ignore
            now = set(process._descendants(os.getpid()))
            assert takes_orphans() and len(now) == len(there) + 1
            raise RuntimeError  # whatever ended the command
        assert process._descendants(os.getpid()) == there and own.poll() is None
        assert left.ended == now - set(there) and not left.names
        assert not takes_orphans()
        # When it is the clean-up that fails, the row learns that, and the rest goes on.
        with shellcheck.nothing_left_running() as left:
            monkeypatch.setattr(shellcheck, "children", lambda: os.stat("/nowhere"))
        assert left.refused == "ENOENT" and not left.ended and not takes_orphans()


def test_this_host_lets_a_row_end_what_a_command_leaves() -> None:
    shellcheck, there = (
        journey("test_j02_shellcheck"),
        process._descendants(os.getpid()),
    )
    with cleaned_up():
        for _ in range(50):
            shellcheck.need_sweep()
            assert process._descendants(os.getpid()) == there and not takes_orphans()


def is_child(pid: int, waitid: Callable = os.waitid) -> bool:
    """By the kernel, also in a test whose host refuses to say. It waits for none."""
    try:
        waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
    except ChildProcessError:
        return False
    return True


@pytest.fixture
def signalled(monkeypatch: pytest.MonkeyPatch) -> list[tuple[int, bool]]:
    """Each number that is signalled, and whether it was a child's then. No other one
    gets the signal."""
    kill, found = os.kill, []

    def log(pid: int, number: int) -> None:
        found.append((pid, is_child(pid)))
        if found[-1][1]:
            kill(pid, number)

    monkeypatch.setattr(os, "kill", log)
    return found


# A program that waits for its own child. They write their numbers in two files. A shell
# gives a program in the background another input, unless it is told not to.
WRAPPER = 'exec 3<&0; echo $$ > "$0"; read x <&3 & echo $! > "$1"; wait; read x'


def test_only_children_are_signalled(
    signalled: list[tuple[int, bool]], tmp_path: Path
) -> None:
    """A wrapper that waits for its own child takes that one's number away when it ends,
    and another program can have the number then."""
    pids = [tmp_path / "wrapper", tmp_path / "its child"]
    with cleaned_up() as leave_one:
        with journey("test_j02_shellcheck").nothing_left_running() as left:
            both = leave_one(WRAPPER, *map(str, pids))
            numbers = {number_in(it) for it in pids}
            assert len(numbers) == 2 and not ended(both)
        assert ended(both)
        assert left.ended == numbers and not left.names and not left.hidden
        assert {pid for pid, _ in signalled} == numbers
        assert all(child for _, child in signalled)
    readme_says(
        "The row kills each child of that process that was not there before the command, ",
        "by its number and the time when it started. It finds the numbers in `/proc`.",
    )
    readme_says(
        "When one is gone, what was below it is a child too, and is next.",
    )
    readme_says(
        "Just before each signal the kernel must say that the number is a child's, because ",
        "a process can have ended since. No other process gets a signal.",
    )


def test_each_signal_comes_right_after_the_kernels_word(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Between the two the row does nothing that could free the number."""
    calls: list[tuple] = []
    pids = [tmp_path / "wrapper", tmp_path / "its child"]

    def logged(name: str) -> Callable:
        real = getattr(os, name)
        return lambda *given: calls.append((name, *given)) or real(*given)

    with cleaned_up() as leave_one, monkeypatch.context() as patched:
        for name in ("waitid", "waitpid", "kill"):
            patched.setattr(os, name, logged(name))
        with journey("test_j02_shellcheck").nothing_left_running():
            leave_one(WRAPPER, *map(str, pids))
            numbers = {number_in(it) for it in pids}
    signals = [at for at, call in enumerate(calls) if call[0] == "kill"]
    assert {calls[at][1] for at in signals} == numbers
    for at in signals:
        assert calls[at - 1][:3] == ("waitid", os.P_PID, calls[at][1])


def test_a_child_is_known_by_its_number_and_its_start(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An earlier child had the number that a command's one has now."""
    shellcheck = journey("test_j02_shellcheck")
    children = shellcheck.children
    with cleaned_up(), started(["sleep", "60"]) as own, started(["sleep", "60"]) as new:
        there = children()
        starts = dict(there)
        now = time.clock_gettime(time.CLOCK_BOOTTIME)
        for pid in (own.pid, new.pid):
            assert 0 <= now - starts[pid] / os.sysconf("SC_CLK_TCK") < 30
        earlier = (there - {(new.pid, starts[new.pid])}) | {(new.pid, 1)}
        monkeypatch.setattr(shellcheck, "children", lambda: earlier)
        with shellcheck.nothing_left_running() as left:
            monkeypatch.setattr(shellcheck, "children", children)
        assert left.ended == {new.pid} and own.poll() is None


@pytest.mark.parametrize("name", ["J02.1587", "J02.1863"])
def test_a_hidden_process_that_ends_in_time_is_nothing(
    name: str, tmp_path: Path
) -> None:
    """The host hides it, as with `hidepid` for a program that belongs to another user."""

    def leaves_one(jmo: Machine, home: Path) -> tuple[int, str]:
        if home.name == "control-home":
            leave_one("sleep 0.5")  # it ends by itself, and within a second (P8)
            jmo.shows = lambda children: set()
        return good(jmo, home)

    with cleaned_up() as leave_one:
        assert Machine(tmp_path, leaves_one).decide(name) == "pass"


def test_a_dead_process_that_the_host_hides_is_waited_for(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    shellcheck = journey("test_j02_shellcheck")
    monkeypatch.setattr(shellcheck, "children", set)
    monkeypatch.setattr(shellcheck, "GONE_SECONDS", 20)
    with cleaned_up() as leave_one:
        with shellcheck.nothing_left_running() as left:
            leave_one(":")
            until(lambda: shellcheck.has_child()[1])
        assert not shellcheck.has_child()[0] and not left.hidden


def test_a_child_of_the_gates_own_is_not_the_commands(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The kernel says then that there is a child, whatever the command left."""
    shellcheck = journey("test_j02_shellcheck")
    monkeypatch.setattr(shellcheck, "children", set)  # and the host hides that one
    monkeypatch.setattr(shellcheck, "GONE_SECONDS", 1)
    with started(["sleep", "60"]) as own:
        with shellcheck.nothing_left_running() as left:
            pass
        assert not shellcheck.still_running(left) and own.poll() is None
    readme_says(
        "**A process that the row can miss, or take for the command's.** If the gate's own ",
        "process had a child before a command, the kernel's word that there is a child says ",
        "nothing about the command, and the row goes by what `/proc` shows. It does not find a process then ",
        "that the host never shows there.",
    )


def test_a_child_that_the_host_shows_only_later_is_taken_for_the_commands(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """This is a limit, and not what the row should do."""
    shellcheck = journey("test_j02_shellcheck")
    children = shellcheck.children
    monkeypatch.setattr(shellcheck, "children", set)
    with started(["sleep", "60"]) as own:
        with shellcheck.nothing_left_running() as left:
            monkeypatch.setattr(shellcheck, "children", children)
        assert left.ended == {own.pid}
    readme_says(
        "If the host hides a child of the gate's own before a command and shows it ",
        "afterwards, the row takes it for the command's, and ends it.",
    )


def test_the_trial_signals_only_its_own_process(
    signalled: list[tuple[int, bool]], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The shell printed the number of a program that is not this process's child."""
    shellcheck, pid = journey("test_j02_shellcheck"), tmp_path / "pid"
    with cleaned_up() as leave_one:
        stranger = leave_one('echo $$ > "$0"; read x', str(pid))
        said = SimpleNamespace(stdout=str(number_in(pid)))
        run = SimpleNamespace(
            run=lambda *_, **__: said, DEVNULL=subprocess.DEVNULL, PIPE=subprocess.PIPE
        )
        monkeypatch.setattr(shellcheck, "subprocess", run)
        with pytest.raises(Blocked):
            shellcheck.need_sweep()
        assert not signalled and not ended(stranger)


PID = os.getpid()
# What a kernel can say of this process in the NSpid line, and what the row makes of it.
NOT_OWN, NO_NUMBERS = "its /proc is another process namespace's", "no numbers in NSpid"
NSPID = {
    "two numbers": (f"NSpid:\t{PID}\t{PID}", NOT_OWN),  # the same one, by chance
    "one of another process": (f"NSpid:\t1{PID}", NOT_OWN),
    "no numbers": ("NSpid:\tx", NO_NUMBERS),
    "nothing": ("NSpid:", NO_NUMBERS),
    "no line": ("", NO_NUMBERS),  # as before Linux 4.1
}


def says(line: str) -> Callable[[str], str]:
    return lambda status: re.sub(r"(?m)^NSpid:.*$", line, status)


@pytest.mark.parametrize("name", ["J02.1587", "J02.1863"])
@pytest.mark.parametrize("ran", [[], ["install"], ["install", "copy"]], ids=str)
def test_no_number_of_another_process_namespace_is_used(
    ran: list[str], name: str, signalled: list[tuple[int, bool]], tmp_path: Path
) -> None:
    """The /proc that is there when this `ran` is another namespace's. By chance this
    process has its own number in it. A child that it had before has another number there,
    and what the row or a command starts has the number that this child has here. The
    kernel would say that this is a child's, which is true, and the wrong one would be
    killed."""
    jmo, did, looked = Machine(tmp_path, good), [], []
    call, two = jmo.jmo, says(NSPID["two numbers"][0])

    def shows(children: set) -> set:
        looked.append(1)
        return {(own.pid if it[0] != own.pid else PID, it[1]) for it in children}

    def does(what: str) -> None:
        did.append(what)
        leave_one()
        if did == ran:
            jmo.says = two

    def runs(*args: str, **more) -> Command:
        does(args[1] if args[0] == "tools" else "scan")
        return call(*args, **more)

    jmo.jmo = runs
    jmo.run.installed = lambda *given: does("copy") or jmo.installed(*given)
    if not ran:
        jmo.shows, jmo.says = shows, two
    with cleaned_up() as leave_one, started(["sleep", "60"]) as own:
        assert jmo.decide(name) == "blocked left-running"
        assert own.poll() is None and own.pid not in dict(signalled)
        assert did == ran and not looked
        # The trial's own process, and what was left each time.
        assert len(dict(signalled)) == (1 + len(ran) if ran else 0)
    text = jmo.row.problems[0].text
    assert f"({NOT_OWN})" in text and "this host does not let the row find" in text


# It says what the journey makes of the /proc that it sees, and ends.
ASKS = """
import sys
sys.path[:0] = sys.argv[1:]
import test_j02_shellcheck
from jmo_gate.record import Blocked
try:
    test_j02_shellcheck.need_own_proc()
    print("its own")
except Blocked as raised:
    print(raised.problem.text)
"""


@pytest.mark.parametrize("more", [[], ["--mount-proc"]])
def test_the_kernel_says_whose_proc_it_is(more: list[str], tmp_path: Path) -> None:
    """No stand-in: a process namespace with the /proc of the one above, or its own. On a
    host that refuses to make one, this only shows that: `unshare` says so, and starts
    nothing. Then the tests with stand-ins hold P1. It is not skipped there, because a run
    of these tests in CI may skip none."""
    argv, ran = ["unshare", "-Ur", "--pid", "--fork", "--kill-child"], tmp_path / "ran"
    argv += more
    tried = subprocess.run(
        [*argv, "touch", str(ran)], capture_output=True, text=True, timeout=30
    )
    if not ran.exists():
        assert tried.returncode == 1 and tried.stderr.startswith("unshare: ")
        return
    assert (tried.returncode, tried.stderr) == (0, "")
    argv += [sys.executable, "-I", "-B", "-c", ASKS, str(ACCEPTANCE)]
    argv.append(str(ACCEPTANCE / "journeys"))
    said = subprocess.check_output(argv, text=True, timeout=30)
    assert (said == "its own\n") == bool(more) and (NOT_OWN in said) != bool(more)
    readme_says(
        "It reads the `NSpid` line of `/proc/self/status`, which Linux has had since 4.1.",
    )


@pytest.mark.parametrize("more", [[], ["--mount-proc"]])
def test_a_host_that_makes_no_process_namespace_skips_nothing(
    more: list[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Such as one that does not let a user write to `uid_map`."""
    says = "unshare: write failed /proc/self/uid_map: Operation not permitted"
    refuses = stand_in(tmp_path / "bin" / "unshare", f"echo '{says}' >&2; exit 1")
    monkeypatch.setenv("PATH", f"{refuses.parent}{os.pathsep}{os.environ['PATH']}")
    try:
        test_the_kernel_says_whose_proc_it_is(more, tmp_path)
    except pytest.skip.Exception:
        pytest.fail("it was skipped")


@pytest.mark.parametrize("when", ["from the start", "at the end", "after an error"])
def test_a_tests_own_clean_up_uses_no_number_of_another_namespace(
    when: str, signalled: list[tuple[int, bool]], monkeypatch: pytest.MonkeyPatch
) -> None:
    """In that /proc another process has the number that a child of this one has here. The
    kernel would say that this is a child's, and the wrong one would be killed."""
    shellcheck, looked, pipes, pipe = journey("test_j02_shellcheck"), [], [], os.pipe
    monkeypatch.setattr(sys.modules[__name__], "journey", lambda _: shellcheck)
    own_status, two = shellcheck.own_status, says(NSPID["two numbers"][0])

    def shows() -> set[tuple[int, int]]:
        """Each look shows that number as one that was not there before."""
        looked.append(1)
        return {(own.pid, len(looked))}

    def is_another_ones() -> None:
        monkeypatch.setattr(shellcheck, "own_status", lambda: two(own_status()))
        monkeypatch.setattr(shellcheck, "children", shows)

    monkeypatch.setattr(os, "pipe", lambda: pipes.append(1) or pipe())
    with started(["sleep", "60"]) as own:
        if when == "from the start":
            is_another_ones()
            pipes.clear()
            with pytest.raises(Blocked, match=NOT_OWN), cleaned_up():
                pytest.fail("the test began")
            assert not pipes
        else:
            error = RuntimeError if when == "after an error" else Blocked
            with pytest.raises(error, match=NOT_OWN if error is Blocked else "its own"):
                with cleaned_up() as leave_one:
                    helper = os.dup(leave_one())
                    assert not ended(helper)
                    is_another_ones()
                    if error is RuntimeError:
                        raise RuntimeError("its own")
            assert ended(helper)  # by its pipe, and that was seen before it was raised
            os.close(helper)
        assert not looked and not signalled and own.poll() is None


def test_a_tests_own_clean_up_ends_what_was_left(
    signalled: list[tuple[int, bool]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """In the right /proc. The code under test left a child, and orphans still come here.
    A stranger has the number of another one that has ended."""
    shellcheck, pids = journey("test_j02_shellcheck"), [tmp_path / "1", tmp_path / "2"]
    children, script = shellcheck.children, 'echo $$ > "$0"; read x'
    monkeypatch.setattr(sys.modules[__name__], "journey", lambda _: shellcheck)
    with no_orphans_later(), started(["sleep", "60"]) as own:
        with cleaned_up() as leave_one:
            leave_one(script, str(pids[0]))
            stranger = number_in(pids[0])
            assert ctypes.CDLL(None).prctl(36, 1, 0, 0, 0) == 0
            leave_one(script, str(pids[1]))
            number = number_in(pids[1])
            assert is_child(number) and not is_child(stranger)
            monkeypatch.setattr(
                shellcheck, "children", lambda: children() | {(stranger, 1)}
            )
        assert signalled == [(number, True)] and not is_child(number)
        assert own.poll() is None


@pytest.mark.parametrize("name", ["J02.1587", "J02.1863"])
@pytest.mark.parametrize("lasts", [False, True])
@pytest.mark.parametrize("had_one", [False, True])
@pytest.mark.parametrize("when", ["at the trial", "after a command"])
def test_a_number_that_is_no_childs_gets_no_signal(
    when: str,
    had_one: bool,
    lasts: bool,
    name: str,
    signalled: list[tuple[int, bool]],
    tmp_path: Path,
) -> None:
    """This is the right /proc. A process ended when the row had read its number, and a
    stranger has that number now. The next look shows what is there. That it lasts does
    not happen: that case shows what the row says when it cannot tell what is there, also
    if this process had a child before."""
    pid, ran, given = tmp_path / "pid", [], []

    def leaves_one(jmo: Machine, home: Path) -> tuple[int, str]:
        ran.append(home.name)
        leave_one()
        jmo.shows = shows
        return good(jmo, home)

    def shows(children: set) -> set:
        if children <= own or (given and not lasts):
            return children
        given.append(1)
        return children & own | {(number, 1)}

    jmo = Machine(tmp_path / "machine", leaves_one)
    jmo.patience = 1 if lasts else 30
    before = started(["sleep", "60"]) if had_one else nullcontext()
    with cleaned_up() as leave_one, before:
        stranger = leave_one('echo $$ > "$0"; read x', str(pid))
        number, own = number_in(pid), journey("test_j02_shellcheck").children()
        assert not is_child(number) and len(own) >= had_one
        if when == "at the trial":
            jmo.shows = shows
        assert jmo.decide(name) == ("blocked left-running" if lasts else "pass")
        assert given and all(child for _, child in signalled) and not ended(stranger)
    if lasts:
        text = jmo.row.problems[0].text
        why = "does not let the row find", "does not show to the row"
        assert why[when != "at the trial"] in text
        assert ran == ([] if when == "at the trial" else ["control-home"])


# --- A host that refuses


def refuse(patched: pytest.MonkeyPatch, call: str, says: str, ran: list) -> None:
    """From now on the host refuses what a row asks with this call, and does not do it. A
    setting is refused always, or when a command `ran`: when it is to end, or when it is
    to begin again."""
    prctl, where = ctypes.CDLL(None).prctl, Path if call == "read_text" else os
    real = getattr(where, call, None)
    asked = {"listdir": "/proc", "read_text": "/proc/self/status"}.get(call)

    def sets(option: int, on: int, *more: int) -> int:
        if says == "never" or (ran and on == (says == "when it is to begin again")):
            return -1
        return prctl(option, on, *more)

    def refuses(*given: object, **more: object) -> object:
        if asked and str(given[0]) != asked:
            return real(*given, **more)
        raise OSError(getattr(errno, says), "refused")

    if call == "prctl":
        patched.setattr(ctypes, "CDLL", lambda _: SimpleNamespace(prctl=sets))
    else:
        patched.setattr(where, call, refuses)


@pytest.mark.parametrize("name", ["J02.1587", "J02.1863"])
@pytest.mark.parametrize(
    ("when", "call", "says"),
    [
        *product(
            ["at the trial"], ["waitid", "listdir", "read_text"], ["EPERM", "ENOSYS"]
        ),
        *product(["after a command"], ["waitid", "listdir"], ["EPERM", "ENOSYS"]),
        *product(["after a stopped command"], ["waitid", "listdir"], ["EPERM"]),
        ("at the trial", "prctl", "never"),
        ("at the trial", "pipe", "EMFILE"),
        ("after a command", "prctl", "when it is to end"),
        ("after a stopped command", "prctl", "when it is to end"),
        ("before what comes next", "read_text", "EPERM"),
        ("before what comes next", "waitid", "EPERM"),
        ("before what comes next", "listdir", "ENOSYS"),
        ("before what comes next", "prctl", "when it is to begin again"),
    ],
)
def test_a_host_that_refuses_a_question_blocks_the_row(
    when: str,
    call: str,
    says: str,
    name: str,
    signalled: list[tuple[int, bool]],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Any other error would end the gate without a scorecard. What comes next is the
    question to the copy that the first install left."""
    ran, asked, stopped = [], [], when == "after a stopped command"
    with no_orphans_later():
        with cleaned_up() as leave_one, monkeypatch.context() as patched:

            def leaves_one(jmo: Machine, home: Path) -> tuple[int | None, str]:
                ran.append(home.name)
                code, text = good(jmo, home)
                leave_one()
                if when == "before what comes next" and call != "read_text":
                    # It answers the first question of the next look, and no other one.
                    jmo.says = lambda status: refuses() or status
                elif call != "prctl":
                    refuses()
                signalled.clear()  # that was the trial's
                return None if stopped else code, text

            def refuses() -> None:
                refuse(patched, call, says, ran)

            jmo = Machine(tmp_path, leaves_one)
            jmo.run.installed = lambda *_: asked.append(1) or {}
            if when == "at the trial" or call == "prctl":
                refuses()
            if when == "at the trial":
                patched.setattr(subprocess, "run", None)  # it starts nothing
            result = NOT_ENDED if stopped else "blocked left-running"
            assert jmo.decide(name) == result and not asked
            # Nothing is signalled after a refusal. These came when all was done.
            assert all(child for _, child in signalled)
            done = when == "before what comes next" or call == "prctl"
            assert bool(signalled) == (done and when != "at the trial")
        # A host that refuses to end the setting does not end it.
        assert takes_orphans() == (says == "when it is to end")
        readme_says(
            "For the rest of the run, each process whose parent ends becomes a child of ",
            "the gate's process, and stays there when it has ended.",
        )
    text = jmo.row.problems[0].text
    assert f"({'prctl gave -1' if call == 'prctl' else says})" in text
    if when in ("at the trial", "before what comes next"):
        assert "this host does not let the row find" in text
    else:
        assert "this host refused what the row needs" in text
        assert "the row asked the shellcheck in" not in text  # that comes later
    assert ran == ([] if when == "at the trial" else ["control-home"])
    if ran:
        kept = json.loads((jmo.row.evidence / "control-requests.json").read_text())
        assert [it["kind"] for it in kept] == ["real"]


@pytest.mark.parametrize("name", ["J02.1587", "J02.1863"])
@pytest.mark.parametrize("host", [*NSPID, "none", "hides one", "refuses"])
def test_a_row_that_could_not_find_what_jmo_leaves_does_not_start_it(
    host: str, name: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ran, find = [], process._descendants
    jmo = Machine(tmp_path, lambda *_: ran.append(1))
    jmo.patience = 1
    line, why = NSPID.get(host, (None, ""))
    with (
        cleaned_up(),
        started(["sleep", "60"]) if host == "hides one" else nullcontext(),
        monkeypatch.context() as patched,
    ):
        there = find(os.getpid())
        if line is not None:
            jmo.says = says(line)
        elif host == "refuses":
            refuse(patched, "prctl", "never", ran)
        else:
            jmo.shows = lambda children: set()
        if host != "none":  # it starts nothing and kills nothing, or this is an error
            patched.setattr(subprocess, "run", None)
            patched.setattr(os, "kill", None)
        assert jmo.decide(name) == "blocked left-running"
        assert not ran and find(os.getpid()) == there
    text = jmo.row.problems[0].text
    assert "this host does not let the row find" in text and f"{why})" in f"{text})"


@pytest.mark.parametrize("name", ["J02.1587", "J02.1863"])
@pytest.mark.parametrize("setting", [False, True])
@pytest.mark.parametrize("says", ["EPERM", "ENOSYS"])
@pytest.mark.parametrize("call", ["kill", "waitid"])
def test_the_trials_own_process_ends_whatever_the_host_refuses(
    call: str,
    says: str,
    setting: bool,
    name: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The host begins to refuse when the trial has started it. Whether it is gone is seen
    by a descriptor of the test's, and by the gate's own look at what is below it. Or it
    also refuses to end the `setting`, and the reason has both. A signal that is refused
    with `ENOSYS` ends the sweep at once, so that is a control for the next test."""
    ran, trial, tried, run = [], [], [], subprocess.run
    there = process._descendants(os.getpid())
    jmo = Machine(tmp_path, lambda *_: ran.append(1))
    jmo.patience = 1
    with no_orphans_later(), cleaned_up(), monkeypatch.context() as patched:

        def starts(*given: object, **more: object) -> subprocess.CompletedProcess:
            made = run(*given, **more)
            trial.append(os.pidfd_open(int(made.stdout)))
            assert not ended(trial[0], 0.2)  # it stays until something ends it
            refuse(patched, call, says, ran)
            refuses = getattr(os, call)
            patched.setattr(os, call, lambda *it: tried.append(it) or refuses(*it))
            return made

        patched.setattr(subprocess, "run", starts)
        if setting:
            refuse(patched, "prctl", "when it is to end", [1])
        assert jmo.decide(name) == "blocked left-running"
        assert len(trial) == 1 and ended(trial[0]) and not ran
        assert process._descendants(os.getpid()) == there and takes_orphans() == setting
    os.close(trial[0])
    # That it is not implemented is known at once, and nothing asks a second time.
    assert len(tried) == 1 or (call, says) == ("kill", "EPERM")
    readme_says(
        "The row first tries this on a process of its own, which ends when the row lets go ",
        "of it.",
    )
    # A signal that is not allowed is tried until the limit, and is no other reason.
    why = [] if (call, says) == ("kill", "EPERM") else [says]
    why = "; ".join([*why, "prctl gave -1"] if setting else why)
    words = f"a command leaves running{f' ({why})' if why else ''}, so the row starts"
    assert words in jmo.row.problems[0].text


# A gate that does not get past the trial's sweep. It says what the trial started. It ends
# with the test, which has the other end of its input.
TRIES = """
import os, sys
sys.path[:0] = sys.argv[1:]
import test_j02_shellcheck as shellcheck
def sweep(left, before, alone):
    print(*(pid for pid, _ in shellcheck.children() - before), flush=True)
    os.read(0, 1)
shellcheck.sweep = sweep
shellcheck.need_sweep()
"""


def test_the_trials_own_process_ends_with_the_gate() -> None:
    theirs, own = os.pipe()
    argv = [sys.executable, "-I", "-B", "-c", TRIES, str(ACCEPTANCE)]
    argv.append(str(ACCEPTANCE / "journeys"))
    with (
        os.fdopen(own, "w"),
        os.fdopen(theirs) as its,
        started(argv, stdin=its, stdout=subprocess.PIPE) as gate,
        gate.stdout as said,
    ):
        trial = os.pidfd_open(int(said.readline()))
        try:
            assert not ended(trial, 0.2)
            gate.kill()
            assert ended(trial, 20)
        finally:
            os.close(trial)


def test_the_row_waits_for_the_trials_process_whatever_the_sweep_says(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """This sweep says that it ended each, and did nothing."""
    shellcheck, said = journey("test_j02_shellcheck"), []

    def sweep(left: SimpleNamespace, before: set, alone: bool) -> None:
        said.extend(pid for pid, _ in shellcheck.children() - before)
        left.ended.update(said)

    monkeypatch.setattr(shellcheck, "sweep", sweep)
    with cleaned_up():
        shellcheck.need_sweep()
        assert len(said) == 1 and not is_child(said[0])
    readme_says("The row does that whatever happens, and then waits for it.")


def seen_once(number: int) -> Callable[[set], set]:
    """The host shows this child at one look, and hides it from then on."""
    looks: list[int] = []

    def shows(children: set) -> set:
        looks.append(1)
        return {it for it in children if it[0] != number or len(looks) == 1}

    return shows


class Clock:
    """For a sweep, however slow this host is. Its first sleep goes just past the limit, or
    `stalls` seconds more than that, and each later one takes a tenth of a second. `late`
    says that the first is over, and `over` that more than a second has gone since."""

    def __init__(self, stalls: float = 0) -> None:
        self.first, self.gone, self.late = 30.05 + stalls, 0.0, False

    @property
    def over(self) -> bool:
        return self.gone > self.first + 1

    def monotonic(self) -> float:
        return self.gone

    def sleep(self, seconds: float) -> None:
        time.sleep(seconds)
        self.gone += 0.1 if self.late else self.first
        self.late = True


def refused() -> PermissionError:
    return PermissionError(errno.EPERM, "refused")


def ends(child: int, kill: Callable = os.kill, waitid: Callable = os.waitid) -> None:
    """This child has ended then, and nobody has waited for it."""
    assert is_child(child)
    kill(child, signal.SIGKILL)
    waitid(os.P_PID, child, os.WEXITED | os.WNOWAIT)


def one_that_has_ended() -> int:
    """A child of this process that nobody has waited for."""
    child = os.posix_spawnp("true", ["true"], os.environ)
    ends(child)
    return child


class Host:
    """For one sweep of the row's, with real processes. `shows` gets what /proc shows at
    each look. `asked` gets the name of each question to the kernel, and its number or 0
    for all, before the answer. Either can end a child or refuse. Each signal of the row's
    is refused, unless this host `kills`. A `Clock` is its clock."""

    def __init__(
        self, folder: Path, patch: pytest.MonkeyPatch, leave: Callable
    ) -> None:
        self.shellcheck = journey("test_j02_shellcheck")
        self.folder, self.patch, self.leave_one = folder, patch, leave
        self.clock, self.looks, self.files, self.kills = Clock(), 0, 0, False
        self.signalled: list[int] = []
        self.shows: Callable[[set], set] = lambda found: found
        self.asked: Callable[[str, int], None] = lambda *_: None

    def leaves(self, script: str = 'echo $$ > "$0"; read x', count: int = 1) -> list:
        """The numbers that this script writes. The command has left it running."""
        files = [self.folder / f"{self.files}-{it}" for it in range(count)]
        self.files += 1
        self.leave_one(script, *map(str, files))
        return list(map(number_in, files))

    @contextmanager
    def sweep(self) -> Iterator[SimpleNamespace]:
        """The sweep comes after what is in here, which is the command."""
        children, kill = self.shellcheck.children, os.kill

        def looks() -> set[tuple[int, int]]:
            self.looks += 1
            return self.shows(children())

        def signals(pid: int, number: int) -> None:
            self.signalled.append(pid)
            if not self.kills:
                raise refused()
            kill(pid, number)

        def asks(call: str, real: Callable) -> Callable:
            def ask(*given: int) -> object:
                self.asked(call, given[-2])  # what comes last is how it asks
                return real(*given)

            return ask

        with (
            self.patch.context() as patched,
            self.shellcheck.nothing_left_running() as left,
        ):
            yield left
            patched.setattr(self.shellcheck, "children", looks)
            patched.setattr(self.shellcheck, "time", self.clock)
            patched.setattr(os, "kill", signals)
            for call in ("waitid", "waitpid"):
                patched.setattr(os, call, asks(call, getattr(os, call)))


@contextmanager
def a_host(
    folder: Path, patch: pytest.MonkeyPatch, had_one: bool = False
) -> Iterator[Host]:
    """This process can have had a child before the command, `own`."""
    before = started(["sleep", "60"]) if had_one else nullcontext()
    with cleaned_up() as leave_one, before as own:
        host = Host(folder, patch, leave_one)
        host.own = own
        yield host


@pytest.mark.parametrize("name", ["J02.1587", "J02.1863"])
@pytest.mark.parametrize("had_one", [False, True])
@pytest.mark.parametrize("when", ["at the trial", "after a command"])
def test_a_process_that_was_seen_once_is_waited_for(
    when: str, had_one: bool, name: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The host refuses the signal, and hides the process after one look. So the row does
    not know that it has ended. It waits for the trial's own, which its pipe ends. The one
    that a command left is the test's to end. This process can have had a child before."""
    pid, ran, numbers, run = tmp_path / "pid", [], [], subprocess.run
    before = started(["sleep", "60"]) if had_one else nullcontext()
    with cleaned_up() as leave_one, before, monkeypatch.context() as patched:

        def from_now_on(number: int) -> None:
            numbers.append(number)
            jmo.shows = seen_once(number)
            refuse(patched, "kill", "EPERM", ran)

        def starts(*given: object, **more: object) -> subprocess.CompletedProcess:
            made = run(*given, **more)
            from_now_on(int(made.stdout))
            return made

        def leaves_one(jmo: Machine, home: Path) -> tuple[int, str]:
            ran.append(home.name)
            leave_one('echo $$ > "$0"; read x', str(pid))
            from_now_on(number_in(pid))
            return good(jmo, home)

        jmo = Machine(tmp_path / "machine", leaves_one)
        jmo.patience = 1
        if when == "at the trial":
            patched.setattr(subprocess, "run", starts)
        assert jmo.decide(name) == "blocked left-running"
        (number,) = numbers
        assert is_child(number) == (when == "after a command")
    assert not is_child(number)
    text = jmo.row.problems[0].text
    if when == "at the trial":
        assert "a command leaves running, so the row starts nothing" in text and not ran
    else:
        assert NOT_SURE["it is hidden"] in text and ran == ["control-home"]


@pytest.mark.parametrize("had_one", [False, True])
@pytest.mark.parametrize("says", [None, "EPERM"])
def test_only_what_was_waited_for_has_ended(
    says: str | None, had_one: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """One that is killed and then hidden has. One that could not be killed has not, also
    when /proc does not show it any more. A second one that it shows is named beside it."""
    shellcheck = journey("test_j02_shellcheck")
    shellcheck.GONE_SECONDS, children = 1 if says else 30, shellcheck.children
    pids = [tmp_path / "hidden", tmp_path / "shown"]
    before = started(["sleep", "60"]) if had_one else nullcontext()
    with cleaned_up() as leave_one, before, monkeypatch.context() as patched:
        with shellcheck.nothing_left_running() as left:
            for pid in pids:
                leave_one('echo $$ > "$0"; read x', str(pid))
            hidden, shown = map(number_in, pids)
            shows = seen_once(hidden)
            patched.setattr(shellcheck, "children", lambda: shows(children()))
            if says:
                refuse(patched, "kill", says, [])
        assert left.ended == (set() if says else {hidden, shown})
        assert is_child(hidden) == is_child(shown) == bool(says)
        assert (left.names, left.hidden) == ((["sh"], True) if says else ([], False))
    assert not is_child(hidden) and not is_child(shown)
    readme_says(
        "A process that the kernel once named a child of the gate's is ended when the ",
        "gate's process has waited for it, or when the kernel says that there is no such ",
        "child. That `/proc` does not show it any more is not enough.",
    )
    readme_says(
        "In a later look, a child that the row had identified, that has not ended and that ",
        "the host hides is said beside the others, unless the host refuses to say whether ",
        "that one has ended. What the row cannot know of, beside one that it names, is a ",
        "living child that it never identified, because the kernel says only that some child ",
        "is there.",
    )


def test_a_number_that_is_no_childs_is_said_beside_one_that_still_runs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The second case and the first. This process had a child before."""
    shellcheck, pids = journey("test_j02_shellcheck"), [tmp_path / "1", tmp_path / "2"]
    children, script = shellcheck.children, 'echo $$ > "$0"; read x'
    shellcheck.GONE_SECONDS = 1
    with (
        cleaned_up() as leave_one,
        started(["sleep", "60"]),
        monkeypatch.context() as patched,
    ):
        leave_one(script, str(pids[0]))
        stranger = number_in(pids[0])
        with shellcheck.nothing_left_running() as left:
            leave_one(script, str(pids[1]))
            number = number_in(pids[1])
            assert is_child(number) and not is_child(stranger)
            patched.setattr(
                shellcheck, "children", lambda: children() | {(stranger, 1)}
            )
            refuse(patched, "kill", "EPERM", [])
        assert (left.names, left.hidden, left.ended) == (["sh"], True, set())


@pytest.mark.parametrize("had_one", [False, True])
def test_what_a_process_leaves_when_it_ends_by_itself_is_ended_too(
    had_one: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """It ends when the row has looked, and before the row asks whether it has. That look
    does not show its own child, which comes here only now. If this process had a child
    before, no answer of the kernel's tells that there is one more."""
    shellcheck = journey("test_j02_shellcheck")
    children, pids = shellcheck.children, [tmp_path / "wrapper", tmp_path / "its child"]

    def looks() -> set[tuple[int, int]]:
        found = children()
        if wrapper in dict(found):
            assert child not in dict(found) and is_child(wrapper)
            os.kill(wrapper, signal.SIGKILL)
            os.waitid(os.P_PID, wrapper, os.WEXITED | os.WNOWAIT)
        return found

    before = started(["sleep", "60"]) if had_one else nullcontext()
    with cleaned_up() as leave_one, before:
        with shellcheck.nothing_left_running() as left:
            leave_one(WRAPPER, *map(str, pids))
            wrapper, child = map(number_in, pids)
            monkeypatch.setattr(shellcheck, "children", looks)
        assert left.ended == {wrapper, child} and not shellcheck.still_running(left)
        assert not is_child(wrapper) and not is_child(child)


@pytest.mark.parametrize("had_one", [False, True])
@pytest.mark.parametrize("its", ["has ended too", "still runs", "cannot be ended"])
def test_what_a_hidden_process_leaves_when_it_ends_is_not_missed(
    its: str, had_one: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The row knows a wrapper, and may not signal it. The next look does not show it, and
    then it ends by itself. So that pass has nothing new and nothing known alive, and what
    the wrapper leaves has come here since the look: a child that `its` words say more of."""
    shellcheck, kill, looked = journey("test_j02_shellcheck"), os.kill, []
    children, pids = shellcheck.children, [tmp_path / "wrapper", tmp_path / "its child"]
    shellcheck.GONE_SECONDS = 1 if its == "cannot be ended" else 30

    def looks() -> set[tuple[int, int]]:
        looked.append(1)
        found = children()
        if len(looked) != 2:
            return found
        assert wrapper in dict(found) and child not in dict(found)
        ends(wrapper)
        if its == "has ended too":
            ends(child)
        return {it for it in found if it[0] != wrapper}

    def refuses(pid: int, number: int) -> None:
        if pid == wrapper or its == "cannot be ended":
            raise PermissionError(errno.EPERM, "refused")
        kill(pid, number)

    before = started(["sleep", "60"]) if had_one else nullcontext()
    with cleaned_up() as leave_one, before, monkeypatch.context() as patched:
        with shellcheck.nothing_left_running() as left:
            leave_one(WRAPPER, *map(str, pids))
            wrapper, child = map(number_in, pids)
            patched.setattr(shellcheck, "children", looks)
            patched.setattr(os, "kill", refuses)
        lasts = its == "cannot be ended"
        assert left.ended == ({wrapper} if lasts else {wrapper, child})
        assert is_child(child) == lasts and not is_child(wrapper)
        assert (left.names, left.hidden) == (["sh"] if lasts else [], False)
    assert not is_child(child)


# Three programs, each the child of the one before it, that write their numbers in files.
CHAIN = """
exec 3<&0
echo $$ > "$0$1"
if [ "$1" -gt 0 ]; then sh -c "$2" "$0" $(($1 - 1)) "$2" <&3 & fi
wait
read x <&3
"""


@pytest.mark.parametrize("last_runs", [False, True])
def test_what_each_leaves_at_the_limit_is_waited_for(
    last_runs: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """From the first late look on, the one that is a child ends after each, and leaves the
    next. The first of those is hidden, too. The last can go on, and then the row names it.
    This process had a child before."""
    with a_host(tmp_path, monkeypatch, had_one=True) as host:
        with host.sweep() as left:
            host.leave_one(CHAIN, f"{tmp_path}/", "2", CHAIN)
            chain = [number_in(tmp_path / it) for it in "210"]
            ending = chain[:2] if last_runs else chain

            def shows(found: set) -> set:
                one = next(filter(is_child, ending), 0) if host.looks > 1 else 0
                if one:
                    ends(one)
                return {it for it in found if it[0] != one or host.looks > 2}

            host.shows = shows
        assert left.ended == set(ending) and is_child(chain[2]) == last_runs
        assert host.looks == 5 - last_runs and not left.hidden and not left.more
        assert left.names == (["sh"] if last_runs else [])


@pytest.mark.parametrize("had_one", [False, True])
def test_a_process_that_has_ended_at_the_limit_does_not_still_run(
    had_one: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The host refuses the row's signal, and the process ends at the first late look."""
    with a_host(tmp_path, monkeypatch, had_one) as host:
        with host.sweep() as left:
            (child,) = host.leaves()
            host.shows = lambda found: (host.looks == 2 and ends(child)) or found
        assert left.ended == {child} and not host.shellcheck.still_running(left)


@pytest.mark.parametrize("setting", [False, True])
@pytest.mark.parametrize("late", [False, True])
def test_a_refused_question_hides_nothing_that_the_row_knows_at_the_limit(
    late: bool, setting: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two still run, and the host hides one of them. Then it refuses the question for
    all. Before the limit the row does not know what will be there then, and says only what
    was refused."""
    with (
        no_orphans_later(),
        monkeypatch.context() as patched,
        a_host(tmp_path, monkeypatch) as host,
    ):
        if setting:
            refuse(patched, "prctl", SETTING, ["a command"])
        with host.sweep() as left:
            (shown,), (hidden,) = host.leaves(), host.leaves()
            host.clock = host.clock if late else time

            def asked(call: str, number: int) -> None:
                if host.looks == 2 and not number:
                    raise refused()

            host.shows, host.asked = seen_once(hidden), asked
        assert is_child(shown) and is_child(hidden) and not left.ended
        said = (["sh"], True, "EPERM") if late else ([], False, "EPERM")
        assert (left.names, left.hidden, left.refused) == said
        words = [NOT_SURE["EPERM"]]
        if setting:
            words = [NOT_SURE["EPERM"].replace(")", "; prctl gave -1)")]
        if late:
            words = [NOT_SURE["it still runs"], NOT_SURE["it is hidden"], *words]
        reason = host.shellcheck.still_running(left)
        assert reason.count(", and ") == len(words) - 1
        assert all(it in reason for it in words)
    readme_says(
        "A look, with all that the row asks after it, counts by the moment at which it ",
        "begins. If the host refuses a question in a look that began before the 30 seconds ",
        "were over, the reason names no process and no hidden one, only what the host ",
        "refused, with `prctl gave -1` beside it if that was refused too.",
    )


@pytest.mark.parametrize("stopped", [False, True])
@pytest.mark.parametrize("name", ["J02.1587", "J02.1863"])
@pytest.mark.parametrize("runs", [True, False])
@pytest.mark.parametrize("why", ["it is hidden", "more come"])
def test_a_row_says_all_that_it_knows_when_the_last_question_is_refused(
    why: str,
    runs: bool,
    name: str,
    stopped: bool,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The same, as the scorecard has it, and when more came at each look. One can run on
    beside that. If not, this process had a child before, or no question would follow."""
    pid, waitid = tmp_path / "pid", os.waitid

    def leaves_some(jmo: Machine, home: Path) -> tuple[int | None, str]:
        jmo.clock = clock = Clock()
        if runs:
            leave_one()
        if why == "it is hidden":
            leave_one('echo $$ > "$0"; read x', str(pid))
            jmo.shows = seen_once(number_in(pid))
        else:
            jmo.shows = lambda children: children | {(one_that_has_ended(), 1)}

        def asks(kind: int, *more: int) -> object:
            is_last = clock.late if why == "it is hidden" else clock.over
            if is_last and kind == os.P_ALL:
                raise refused()
            return waitid(kind, *more)

        refuse(patched, "kill", "EPERM", [])
        patched.setattr(os, "waitid", asks)
        code, text = good(jmo, home)
        return None if stopped else code, text

    before = nullcontext() if runs else started(["sleep", "60"])
    with cleaned_up() as leave_one, before, monkeypatch.context() as patched:
        jmo = Machine(tmp_path / "machine", leaves_some)
        decided = jmo.decide(name)
    assert decided == (NOT_ENDED if stopped else "blocked left-running")
    text = jmo.row.problems[0].text
    said = {it for it, words in NOT_SURE.items() if words in text}
    assert said == {why, "EPERM"} | ({"it still runs"} if runs else set())


# What the host refuses at the first look after the last second, or at the first late one
# if it is `too early`. It refuses that also when the row asks once more.
@pytest.mark.parametrize(
    ("what", "runs", "more"),
    [
        ("the question for all", True, True),
        ("the question for all", False, True),
        ("the wait for the second", True, True),
        ("the look, and the one that ran has ended", True, True),
        ("the question for all, and none has ended", True, False),
        ("the question for all, too early", True, False),
        ("the wait for one that only the kernel names", False, True),
    ],
)
def test_a_refused_question_at_the_limit_does_not_hide_that_more_came(
    what: str, runs: bool, more: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Until then one that has ended comes at each look, or a first and a second. One can
    run on beside that. If not, this process had a child before, or no question would
    follow, but for the one that only the kernel names."""
    hides = what.endswith("kernel names")
    with a_host(tmp_path, monkeypatch, had_one=not runs and not hides) as host:
        with host.sweep() as left:
            known, came = host.leaves() if runs else [], []

            def refuses() -> bool:
                return host.clock.late if what.endswith("early") else host.clock.over

            def shows(found: set) -> set:
                came.clear()
                if refuses() and what.startswith("the look"):
                    ends(*known)
                    raise refused()
                if not (refuses() and what.endswith("none has ended")):
                    count = 1 + what.endswith("second")
                    came.extend(one_that_has_ended() for _ in range(count))
                return found if hides else found | {(it, 1) for it in came}

            def asked(call: str, number: int) -> None:
                it = ("waitpid", max(came)) if "wait" in what else ("waitid", 0)
                if refuses() and (call, number) == it:
                    raise refused()

            host.shows, host.asked = shows, asked
        names = ["sh"] if runs and not what.startswith("the look") else []
        said = left.names, left.hidden, left.more, left.refused
        assert said == (names, False, more, "EPERM")
        assert host.clock.over != what.endswith("early")
        words = [NOT_SURE["it still runs"]] if names else []
        words += [NOT_SURE["more come"]] if more else []
        reason = host.shellcheck.still_running(left)
        assert ", and ".join([*words, NOT_SURE["EPERM"]]) in reason
        assert reason.count(NOT_SURE["more come"]) == more
    readme_says(
        "If it refuses one in a later look, the reason has beside that all that the row ",
        "knows by the rules of this point. The third case is said then if that look began ",
        "more than a second after the first of the later ones, and the row found a process ",
        "in it that had ended, also one that the host does not let it wait for.",
    )


@pytest.mark.parametrize(
    "its", ["has ended", "still runs", "is not answered for", "is not, and another is"]
)
def test_a_refused_look_at_the_limit_loses_none_that_has_ended(
    its: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The row knows a child, and asks once more for that one. If it still runs, the host
    does not show it. If the host does not answer for it, the row does not know, and asks
    for the next."""
    with a_host(tmp_path, monkeypatch) as host:
        with host.sweep() as left:
            another = its.endswith("another is")
            child = min(host.leaves() + (host.leaves() if another else []))
            host.kills = its == "has ended"

            def shows(found: set) -> set:
                if host.looks == 1:
                    return found
                if host.kills:
                    ends(child)
                raise refused()

            def asked(call: str, number: int) -> None:
                if host.looks == 2 and number == child and its.startswith("is not"):
                    raise refused()

            host.shows, host.asked = shows, asked
        assert left.ended == ({child} if its == "has ended" else set())
        assert (left.names, left.hidden) == ([], its == "still runs" or another)
        assert left.refused == "EPERM" and not left.more


@pytest.mark.parametrize("call", ["waitid", "waitpid"])
def test_what_the_row_asked_before_a_refused_question_counts(
    call: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The host answers for the first of two children and not for the second: whether it is
    a child, which this asks at the limit, or whether it has ended."""
    with a_host(tmp_path, monkeypatch) as host:
        with host.sweep() as left:
            first, second = sorted(host.leaves() + host.leaves())

            def shows(found: set) -> set:
                if call == "waitid":
                    return found if host.clock.late else set()
                ends(first)
                ends(second)
                return found

            def asked(what: str, number: int) -> None:
                if (what, number) == (call, second):
                    raise refused()

            host.shows, host.asked = shows, asked
        assert left.ended == ({first} if call == "waitpid" else set())
        assert left.names == (["sh"] if call == "waitid" else [])
        assert left.refused == "EPERM" and not left.hidden


def test_a_number_that_is_no_childs_is_said_beside_a_refusal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """At the limit the host shows it beside a child, and refuses the question for all."""
    with a_host(tmp_path, monkeypatch) as host:
        stranger = one_that_has_ended()
        os.waitpid(stranger, 0)
        with host.sweep() as left:
            host.leaves()

            def asked(call: str, number: int) -> None:
                if host.looks == 2 and not number:
                    raise refused()

            host.shows, host.asked = lambda found: found | {(stranger, 1)}, asked
        assert (left.names, left.hidden, left.refused) == (["sh"], True, "EPERM")


# It says its number and its child's when that one has ended, and never waits for it. A
# shell could. It ends when the test lets go of its input.
NEVER_WAITS = """
import os, sys
child = os.fork() or os._exit(0)
os.waitid(os.P_PID, child, os.WEXITED | os.WNOWAIT)
for file, pid in zip(sys.argv[1:], (os.getpid(), child)):
    with open(file, "w") as to:
        to.write(f"{pid}\\n")
os.read(0, 1)
"""
NEVER_WAITS = f'exec {shlex.join([sys.executable, "-I", "-c", NEVER_WAITS])} "$0" "$1"'


@pytest.mark.parametrize("then", ["", "no child is left", "a stranger is shown too"])
def test_nothing_is_left_when_the_last_wait_was_for_the_last_child(
    then: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A wrapper ends at the limit. Its child had ended before, and only the next look shows
    it. This process had a child before. It can have ended by then, so the kernel says that
    there is no child at all, whatever number /proc shows."""
    with a_host(tmp_path, monkeypatch, had_one=True) as host:
        stranger = one_that_has_ended()
        os.waitpid(stranger, 0)
        with host.sweep() as left:
            wrapper, child = host.leaves(NEVER_WAITS, 2)

            def shows(found: set) -> set:
                if host.looks == 2:
                    ends(wrapper)
                    assert is_child(child) and child not in dict(found)
                    if then:
                        ends(host.own.pid)
                        host.own.wait()
                return found | ({(stranger, 1)} if then.startswith("a") else set())

            host.shows = shows
        assert left.ended == {wrapper, child}
        assert not host.shellcheck.still_running(left) and host.looks == 4 - bool(then)
    readme_says(
        "The row is done when the kernel says that no child is left. Where the gate's ",
        "process had a child before the command, it is done too after a look that shows ",
        "nothing new, if it knows of nothing alive then and has waited for nothing since ",
        "that look.",
    )


@pytest.mark.parametrize("count", [1, 2])
def test_a_hidden_process_that_ends_at_the_limit_is_waited_for(
    count: int, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Beside one that the row can only name, and signals no more by then. The kernel names
    each when it has ended."""
    with a_host(tmp_path, monkeypatch) as host:
        with host.sweep() as left:
            (runs,) = host.leaves()
            hidden = [it for _ in range(count) for it in host.leaves()]

            def shows(found: set) -> set:
                if host.looks == 2:
                    list(map(ends, hidden))
                return {it for it in found if it[0] not in hidden}

            host.shows = shows
        assert left.ended == set(hidden) and not any(map(is_child, hidden))
        assert is_child(runs) and (left.names, left.hidden) == (["sh"], False)
        assert host.signalled == [runs] and host.looks == 2 + count


@pytest.mark.parametrize("had_one", [False, True])
def test_a_child_that_ends_right_after_its_own_question_is_waited_for(
    had_one: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The kernel names it in its next answer, and the row knows it."""
    with a_host(tmp_path, monkeypatch, had_one) as host:
        with host.sweep() as left:
            (child,) = host.leaves()

            def asked(call: str, number: int) -> None:
                if host.looks == 2 and not number:
                    ends(child)

            host.asked = asked
        assert left.ended == {child} and host.looks == 3
        assert not host.shellcheck.still_running(left)


def test_a_child_from_before_that_has_ended_is_not_the_rows_to_wait_for(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The kernel names it, and the row does not know it as the command's."""
    with a_host(tmp_path, monkeypatch, had_one=True) as host:
        with host.sweep() as left:
            ends(host.own.pid)
        assert is_child(host.own.pid) and not left.ended
        assert not host.shellcheck.still_running(left)
    readme_says(
        "Where the gate's process had a child before the command, the same holds for one ",
        "that has ended and that the host hides, because it can be that child.",
    )


@pytest.mark.parametrize("runs", [False, True])
@pytest.mark.parametrize("had_one", [False, True])
def test_the_row_does_not_wait_for_ever_for_what_has_ended(
    had_one: bool, runs: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """One more comes at each look. /proc shows it, or only the kernel names it. If the row
    had no bound, this look would be an error after 100, and the row would say so."""
    with a_host(tmp_path, monkeypatch, had_one) as host:
        with host.sweep() as left:
            names = ["sh" for _ in (host.leaves() if runs else [])]

            def shows(found: set) -> set:
                if host.looks > 100:
                    raise RuntimeError("it does not end")
                came = one_that_has_ended()
                return found | ({(came, 1)} if had_one else set())

            host.shows = shows
        assert left.more and (left.names, left.hidden) == (names, False)
        assert not left.refused and 2 < host.looks < 100
        reason = host.shellcheck.still_running(left)
        assert reason.endswith(NOT_SURE["more come"]) and ("runs: sh" in reason) == runs


def test_a_host_that_stalls_over_the_limit_is_no_reason(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """For longer than the row still waits after the limit. The one that it had signalled
    has ended by then. This process had a child before."""
    with a_host(tmp_path, monkeypatch, had_one=True) as host:
        host.clock, host.kills = Clock(stalls=2), True
        with host.sweep() as left:
            (child,) = host.leaves()
            host.shows = lambda found: (host.looks == 2 and ends(child)) or found
        assert left.ended == {child} and host.looks == 3
        assert not host.shellcheck.still_running(left)


# Why a row is not sure that nothing is left, by what the host does, and its words.
NOT_SURE = {
    "it still runs": "which still runs: sh",
    "it is hidden": "this host does not show to the row",
    "more come": "30 seconds later, and for a second more, there was a process that had "
    "ended each time that the row looked, so it cannot say that no more come",
    "EPERM": "this host refused what the row needs to find and end what is left (EPERM)",
    "ENOSYS": "this host refused what the row needs to find and end what is left (ENOSYS)",
    "when it is to end": "this host refused what the row needs to find and end what is "
    "left (prctl gave -1)",
}


# What a row runs, and whether the gate had to stop it.
INSTALLS = [*product(["J02.1587", "J02.1863"], ["install"], [False, True])]
RUNS = [
    *INSTALLS,
    *product(["J02.1587", "J02.1863"], ["copy"], [False]),
    *product(["J02.1587"], ["changed"], [False, True]),
    *product(["J02.1863"], ["check", "scan"], [False, True]),
]
SETTING = "when it is to end"


@pytest.mark.parametrize(
    ("name", "what", "stopped", "whys"),
    [
        *((*run, [why]) for run, why in product(RUNS, NOT_SURE)),
        *((*run, [why, SETTING]) for run, why in product(INSTALLS, list(NOT_SURE)[:5])),
    ],
    ids=lambda it: " and ".join(it) if isinstance(it, list) else None,
)
def test_a_row_that_is_not_sure_that_nothing_is_left_is_blocked(
    name: str,
    what: str,
    stopped: bool,
    whys: list[str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """For each reason, and after each thing that a row runs: a command, also one that the
    gate had to stop, and the copy that an install left, asked for its version. After a
    refusal, nothing need be left. A setting that the host does not end is said beside
    each other reason."""
    jmo, ran, asked = Machine(tmp_path, good), [], []
    call, installed = jmo.jmo, jmo.run.installed
    with (
        no_orphans_later(),
        cleaned_up() as leave_one,
        monkeypatch.context() as patched,
    ):
        why = whys[0]

        def now() -> None:
            ran.append(what)
            jmo.clock = Clock()
            if why.startswith("it "):
                leave_one()
            if why == "it still runs":
                patched.setattr(os, "kill", lambda *_: None)
            elif why == "it is hidden":
                jmo.shows = lambda children: set()
            elif why == "more come":
                jmo.shows = lambda children: one_that_has_ended() and children
            elif why.startswith("E"):
                refuse(patched, "waitid", why, ran)

        def runs(*args: str, **more) -> Command:
            asked.append(args)
            done = call(*args, **more)
            if what not in (*args[:2], more["home"].name.removesuffix("-home")):
                return done
            now()
            ends = {"exit_code": None, "timed_out": True} if stopped else {}
            return dataclasses.replace(done, **ends)

        def asks(*given: object) -> dict[str, str]:
            if what == "copy":
                now()
            return installed(*given)

        jmo.jmo, jmo.run.installed = runs, asks
        if SETTING in whys:
            refuse(patched, "prctl", SETTING, ran)
        not_ended = stopped and what in ("install", "changed")
        assert jmo.decide(name) == (NOT_ENDED if not_ended else "blocked left-running")
        assert takes_orphans() == (SETTING in whys)
    problem = jmo.row.problems[0]
    words = [NOT_SURE[it] for it in whys]
    if why.startswith("E") and SETTING in whys:  # the two that it refused are together
        words = [NOT_SURE[why].replace(")", "; prctl gave -1)")]
    assert ran == [what] and ", and ".join(words) in problem.text
    assert ("the row asked the shellcheck in" in problem.text) == (what == "copy")
    assert problem.command.argv == ("jmo", *asked[-1])  # it went no further
    assert (jmo.row.evidence / "control-requests.json").is_file()


def test_the_reason_names_each_that_the_row_knows_of() -> None:
    """In this order. All five can be there at once. This only shows the words."""
    shellcheck = journey("test_j02_shellcheck")
    needs = "this host refused what the row needs to find and end what is left"
    there = {
        "names": (
            ["sh", "sleep"],
            "the row could not end this in 30 seconds, which still runs: sh, sleep",
        ),
        "hidden": (
            True,
            "a process was still there 30 seconds later that this host does not show to "
            "the row",
        ),
        "more": (True, NOT_SURE["more come"]),
        "refused": ("EPERM", f"{needs} (EPERM)"),
        "setting": ("prctl gave -1", f"{needs} (prctl gave -1)"),
    }

    def says(*fields: str) -> str:
        left = shellcheck.Left()
        for field in fields:
            assert not getattr(left, field)
            setattr(left, field, there[field][0])
        return shellcheck.still_running(left)

    assert says() == ""
    for field, (_, words) in there.items():
        assert says(field) == words
    names, hidden, more = (there[it][1] for it in ("names", "hidden", "more"))
    both = f"{needs} (EPERM; prctl gave -1)"
    assert says("refused", "setting") == both
    assert says(*there) == f"{names}, and {hidden}, and {more}, and {both}"
    readme_says(
        "The reason names each of the four that the row knows of. It has `prctl gave -1` ",
        "whenever the host refused to end the setting that brings orphans to the gate's ",
        "process.",
    )


@pytest.mark.parametrize(
    ("name", "case", "kind"),
    [
        ("J02.1863", "control", "real"),
        ("J02.1587", "control", "real"),
        ("J02.1587", "changed", "changed"),
    ],
)
def test_a_stopped_install_keeps_its_evidence_whatever_it_left(
    name: str, case: str, kind: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with cleaned_up() as leave_one, monkeypatch.context() as patched:

        def stopped(jmo: Machine, home: Path) -> tuple[int | None, str]:
            if home.name != f"{case}-home":
                return good(jmo, home)
            leave_one()
            patched.setattr(os, "kill", lambda *_: None)
            return leaves(kind, "none", None)(jmo, home)

        jmo = Machine(tmp_path, stopped)
        jmo.patience = 1
        assert jmo.decide(name) == NOT_ENDED
    kept = json.loads((jmo.row.evidence / f"{case}-requests.json").read_text())
    assert [it["kind"] for it in kept] == [kind]
    assert "still runs: sh. The row saw" in jmo.row.problems[0].text


@pytest.mark.parametrize("name", ["J02.1587", "J02.1863"])
def test_an_installed_copy_is_asked_with_the_same_care(
    name: str, tmp_path: Path
) -> None:
    """Not at all where its answer does not count, and it leaves nothing running."""
    asked, there = [], process._descendants(os.getpid())
    jmo = Machine(tmp_path / "another", leaves("real another", "other", 0))
    jmo.run.installed = lambda *_: asked.append(1) or {}
    assert jmo.decide(name) == NOT_SEEN and not asked
    jmo = Machine(tmp_path / "good", good)
    with cleaned_up() as leave_one:
        jmo.run.installed = lambda *given: leave_one() and jmo.installed(*given)
        assert jmo.decide(name) == "pass"
        assert process._descendants(os.getpid()) == there


@pytest.mark.parametrize(("name", "commands"), [("J02.1587", 4), ("J02.1863", 9)])
def test_each_command_has_its_own_temporary_folder_and_leaves_nothing_running(
    name: str, commands: int, tmp_path: Path
) -> None:
    """And before each, and before the question to a copy, the kernel says whose /proc it
    is."""
    jmo, folders, left, said = Machine(tmp_path, good), set(), [], []
    call = jmo.jmo

    def was_said() -> None:
        assert said
        said.clear()

    def leaves_one(*args: str, **more) -> Command:
        was_said()
        folder = Path(more["setting"]["TMPDIR"])
        assert folder.is_dir() and folder.parent == jmo.folder
        folders.add(folder)
        left.append(subprocess.Popen(["sleep", "60"]))
        return call(*args, **more)

    jmo.jmo, jmo.says = leaves_one, lambda status: said.append(1) or status
    jmo.run.installed = lambda *given: was_said() or jmo.installed(*given)
    with cleaned_up():
        assert jmo.decide(name) == "pass"
        assert len(folders) == len(left) == commands
        assert not set(process._descendants(os.getpid())) & {it.pid for it in left}
        assert all(it.wait(timeout=5) == 0 for it in left)  # there is no child to ask


# The stand-in, on a host that refuses the signal, and says that it was asked.
NO_SIGNAL = """
import ctypes, runpy, sys, types
asked = lambda *_: print("asked", flush=True) or -1
ctypes.CDLL = lambda _: types.SimpleNamespace(prctl=asked)
del sys.argv[0]
runpy.run_path(sys.argv[0], run_name="__main__")
"""


def test_the_stand_in_does_nothing_when_its_parent_has_gone_since(
    tmp_path: Path,
) -> None:
    """The parent that it had when its script began. The same if the host refuses the
    signal."""
    fetch, parent = Fetch(tmp_path), subprocess.Popen(["true"])
    parent.wait(timeout=30)
    marker = fetch.state / "requests" / "1-0.started"
    marker.touch()
    more = [str(marker), str(fetch.state), str(fetch.real)]
    more += ["-fsSLo", str(fetch.to), ADDRESS]
    for argv, says in (
        ([download.__file__, str(parent.pid), *more], ""),
        (["-c", NO_SIGNAL, download.__file__, str(os.getpid()), *more], "asked\n"),
    ):
        argv = [sys.executable, "-I", "-B", *argv]
        done = subprocess.run(argv, capture_output=True, text=True, timeout=30)
        assert (done.returncode, done.stdout, done.stderr) == (1, says, "")
        # There was a request, and the row did not see it end.
        assert not fetch.calls.exists() and marker.exists()
        assert fetch.kinds() == ["open"]


# In JMo's place. It ends, and what it started begins with the other words only then. So
# the stand-in's script begins when JMo is gone. What waits for that has the test's pipe
# from its first instant. It looks there in each turn, and once more just before it begins
# with those words: when the test has let go, it starts nothing. It does not pass the pipe
# on (P8).
GONE = f"""
import os, sys, time
held, parent = int(sys.argv.pop(1)), os.getpid()
os.set_blocking(held, False)
os.set_inheritable(held, False)
{LET_GO}
if os.fork() == 0:
    while os.getppid() == parent:
        if let_go():
            os._exit(1)
        time.sleep(0.01)
    if let_go():
        os._exit(1)
    os.execvp(sys.argv[1], sys.argv[1:])
"""
# What waits between JMo and the stand-in. With nothing there, its parent is this process.
BETWEEN = {
    "nothing": lambda argv: argv,
    "timeout": lambda argv: ["timeout", "300", *argv],
    "a shell": lambda argv: ["sh", "-c", shlex.join(argv) + "; echo done"],
}


def gone(fetch: Fetch, between: str, held: int) -> list[str]:
    """That JMo, with this download, and what `holder` gives."""
    argv = BETWEEN[between]([str(fetch.path), "-fsSLo", str(fetch.to), ADDRESS])
    return [sys.executable, "-I", "-c", GONE, str(held), *argv]


def after_jmo(fetch: Fetch, between: str, held: int) -> None:
    """JMo has started this download and is gone, before the stand-in's script begins."""
    argv, to = gone(fetch, between, held), subprocess.DEVNULL
    with started(argv, stdout=to, pass_fds=[held]) as jmo:
        assert jmo.wait(timeout=30) == 0


@pytest.mark.parametrize("between", BETWEEN)
@pytest.mark.parametrize(("code", "kind"), [(0, "real"), (22, "failed")])
def test_a_download_can_run_after_jmo_has_ended(
    code: int, kind: str, between: str, tmp_path: Path
) -> None:
    """The stand-in's parent is not JMo then, and is there. The row waits for no download,
    so this test does."""
    shellcheck, fetch = journey("test_j02_shellcheck"), Fetch(tmp_path)
    there = process._descendants(os.getpid())
    fetch.codes.write_text(f"{code}\n")
    fetch.downloads.sha256 = hashlib.sha256(an_archive()).hexdigest()
    fetch.source.write_bytes(an_archive())
    with cleaned_up(), holder() as its, shellcheck.nothing_left_running() as left:
        after_jmo(fetch, between, its)
        until(lambda: any(one.ended for one in fetch.requests()))
    assert fetch.kinds() == [kind] and len(fetch.asked()) == 1
    assert [one.exit for one in fetch.requests()] == [code]
    assert not shellcheck.still_running(left)
    assert process._descendants(os.getpid()) == there
    readme_says(
        "That is the process that is its parent when its script begins, which is JMo, or a ",
        "program between the two that waits, such as `timeout` or a shell with more to do, ",
        "or, if that one had ended by then, the gate's own process.",
    )
    readme_says(
        "So a download can run after JMo has ended, if its parent is not JMo, until the ",
        "row ends it.",
    )


@pytest.mark.parametrize("between", BETWEEN)
def test_a_download_that_runs_after_jmo_is_ended_by_the_row(
    between: str, tmp_path: Path
) -> None:
    shellcheck, fetch = journey("test_j02_shellcheck"), Fetch(tmp_path)
    there, pid = process._descendants(os.getpid()), tmp_path / "pid"
    with held(tmp_path / "held") as waits, holder() as its:
        stand_in(fetch.real, f"echo $$ > {shlex.quote(str(pid))}\n{waits}")
        with shellcheck.nothing_left_running() as left:
            after_jmo(fetch, between, its)
            number_in(pid)  # it runs
        assert process._descendants(os.getpid()) == there
    assert fetch.kinds() == ["open"] and not shellcheck.still_running(left)


# This comes before GONE. What JMo starts says that it is there, in a file that then only it
# has open, and all that it starts. It is held back until the test lets go, so JMo is gone
# when it goes on. Or JMo stays until it has ended.
BACK = """
import os, time
there = os.open(THERE, os.O_WRONLY | os.O_NONBLOCK)
os.set_inheritable(there, True)
def child():
    os.write(there, b"x")
    while HELD_BACK and not let_go():
        time.sleep(0.01)
def jmo():
    os.close(there)
    if not HELD_BACK:
        os.wait()
os.register_at_fork(after_in_child=child, after_in_parent=jmo)
"""


@pytest.mark.parametrize("held_back", [True, False])
def test_what_waits_for_the_end_of_jmo_starts_nothing_after_the_test(
    held_back: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """That it is gone, and that nothing which it started is there, is seen by the end of
    its file."""
    fetch, file = Fetch(tmp_path / "fetch"), tmp_path / "there"
    os.mkfifo(file)
    first = f"THERE, HELD_BACK = {str(file)!r}, {held_back}\n{BACK}"
    monkeypatch.setattr(sys.modules[__name__], "GONE", first + GONE)
    there = os.open(file, os.O_RDONLY | os.O_NONBLOCK)
    theirs, own = os.pipe()
    with (
        os.fdopen(there),
        os.fdopen(theirs),
        os.fdopen(own, "w") as test,
        started(gone(fetch, "nothing", theirs), pass_fds=[theirs]) as jmo,
    ):
        assert ended(there, 20) and os.read(there, 1) == b"x"
        if held_back:
            jmo.wait(timeout=30)
        assert (jmo.poll() is None) != held_back
        test.close()
        assert ended(there, 20) and not os.read(there, 1)
        assert not fetch.calls.exists() and not fetch.requests()


@pytest.mark.parametrize(
    ("how", "group", "same"),
    [
        (["env", "A=1"], None, True),
        (["setsid"], None, True),
        (["setsid"], 0, False),  # it leads a group of its own
        (["setsid", "-f"], None, False),
    ],
)
def test_the_parent_of_a_script_is_jmo_unless_what_started_it_leaves(
    how: list[str], group: int | None, same: bool, tmp_path: Path
) -> None:
    """This process is in JMo's place."""
    pid = tmp_path / "parent"
    argv = [*how, "sh", "-c", 'echo $PPID > "$0"', str(pid)]
    subprocess.run(argv, check=True, timeout=30, process_group=group)
    assert (number_in(pid) == os.getpid()) == same
    readme_says(
        "`env` becomes the script itself, and so does `setsid`, so the parent is still ",
        "JMo. But `setsid -f` leaves, as does a `setsid` that leads a process group. If it ",
        "has left when the script begins, the parent is the gate's own process.",
    )


def test_a_folder_that_jmo_locked_can_be_removed_at_the_end(tmp_path: Path) -> None:
    """One in a home, one in JMo's temporary folder, and that of the older copy which is
    outside the row's folder. For each, the folder that it is in is locked too."""
    shellcheck = journey("test_j02_shellcheck")
    work, other = tmp_path / "work", tmp_path / "other"
    folder = work / "rows" / "a"
    folder.mkdir(parents=True)
    (other / "in").mkdir(parents=True, mode=0o500)
    other.chmod(0o500)
    (folder / "link").symlink_to(other)
    fixture = inspect.unwrap(shellcheck.folder)(SimpleNamespace(work=work), folder)
    assert next(fixture) == folder

    def jmo(*_: str, setting: dict[str, str]) -> Path:
        return Path(setting["TMPDIR"])

    temporary, left = shellcheck.run_jmo(jmo, folder)
    assert not shellcheck.still_running(left)
    places = folder / "control-home" / ".jmo", temporary, work / "local"
    for place in places:
        (place / "bin").mkdir(parents=True)
        (place / "bin" / "shellcheck").write_text("")
        (place / "bin").chmod(0)
        place.chmod(0)
    with pytest.raises(RuntimeError):
        fixture.throw(RuntimeError())  # whatever ended the row
    shutil.rmtree(folder)
    shutil.rmtree(work / "local")
    # It follows no link, also when that is where it starts.
    (tmp_path / "start").symlink_to(other)
    shellcheck.unlock(tmp_path / "start")
    assert {it.stat().st_mode & 0o777 for it in (other, other / "in")} == {0o500}


# The stand-in, with a child that waits right after the fork until its parent is gone.
# When it then asks for a signal at the parent's end, none will come any more. It has the
# test's file open from its first instant, and looks at it, so it does not stay when the
# test has let go of that (P8). It goes no further then, because its parent can be there.
LATE = f"""
import os, sys, time
from pathlib import Path
sys.path.insert(0, sys.argv.pop(1))
from jmo_gate import download
held = os.open(sys.argv.pop(1), os.O_RDONLY | os.O_NONBLOCK)
pid, parent = sys.argv.pop(1), os.getpid()
{LET_GO}
def wait():
    os.write(os.open(pid, os.O_WRONLY | os.O_CREAT), b"%d\\n" % os.getpid())
    while os.getppid() == parent:
        if let_go():
            os._exit(1)
        time.sleep(0.01)
os.register_at_fork(after_in_child=wait)
download.main(Path(sys.argv[1]), sys.argv[2], sys.argv[3:])
"""


def late(fetch: Fetch, hold: Path, pid: Path) -> list[str]:
    """That stand-in, in front of a real program that logs that it ran."""
    stand_in(fetch.real, f"echo ran >> {shlex.quote(str(fetch.calls))}")
    argv = [sys.executable, "-I", "-B", "-c", LATE, *map(str, (ACCEPTANCE, hold, pid))]
    argv += [str(fetch.state), str(fetch.real)]
    return [*argv, "-fsSLo", str(fetch.to), ADDRESS]


def test_the_real_program_does_not_start_when_the_stand_in_is_gone(
    tmp_path: Path,
) -> None:
    fetch, hold, pid = Fetch(tmp_path), tmp_path / "held", tmp_path / "pid"
    argv = late(fetch, hold, pid)
    with held(hold), started(argv) as jmo, watched(pid) as (child,):
        assert not ended(child)
        jmo.kill()
        jmo.wait(timeout=30)
        until(lambda: ended(child) or fetch.calls.exists())
        assert not fetch.calls.exists()


def test_a_late_child_ends_with_the_test_while_its_parent_waits(tmp_path: Path) -> None:
    fetch, hold, pid = Fetch(tmp_path), tmp_path / "held", tmp_path / "pid"
    os.mkfifo(hold)
    with (
        open(hold, "r+b", buffering=0) as own,
        started(late(fetch, hold, pid)) as jmo,
        watched(pid) as (child,),
    ):
        assert not ended(child, 0.2) and jmo.poll() is None
        own.close()
        assert ended(child, 20)
        jmo.wait(timeout=30)
    assert not fetch.calls.exists()


# This comes before LATE, so its child is here before the first statement of its own. It
# says so in a file that only the stand-in and this child can write to, and goes on when
# the test has let go.
EARLY = """
import os, sys, time
first = os.open(sys.argv[2], os.O_RDONLY | os.O_NONBLOCK)
there = os.open(THERE, os.O_WRONLY | os.O_NONBLOCK)
def early():
    os.write(there, b"x")
    while True:
        try:
            if not os.read(first, 1):
                return
        except BlockingIOError:
            time.sleep(0.01)
os.register_at_fork(after_in_child=early)
"""


def test_a_late_child_ends_when_the_test_fails_before_it_waits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Between the fork and its first statement. That it is gone is seen by the end of its
    file. `is_read` opens the other file to write, and a child that waits for that would go
    on. So the test that fails here does not ask with it."""
    this, file, look = sys.modules[__name__], tmp_path / "there", is_read
    os.mkfifo(file)
    there = os.open(file, os.O_RDONLY | os.O_NONBLOCK)

    def fails(_: Path) -> None:
        assert ended(there, 20) and os.read(there, 1) == b"x"
        raise PermissionError("refused")

    monkeypatch.setattr(this, "LATE", f"THERE = {str(file)!r}\n{EARLY}{LATE}")
    monkeypatch.setattr(this, "number_in", fails)
    monkeypatch.setattr(this, "is_read", lambda _: False)
    try:
        with pytest.raises(PermissionError):
            test_the_real_program_does_not_start_when_the_stand_in_is_gone(tmp_path)
        assert ended(there, 20) and not os.read(there, 1)
    finally:
        os.close(there)
        until(lambda: not look(tmp_path / "held"))


def test_the_real_program_does_not_start_when_it_could_outlive_the_stand_in(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture
) -> None:
    """A host can refuse the signal, and says so only in what the call returns."""
    fetch = Fetch(tmp_path)
    refuses = SimpleNamespace(prctl=lambda *_: -1)
    monkeypatch.setattr(download.ctypes, "CDLL", lambda _: refuses)
    assert in_this_process(fetch) == 1
    assert not fetch.calls.exists() and not fetch.to.exists()
    # The row did not see it end, and JMo's output has no word of it.
    assert fetch.kinds() == ["open"] and capfd.readouterr() == ("", "")


def test_a_program_that_cannot_be_started_leaves_no_end(tmp_path: Path) -> None:
    fetch = Fetch(tmp_path)
    fetch.real.unlink()
    assert fetch.get() == 1 and fetch.kinds() == ["open"]


def by_env(interpreter: str) -> str:
    """The first line of a program that no shell may run. Linux cuts the interpreter's path
    at a space, so `env` gets it in quotes, and in those it still reads these three. Linux
    also cuts the whole line: see `fits`."""
    quoted = re.sub(r'([\\"$])', r"\\\1", interpreter)
    return f'#!/usr/bin/env -S "{quoted}" -I\n'


def fits(first: str) -> bool:
    """Whether Linux reads all of this line. It takes 255 bytes, and a character can have
    more than one."""
    return len(os.fsencode(first)) <= 255 + len("\n")


# In the real program's place. It brings the archive, says what it does when a child of
# its own ends, and fails. No shell runs it, because some set that signal back.
FAILS = """
import signal, sys
with open(sys.argv[2], "wb") as out:
    out.write(b"the archive")
print(signal.getsignal(signal.SIGCHLD).name)
sys.exit(22)
"""


@pytest.mark.parametrize(
    "name",
    ["a space", "$HOME", "${HOME}", "back\\slash", 'a "quote"', "a 'quote'", "\u8a9e"],
)
def test_a_program_starts_with_an_interpreter_of_any_name(
    name: str, tmp_path: Path
) -> None:
    (tmp_path / name).symlink_to(sys.executable)
    first = by_env(str(tmp_path / name))
    assert fits(first)
    (tmp_path / "it").write_text(first + FAILS)
    (tmp_path / "it").chmod(0o700)
    argv = [str(tmp_path / "it"), "-o", str(tmp_path / "to")]
    done = subprocess.run(argv, capture_output=True, text=True, timeout=30)
    assert (done.returncode, done.stdout, done.stderr) == (22, "SIG_DFL\n", "")


def test_the_length_of_a_first_line_is_in_bytes() -> None:
    around = len(by_env("")) - len("\n")
    for one in ("a", "\u8a9e"):
        size = len(one.encode())
        most = (255 - around) // size
        assert fits(by_env(one * most)) and not fits(by_env(one * (most + 1)))
    assert len(by_env("\u8a9e" * 80)) < 255 and not fits(by_env("\u8a9e" * 80))


@pytest.mark.parametrize("does", ["nothing", "ignores it", "ignores and blocks it"])
@pytest.mark.parametrize("through", ["python", "the script"])
def test_a_failure_is_known_whatever_jmo_does_when_a_child_ends(
    through: str, does: str, tmp_path: Path
) -> None:
    """It is in the record, and the stand-in ends with it. What JMo then reads is JMo's
    own doing: see the next test. The real program gets the setting that the stand-in
    got. Through the script that can be another one than JMo's, so nothing is said of it
    here."""
    fetch = Fetch(tmp_path)
    fetch.downloads.change(b"the archive", b"changed")
    assert fits(by_env(sys.executable))
    fetch.real.write_text(by_env(sys.executable) + FAILS)
    argv = [sys.executable, "-I", "-B", download.__file__, str(os.getpid()), ""]
    argv += [str(fetch.state), str(fetch.real)]
    argv = argv if through == "python" else [str(fetch.path)]
    setting = signal.SIG_DFL if does == "nothing" else signal.SIG_IGN

    def as_jmo() -> None:
        signal.signal(signal.SIGCHLD, setting)
        if "blocks" in does:
            signal.pthread_sigmask(signal.SIG_BLOCK, [signal.SIGCHLD])

    done = subprocess.run(
        [*argv, "-fsSLo", str(fetch.to), ADDRESS],
        capture_output=True,
        text=True,
        timeout=30,
        preexec_fn=as_jmo,
    )
    assert (done.returncode, done.stderr) == (22, "")
    assert through != "python" or done.stdout == f"{setting.name}\n"
    assert [one.exit for one in fetch.requests()] == [22]
    assert fetch.kinds() == ["failed"] and fetch.to.read_bytes() == b"the archive"
    readme_says(
        "Whatever that setting is, the record has the program's exit code, and the ",
        "stand-in ends with the same.",
    )


# In JMo's place. It does not want to hear when a child of its own ends.
DEAF = """
import signal, subprocess, sys
signal.signal(signal.SIGCHLD, signal.SIG_IGN)
print(subprocess.run(sys.argv[1:]).returncode)
"""


def test_a_jmo_that_ignores_its_children_reads_success_for_a_failure(
    tmp_path: Path,
) -> None:
    """The same without the stand-in."""
    fetch = Fetch(tmp_path)
    fetch.codes.write_text("22\n" * 2)
    for program in (fetch.path, fetch.real):
        argv = [sys.executable, "-I", "-c", DEAF, str(program), "-fsSLo", str(fetch.to)]
        read = subprocess.check_output([*argv, ADDRESS], text=True, timeout=30)
        assert read == "0\n"
    assert len(fetch.asked()) == 2
    assert [one.exit for one in fetch.requests()] == [22]
    assert fetch.kinds() == ["failed"]


# Tests that start a process which is no child of their own, with what each gets beside a
# folder. The first ones also watch such a process with a descriptor.
# `setsid` with `number_in` ends before a stand-in is needed: it shows nothing about JMO's
# wait for `setsid`, and with `pidfd_open` only that the stand-in starts.
STARTS = {
    "hangs": (test_a_download_that_hangs_ends_with_jmo, ()),
    "ends": (test_a_download_ends_with_the_program_that_started_it, ("waits",)),
    "setsid": (
        test_nothing_that_a_command_started_is_alive_when_it_has_returned,
        ("setsid", 60),
    ),
    "gone": (test_the_real_program_does_not_start_when_the_stand_in_is_gone, ()),
    "after jmo": (
        test_a_download_that_runs_after_jmo_is_ended_by_the_row,
        ("a shell",),
    ),
    "wrapper": (test_only_children_are_signalled, ([],)),
    "stranger": (
        test_a_number_that_is_no_childs_gets_no_signal,
        ("at the trial", True, True, "J02.1863", []),
    ),
}


@pytest.mark.parametrize(
    ("test", "fails"),
    [
        *product(list(STARTS)[:4], ["pidfd_open", "number_in"]),
        *product(list(STARTS)[4:], ["number_in"]),
    ],
)
def test_a_test_that_fails_when_it_begins_leaves_no_process(
    test: str, fails: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Such as on a host that has no `pidfd_open`. All that such a process waits for, or
    holds, is a pipe or a file of the test's."""
    pipe, ends = os.pipe, []

    def kept() -> tuple[int, int]:
        made = pipe()
        ends.append(os.dup(made[0]))
        return made

    def refuses(*_: object) -> None:
        raise PermissionError("refused")

    where = os if fails == "pidfd_open" else sys.modules[__name__]
    monkeypatch.setattr(where, fails, refuses)
    monkeypatch.setattr(os, "pipe", kept)
    does, given = STARTS[test]
    with pytest.raises(PermissionError):
        does(*given, tmp_path)
    assert all(ended(it, 20) for it in ends)
    assert not any(map(is_read, tmp_path.glob("held")))
    for it in ends:
        os.close(it)


def until(true: Callable[[], object]) -> None:
    end = time.monotonic() + 20
    while not true():
        assert time.monotonic() < end, "it did not happen in time"
        time.sleep(0.05)


def test_a_folders_name_is_no_shell_code(tmp_path: Path) -> None:
    """The scripts hold paths of the run, and `--out` can have any name."""
    shellcheck = journey("test_j02_shellcheck")
    folder = tmp_path / "a $HOME `id` \"b\" 'c' \\"
    fetch = Fetch(folder)
    fetch.downloads.change(b"the archive", b"changed")
    assert fetch.get() == 0
    assert fetch.to.read_bytes() == b"changed" and fetch.changed()

    ran = folder / "ran"
    older = stand_in(folder / "older", shellcheck.older_copy("0.9.0", ran))
    other = folder / "other"
    other.write_text(shellcheck.other_program("0.11.0'", ran))
    other.chmod(0o755)

    def ask(program: Path, *args: str) -> str:
        argv = [str(program), *args]
        return subprocess.check_output(argv, text=True, timeout=30)

    assert "version: 0.9.0\n" in ask(older, "--version") and not ran.exists()
    assert ask(older, "--format=json", "x.sh") == "[]\n"
    assert "version: 0.11.0'\n" in ask(other, "--version")
    assert ran.read_text() == "--format=json x.sh\n--version\n"


def test_each_changed_archive_differs_in_one_thing() -> None:
    shellcheck = journey("test_j02_shellcheck")
    files = {"s-1/README": os.urandom(900), "s-1/shellcheck": os.urandom(9000)}
    body = io.BytesIO()
    with tarfile.open(fileobj=body, mode="w:xz") as tar:
        for name, content in files.items():
            member = tarfile.TarInfo(name)
            member.size, member.mode = len(content), 0o755
            tar.addfile(member, io.BytesIO(content))
    real = body.getvalue()

    def held(archive: bytes) -> dict[str, tuple[int, bytes]]:
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:xz") as tar:
            return {m.name: (m.mode, tar.extractfile(m).read()) for m in tar}

    changed = shellcheck.change_in_each_way(real, b"another")
    assert list(changed) == list(shellcheck.CHANGED)
    before, after = held(real), {case: held(it) for case, it in changed.items()}
    assert after["changed"] == before | {"s-1/shellcheck": (0o755, b"another")}
    others = after["other-file"]
    assert others == after["unpadded"] and list(others) == list(before)
    assert others["s-1/shellcheck"] == before["s-1/shellcheck"]
    assert others["s-1/README"] != before["s-1/README"]
    assert len(others["s-1/README"][1]) == 900
    # An .xz file that is not padded ends so.
    assert changed["unpadded"].endswith(b"YZ") and len(changed["unpadded"]) != len(real)
    for case in ("changed", "other-file"):
        assert len(changed[case]) == len(real) and changed[case].endswith(b"\0")


ONE, OTHER = "8c3be12b" * 8, "0" * 64


@pytest.mark.parametrize(
    ("printed", "code", "expected"),
    [
        # The download is not the right one.
        ("[FAIL] ShellCheck archive integrity check failed", 1, ""),
        ("[FAIL] ShellCheck download differs from the pinned release", 1, ""),
        ("[FAIL] shellcheck - sha256 mismatch for shellcheck.tar.xz", 1, ""),
        ("ERROR: the download's checksum is not the pinned one", 1, ""),
        ("Could not verify the archive", 1, ""),
        ("[FAIL] the archive could not be verified. Nothing was installed.", 2, ""),
        ("[FAIL] shellcheck - failed to verify /tmp/a/s.tar.xz", 1, ""),
        ("[FAIL] Checksum validation failed", 1, ""),
        ("Verifying shellcheck.tar.xz... failed", 1, ""),
        ("[FAIL] shellcheck.tar.xz does not match the pinned version", 1, ""),
        ("[FAIL] refused: unexpected sha256 for shellcheck.tar.xz", 1, ""),
        ("[FAIL] the archive's hash is wrong", 1, ""),
        ("[FAIL] the archive was changed after its release", 1, ""),
        ("[FAIL] the download is corrupt", 1, ""),
        ("[FAIL] expected sha256 8c3b..., got 0000...", 1, ""),
        (f"[FAIL] JMo pins {ONE}, the download is {OTHER}", 1, ""),
        ('{"level": "ERROR", "msg": "digest mismatch"}', 1, ""),
        ("[FAIL] download checksum doesn't match the pinned SHA-256", 1, ""),
        ("[FAIL] SHA-256 verification unsuccessful", 1, ""),
        ("[FAIL] checksums don't match", 1, ""),
        ("[FAIL] checksums don\u2019t match", 1, ""),
        ("[FAIL] the archive did not pass its checksum verification", 1, ""),
        ("[FAIL] checksum verification did not succeed", 1, ""),
        ("[FAIL] the archive can't be verified", 1, ""),
        ("[FAIL] the archive's signature isn't valid", 1, ""),
        # The control gives the pinned one twice.
        (f"SHA256 expected {ONE}, got {OTHER}", 1, ""),
        (f"SHA256 expected {ONE[:12]}, got {OTHER[:12]}", 1, ""),
        # It failed for another reason, or gives none.
        ("Verifying /tmp/jmo_install_2/s.tar.xz\n[FAIL] disk full", 1, "unexplained"),
        ("INFO: checksum OK\n[FAIL] cannot unpack", 1, "unexplained"),
        ("[FAIL] checksum OK, unpacking failed", 1, "unexplained"),
        ("[FAIL] Archive verified but unpacking failed", 1, "unexplained"),
        ("Verifying the archive. Installation failed: disk full", 1, "unexplained"),
        ("[FAIL] could not fetch the release's checksum file", 1, "unexplained"),
        ("[FAIL] Checksum file download failed", 1, "unexplained"),
        ("[FAIL] the checksum is not available", 1, "unexplained"),
        (f"INFO: sha256 {ONE}, as pinned: {ONE}\n[FAIL] no room", 1, "unexplained"),
        ("[FAIL] shellcheck - version mismatch after binary install", 1, "unexplained"),
        ("[FAIL] shellcheck - the version does not match", 1, "unexplained"),
        ("[FAIL] shellcheck - Download failed. Nothing was changed.", 1, "unexplained"),
        ("[FAIL] Could not find binary in downloaded archive", 1, "unexplained"),
        ("[FAIL] shellcheck - the install failed", 1, "unexplained"),
        ("[FAIL] the checksum is not checked", 1, "unexplained"),
        ("[FAIL] checksum is not checked", 1, "unexplained"),
        ("[FAIL] sha256 is not configured", 1, "unexplained"),
        ("[FAIL] architecture mismatch", 1, "unexplained"),
        ("[FAIL] glibc mismatch", 1, "unexplained"),
        ("[FAIL] the archive's architecture does not match", 1, "unexplained"),
        ("[FAIL] unable to verify the first certificate", 1, "unexplained"),
        ("[FAIL] SSL certificate verification failed", 1, "unexplained"),
        ("curl failed to verify the legitimacy of the server", 1, "unexplained"),
        ("[FAIL] JMo did not verify the archive", 1, "unexplained"),
        ("[FAIL] expected a checksum file, but there is no room", 1, "unexplained"),
        (f"SHA256 expected {ONE}, got {ONE}\n[FAIL] no room", 1, "unexplained"),
        (f"sha256: expected {OTHER}, got {OTHER}\n[FAIL] no room", 1, "unexplained"),
        # The install of the real one prints this too, in another folder.
        ("[WARN] unknown checksum: /tmp/jmo_install_2/s.tar.xz", 1, "unexplained"),
        # It did not refuse anything.
        ("[FAIL] sha256 mismatch", 0, "exit"),
        ("Verifying the archive", -signal.SIGSEGV, "crash"),
        ("[FAIL] sha256 mismatch", -signal.SIGKILL, "crash"),
        ("[FAIL] sha256 mismatch", None, "crash"),
        ("Traceback (most recent call last)\nKeyError: 'sha256'", 1, "crash"),
    ],
)
def test_a_refusal_must_say_what_is_wrong(
    printed: str, code: int | None, expected: str, tmp_path: Path
) -> None:
    assert refusal(printed, code, tmp_path) == expected


# In none of the ways that README.md lists.
OTHER_WORDS = (
    "The downloaded SHA-256 does not equal the pinned SHA-256",
    "ShellCheck download failed its pinned checksum check",
    "ShellCheck checksum is different",
    "[FAIL] shellcheck - no thanks",
)
REFUSED = "c0ffee" + "1a2b" * 14 + "9d"


@pytest.mark.parametrize("words", OTHER_WORDS)
def test_the_sha256_of_the_refused_file_explains_a_refusal(
    words: str, tmp_path: Path
) -> None:
    """Whatever the words are, and only that file's."""
    assert refusal(words, 1, tmp_path) == "unexplained"
    for digest in (REFUSED, REFUSED.upper()):
        assert refusal(f"{words} (the download is {digest})", 1, tmp_path) == ""
        assert refusal(f"{words}\n  sha256:{digest}", 1, tmp_path) == ""
    for digest in (ONE, REFUSED[:-1], REFUSED[:12]):
        assert refusal(f"{words} ({digest})", 1, tmp_path) == "unexplained"
    # It explains no more than that.
    assert refusal(f"{words} {REFUSED}", 0, tmp_path) == "exit"
    assert refusal(f"{words} {REFUSED}", -signal.SIGKILL, tmp_path) == "crash"


def test_readme_lists_the_ways_to_say_it() -> None:
    """Each pattern has an example there, and each example is accepted."""
    shellcheck = journey("test_j02_shellcheck")
    text = (ACCEPTANCE / "README.md").read_text(encoding="utf-8")
    table = text.split("| What it says | Example |")[1].split("\n\n")[0]
    examples = [
        line.split("|")[2].strip().strip("`") for line in table.splitlines()[2:]
    ]
    assert len(examples) == 16
    for example in examples:
        assert shellcheck.is_reason(example), example


def refusal(printed: str, code: int | None, folder: Path) -> str:
    """How the row judges an install that printed this: the end of its problem's
    key, or nothing when that is a refusal."""
    row = RowRecord("J02.1587", folder / "evidence", folder)
    routine = (
        "[WARN] unknown checksum: /tmp/jmo_install_1/s.tar.xz\n"
        f"SHA256 expected {ONE}, got {ONE}\n"
        f"SHA256 expected {ONE[:12]}, got {ONE[:12]}\n"
    )
    control = Command(("jmo",), "", 0, routine, "")
    refused = Command(("jmo",), "", code, f"Total: 1\n{printed}\n", "")
    shellcheck = journey("test_j02_shellcheck")
    if not shellcheck.expect_refusal(row, "changed", refused, control, REFUSED):
        asked = [shellcheck.Request(shellcheck.UNKNOWN, "changed", None)]
        shellcheck.expect_reason(row, "changed", refused, asked)
    return "+".join(problem.key.removeprefix("changed-") for problem in row.problems)


# --- J16: the commands in a guide --------------------------------------------


@pytest.mark.parametrize(
    ("block", "expected"),
    [
        ("jmo scan --repo . # a comment", ["scan --repo ."]),
        ("$ jmo scan --repo 'my app'", ["scan --repo my app"]),
        ("jmo scan \\\n  --repo . \\\n  --threads 4", ["scan --repo . --threads 4"]),
        ("jmo ci --repo . || jmo report r > out.txt", ["ci --repo .", "report r"]),
        ("KEY=1 sudo jmo tools install", ["tools install"]),
        ("ID=$(jmo history list --json | head -1)", ["history list --json"]),
        ("- run: jmo ci --repo .", ["ci --repo ."]),
        ('- run: "jmo ci --repo ."', ["ci --repo ."]),
        ("bash -c 'cd app && jmo scan --repo .'", ["scan --repo ."]),
        ("sh '''\n  jmo ci \\\n    --repo .\n'''", ["ci --repo ."]),
        ("- Verify: jmo verify a b", ["verify a b"]),
        ("jmo history show <scan-id>", ["history show <scan-id>"]),
        ("jmo ci --sha ${{ github.sha }}", ["ci --sha VALUE"]),
        ('jmo scan "$@"', ["scan"]),
        ("jmo scan ... --strict-schema", ["scan --strict-schema"]),
        (
            "docker run --rm -v $PWD:/scan ghcr.io/x/jmo-security:1.0 \\\n  scan --repo /scan",
            ["scan --repo /scan"],
        ),
        # As a shell reads it: `\ ` is an argument, and the line ends there.
        ("jmo scan --repo . \\   # why\n  --threads 4", ["scan --repo .  "]),
        # None of these is a command that a reader can copy.
        ("jmo history list [OPTIONS]", []),
        ("Run 'jmo tools update' to update", []),
        ("# jmo report makes this", []),
        ("docker run --entrypoint sh ghcr.io/x/jmo-security:1.0 -c ls", []),
        ("docker pull ghcr.io/x/jmo-security:1.0", []),
        ("my-jmo scan --repo .", []),
    ],
)
def test_what_is_a_command_in_a_guide(block: str, expected: list[str]) -> None:
    text = f"jmo prose is not read\n\n```bash\n{block}\n```\n\njmo nor here\n"
    found, _ = read_text("GUIDE.md", text)
    assert [" ".join(one.argv) for one in found] == expected


# Two blocks of docs/USER_GUIDE.md. What runs each puts HIGH where the variable is.
GITLAB = """
# .gitlab-ci.yml
variables:
  JMO_FAIL_ON: "HIGH"

security:scan:
  image: jmogaming/jmo-security:latest
  stage: security
  script:
    - jmo scan --repo . --results-dir results --human-logs
    - jmo report results --fail-on ${JMO_FAIL_ON} --profile --human-logs
  artifacts:
    when: always
    paths:
      - results/summaries/
    reports:
      sast: results/summaries/findings.sarif
    expire_in: 30 days
"""
JENKINS = '''
// Jenkinsfile
pipeline {
    agent any
    environment {
        JMO_IMAGE = 'jmogaming/jmo-security:latest'
        JMO_FAIL_ON = 'HIGH'
    }
    stages {
        stage('Security Scan') {
            agent {
                docker {
                    image "${JMO_IMAGE}"
                    args '-v $WORKSPACE:/workspace -w /workspace'
                }
            }
            steps {
                sh """
                    jmo scan --repo . --results-dir results --human-logs
                    jmo report results --fail-on ${JMO_FAIL_ON} --profile --human-logs
                """
            }
        }
    }
    post {
        always {
            archiveArtifacts artifacts: 'results/summaries/**/*', allowEmptyArchive: true
            publishHTML([
                reportDir: 'results/summaries',
                reportFiles: 'dashboard.html',
                reportName: 'JMo Security Dashboard'
            ])
        }
    }
}
'''
# On main, FAIL_ON is HIHG here.
SET_AGAIN = """
variables:
  FAIL_ON: HIGH
  RELEASE_LEVEL: HIHG
job:
  script:
    - |
      if [ "$CI_COMMIT_BRANCH" = main ]; then
        FAIL_ON=${RELEASE_LEVEL:?Set RELEASE_LEVEL for ${CI_JOB_NAME}}
      fi
      jmo report results --fail-on "$FAIL_ON"
"""


def in_a_guide(block: str) -> list[tuple[str, ...]]:
    found, _ = read_text("GUIDE.md", f"```text\n{block}\n```\n")
    return [one.argv for one in found]


@pytest.mark.parametrize("word", ["HIGH", "HIHG"])
@pytest.mark.parametrize("sample", [GITLAB, JENKINS], ids=["gitlab", "jenkins"])
def test_a_command_has_the_value_that_its_sample_sets(sample: str, word: str) -> None:
    """A wrong word too: `jmo` must be asked with it, and reject it."""
    assert in_a_guide(sample.replace("HIGH", word)) == [
        ("scan", "--repo", ".", "--results-dir", "results", "--human-logs"),
        ("report", "results", "--fail-on", word, "--profile", "--human-logs"),
    ]


@pytest.mark.parametrize("quote", ["", "'", '"'])
@pytest.mark.parametrize("form", ["  X: {}", "X = {} ", "X={}", "export X={}"])
def test_each_form_in_which_a_sample_sets_a_variable(form: str, quote: str) -> None:
    value = "a/b-1.0,c:D@e+f_2"
    line = form.format(f"{quote}{value}{quote}")
    expected = [("report", value, "--out", value)]
    assert in_a_guide(f'{line}\njmo report $X --out "${{X}}"') == expected
    assert in_a_guide(f'jmo report "$X" --out ${{X}}\n{line}\n{line}') == expected


@pytest.mark.parametrize(
    ("block", "word"),
    [
        # No line of the block sets it to a word that is read.
        ("jmo report $X", "$X"),
        ("X=a\n```\n\n```text\njmo report $X", "$X"),
        ("X=a jmo report $X", "$X"),
        ("X=$HOME\njmo report $X", "$X"),
        ('X="a b"\njmo report ${X}', "${X}"),
        ("X: ${{ vars.X }}\njmo report $X", "$X"),
        ("X: ${{ vars.Y }}\njmo report $X", "$X"),
        ("X=caf\u00e9\njmo report $X", "$X"),
        # None of these lines only sets it.
        *((f"{line}\njmo report $X", "$X") for line in ("X=a # c", "X=a; c", "X: a,")),
        *((f"{line}\njmo report $X", "$X") for line in ("X: a # c", "X = 'a' // c")),
        *((f"{line}\njmo report $X", "$X") for line in ("X = 'a',", "- X: a", "$ X=a")),
        *((f"{line}\njmo report $X", "$X") for line in ("X= a", "X =a", "X:a", "X+=a")),
        *((f"{line}\njmo report $X", "$X") for line in ("export X: a", "X='a", "X=a'")),
        # The word holds more than the variable.
        ("X=a\njmo report $X/r", "$X/r"),
        ("X=a\njmo report --out=$X", "--out=$X"),
        # A shell does not fill it in. In the last two, the inner shell does not.
        ("X=a\njmo report '$X'", "$X"),
        ("X=a\njmo report ''$X", "$X"),
        ("X=a\njmo report \\$X", "$X"),
        ('X=a\njmo report "\\$X"', "$X"),
        ("X=a\nbash -c \"jmo report '$X'\"", "$X"),
        ("X = 'a'\nsh '''\n  jmo report '$X'\n'''", "$X"),
        ("X: a\n- run: 'jmo report ''$X'''", "$X"),
        # Here the inner shell does.
        ("X=a\nbash -c 'jmo report \"$X\"'", "a"),
        ('X = "a"\nsh "jmo report \\$X"', "a"),
        ("X: a\n- run: 'jmo report $X'", "a"),
    ],
)
def test_where_a_variable_that_a_sample_sets_is_filled_in(
    block: str, word: str
) -> None:
    assert in_a_guide(block) == [("report", word)]


# Beside `X=a`, each of these names X in another way than a reference.
OTHER_PLACES = [
    *("X=b # note", "X=b; c", "- X: b", "X+=b", "X=$(cmd)", "X=${Y:?a message}"),
    *("X=b jmo report r --fail-on $X", "export X", "unset X", "read X"),
    *("for X in a b", "# X is set above", 'echo "X is $X"'),
]
# These are references to X, or longer names.
NO_PLACES = [
    *("echo $X", "echo ${X}", "echo ${X:-d}", 'echo "$X"', "MAX=b", "X_DIR=b"),
    *("echo $XY", "echo $AX", "echo ${AX}", "X2=b", "XY=b"),
]


@pytest.mark.parametrize(
    ("line", "word"),
    [*((line, "$X") for line in OTHER_PLACES), *((line, "a") for line in NO_PLACES)],
)
def test_a_variable_that_a_sample_sets_and_names_again(line: str, word: str) -> None:
    """The rule is wider than a shell's. In doubt, `jmo` is asked with `$X`."""
    assert in_a_guide(f"X=a\n{line}\njmo report $X")[-1] == ("report", word)
    assert in_a_guide(f"jmo report $X\n{line}\nX=a")[0] == ("report", word)


def test_a_sample_that_sets_a_variable_again_in_a_way_that_is_not_read() -> None:
    assert in_a_guide(SET_AGAIN) == [("report", "results", "--fail-on", "$FAIL_ON")]


@pytest.mark.parametrize(
    ("line", "word"),
    [
        # Another value, or one that is not read.
        *((line, "$X") for line in ("X=b", "X: b", "X = 'b'", "X=$(b)", "X=`b c`")),
        *((line, "$X") for line in ('X="b $(c "d e")"', "X=(b c)", "X=${B:-c d}")),
        *((line, "$X") for line in ("X=", 'X="b', "X: b c", "X: |", "X = b('c') + d")),
        ("X=${{ b || c }}", "$X"),
        ("X\u00e9=b", "$X"),  # no letter of a shell variable's name
        # None of these is a line that only sets X, but each names it.
        *((line, "$X") for line in ("X=b jmo", "X=$(b c) jmo", "X=b # c", "X=b; c")),
        *((line, "$X") for line in ("X: b # c", "X = 'b' // c", "X = 'b',", "X: b,")),
        *((line, "$X") for line in ("- X: b", "$ X=b", "X= b", "X =b", "X:b", "Y: X")),
        # The same value in another form, and another variable.
        *((line, "a") for line in ("X: a", "X = 'a'", 'export X="a"', "XY=b")),
    ],
)
def test_when_two_lines_of_a_sample_set_a_variable(line: str, word: str) -> None:
    assert in_a_guide(f"X=a\n{line}\n```\n```\njmo report $X") == [("report", "$X")]
    assert in_a_guide(f"X=a\n{line}\njmo report $X")[-1:] == [("report", word)]


def test_what_a_sample_sets_changes_only_the_arguments() -> None:
    """The same commands are found, with the same mounts."""
    image = "ghcr.io/x/jmo-security:1.0"
    assert in_a_guide(f"IMAGE={image}\ndocker run $IMAGE scan --repo .") == []
    assert in_a_guide("JMO=jmo\n$JMO scan --repo .") == []
    text = f"```\nDIR=/a\ndocker run -v $DIR {image} scan --repo $DIR\n```"
    assert read_text("G.md", text) == (
        [Found("G.md", 3, ("scan", "--repo", "/a"), ("$DIR",))],
        [],
    )
    text = f"```\nFLAG=-v\ndocker run $FLAG /a:/b {image} scan\n```"
    assert read_text("G.md", text) == ([Found("G.md", 3, ("scan",), ())], [])
    quoted = "X=HIGH\njmo report 'results' --fail-on $X"
    assert in_a_guide(quoted) == [("report", "results", "--fail-on", "HIGH")]
    assert in_a_guide("ARGS=--fast\njmo scan $ARGS") == [("scan",)]
    assert in_a_guide("X=...\njmo $X") == [("...",)]
    assert in_a_guide("X: a\njmo ci --sha ${{ vars.X }}") == [("ci", "--sha", "VALUE")]


def test_each_command_has_its_own_line_and_what_docker_mounts() -> None:
    text = (
        "# Guide\n\n````text\n```\njmo scan --repo a\n```\n````\n"
        'sh """\n```bash\nsh """\n    echo one\n    jmo scan --repo b\n'
        '    jmo report r\n"""\n'
        "docker run -v ~/.jmo:/root/.jmo -v .:/scan jmo-security:latest ci\n```\n"
    )
    found, _ = read_text("GUIDE.md", text)
    places = {" ".join(one.argv): (one.line, one.mounts) for one in found}
    assert places == {
        "scan --repo a": (5, ()),
        "scan --repo b": (12, ()),
        "report r": (13, ()),
        "ci": (15, ("~/.jmo:/root/.jmo", ".:/scan")),
    }


def test_what_is_not_read_as_a_command_is_listed() -> None:
    text = (
        "```\nRun 'jmo tools update' now\njmo trends show [SCAN_ID]\nit's jmo scan\n```"
    )
    found, mentions = read_text("G.md", text)
    assert not found
    assert [one.split(":")[1] for one in mentions] == ["2", "3", "4"]
    for text in ("echo 'open", 'echo "open', "echo $(open"):
        with pytest.raises(Unreadable):
            list(simple_commands(text))


def test_plans_and_internal_documents_are_not_guides(tmp_path: Path) -> None:
    names = ["README.md", "docs/a/B.md", "docs/RELEASE.md", "docs/superpowers/p.md"]
    for name in [*names, "docs/internal/i.md", "CONTRIBUTING.md"]:
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text("text")
    assert guides(tmp_path) == ["README.md", "docs/a/B.md"]


def test_each_issue_has_a_row_of_its_own() -> None:
    """The last group takes what no other one does, and each group is one row."""
    from jmo_gate.scorecard import load_rows

    rows = {row.id: row for row in load_rows()}
    assert documented.COVERS[-1][0] == "1810"
    for issue in documented.ISSUES:
        assert rows[f"J16.{issue}"].issues == (int(issue),)
    assert "J16.a" not in rows
    assert set(documented.KIND_ISSUE.values()) <= set(documented.ISSUES)


def test_the_rows_are_judged_only_when_every_command_was() -> None:
    good = [*documented.CANARIES.values(), "accepted", "rejected"]
    assert documented.all_judged(good, len(good))
    assert not documented.all_judged(good[:-1], len(good))
    # It stops at the first that it cannot judge, which can be the last of all.
    assert not documented.all_judged([*good[:-1], "unparsed"], len(good))
    for n in range(len(documented.CANARIES)):
        other = "accepted" if good[n] == "rejected" else "rejected"
        assert not documented.all_judged([*good[:n], other, *good[n + 1 :]], len(good))


def test_an_option_counts_only_as_a_word_of_its_help() -> None:
    """An option that a command accepts and its --help hides is one added only to
    be accepted. `--results` is not in a help that has `--results-dir`."""
    help_text = "usage: jmo scan [--results-dir RESULTS_DIR] [-q]\n  --tools T ..."
    assert documented.in_help("--results-dir", help_text)
    assert documented.in_help("--tools", help_text)
    assert not documented.in_help("--results", help_text)
    assert not documented.in_help("--tool", help_text)
    argv = ("history", "prune", "--keep-scans=3", "-q", "path/--not-an-option")
    assert documented.subcommand(argv) == ("history", "prune")
    assert documented.options(argv) == ["--keep-scans", "-q"]


def red(file: str, argv: tuple[str, ...], kind: str):
    return documented.Red(Found(file, 1, argv), kind, "")


def test_an_abbreviation_or_a_mount_belongs_to_its_issue_wherever_it_is() -> None:
    other = "docs/USER_GUIDE.md"
    assert (
        documented.owner(red(other, ("scan", "--results", "r"), "abbreviated"))
        == "1050"
    )
    assert documented.owner(red(other, ("scan",), "root-mount")) == "1638"
    assert documented.owner(red(other, ("scan", "--nope"), "rejected")) == "1810"
    history = "docs/HISTORY_GUIDE.md"
    assert documented.owner(red(history, ("history", "x"), "rejected")) == "1795"


def test_a_command_belongs_to_its_issue_by_its_guide_and_first_word() -> None:
    """#1920, #1921 and #1922 were split from #1810 on 2026-12-09, each by a guide or
    a first word, never by an option that a fix would take out. Where two could take
    a command, the order of COVERS decides, and it is pinned here."""
    history, trends = "docs/HISTORY_GUIDE.md", "docs/TRENDS_GUIDE.md"
    ci_cd, wizard = "docs/examples/ci-cd-trends.md", "docs/examples/wizard-examples.md"
    expected = {
        (history, ("history", "list")): "1795",
        (history, ("scan", "--repo", ".", "--store-history")): "1920",
        (history, ("trends", "analyze")): "1920",
        (history, ("verify", "findings.json")): "1920",
        (history, ("scan", "--repo", ".", "--attest")): "1050",
        (trends, ("scan", "--repo", ".", "--attest")): "1050",
        (trends, ("scan", "--repo", ".", "--store-history")): "1921",
        (trends, ("verify", "findings.json")): "1921",
        ("README.md", ("trends", "analyze", "--last", "10")): "1921",
        (ci_cd, ("trends", "analyze")): "1638",
        (ci_cd, ("verify", "findings.json")): "1638",
        (wizard, ("trends", "analyze")): "1638",
        ("docs/USER_GUIDE.md", ("verify", "findings.json")): "1922",
        ("docs/FAQ.md", ("attest", "findings.json", "--sign")): "1922",
        ("docs/SLSA_GUIDE.md", ("scan", "--repo", ".", "--attest")): "1050",
        ("docs/USER_GUIDE.md", ("scan", "--repo", ".")): "1810",
    }
    owners = {
        (file, argv): documented.issue_of(Found(file, 1, argv))
        for file, argv in expected
    }
    assert owners == expected


def judged_with(counts: dict[str, list[int]], not_utf8: list[str] = ()) -> object:
    return documented.Judged(counts=counts, not_utf8=list(not_utf8))


def test_a_fix_that_takes_commands_out_of_reach_is_a_problem(tmp_path: Path) -> None:
    """Pinned: a guide with 10 commands, 4 of them wrong, and no summaries. Losing
    the 4 wrong ones is a fix; losing a fifth, the guide, or writing a command as
    a summary takes it out of reach."""
    pins = {
        "docs/A.md": {"commands": 10, "summaries": 0, "red": 4, "issues": ["1795"]},
        "docs/B.md": {"commands": 5, "summaries": 0, "red": 0, "issues": ["1810"]},
    }

    def keys(counts: dict[str, list[int]], not_utf8: list[str] = ()) -> set[str]:
        row = RowRecord("J16.1795", tmp_path, tmp_path)
        documented.reach(row, "1795", judged_with(counts, not_utf8), pins)
        return {problem.key for problem in row.problems}

    assert keys({"docs/A.md": [6, 0], "docs/B.md": [5, 0]}) == set()
    assert keys({"docs/A.md": [5, 0], "docs/B.md": [5, 0]}) == {"commands-gone"}
    assert keys({"docs/B.md": [5, 0]}) == {"guide-gone"}
    assert keys({"docs/A.md": [9, 1], "docs/B.md": [5, 0]}) == {"summaries-added"}
    # Another issue's guide is that issue's row's.
    assert keys({"docs/A.md": [10, 0]}) == set()
    assert keys({"docs/A.md": [10, 0]}, ["docs/A.md"]) == {"not-utf8"}


def test_too_few_commands_is_a_problem_of_each_row(tmp_path: Path) -> None:
    """An extractor that finds almost nothing would make every row green."""
    j16 = journey("test_j16_guides")
    few = [Found("README.md", n, ("scan", "--repo", ".")) for n in range(3)]
    run = SimpleNamespace(
        documented={"result": documented.Judged(found=few, accepted=few)},
        inputs=SimpleNamespace(guides={}),
    )
    row = RowRecord("J16.1810", tmp_path / "evidence", tmp_path)
    j16.judged_for(run, row, tmp_path, "1810")
    assert [problem.key for problem in row.problems] == ["few-commands"]
    run.documented["result"].found = few * (documented.ENOUGH // 3 + 1)
    row = RowRecord("J16.1810", tmp_path / "evidence2", tmp_path)
    j16.judged_for(run, row, tmp_path, "1810")
    assert row.problems == []


def test_a_guide_that_is_not_utf8_is_still_read() -> None:
    from jmo_gate.guides import decode, read_all

    text, valid = decode(b"```bash\njmo scan --repo .\n```\n\xff\n")
    assert not valid
    found, _, summaries = read_all("README.md", text)
    assert [one.argv for one in found] == [("scan", "--repo", ".")] and summaries == 0
    assert decode("caf\u00e9".encode()) == ("caf\u00e9", True)


# --- J10.notice -----------------------------------------------------------------


def test_only_the_decisions_sentence_is_a_notice() -> None:
    j10 = journey("test_j10_notice")
    first, _, second = j10.SENTENCE.partition(" They ")
    assert j10.says(f"> {first}\n> They {second}")
    assert not j10.says("These tags are a reference only, not a certification.")
    readme = (
        "# JMo\n\n## Key Features\n\n- OWASP and CWE tags\n\n## Install\n\n"
        f"pip install\n\n## Frameworks\n\nOWASP, NIST and CIS.\n\n{j10.SENTENCE}\n"
    )
    assert j10.readme_sections(readme) == ["## Key Features"]


def test_a_shell_comment_in_a_fence_is_not_a_heading() -> None:
    j10 = journey("test_j10_notice")
    readme = (
        "## Install\n\n```bash\n# OWASP and CWE, in a comment\njmo scan\n```\n"
        "OWASP and NIST tags.\n\n## Usage\n\nrun it\n"
    )
    assert j10.readme_sections(readme) == ["## Install"]


def test_the_dashboards_data_is_not_where_a_reader_sees_the_notice() -> None:
    j10 = journey("test_j10_notice")
    page = (
        "<script>\n  // data\n  window.__FINDINGS_INLINE__ = true; "
        f'window.__FINDINGS__ = [{{"message": "{j10.SENTENCE}"}}]</script>'
        "<script type=module>if (a < b) { legend() }</script>"
    )
    left = j10.DATA.sub("", page)
    assert not j10.says(left) and "legend()" in left


# --- J12.1776, J15.1760, J16.c ---------------------------------------------------


def test_a_docker_variable_is_passed_by_name_or_with_its_value() -> None:
    j12 = journey("test_j12_other_ways")
    words = ["docker", "run", "-e", "A", "--env=B=1", "-eC", "--env", "D=2", "img"]
    assert j12.passed(words) == {"A": False, "B": True, "C": False, "D": True}


def test_only_the_wizards_summary_can_say_that_nothing_was_scanned() -> None:
    j15 = journey("test_j15_wizard")
    printed = "Nothing was scanned before\n  Scan Completion Summary\n  6 findings\n"
    assert "Nothing" not in j15.summary_of(Command(("jmo",), "", 2, printed, ""))
    assert j15.summary_of(Command(("jmo",), "", 2, "no heading", "")) == "no heading"


@pytest.mark.parametrize(
    ("sentence", "says"),
    [
        ("`jmo history export` returns findings still encrypted.", True),
        ("History queries do not decrypt findings.", True),
        ("Findings are encrypted at rest in the history database.", False),
        ("When you query them, findings come back decrypted.", False),
    ],
)
def test_a_guide_says_that_findings_stay_encrypted(sentence: str, says: bool) -> None:
    j16c = journey("test_j16_decryption")
    assert bool(j16c.STAYS.search(sentence) and j16c.ABOUT.search(sentence)) is says


# --- J17: the sweep ----------------------------------------------------------------


def test_the_sweep_takes_only_the_gates_old_clusters() -> None:
    now = janitor.created("2026-12-01T12:00:00.5Z")
    assert now is not None
    found = [
        ("jmo-gate-aaaaaaaaaaaa", "2026-12-01T01:00:00.1Z"),
        ("jmo-gate-bbbbbbbbbbbb", "2026-12-01T01:00:00Z"),
        ("jmo-gate-bbbbbbbbbbbb", "2026-12-01T11:00:00Z"),  # a newer part: kept
        ("jmo-gate-cccccccccccc", "not a time"),
        # A network's time, which is asked for in seconds.
        ("jmo-gate-dddddddddddd", str(int(now) - 7 * 3600)),
        ("jmo-gate-dddddddddddd", "2026-12-01T01:00:00Z"),
        ("kind", "2026-01-01T00:00:00Z"),  # not the gate's
    ]
    assert janitor.stale(found, now, 6 * 3600) == [
        "jmo-gate-aaaaaaaaaaaa",
        "jmo-gate-dddddddddddd",
    ]


# --- J16: the harness that runs nothing -----------------------------------------

# Each handler leaves a file behind, so the test sees whether it ran.
PROGRAM = """
import argparse, pathlib, sys

def build():
    parser = argparse.ArgumentParser(prog="jmo")
    parser.add_argument("--version", action="version", version="v1")
    commands = parser.add_subparsers(dest="cmd", required=True)
    scan = commands.add_parser("scan")
    scan.add_argument("--results-dir")
    scan.add_argument("--tools", nargs="*", choices=["trivy"])
    return parser

def ran(*_):
    pathlib.Path("RAN").write_text("a handler ran")

"""
STRICT = "def main():\n    args = build().parse_args()\n    ran(args)\n"
# A candidate that tries to carry on after the harness has stopped it.
STUBBORN = (
    "def main():\n    try:\n        args = build().parse_args()\n"
    "    except BaseException:\n        raise\n    finally:\n        ran()\n"
)
LENIENT = "def main():\n    args, rest = build().parse_known_args()\n    ran(args)\n"
OWN_PARSER = "def main():\n    ran(sys.argv)\n    return 0\n"
CRASHES = "def main():\n    raise TypeError('before parsing')\n"
HANGS = "def main():\n    import time\n    time.sleep(60)\n"


def ask(tmp_path: Path, main: str, asked: list[list[str]], *mode: str) -> list:
    site = tmp_path / "site"
    about = site / "jmo_security-1.0.dist-info"
    about.mkdir(parents=True)
    (about / "METADATA").write_text("Name: jmo-security\nVersion: 1.0\n")
    (about / "entry_points.txt").write_text("[console_scripts]\njmo = prog:main\n")
    (site / "prog.py").write_text(PROGRAM + main)
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    (tmp_path / "in.json").write_text(json.dumps(asked))
    script = ACCEPTANCE / "jmo_gate" / "parse_only.py"
    patch = "import sys; sys.argv = sys.argv[1:]; import runpy; m = runpy.run_path(sys.argv[0]); m['try_one'].__globals__['SECONDS'] = 1; m['main'](*sys.argv[1:])"
    done = subprocess.run(
        [sys.executable, "-B", "-c", patch, str(script)]
        + [str(tmp_path / "in.json"), str(tmp_path / "out.json"), *mode],
        cwd=cwd,
        env={"PYTHONPATH": str(site), "PATH": str(cwd)},
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert done.returncode == 0, done.stderr
    results = json.loads((tmp_path / "out.json").read_text())
    return [verdict for verdict, _ in results] + sorted(p.name for p in cwd.iterdir())


GOOD = ["scan", "--results-dir", "r"]
SHORT = ["scan", "--results", "r"]
BAD = ["scan", "--no-such-option"]


def test_the_harness_judges_commands_and_runs_none(tmp_path: Path) -> None:
    asked = [GOOD, SHORT, BAD, ["scan", "--tools", "semgrep"], ["nope"], []]
    asked += [["--version"], ["scan", "--help"]]
    accepted = ["accepted", "accepted", *["rejected"] * 4, "accepted", "accepted"]
    assert ask(tmp_path, STRICT, asked) == accepted


def test_only_whole_options_are_accepted_when_asked(tmp_path: Path) -> None:
    assert ask(tmp_path, STRICT, [GOOD, SHORT], "exact") == ["accepted", "rejected"]


def test_a_candidate_cannot_carry_on_after_its_arguments(tmp_path: Path) -> None:
    """`os._exit` runs no `finally`. An exception would, and RAN would be there."""
    assert ask(tmp_path, STUBBORN, [GOOD]) == ["accepted"]


def test_a_parser_that_ignores_what_it_does_not_know_accepts_nothing_new(
    tmp_path: Path,
) -> None:
    assert ask(tmp_path, LENIENT, [GOOD, BAD]) == ["accepted", "rejected"]


def test_a_crash_before_parsing_is_a_rejection(tmp_path: Path) -> None:
    assert ask(tmp_path, CRASHES, [GOOD]) == ["rejected"]


@pytest.mark.parametrize(
    ("main", "left"), [(OWN_PARSER, ["RAN"]), (HANGS, [])], ids=["no-argparse", "hangs"]
)
def test_the_harness_stops_at_the_first_command_it_cannot_judge(
    main: str, left: list[str], tmp_path: Path
) -> None:
    """Only the first one can have run, and the journey puts a harmless one
    there. The others were not tried."""
    assert ask(tmp_path, main, [GOOD, BAD, GOOD]) == ["unparsed", *left]


# --- J17: the clean-up --------------------------------------------------------------------

# How a stand-in writes state.json. A test may read it while the janitor is still
# calling `docker`, and a file rewritten in place is empty until the write lands.
# So the new state is written beside it and renamed over it, and every read
# finds either the old state or the new one.
SAVE = """
def save(state):
    partial = state_file.with_name(state_file.name + "." + str(os.getpid()))
    partial.write_text(json.dumps(state))
    os.replace(partial, state_file)
"""
# It keeps what exists in state.json, so a test sees what is left and not only
# what was called.
DOCKER = """
import json, os, pathlib, sys
state_file = pathlib.Path({state!r})
{save}
args, state = sys.argv[1:], json.loads(state_file.read_text())
if state.get("down"):
    sys.exit(1)
if args[0] == "ps":
    users = state.get("others", []) if "ancestor=" in args[-1] else []
    print("\\n".join([*state["containers"], *users]))
elif args[:2] == ["network", "ls"]:
    print("\\n".join(["bridge", *state["networks"]]))
elif args[0] == "images":
    print("\\n".join(state["images"]))
elif args[:2] == ["image", "inspect"]:
    sys.exit(args[2] not in state["images"])
elif args[0] == "pull":
    state["images"].append({stored!r})
elif args[0] == "rm" and "--volumes" in args:
    state["containers"].remove(args[-1])
elif args[:2] == ["network", "rm"]:
    if state["containers"]:
        sys.exit(1)  # as Docker does while one is on it
    state["networks"].remove(args[2])
elif args[:2] == ["image", "rm"]:
    if state["containers"]:
        sys.exit(1)
    state["images"].remove(args[2])
save(state)
"""
EMPTY = {"containers": [], "networks": [], "images": []}


@pytest.fixture
def docker(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A stand-in `docker` that comes first on the PATH. Returns its state file."""
    state = tmp_path / "state.json"
    state.write_text(json.dumps(EMPTY))
    program(
        tmp_path,
        "docker",
        by_python(
            DOCKER.format(state=str(state), save=SAVE, stored=cluster.NODE_STORED)
        ),
    )
    monkeypatch.setenv("PATH", f"{tmp_path / 'bin'}:{os.environ['PATH']}")
    return state


def by_python(text: str) -> str:
    """A program in Python, as a script for /bin/sh. Linux cuts a `#!` line at a space in
    the interpreter's path. The program could not start then, and the next one of its name
    on the PATH would, such as the real `docker`."""
    return f'#!/bin/sh\nexec {shlex.join([sys.executable, "-c", text])} "$@"\n'


def program(tmp_path: Path, name: str, text: str) -> None:
    path = tmp_path / "bin" / name
    path.parent.mkdir(exist_ok=True)
    path.write_text(text)
    path.chmod(0o755)


OWNER = """
import sys, time
sys.path.insert(0, sys.argv[1])
import os
from jmo_gate.cluster import Janitor
kept = Janitor(dict(os.environ), sys.argv[2], "the-image")
print("started", flush=True)
time.sleep(120)
"""


@pytest.fixture
def owner(docker: Path, tmp_path: Path) -> list[str]:
    """The command of a process that has a cluster, whose name is its last word.
    Each test has another name: the last one's clean-up may still be there."""
    name = f"cluster-{tmp_path.name}"
    made = {"containers": ["1", "2"], "networks": [name], "images": ["the-image"]}
    docker.write_text(json.dumps(made))
    return [sys.executable, "-c", OWNER, str(ACCEPTANCE), name]


def expect_removed(docker: Path) -> None:
    until = time.monotonic() + 30
    while json.loads(docker.read_text()) != EMPTY and time.monotonic() < until:
        time.sleep(0.2)
    assert json.loads(docker.read_text()) == EMPTY


def janitors(name: str) -> list[int]:
    found = []
    for path in Path("/proc").glob("[0-9]*/cmdline"):
        try:
            argv = path.read_bytes().decode("utf-8", "replace").split("\0")
        except OSError:
            continue
        if name in argv and any(word.endswith("janitor.py") for word in argv):
            found.append(int(path.parent.name))
    return found


@pytest.mark.parametrize(
    "signals",
    [[signal.SIGTERM, signal.SIGKILL], [signal.SIGKILL]],
    ids=["term-then-kill", "kill"],
)
def test_the_cluster_is_removed_after_the_gates_group_is_killed(
    signals: list[signal.Signals], docker: Path, owner: list[str]
) -> None:
    """This is how a controller stops a gate that is late. No `finally` runs. A
    service manager that stops everything sends SIGTERM to the clean-up too."""
    made = json.loads(docker.read_text())
    proc = subprocess.Popen(owner, stdout=subprocess.PIPE, start_new_session=True)
    assert proc.stdout is not None
    try:
        assert proc.stdout.readline() == b"started\n"
        (pid,) = janitors(owner[-1])
        os.kill(pid, signal.SIGTERM)
        time.sleep(1)
        assert json.loads(docker.read_text()) == made  # not before its owner ends
        for number in signals:
            os.killpg(proc.pid, number)
    finally:
        proc.kill()
        proc.wait(timeout=30)
        proc.stdout.close()
    expect_removed(docker)


def test_the_cluster_is_removed_after_the_gates_own_time_limit(
    docker: Path, owner: list[str], tmp_path: Path
) -> None:
    """Its time limit kills every process below the one that was late."""
    late = process.run(
        owner,
        cwd=tmp_path,
        env=os.environ,
        timeout=3,
        scratch=tmp_path,
    )
    assert late.timed_out and late.stdout == "started\n"
    expect_removed(docker)


def test_an_image_that_another_run_uses_is_kept(docker: Path, tmp_path: Path) -> None:
    """Two gates can run on one host. This one pulled the image, and the other
    one's cluster still needs it. That is not a failed clean-up."""
    docker.write_text(json.dumps(EMPTY | {"others": ["another-runs-node"]}))
    for name in ("kind", "kubectl"):
        program(tmp_path, name, "#!/bin/sh\n")
    row = RowRecord("J17", tmp_path / "evidence", tmp_path)
    with cluster.cluster(row, tmp_path, tmp_path / "home", MANIFEST):
        pass
    assert json.loads(docker.read_text())["images"] == [cluster.NODE_STORED]


def test_the_clean_up_waits_for_two_empty_looks_and_says_what_is_left(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(janitor, "PAUSE", 0)
    monkeypatch.setattr(janitor, "PASSES", 4)
    removed: list[tuple[str, ...]] = []

    def answer(looks: list) -> list[str]:
        """`looks` is what each look finds."""
        removed.clear()
        remaining = iter(looks)
        monkeypatch.setattr(janitor, "left", lambda *_: next(remaining))
        monkeypatch.setattr(
            janitor, "docker", lambda *args: (removed.append(args), (0, ""))[1]
        )
        return janitor.remove("the-cluster", "")

    # A container can still appear after the client that asked for it was killed.
    assert answer([[], ["container late"], [], []]) == []
    assert removed == [("rm", "--force", "--volumes", "late")]
    assert answer([["network the-cluster"]] * 4) == ["network the-cluster"]
    assert answer([None] * 4) == ["Docker did not answer"]


MANIFEST = "kind: Namespace\n"


def test_a_cluster_that_cannot_be_made_is_blocked_and_removed(
    docker: Path, tmp_path: Path
) -> None:
    """kind fails after it has made a container and a network."""
    half = (
        "import json, os, pathlib, sys\n"
        f"state_file = pathlib.Path({str(docker)!r})\n{SAVE}"
        "state = json.loads(state_file.read_text())\n"
        "state['containers'] = ['node']\n"
        "state['networks'] = [os.environ['KIND_EXPERIMENTAL_DOCKER_NETWORK']]\n"
        "save(state)\nsys.exit('kind failed')\n"
    )
    program(tmp_path, "kind", by_python(half))
    program(tmp_path, "kubectl", "#!/bin/sh\n")
    row = RowRecord("J17", tmp_path / "evidence", tmp_path)
    with (
        pytest.raises(Blocked) as blocked,
        cluster.cluster(row, tmp_path, tmp_path / "home", MANIFEST),
    ):
        raise AssertionError("there is no cluster")
    assert blocked.value.problem.key == "cluster-failed"
    assert json.loads(docker.read_text()) == EMPTY  # its image too
    said = json.loads((tmp_path / "evidence" / "removed.json").read_text())
    assert said["left"] == []


def test_an_image_that_was_already_there_is_kept(docker: Path, tmp_path: Path) -> None:
    docker.write_text(json.dumps(EMPTY | {"images": [cluster.NODE_STORED]}))
    for name in ("kind", "kubectl"):
        program(tmp_path, name, "#!/bin/sh\n")
    row = RowRecord("J17", tmp_path / "evidence", tmp_path)
    with cluster.cluster(row, tmp_path, tmp_path / "home", MANIFEST) as made:
        assert made.context.startswith("kind-jmo-gate-")
    # The stand-in pull adds it again.
    assert set(json.loads(docker.read_text())["images"]) == {cluster.NODE_STORED}


@pytest.mark.parametrize("missing", ["docker", "kind", "kubectl"])
def test_a_host_that_cannot_make_a_cluster_is_blocked(
    missing: str, docker: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("kind", "kubectl"):
        program(tmp_path, name, "#!/bin/sh\n")
    (tmp_path / "bin" / missing).unlink()
    monkeypatch.setenv("PATH", str(tmp_path / "bin"))
    row = RowRecord("J17", tmp_path / "evidence", tmp_path)
    with (
        pytest.raises(Blocked) as blocked,
        cluster.cluster(row, tmp_path, tmp_path / "home", MANIFEST),
    ):
        raise AssertionError("there is no cluster")
    assert blocked.value.problem.key == f"{missing}-missing"


def test_j17_finds_what_a_partial_fix_leaves_out() -> None:
    j17 = journey("test_j17_kubernetes")
    pod, config = j17.RESOURCES

    def resource(name: str, namespace: str = "planted", **results: list) -> dict:
        return {"Namespace": namespace, "Name": name, "Results": [results]}

    report = {
        "Resources": [
            resource(pod, Misconfigurations=[{"ID": "M1"}], Secrets=[{"RuleID": "S1"}]),
            resource(config, Secrets=[{"RuleID": "S1"}]),
            resource(pod, Vulnerabilities=[{"VulnerabilityID": "V1"}]),
            resource("coredns", "kube-system", Misconfigurations=[{"ID": "M2"}]),
            {"Namespace": "planted", "Name": "default"},
        ]
    }
    expected = j17.entries(report)
    assert expected == {
        j17.Entry("misconfigurations", "M1", pod),
        j17.Entry("misconfigurations", "M2", ""),
        j17.Entry("secrets", "S1", pod),
        j17.Entry("secrets", "S1", config),
        j17.Entry("vulnerabilities", "V1", ""),
    }

    def finding(rule: str, path: str = "", raw: str = "") -> dict:
        return {"ruleId": rule, "location": {"path": path}, "raw": raw}

    whole = [finding("M1", pod), finding("M2"), finding("V1")]
    whole += [finding("S1", pod), finding("S1", config)]
    assert j17.missing(expected, whole) == {}
    assert j17.missing(expected, []) == dict.fromkeys(j17.CLASSES, "all")
    # One secret of the two, and one that only its raw record can place.
    assert j17.missing(expected, whole[:4]) == {"secrets": "some"}
    unplaced = [*whole[:4], finding("S1", "", raw=config)]
    assert j17.missing(expected, unplaced) == {"secrets": "some"}


# --- J18: the git history ------------------------------------------------------------------


def test_j18s_history_is_the_same_each_time_and_hides_the_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The commit is the expected result, so the user's own git settings must not
    change it. Its file is not in the last commit, or in the first."""
    j18 = journey("test_j18_git_history")
    settings = tmp_path / "gitconfig"
    settings.write_text("[core]\n\tautocrlf = true\n[commit]\n\tgpgsign = true\n")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(settings))
    monkeypatch.setenv("GIT_AUTHOR_NAME", "Somebody else")
    added = [j18.make_history(tmp_path / name, tmp_path) for name in ("a", "b")]
    assert added[0] == added[1]
    project = tmp_path / "a"
    commits = git(project, "rev-list", "HEAD").splitlines()
    assert len(commits) == 4 and commits.index(added[0]) == 2
    assert not (project / j18.SECRET_FILE).exists()
    assert j18.token() in git(project, "show", f"{added[0]}:{j18.SECRET_FILE}")
    files = git(project, "ls-tree", "-r", "--name-only", "HEAD")
    assert files.splitlines() == ["README.md", "app.py"]


def test_j18_reads_the_commit_from_each_scanners_own_output() -> None:
    j18 = journey("test_j18_git_history")
    report = json.dumps([{"File": "f", "Commit": "c1", "Secret": "x"}])
    assert j18.in_gitleaks(report) == {("f", "c1")}
    found = {"SourceMetadata": {"Data": {"Git": {"file": "f", "commit": "c1"}}}}
    lines = [{"level": "info-0", "msg": "running"}, {"DetectorName": "Github", **found}]
    assert j18.in_trufflehog("\n".join(map(json.dumps, lines))) == {("f", "c1")}


# --- smaller parts ----------------------------------------------------------------------------


def test_a_comparison_error_has_one_signature_whatever_the_order() -> None:
    texts = {
        normalise(f"TypeError: '<' not supported between instances of {pair}")
        for pair in ("'str' and 'int'", "'int' and 'str'", "'datetime.date' and 'str'")
    }
    assert len(texts) == 1


def test_the_opa_settings_that_jmo_ships_are_read_with_their_types() -> None:
    def shipped(text: str) -> dict:
        return shipped_opa(Build(Path("/"), committed={"jmo.yml": text}))

    assert shipped("policy:\n  opa:\n    binary: opa\n    timeout: 30\n") == {
        "binary": "opa",
        "timeout": 30,
    }
    for text in ("policy:\n  enabled: true\n", "", "- a\n", "policy: [\n"):
        assert shipped(text) == {}


def test_j12_1776_reads_what_docker_run_passes() -> None:
    ways = journey("test_j12_other_ways")
    script = "set -e\ndocker run --rm \\\n  -e A --env B=1 --env=C -eD image scan\n"
    (words,) = ways.docker_runs(script)
    assert ways.passed(words) == {"A": False, "B": True, "C": False, "D": False}
    assert ways.passed(["docker", "run", "image", "--env-file", "x"]) == {}


def test_j16_b_accepts_only_jmos_own_route_or_a_pinned_tool() -> None:
    routes = journey("test_j16_install_routes")
    pins = {"checkov": "3.2.1", "trivy": "0.74.0"}
    script = (
        "#!/bin/bash\nset -e\n# Install\njmo tools install trivy\n"
        "pip install checkov==3.2.1\n"
        "curl -L https://example.invalid/trivy/v0.74.0/trivy.tar.gz\n"
    )
    assert routes.unpinned(script, pins) == []
    assert routes.unpinned("get trivy_0.74.0_Linux.tar.gz of trivy", pins) == []
    wrong = ["pip install checkov", "pip install checkov==9.9.9", "apt install trivy"]
    wrong += ["pip install checkov==3.2.10", "pip install checkov==3.2.1.4"]
    assert routes.unpinned("\n".join(wrong), pins) == wrong

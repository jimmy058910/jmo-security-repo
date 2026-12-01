"""Ask the installed `jmo` whether it accepts some commands. It runs none of them.

    <the Python that JMo is installed in> -I parse_only.py COMMANDS RESULTS [exact]

COMMANDS is a JSON list of argument lists, without `jmo`. RESULTS gets a list of
[verdict, what jmo printed], one for each, up to the first that is `unparsed`.

  accepted  the arguments parsed, or were for --help or --version
  rejected  jmo refused them with exit 2, or crashed before it had parsed them
  unparsed  jmo got past its arguments with no argparse parser returning, or ran
            out of time. Nothing can be judged, so this is the last one

With `exact`, an option must be written in full. argparse also accepts the start
of its name, unless told not to.

This starts the program as its `jmo` command does: it loads the console script
from the package's metadata and calls it. Every way into argparse is wrapped. As
soon as the outermost call returns, the process ends with `os._exit`, so no
handler runs and no code of the candidate's can catch it. Each command has a
process of its own, so one cannot affect the next.

Documented commands delete history, install tools and change a crontab. If the
candidate stops using argparse, they would run. So the caller puts harmless
commands first and gives this process a scratch home, an empty folder and an
empty PATH, and this stops at the first `unparsed`.
"""

from __future__ import annotations

import argparse
import importlib.metadata
import json
import os
import signal
import sys
import tempfile
from collections.abc import Callable
from typing import Any

PARSERS = (
    "parse_args",
    "parse_known_args",
    "parse_intermixed_args",
    "parse_known_intermixed_args",
)
SECONDS = 30


def end(report: int, verdict: str) -> None:
    os.write(report, verdict.encode())
    os._exit(0)


def stop_after_parsing(report: int) -> None:
    """Wrap every way into argparse. A parser calls others for its subcommands,
    so only the outermost call counts."""
    depth = 0

    def wrapped(name: str, original: Callable[..., Any]) -> Callable[..., Any]:
        def call(self: argparse.ArgumentParser, *args: Any, **kwargs: Any) -> Any:
            nonlocal depth
            depth += 1
            try:
                result = original(self, *args, **kwargs)
            finally:
                depth -= 1
            if depth == 0:
                # These two return what they do not know instead of refusing it.
                unknown = "known" in name and result[1]
                sys.stderr.flush()
                end(report, "rejected" if unknown else "accepted")
            return result

        return call

    for name in PARSERS:
        original = getattr(argparse.ArgumentParser, name)
        setattr(argparse.ArgumentParser, name, wrapped(name, original))


def want_exact_options() -> None:
    made = argparse.ArgumentParser.__init__

    def make(self: argparse.ArgumentParser, *args: Any, **kwargs: Any) -> None:
        made(self, *args, **kwargs | {"allow_abbrev": False})

    argparse.ArgumentParser.__init__ = make  # type: ignore[method-assign]


def try_one(entry: Callable[[], Any], argv: list[str]) -> tuple[str, str]:
    reader, writer = os.pipe()
    with tempfile.TemporaryFile() as printed:
        pid = os.fork()
        if pid == 0:
            os.close(reader)
            os.dup2(printed.fileno(), 1)
            os.dup2(printed.fileno(), 2)
            signal.alarm(SECONDS)
            sys.argv = ["jmo", *argv]
            stop_after_parsing(writer)
            try:
                code = entry()
            except SystemExit as exc:
                code = exc.code
            except BaseException as exc:
                print(f"{type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
                end(writer, "rejected")
            sys.stdout.flush()
            sys.stderr.flush()
            # No parser returned. argparse exits 2 for a command that it refuses,
            # and 0 for --help and --version.
            asked = {"-h", "--help", "--version"} & set(argv)
            end(
                writer,
                "rejected"
                if code == 2
                else "accepted"
                if asked and code in (0, None)
                else "unparsed",
            )
        os.close(writer)
        with os.fdopen(reader, "rb") as said:
            verdict = said.read().decode()
        os.waitpid(pid, 0)
        printed.seek(0)
        return verdict or "unparsed", printed.read().decode("utf-8", "replace")


def main(commands: str, results: str, exact: str = "") -> None:
    if exact:
        want_exact_options()
    with open(commands, encoding="utf-8") as file:
        asked = json.load(file)
    (script,) = [
        found
        for found in importlib.metadata.entry_points(group="console_scripts")
        if found.name == "jmo"
    ]
    entry = script.load()
    done = []
    for argv in asked:
        done.append(try_one(entry, argv))
        if done[-1][0] == "unparsed":
            break
    with open(results, "w", encoding="utf-8") as file:
        json.dump(done, file)


if __name__ == "__main__":
    main(*sys.argv[1:])

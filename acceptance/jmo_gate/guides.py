"""The `jmo` commands that the user guides teach.

The guides are README.md, QUICKSTART.md and the Markdown files in docs/. Plans
(docs/superpowers), internal documents (docs/internal) and the release guide are
not for users.

A command is one that a reader would copy: `jmo` where a shell starts a command,
in a fenced code block. It may come after a prompt, a variable, `sudo` and the
like, or a YAML key such as `run:`. It may be inside `$(...)`, `sh "..."` or
`bash -c '...'`. `docker run` of JMo's image is one too, because the image's
entry point is `jmo`. Every other `jmo` in a block is listed as a mention, so a
person can check that none of them is a command. So is a summary of a command's
syntax, such as `jmo history list [OPTIONS]`, which nobody can run. Three dots
mean more arguments, so what is beside them is judged without them.

It is read as a shell reads it. A backslash before a comment, for one, does not
continue the line. It adds an argument. An argument that is only a variable, such
as `"$NAME"`, is read as the value that its block sets the variable to in a line of
its own. If the block names the variable anywhere else, even in a comment, the
argument stays as it is written. Only references, and lines that set the same
value, do not count.
"""

from __future__ import annotations

import itertools
import re
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

NOT_GUIDES = ("docs/superpowers/", "docs/internal/", "docs/RELEASE.md")

_FENCE = re.compile(r"^\s*(?:>\s*)*(```+|~~~+)")
_IMAGE = re.compile(r"(?:^|/)jmo-security(?:$|[:@])")
_MENTION = re.compile(r"(?<![\w./:@-])jmo\s+[a-z-]")
# GitHub and GitLab put a value here before a shell reads the line.
_EXPRESSION = re.compile(r"\$\{\{.*?\}\}")
_PLACEHOLDER = re.compile(r"<[A-Za-z][\w .|/-]*>")
# What can come before a command: a prompt, a list item, a YAML key, or a label
# such as `Verify:`.
_LEAD = re.compile(
    r"^\s*(?:[$%>]\s+)?(?:-\s+)?"
    r"(?:(?:run|script|entry|before_script|[A-Z][a-z]+):\s+)?"
)
# `[OPTIONS]` or `[TOPIC]`: a summary of the syntax.
_SUMMARY = re.compile(r"^\[[A-Z][A-Z_]*\]$")
# What stands for any number of arguments: three dots, or a variable for them.
_ARGUMENTS = re.compile(
    r"^(?:\.\.\.|\$(?:[@*]|\{?\w*(?:args|opts|flags|options)\}?))$", re.IGNORECASE
)
# Where in a piece of several lines a call is.
_CALL_LINE = re.compile(r"\bjmo\s|\bdocker\s+run\b")
_ASSIGNMENT = re.compile(r"^[A-Za-z_]\w*\+?=")
# A line that only sets a variable, to a plain word in quotes or not. It is
# `NAME: VALUE`, `NAME = VALUE`, or `NAME=VALUE`, which can have `export` before it.
_SETS = re.compile(
    r"\s*(?:export\s+(?=\w+=))?(?P<name>[A-Za-z_]\w*)(?::\s+|\s+=\s+|=)"
    r"(?P<quote>['\"])?(?P<value>[\w.,:/@+-]+)(?(quote)(?P=quote)|(?<!,))\s*",
    re.ASCII,
)
# Each name in a line that is no reference, which has `$` or `${` right before it.
_NAMES = re.compile(r"(?<![\w$])(?<!\$\{)[A-Za-z_]\w*", re.ASCII)
_BEFORE = {
    *("sudo", "time", "exec", "nohup", "env", "command"),
    *("if", "then", "elif", "else", "while", "until", "do", "!", "{"),
}


class Unreadable(ValueError):
    """A line that is not a whole shell command, such as an open quote."""


class _AsWritten(str):
    """A word with a part in single quotes or after a backslash. A shell puts no
    variable's value there."""


@dataclass(frozen=True)
class Found:
    file: str
    line: int
    argv: tuple[str, ...]  # without `jmo`
    mounts: tuple[str, ...] = ()  # what `docker run` mounts


def _closing(text: str, start: int) -> int:
    """Where the `$(` whose content starts at `start` is closed."""
    depth, quote, at = 1, "", start
    while at < len(text):
        char = text[at]
        if char == "\\" and quote != "'":
            at += 1
        elif quote:
            quote = "" if char == quote else quote
        elif char in "'\"":
            quote = char
        elif char in "()":
            depth += 1 if char == "(" else -1
            if depth == 0:
                return at
        at += 1
    raise Unreadable("an open $(")


def simple_commands(text: str) -> Iterator[list[str]]:
    """Each simple command in a piece of shell, as its words, without its
    redirections. What is inside `$(...)` follows as commands of its own."""
    words: list[str] = []
    word: str | None = None
    as_written = False
    inner: list[str] = []
    skip = False  # the next word is a redirection's file

    def end_word() -> None:
        nonlocal word, skip, as_written
        if word is not None:
            if not skip:
                words.append(_AsWritten(word) if as_written else word)
            word, skip = None, False
        as_written = False

    at = 0
    while at < len(text):
        char = text[at]
        if char in " \t":
            end_word()
        elif char == "\\":
            if text[at + 1 : at + 2] != "\n":
                word, as_written = (word or "") + text[at + 1 : at + 2], True
            at += 1
        elif char == "'":
            close = text.find("'", at + 1)
            if close < 0:
                raise Unreadable("an open '")
            word, as_written = (word or "") + text[at + 1 : close], True
            at = close
        elif char == '"':
            word, at = word or "", at + 1
            while text[at : at + 1] != '"':
                if at >= len(text):
                    raise Unreadable('an open "')
                if text.startswith("$(", at):
                    close = _closing(text, at + 2)
                    inner.append(text[at + 2 : close])
                    word += text[at : close + 1]
                    at = close
                elif text[at] == "\\" and text[at + 1 : at + 2] in (
                    '"',
                    "\\",
                    "$",
                    "`",
                ):
                    at += 1
                    word, as_written = word + text[at], True
                elif text[at : at + 2] == "\\\n":
                    at += 1
                else:
                    word += text[at]
                at += 1
        elif text.startswith("$(", at):
            close = _closing(text, at + 2)
            inner.append(text[at + 2 : close])
            word = (word or "") + text[at : close + 1]
            at = close
        elif char == "#" and word is None:
            end = text.find("\n", at)
            at = (len(text) if end < 0 else end) - 1
        elif placeholder := _PLACEHOLDER.match(text, at):
            word = (word or "") + placeholder.group().replace(" ", "-")
            at = placeholder.end() - 1
        elif char in "<>":
            if word is not None and word.isdigit():
                word = None  # the 2 of `2>`
            end_word()
            while text[at + 1 : at + 2] in ("<", ">", "&") and at + 1 < len(text):
                at += 1
            skip = True
        elif char in "|&;()\n":
            end_word()
            skip = False
            if words:
                yield words
            words = []
        else:
            word = (word or "") + char
        at += 1
    end_word()
    if words:
        yield words
    for piece in inner:
        yield from simple_commands(piece)


def calls(text: str) -> Iterator[tuple[list[str], list[str]]]:
    """Each call of `jmo` in a piece of shell: its arguments, and its mounts."""
    for words in simple_commands(text):
        while words and (words[0] in _BEFORE or _ASSIGNMENT.match(words[0])):
            words = words[1:]
        if not words:
            continue
        if words[0] == "jmo":
            yield words[1:], []
        elif words[0] == "docker" and "run" in words and "--entrypoint" not in words:
            image = next((n for n, w in enumerate(words) if _IMAGE.search(w)), None)
            if image is not None and words[image + 1 :]:
                flags = words[:image]
                mounts = [
                    value
                    for flag, value in itertools.pairwise(flags)
                    if flag in ("-v", "--volume", "--mount")
                ]
                yield words[image + 1 :], mounts
        elif words[0] in ("sh", "bash") and len(words) > 1:
            yield from calls(words[-1])
        elif len(words) == 1 and words[0].startswith("jmo "):
            yield from calls(words[0])  # a quoted YAML value


def _blocks(text: str) -> Iterator[list[tuple[int, str]]]:
    """Each fenced block, as its numbered lines."""
    fence = ""
    block: list[tuple[int, str]] = []
    for number, line in enumerate(text.splitlines(), 1):
        mark = _FENCE.match(line)
        if not fence and mark:
            fence, block = mark.group(1), []
        elif fence and mark and mark.group(1).startswith(fence):
            yield block
            fence = ""
        elif fence:
            block.append((number, line))
    if fence:
        yield block


def _values(block: list[tuple[int, str]]) -> dict[str, str]:
    """`$NAME` and `${NAME}`, each with its value, for each variable that a block
    names only in references and in lines that set it to one and the same word."""
    values: dict[str, set[str | None]] = {}
    for _, line in block:
        sets = _SETS.fullmatch(line)
        at, value = (sets.start("name"), sets["value"]) if sets else (-1, None)
        for named in _NAMES.finditer(line):
            here = named.start() == at
            values.setdefault(named[0], set()).add(value if here else None)
    return {
        reference: value
        for name, (value, *others) in values.items()
        if value is not None and not others
        for reference in (f"${name}", f"${{{name}}}")
    }


def _filled_in(word: str, values: dict[str, str], piece: str) -> str:
    """An argument as `jmo` gets it."""
    if isinstance(word, _AsWritten):
        return word
    # Read as shell, Groovy's '''...''' and a YAML value with '' in it lose the
    # single quotes that are inside. So they are looked for in the text.
    if "''" in piece and f"'{word}'" in piece:
        return word
    return values.get(word, word)


def read_text(file: str, text: str) -> tuple[list[Found], list[str]]:
    """The commands in one guide, and its mentions that are not commands."""
    found, mentions, _ = read_all(file, text)
    return found, mentions


def read_all(file: str, text: str) -> tuple[list[Found], list[str], int]:
    """The same, and how many syntax summaries the guide has."""
    found: list[Found] = []
    mentions: list[str] = []
    summaries = 0
    for block in _blocks(text):
        values = _values(block)
        at = 0
        while at < len(block):
            number, line = block[at]
            # A command goes on after a backslash, and until its quotes close.
            piece, used, read = "", 0, None
            for used, (_, more) in enumerate(block[at : at + 40], 1):
                piece += more
                if not piece.endswith("\\"):
                    try:
                        lead = _LEAD.sub("", _EXPRESSION.sub("VALUE", piece), count=1)
                        read = list(calls(lead))
                        break
                    except Unreadable:
                        pass
                piece += "\n"
            if read is None:  # a quote that never closes, as in a sentence
                piece, used, read = line, 1, []
            inside = [n for n, line in block[at : at + used] if _CALL_LINE.search(line)]
            summary = False
            for order, (argv, mounts) in enumerate(read):
                words = tuple(word for word in argv if not _ARGUMENTS.match(word))
                if not words or any(_SUMMARY.match(word) for word in words):
                    summary = True
                    continue
                words = tuple(_filled_in(word, values, piece) for word in words)
                where = inside[min(order, len(inside) - 1)] if inside else number
                found.append(Found(file, where, words, tuple(mounts)))
            summaries += summary
            if summary or (not read and _MENTION.search(piece)):
                mentions.append(f"{file}:{number}: {' '.join(piece.split())[:160]}")
            at += used
    return found, mentions, summaries


def decode(data: bytes) -> tuple[str, bool]:
    """A guide's text, and whether it was valid UTF-8. One that is not is still
    read, so that the rest of it can be judged."""
    try:
        return data.decode("utf-8"), True
    except UnicodeDecodeError:
        return data.decode("utf-8", "replace"), False


def guides(source: Path) -> list[str]:
    """The user guides in a copy of the commit's files."""
    paths = [source / "README.md", source / "QUICKSTART.md"]
    paths += sorted((source / "docs").rglob("*.md"))
    names = [path.relative_to(source).as_posix() for path in paths if path.is_file()]
    return [name for name in names if not name.startswith(NOT_GUIDES)]

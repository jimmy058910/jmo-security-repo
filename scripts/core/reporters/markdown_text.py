"""Write a text into Markdown as code, so that it is shown as it is."""

import html
import re
from typing import Any

# Written as a space, in one line of code and in a block. In one line, an LF and a
# tab are written as a space too. In a block, each CR is an LF before this.
_SPACED = r"\x00-\x08\x0b-\x1f\x7f\x85\u2028\u2029"


def code_span(value: Any) -> str:
    """One line of code; an empty text gives an empty result.

    Each character from U+0000 to U+001F and each of U+007F, U+0085, U+2028 and
    U+2029 is written as one space, and a run of more than 8 backticks as 8.
    """
    text = _one_line(value)
    if not text:
        return ""
    delimiter = "`" * (_longest_run(text) + 1)
    # A backtick must not touch the delimiter. A reader takes one space off each
    # side of a span that begins and ends with one, unless it is all spaces.
    edges = text[0] == text[-1] == " " and text.strip(" ")
    pad = " " if "`" in text or edges else ""
    return f"{delimiter}{pad}{text}{pad}{delimiter}"


def cell_span(value: Any) -> str:
    r"""`code_span` for a cell of a table, where a `|` would end the cell.

    Each `|` of the text is written with an odd run of backslashes directly before
    it: one backslash more than the text has there, or two more where the text has
    an odd run. One of the run is not shown. So the cell shows the text, except
    that an odd run of backslashes before a `|` is shown one longer: `a\|b` is
    shown as `a\\|b`.
    """
    return re.sub(r"(?<!\\)(\\*)\|", _odd_run, code_span(value))


def code_block(value: Any) -> str:
    """An indented code block with a blank line before and after it, for a text of
    several lines.

    Every line of the text stands after four spaces. A line break (CR LF, CR or LF)
    is written as one LF, and a tab as it is, also at the start of a line. Each
    other character from U+0000 to U+001F and each of U+007F, U+0085, U+2028 and
    U+2029 is written as one space.

    Lines of only spaces and tabs at the start and at the end of the text are left
    out, and a text that has no other line gives an empty result. Between other
    lines, a line of only spaces is shown as an empty one.
    """
    text = str(value).replace("\r\n", "\n").replace("\r", "\n")
    lines = re.sub(f"[{_SPACED}]", " ", text).split("\n")
    filled = [number for number, line in enumerate(lines) if line.strip(" \t")]
    if not filled:
        return ""
    shown = lines[filled[0] : filled[-1] + 1]
    block = "\n".join(f"    {line if line.strip(' ') else ''}" for line in shown)
    return f"\n{block}\n\n"


def html_code(value: Any) -> str:
    """One line of code for a place inside raw HTML, with `&`, `<`, `>`, `"` and
    `'` as entities; an empty text gives an empty result.

    The characters from U+0000 to U+001F, U+007F, U+0085, U+2028, U+2029 and a run
    of more than 8 backticks are written as in `code_span`.
    """
    text = _one_line(value)
    return f"<code>{html.escape(text)}</code>" if text else ""


def _cut_runs(value: Any) -> str:
    return re.sub("`{9,}", "`" * 8, str(value))


def _one_line(value: Any) -> str:
    return re.sub(rf"[\t\n{_SPACED}]", " ", _cut_runs(value))


def _odd_run(before_pipe: re.Match[str]) -> str:
    run = before_pipe[1]
    return f"{run}{'\\' * (1 + len(run) % 2)}|"


def _longest_run(text: str) -> int:
    return max(map(len, re.findall("`+", text)), default=0)

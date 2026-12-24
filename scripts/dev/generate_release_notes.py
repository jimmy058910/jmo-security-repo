#!/usr/bin/env python3
"""
Generate release notes for JMo Security from CHANGELOG.md and git commits.

Summarises the version's section of CHANGELOG.md and links to it, adds the
contributor list, and generates upgrade notes for major/minor releases.

Usage:
    python3 scripts/dev/generate_release_notes.py v1.0.0
    python3 scripts/dev/generate_release_notes.py --next

`--next` makes the notes of the next release: those of `[Unreleased]`, or of the
version in pyproject.toml when `[Unreleased]` has no entry.

Output:
    Markdown-formatted release notes suitable for GitHub Releases
"""

import re
import subprocess
import sys
import tomllib
from itertools import pairwise
from pathlib import Path
from typing import NamedTuple

REPO_ROOT = Path(__file__).resolve().parents[2]

# Run directly (`python scripts/dev/generate_release_notes.py`) and sys.path[0]
# is scripts/dev, not the repo root - so scripts.core is not importable without
# this. Same bootstrap as scripts/dev/check_doc_links.py.
if __package__ in (None, ""):  # pragma: no cover - only on direct execution
    sys.path.insert(0, str(REPO_ROOT))

from scripts.core.unicode_utils import (  # noqa: E402
    UNICODE_FALLBACKS,
    harden_console_streams,
    safe_print,
    safe_write,
)
from scripts.dev.check_doc_links import (  # noqa: E402
    FENCE_PATTERN,
    HEADING_PATTERN,
    heading_anchor,
    unfenced_lines,
)

# GitHub has been seen to refuse a release text above 125,000 characters. The
# number comes from public reports, not from GitHub's documentation. Notes over it
# are an error. The summary is shortened until the notes fit the budget, which
# leaves room below the limit.
RELEASE_BODY_LIMIT = 125_000
NOTES_BUDGET = 100_000

UNRELEASED = "Unreleased"

# A list item that ends the text before it. A wrapped line can start with a number
# and a full stop ("exited\n127. Where"): Markdown starts a list there only at 1.
LIST_ITEM_PATTERN = re.compile(r"\s*(?:[-*+]|1[.)])\s")
# What can close a bold phrase, or start or end a code span. Of three `*` in a row
# the last two close the phrase, and the first belongs to it.
MARK_PATTERN = re.compile(r"`+|\*\*(?!\*)")

# This script's own template emits 8 non-ASCII characters. UNICODE_FALLBACKS
# already maps three of them ("->", "[X]", "[?]"); the rest fell through to the
# stream's errors="replace" and rendered as a bare "?", which in a release-notes
# document reads as mojibake rather than as a deliberate substitution.
#
# Kept LOCAL rather than added to UNICODE_FALLBACKS: that table is product code
# governing every JMo console write, and these five are this template's decoration,
# not characters the product emits. safe_print REPLACES the table when given one,
# so merge rather than pass this alone.
_LOCAL_FALLBACKS = {
    **UNICODE_FALLBACKS,
    "—": "--",  # em dash
    "\U0001f680": "[*]",  # rocket - "What's New" heading
    "\U0001f4dd": "[=]",  # memo - changelog link
    # Not "[?]": UNICODE_FALLBACKS already maps the book emoji to that, and both
    # icons sit in the same Resources list -- two entries rendering identically
    # reads as a bug in the document rather than as a substitution.
    "\U0001f4ac": "[>]",  # speech balloon - discussions link
    "\U0001f41b": "[!]",  # bug - issue-report link
}


def get_version_from_tag(tag: str) -> str:
    """Extract version number from git tag (e.g., 'v1.0.0' → '1.0.0')."""
    return tag.lstrip("v")


def is_major_or_minor_release(version: str) -> bool:
    """Check if version is a major or minor release (not patch)."""
    # Parse semantic version: major.minor.patch
    match = re.match(r"^(\d+)\.(\d+)\.(\d+)", version)
    if not match:
        return False

    major, minor, patch = match.groups()
    # Major release: X.0.0, Minor release: X.Y.0
    return patch == "0"


class Section(NamedTuple):
    """A version's section of the changelog. None stands for a line of a code block."""

    heading: str  # without its "## "
    lines: list[str | None]


class Group(NamedTuple):
    """A `###` heading of a section, and the lines of each entry below it."""

    title: str
    entries: list[list[str]]


def find_section(version: str, changelog_path: Path) -> Section | None:
    """The section whose heading names exactly this version, or None."""
    if not changelog_path.exists():
        raise FileNotFoundError(f"CHANGELOG.md not found at {changelog_path}")

    raw = changelog_path.read_text(encoding="utf-8").splitlines()
    # unfenced_lines does not say where it left a code block out, and a block ends
    # an entry. So it gets each line's number instead of its text. A line that can
    # open or close a block keeps its text, and is never one of those it returns.
    numbered = "\n".join(
        line if FENCE_PATTERN.match(line) else str(number)
        for number, line in enumerate(raw)
    )
    lines: list[str | None] = [None] * len(raw)
    for number in map(int, unfenced_lines(numbered)):
        lines[number] = raw[number]

    name = re.escape(version)
    wanted = re.compile(rf"## (?:\[{name}\]|{name})(?: |$)")
    starts = [n for n, line in enumerate(lines) if line and line.startswith("## ")]
    for start, end in pairwise([*starts, len(lines)]):
        if wanted.match(raw[start]):
            return Section(raw[start][3:].strip(), lines[start + 1 : end])
    return None


def extract_changelog_section(
    version: str, changelog_path: Path = Path("CHANGELOG.md")
) -> Section:
    """The section of a version that has one, with something in it."""
    section = find_section(version, changelog_path)

    if section is None:
        raise ValueError(
            f"Version {version} not found in CHANGELOG.md\n"
            f"   Expected heading: ## [{version}] or ## {version}"
        )

    if len("\n".join(x for x in section.lines if x is not None).strip()) < 50:
        raise ValueError(
            f"Release notes for {version} are too short (< 50 chars)\n"
            f"   Add detailed release notes to CHANGELOG.md"
        )

    return section


def read_groups(section: Section) -> list[Group]:
    """The section's `###` headings with their entries, in the file's order.

    Entries before the first heading get a heading of their own, "Changes".
    """
    groups = [Group("Changes", [])]
    entry: list[str] | None = None
    for line in section.lines:
        if (
            line is None
            or not line.strip()
            or HEADING_PATTERN.match(line)
            or LIST_ITEM_PATTERN.match(line)
        ):
            entry = None
        if line is None:
            continue
        if line.startswith("### "):
            groups.append(Group(line[4:].strip(), []))
        elif line.startswith("- "):
            entry = [line[2:]]
            groups[-1].entries.append(entry)
        elif entry is not None:
            entry.append(line)
    return groups if groups[0].entries else groups[1:]


def bold_phrase(entry: list[str]) -> str:
    """The bold phrase that an entry starts with, or "" when it has none."""
    text = " ".join(line.strip() for line in entry).strip()
    if not text.startswith("**") or text[2:3].isspace():
        return ""

    # A run of backticks opens a code span only if a run of the same length
    # follows. Those are looked up from the end, so a long entry is read only once.
    marks = list(MARK_PATTERN.finditer(text, 2))
    span_end = list(range(len(marks)))
    next_same: dict[str, int] = {}
    for i in reversed(range(len(marks))):
        span_end[i] = next_same.get(marks[i][0], i)
        next_same[marks[i][0]] = i

    i = 0
    while i < len(marks):
        if marks[i][0] == "**":
            return text[2 : marks[i].start()]
        i = span_end[i] + 1
    return ""


def next_release() -> tuple[str, str]:
    """The version and the tag of the release that comes next."""
    section = find_section(UNRELEASED, Path("CHANGELOG.md"))
    if section is not None and any(group.entries for group in read_groups(section)):
        return UNRELEASED, UNRELEASED
    pyproject = tomllib.loads(Path("pyproject.toml").read_text(encoding="utf-8"))
    version = pyproject["project"]["version"]
    return version, f"v{version}"


def get_contributors_since_last_release() -> list[str]:
    """Get list of unique contributors since last release tag."""
    try:
        # Get the previous release tag. Only a v* tag is a release: answer keys
        # are assets of releases with tags of their own (#1722).
        result = subprocess.run(
            ["git", "describe", "--tags", "--abbrev=0", "--match", "v*", "HEAD^"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )

        if result.returncode != 0:
            # No previous tag, get all contributors
            print("   No previous release tag found, listing all contributors")
            result = subprocess.run(
                ["git", "log", "--format=%an <%ae>"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=True,
            )
        else:
            last_tag = result.stdout.strip()
            # Get contributors between last tag and HEAD
            result = subprocess.run(
                ["git", "log", f"{last_tag}..HEAD", "--format=%an <%ae>"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=True,
            )

        # Parse contributors (name + email) and deduplicate
        contributors_raw = result.stdout.strip().split("\n")
        contributors: set[str] = set()

        for contributor in contributors_raw:
            if contributor.strip():
                # Extract name (before <email>)
                name = contributor.split("<")[0].strip()
                if name:
                    contributors.add(name)

        return sorted(contributors)

    except subprocess.CalledProcessError as e:
        print(f"   WARNING: Failed to fetch contributors: {e}")
        return []


def generate_upgrade_notes(version: str) -> str:
    """Generate upgrade notes for major/minor releases."""
    if re.match(r"^1\.0\.0(?!\d)", version):
        # v1.0.0 specific upgrade notes
        return """**Upgrading from v0.9.x:**

1. **SQLite Historical Storage:**
   - New `.jmo/history.db` database created automatically on first scan
   - Docker users: Mount volume `-v $PWD/.jmo:/scan/.jmo` for persistence
   - No migration needed (new feature)

2. **Output Format Changes:**
   - All outputs now include v1.0.0 metadata wrapper: `{"meta": {...}, "findings": [...]}`
   - Backward compatible: Access findings via `.findings` field
   - CI/CD pipelines: Update scripts to parse metadata envelope

3. **New CLI Commands:**
   - `jmo diff` — Compare two scans for regressions
   - `jmo history` — Manage scan history (13 subcommands)
   - `jmo trends` — Analyze security posture trends (8 subcommands)

4. **Configuration:**
   - No changes required to `jmo.yml` (fully backward compatible)
   - Optional: Enable cross-tool deduplication (default: enabled)

5. **Performance:**
   - Large scans (>1000 findings) now use external JSON mode in HTML dashboard
   - 95% faster dashboard load times (30-60s → <2s)

For detailed migration guide, see: https://github.com/jimmy058910/jmo-security-repo/blob/main/docs/USER_GUIDE.md#upgrading-to-v100
"""
    else:
        # Generic upgrade notes for future releases
        return """**Upgrading from previous version:**

1. Review CHANGELOG.md for breaking changes
2. Update `jmo.yml` configuration if needed
3. Test in non-production environment first
4. Check for new CLI flags or deprecated commands

For detailed upgrade instructions, see: https://github.com/jimmy058910/jmo-security-repo/blob/main/docs/USER_GUIDE.md
"""


def format_summary(groups: list[Group], phrases: list[list[str]], shown: int) -> str:
    """Each heading with its number of entries and at most `shown` bold phrases."""
    summary = ""
    for (title, entries), found in zip(groups, phrases, strict=True):
        if not entries:
            summary += f"### {title}\n\nSee the changelog.\n\n"
            continue
        number = "1 entry" if len(entries) == 1 else f"{len(entries)} entries"
        lines = found[:shown]
        if len(lines) < len(entries):
            lines.append(f"and {len(entries) - len(lines)} more in the changelog")
        listed = "".join(f"- {line}\n" for line in lines)
        summary += f"### {title} ({number})\n\n{listed}\n"
    return summary


def summarize(section: Section, room: int) -> str:
    """The section's summary, shortened until it fits in `room` characters.

    Every heading shows at most the same number of phrases, also when one of them
    has far more. If not even a summary without phrases fits, it is that one.
    """
    groups = read_groups(section)
    phrases = [[p for p in map(bold_phrase, g.entries) if p] for g in groups]
    too_many = max(map(len, phrases), default=0)
    summary = format_summary(groups, phrases, too_many)
    if len(summary) <= room:
        return summary

    fits, summary = 0, format_summary(groups, phrases, 0)
    while too_many - fits > 1:
        middle = (fits + too_many) // 2
        longer = format_summary(groups, phrases, middle)
        if len(longer) <= room:
            fits, summary = middle, longer
        else:
            too_many = middle
    return summary


def format_release_notes(version: str, tag: str) -> str:
    """Generate complete release notes for GitHub Release.

    Raises ValueError when they are longer than a release text may be.
    """
    print(f"Generating release notes for {tag} (version {version})...")

    # Extract changelog section
    print("   Extracting changelog section...")
    section = extract_changelog_section(version)
    link = (
        "https://github.com/jimmy058910/jmo-security-repo/blob/"
        f"{tag}/CHANGELOG.md#{heading_anchor(section.heading)}"
    )

    # Get contributors
    print("   Fetching contributors since last release...")
    contributors = get_contributors_since_last_release()

    # Build release notes
    notes = f"# Release {tag}\n\n"
    notes += f"Each change in full: [the changelog of this release]({link}).\n\n"
    summary_starts = len(notes)

    # Add contributors section
    if contributors:
        notes += "## Contributors\n\n"
        notes += "Thank you to everyone who contributed to this release:\n\n"
        for contributor in contributors:
            notes += f"- {contributor}\n"
        notes += "\n"

    # Add upgrade notes for major/minor releases
    if version == UNRELEASED or is_major_or_minor_release(version):
        print(f"   Generating upgrade notes (major/minor release: {version})...")
        notes += "## Upgrade Notes\n\n"
        notes += generate_upgrade_notes(version)
        notes += "\n"

    # Add installation instructions
    notes += "## Installation\n\n"
    notes += "**PyPI (Python package):**\n\n"
    notes += "```bash\n"
    notes += f'uv tool install --python 3.12 "jmo-security[yara]=={version}"\n'
    notes += "# or, from Python 3.12 to 3.14:\n"
    notes += f'pip install "jmo-security[yara]=={version}"\n'
    notes += "```\n\n"
    notes += "**Docker:**\n\n"
    notes += "```bash\n"
    notes += f"docker pull ghcr.io/jimmy058910/jmo-security:{version}\n"
    notes += f"docker run --rm -v $PWD:/scan ghcr.io/jimmy058910/jmo-security:{version} scan --repo /scan\n"
    notes += "```\n\n"
    notes += "**From source:**\n\n"
    notes += "```bash\n"
    notes += "git clone https://github.com/jimmy058910/jmo-security-repo.git\n"
    notes += "cd jmo-security-repo\n"
    notes += f"git checkout {tag}\n"
    notes += "pip install -e .\n"
    notes += "```\n\n"

    # Add links
    notes += "## Resources\n\n"
    notes += "- 📖 [User Guide](https://github.com/jimmy058910/jmo-security-repo/blob/main/docs/USER_GUIDE.md)\n"
    notes += "- 🚀 [Quick Start](https://github.com/jimmy058910/jmo-security-repo/blob/main/QUICKSTART.md)\n"
    notes += f"- 📝 [Full Changelog]({link})\n"
    notes += "- 🐛 [Report Issues](https://github.com/jimmy058910/jmo-security-repo/issues)\n"
    notes += "- 💬 [Discussions](https://github.com/jimmy058910/jmo-security-repo/discussions)\n"

    # Add the summary, which gets what the rest leaves of the budget
    summary = summarize(section, NOTES_BUDGET - len(notes))
    notes = notes[:summary_starts] + summary + notes[summary_starts:]

    if len(notes) > RELEASE_BODY_LIMIT:
        raise ValueError(
            f"Release notes for {tag} have {len(notes)} characters,"
            f" over the limit of {RELEASE_BODY_LIMIT} for a GitHub release\n"
            f"   The summary of the changelog is already as short as it can be"
        )

    return notes


def main() -> int:
    """Main entry point."""
    # This script's own template carries 8 non-ASCII characters (em dash, an
    # arrow and six emoji). Redirect stdout on Windows -- which every caller
    # does, `... > /tmp/raw-notes.txt` -- and it is a cp1252 stream, so the
    # first emoji raised UnicodeEncodeError and the script exited 1 having
    # written a truncated file. CI never saw it: ubuntu is UTF-8 by default.
    #
    # The dangerous shape was not the crash. release.yml pipes this through
    # `sed -n '/^# Release/,$p'`, and sed exits 0 on a truncated file, so a
    # Windows-side failure would have surfaced as a published release with an
    # EMPTY body rather than as an error.
    harden_console_streams()

    if len(sys.argv) != 2:
        print("Usage: python3 scripts/dev/generate_release_notes.py <tag>|--next")
        print("Example: python3 scripts/dev/generate_release_notes.py v1.0.0")
        return 1

    tag = sys.argv[1]
    version = get_version_from_tag(tag)

    try:
        if tag == "--next":
            version, tag = next_release()
        release_notes = format_release_notes(version, tag)
        print("\n" + "=" * 70)
        print("Release notes generated successfully!")
        print("=" * 70 + "\n")
        # safe_write is a no-op on a UTF-8 stream -- _for_stream returns the
        # text unchanged when the stream can encode it -- so the notes CI
        # publishes are byte-identical. It only engages on a narrow console,
        # where the fallback table gives "->" and "[X]" rather than "?".
        # Not safe_print: its newline would be one character more than was counted.
        safe_write(release_notes, fallbacks=_LOCAL_FALLBACKS)
        return 0

    except (FileNotFoundError, ValueError) as e:
        safe_print(f"\n❌ ERROR: {e}", fallbacks=_LOCAL_FALLBACKS, stream=sys.stderr)
        return 1
    except Exception as e:
        safe_print(
            f"\n❌ UNEXPECTED ERROR: {e}",
            fallbacks=_LOCAL_FALLBACKS,
            stream=sys.stderr,
        )
        import traceback

        traceback.print_exc()
        return 1


if __name__ == "__main__":
    sys.exit(main())

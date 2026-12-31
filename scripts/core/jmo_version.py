"""The version of JMo Security, written once in the package (#1147).

`__version__` is the version of the source it stands in, and everything that
names JMo's own version takes it from here: `jmo --version`, the reports, the
history database, attestations, the native checks and the MCP server.

`pyproject.toml` holds the same number, because the build, the release workflow
and the acceptance gate read it there as text. A release changes both by hand,
and `tests/unit/test_version_consistency.py` holds them equal.

The version is not looked up. It used to be: the installed package's metadata
came first, and an editable install writes that when it is made. After a version
change the reports named the previous version until someone installed again,
while `jmo --version` already named the new one.
"""

from __future__ import annotations

__version__ = "1.1.1"

# What `history.db` holds for a scan whose version is not known: the migration
# in `scripts/migrations/v1_3_0.py` writes it over a version nobody recorded.
UNKNOWN_VERSION = "unknown"


def get_jmo_version() -> str:
    """Return the version of the JMo Security that is running."""
    return __version__

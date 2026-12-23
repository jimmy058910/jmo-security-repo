"""TEMPORARY, to be removed before this pull request can land.

Fails on Windows only, so that exactly one of the two native groups goes red and
the pull request shows what `Windows native console encoding` reports then.
"""

import sys


def test_fails_on_windows_on_purpose() -> None:
    assert sys.platform != "win32", "temporary proof: one Windows group must fail"

"""How old an entry of the EPSS cache is, wherever it was written and is read (#1912).

`cached_at` held the writer's local time and nothing said which zone that was, so
a cache folder shared between two zones (a host's `~/.jmo` in a container that
runs in UTC) kept a score for hours more or less than its 7 days. The column
`utc_offset` now says it. An older JMo can share the same file, so `cached_at`
keeps its form, and an entry without an offset is read as before.

"Still in the cache" means that the score comes back and no request was made,
"too old" that one was made.
"""

from __future__ import annotations

import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import UTC, datetime, timedelta, timezone
from functools import partial
from pathlib import Path
from threading import Barrier
from unittest.mock import patch

import pytest

from scripts.core import epss_integration
from scripts.core.epss_integration import EPSSClient, EPSSScore
from tests.unit.test_epss_request_volume import REAL_CONNECT, RequestSpy

CVE = "CVE-2024-1000"
CACHED, FETCHED = 0.6, 0.5

# Written as rules, so that they need no zone files.
UTC_ZONE, TOKYO = "UTC0", "JST-9"
NEW_YORK = "EST5EDT,M3.2.0,M11.1.0"

MINUTE, HOUR, DAY = 60, 3600, 86400
# No zone above changes its clock in the 7 days after the first. New York changes
# in those after the other two, on 8 March and on 1 November.
JANUARY = datetime(2026, 1, 20, 12, tzinfo=UTC).timestamp()
MARCH = datetime(2026, 3, 5, 12, tzinfo=UTC).timestamp()
AUTUMN = datetime(2026, 10, 29, 12, tzinfo=UTC).timestamp()


def set_clock(monkeypatch, module, moment: float) -> None:
    """Make it `moment`, in seconds since the epoch, for `module` alone."""

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return cls.fromtimestamp(moment, tz)

    monkeypatch.setattr(module, "datetime", Clock)


@pytest.fixture
def clock(monkeypatch):
    """`clock(moment)` sets the time that the EPSS client reads."""
    set_clock(monkeypatch, epss_integration, JANUARY)
    return partial(set_clock, monkeypatch, epss_integration)


@pytest.fixture
def in_zone():
    """`in_zone(name)` moves this process to a time zone until the test ends."""
    if not hasattr(time, "tzset"):
        pytest.skip("Windows has no time.tzset")
    with pytest.MonkeyPatch.context() as patched:

        def move(name: str) -> None:
            patched.setenv("TZ", name)
            time.tzset()

        yield move
    time.tzset()  # now that the old TZ is back


@pytest.fixture(params=[None, TOKYO], ids=["this-machine", "tokyo"])
def zone(request):
    """This machine's own zone, and one that is not UTC, as a CI machine's is."""
    if request.param:
        request.getfixturevalue("in_zone")(request.param)


def ask(client: EPSSClient, known: float | None = FETCHED) -> tuple[float | None, int]:
    """The score that the client gives for the CVE, and the requests it made."""
    spy = RequestSpy({} if known is None else {CVE: known})
    with patch("scripts.core.epss_integration.requests.get", spy):
        score = client.get_score(CVE)
    return (score.epss if score else None, len(spy.urls))


def assert_kept_until(client, clock, end: float, known: float | None = CACHED) -> None:
    """The entry is in the cache a minute before `end`, and too old a minute after."""
    clock(end - MINUTE)
    assert ask(client) == (known, 0), "fetched again before its time was over"
    clock(end + MINUTE)
    assert ask(client) == (FETCHED, 1), "still used after its time was over"


def local(moment: float) -> str:
    """`moment` in this process's zone, in the form in which JMo stores it."""
    here = datetime.fromtimestamp(moment, UTC).astimezone()
    return here.replace(tzinfo=None).isoformat()


def put(
    cache: Path, cached_at: object, *utc_offset: object, known: float | None = CACHED
) -> None:
    """Store a score of the CVE, or that it has none, with an offset if one is given."""
    names = "cve, epss, percentile, date, found, cached_at"
    score = (None, None, None, 0) if known is None else (known, 0.9, "2026-01-01", 1)
    row = (CVE, *score, cached_at, *utc_offset)
    if utc_offset:
        names += ", utc_offset"
    marks = ",".join("?" * len(row))
    with closing(REAL_CONNECT(cache)) as conn, conn:
        conn.execute(f"INSERT INTO epss_scores ({names}) VALUES ({marks})", row)


def rows(cache: Path, columns: str) -> list[tuple]:
    with closing(REAL_CONNECT(cache)) as conn:
        return conn.execute(
            f"SELECT {columns} FROM epss_scores ORDER BY cve"
        ).fetchall()


def has_offset(cache: Path) -> bool:
    with closing(REAL_CONNECT(cache)) as conn:
        table = conn.execute("PRAGMA table_info(epss_scores)").fetchall()
    return "utc_offset" in {column[1] for column in table}


@pytest.fixture
def older_cache(tmp_path: Path) -> Path:
    """An empty cache as JMo 1.1.1 makes it, without the column for the offset."""
    cache = tmp_path / "epss_scores.db"
    with closing(REAL_CONNECT(cache)) as conn, conn:
        conn.execute(
            "CREATE TABLE epss_scores (cve TEXT PRIMARY KEY, epss REAL, "
            "percentile REAL, date TEXT, cached_at TEXT, "
            "found INTEGER NOT NULL DEFAULT 1)"
        )
    return cache


# ---------------------------------------------------------------------------
# Between time zones
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("known", "days"), [(CACHED, 7), (None, 1)], ids=["score", "no-score"]
)
@pytest.mark.parametrize(
    ("writer", "reader", "start"),
    [
        pytest.param(NEW_YORK, UTC_ZONE, JANUARY, id="new-york-to-utc"),
        pytest.param(UTC_ZONE, NEW_YORK, JANUARY, id="utc-to-new-york"),
        pytest.param(TOKYO, UTC_ZONE, JANUARY, id="tokyo-to-utc"),
        pytest.param(NEW_YORK, NEW_YORK, MARCH, id="new-york-in-march"),
        pytest.param(NEW_YORK, NEW_YORK, AUTUMN, id="new-york-in-autumn"),
    ],
)
def test_an_entry_is_kept_as_long_in_every_zone(
    tmp_path: Path, clock, in_zone, writer, reader, start, known, days
):
    in_zone(writer)
    clock(start)
    assert ask(EPSSClient(tmp_path), known) == (known, 1)

    in_zone(reader)
    assert_kept_until(EPSSClient(tmp_path), clock, start + days * DAY, known)


@pytest.mark.parametrize("hours", [9, -5])
def test_the_stored_offset_decides(tmp_path: Path, clock, hours: int):
    """The same without a change of zone, for Windows: no machine is in both."""
    client = EPSSClient(tmp_path)
    there = datetime.fromtimestamp(JANUARY, timezone(timedelta(hours=hours)))
    put(client.cache_path, there.replace(tzinfo=None).isoformat(), hours * HOUR)
    entry = EPSSScore(CVE, CACHED, 0.9, "2026-01-01")

    clock(JANUARY + 7 * DAY - MINUTE)
    assert client._is_cache_valid(entry)
    assert ask(client) == (CACHED, 0)
    clock(JANUARY + 7 * DAY)
    assert not client._is_cache_valid(entry)
    assert ask(client) == (FETCHED, 1)


# ---------------------------------------------------------------------------
# An older JMo on the same file
# ---------------------------------------------------------------------------


@pytest.mark.usefixtures("zone")
def test_an_entry_of_an_older_version_is_read_as_local_time(older_cache: Path, clock):
    put(older_cache, local(JANUARY))
    assert_kept_until(EPSSClient(older_cache.parent), clock, JANUARY + 7 * DAY)


@pytest.mark.parametrize("start", [MARCH, AUTUMN], ids=["march", "autumn"])
def test_an_entry_of_an_older_version_is_kept_7_days_across_a_clock_change(
    older_cache: Path, clock, in_zone, start
):
    in_zone(NEW_YORK)
    put(older_cache, local(start))
    assert_kept_until(EPSSClient(older_cache.parent), clock, start + 7 * DAY)


@pytest.mark.parametrize(
    ("known", "days"), [(CACHED, 7), (None, 1)], ids=["score", "no-score"]
)
def test_an_older_entry_from_the_hour_shown_twice_is_not_fetched_early(
    older_cache: Path, clock, in_zone, known, days
):
    """New York's clock shows 01:30 twice on 1 November 2026. Nothing stored says
    which one is meant, so the entry is kept for its time after the second."""
    first = datetime(2026, 11, 1, 5, 30, tzinfo=UTC).timestamp()
    second = datetime(2026, 11, 1, 6, 30, tzinfo=UTC).timestamp()
    in_zone(NEW_YORK)
    put(older_cache, "2026-11-01T01:30:00", known=known)
    client = EPSSClient(older_cache.parent)

    for moment in (first + days * DAY, second + days * DAY - 1):
        clock(moment)
        assert ask(client) == (known, 0), "fetched again before its time was over"
    clock(second + days * DAY)
    assert ask(client) == (FETCHED, 1), "still used after its time was over"


def test_an_older_entry_from_the_hour_never_shown_is_not_fetched_early(
    older_cache: Path, clock, in_zone
):
    """New York's clock goes from 02:00 to 03:00 on 8 March 2026, so another machine
    wrote this. It can mean 06:30 or 07:30 UTC, and the later one counts."""
    later = datetime(2026, 3, 8, 7, 30, tzinfo=UTC).timestamp()
    in_zone(NEW_YORK)
    put(older_cache, "2026-03-08T02:30:00")
    client = EPSSClient(older_cache.parent)

    clock(later + 7 * DAY - 1)
    assert ask(client) == (CACHED, 0), "fetched again before its time was over"
    clock(later + 7 * DAY)
    assert ask(client) == (FETCHED, 1), "still used after its time was over"


@pytest.mark.usefixtures("zone")
@pytest.mark.parametrize("known", [FETCHED, None], ids=["score", "no-score"])
def test_an_older_version_can_read_what_is_stored(older_cache: Path, clock, known):
    """It subtracts `cached_at` from its own local time, and Python raises
    `TypeError` for that when only one of the two carries an offset."""
    ask(EPSSClient(older_cache.parent), known)

    [(cached_at, utc_offset)] = rows(older_cache, "cached_at, utc_offset")
    assert cached_at == local(JANUARY)
    in_utc = datetime.fromisoformat(cached_at) - timedelta(seconds=utc_offset)
    assert in_utc.replace(tzinfo=UTC).timestamp() == JANUARY


def test_a_cache_that_cannot_be_written_is_still_read(older_cache: Path, clock):
    """An older cache, mounted read-only: it cannot take the new column. Opened
    read-only here, since file permissions stop neither Windows nor root."""

    def read_only(path, **options):
        return REAL_CONNECT(Path(path).as_uri() + "?mode=ro", uri=True, **options)

    put(older_cache, local(JANUARY - DAY))
    with patch.object(sqlite3, "connect", read_only):
        client = EPSSClient(older_cache.parent)
        assert ask(client) == (CACHED, 0)
        with pytest.raises(sqlite3.OperationalError):
            client._cache_misses(["CVE-2024-1001"])


def test_a_cache_that_was_locked_when_opened_is_still_written(older_cache: Path, clock):
    """The column could not be added, so a miss is stored without an offset."""
    with closing(REAL_CONNECT(older_cache, isolation_level=None)) as other:
        other.execute("BEGIN IMMEDIATE")
        # Without the 5 seconds that SQLite waits for a lock.
        with patch.object(sqlite3, "connect", partial(REAL_CONNECT, timeout=0)):
            client = EPSSClient(older_cache.parent)
        other.execute("ROLLBACK")

    assert not has_offset(older_cache)
    assert ask(client, None) == (None, 1)
    assert ask(client, None) == (None, 0)


def test_an_older_cache_may_be_opened_several_times_at_once(older_cache: Path, clock):
    """Several may find the column missing, and then only one can add it."""
    put(older_cache, local(JANUARY - DAY))
    together = Barrier(8)

    def open_it(_):
        together.wait(timeout=30)
        return EPSSClient(older_cache.parent)

    with ThreadPoolExecutor(8) as pool:
        clients = list(pool.map(open_it, range(8)))

    assert [ask(client) for client in clients] == [(CACHED, 0)] * 8


# ---------------------------------------------------------------------------
# A stored value that is no time
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "cached_at",
    [
        None,
        "",
        "yesterday",
        5,
        b"2026-01-20T12:00:00",
        "0001-01-01T00:00:00",
        "9999-12-31T23:59:59",
        "1960-01-01T00:00:00",  # Windows may raise OSError for a time before 1970
    ],
)
def test_a_cached_at_that_is_no_time_is_fetched_again(tmp_path: Path, clock, cached_at):
    client = EPSSClient(tmp_path)
    put(client.cache_path, cached_at)

    assert ask(client) == (FETCHED, 1)


@pytest.mark.parametrize("utc_offset", ["east", b"\0", DAY, -DAY, 2**62, float("inf")])
def test_an_offset_that_is_none_is_fetched_again(tmp_path: Path, clock, utc_offset):
    client = EPSSClient(tmp_path)
    put(client.cache_path, local(JANUARY), utc_offset)

    assert ask(client) == (FETCHED, 1)


@pytest.mark.parametrize("utc_offset", ["east", 9 * HOUR, -5 * HOUR])
def test_an_offset_in_cached_at_itself_counts_alone(tmp_path: Path, clock, utc_offset):
    client = EPSSClient(tmp_path)
    put(client.cache_path, "2026-01-20T12:00:00+00:00", utc_offset)

    assert_kept_until(client, clock, JANUARY + 7 * DAY)

"""
EPSS (Exploit Prediction Scoring System) Integration.

Integrates with FIRST.org EPSS API to provide exploit probability data for CVEs.
Uses SQLite caching with 7-day TTL to reduce API calls and improve performance.

API Documentation: https://www.first.org/epss/api
"""

from __future__ import annotations

import contextlib
import logging
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import requests

logger = logging.getLogger(__name__)


@dataclass
class EPSSScore:
    """EPSS score for a CVE.

    Attributes:
        cve: CVE identifier (e.g., "CVE-2024-1234")
        epss: Probability of exploit in next 30 days (0.0-1.0)
        percentile: Percentile among all CVEs (0.0-1.0)
        date: Score date in YYYY-MM-DD format
    """

    cve: str
    epss: float  # 0.0 - 1.0 (probability of exploit in next 30 days)
    percentile: float  # 0.0 - 1.0 (percentile among all CVEs)
    date: str  # Score date (YYYY-MM-DD)


class EPSSClient:
    """Client for EPSS API with SQLite caching.

    Provides access to EPSS exploit probability scores with automatic caching
    to reduce API calls. Cache has 7-day TTL and is stored in SQLite database.

    Example:
        >>> client = EPSSClient()
        >>> score = client.get_score("CVE-2024-1234")
        >>> if score and score.epss > 0.5:
        ...     print(f"High exploit probability: {score.epss:.2%}")
    """

    API_URL = "https://api.first.org/data/v1/epss"
    CACHE_TTL_DAYS = 7

    # A CVE EPSS has no score for is remembered too, on its own shorter TTL
    # (#849). Without this, `_fetch_from_api` returned None on `total == 0` and
    # `_cache_score` was only reached on a hit, so every unknown CVE produced a
    # fresh HTTP request on every report run, forever. Measured with EPSS
    # answering "I know none of these": 2000 distinct CVEs produced 2000
    # sequential individual GETs at timeout=10 each, after the bulk call.
    #
    # Shorter than the positive TTL because "not scored yet" is a temporary
    # state -- EPSS publishes new CVEs daily, so a negative answer should be
    # rechecked sooner than a positive one is refreshed.
    NEGATIVE_CACHE_TTL_DAYS = 1

    # Keeps the bulk query string under the ~2000-char practical limit (common
    # server limits are 4-8 KB, and 2048 is the conservative bound). At 2000
    # CVEs the unchunked URL measured **28,038 characters**. Past the limit the
    # bulk call fails, `except Exception` logs a warning, and every finding
    # falls through to the individual path -- so the failure mode of an
    # unbounded URL is the request storm above, at full scale.
    BULK_CHUNK_SIZE = 100

    # The most CVEs one cache query names. SQLite limits a statement's host
    # parameters to 999 before 3.32.0 and to 32766 since, so this stays under
    # both.
    LOOKUP_CHUNK_SIZE = 500

    def __init__(self, cache_dir: Path | None = None):
        """Initialize EPSS client.

        Args:
            cache_dir: Directory for SQLite cache. Defaults to ~/.jmo/cache
        """
        if cache_dir is None:
            cache_dir = Path.home() / ".jmo" / "cache"
        cache_dir.mkdir(parents=True, exist_ok=True)

        self.cache_path = cache_dir / "epss_scores.db"
        self._init_cache()

    def _init_cache(self):
        """Initialize SQLite cache database."""
        conn = sqlite3.connect(self.cache_path)
        cursor = conn.cursor()

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS epss_scores (
                cve TEXT PRIMARY KEY,
                epss REAL,
                percentile REAL,
                date TEXT,
                cached_at TEXT
            )
        """)

        # Added for negative caching (#849). Existing caches on disk predate
        # it, so the column is added in place rather than by recreating the
        # table -- a user's warm cache is not worth discarding for this.
        cursor.execute("PRAGMA table_info(epss_scores)")
        if "found" not in {row[1] for row in cursor.fetchall()}:
            cursor.execute(
                "ALTER TABLE epss_scores ADD COLUMN found INTEGER NOT NULL DEFAULT 1"
            )

        # The writer's offset from UTC in seconds, east positive (#1912). It has
        # a column of its own because an older JMo that shares the cache cannot
        # read a `cached_at` with an offset in it. A cache that cannot take the
        # column (read-only, locked, or just given it by another process) is
        # still read, so a failure stays here.
        with contextlib.suppress(sqlite3.Error):
            if not self._has_offset(conn):
                cursor.execute("ALTER TABLE epss_scores ADD COLUMN utc_offset INTEGER")

        conn.commit()
        conn.close()

    @staticmethod
    def _has_offset(conn: sqlite3.Connection) -> bool:
        """Whether the table has the `utc_offset` column.

        Asked on the connection that is about to read or write: the constructor
        may have failed to add it, and another process may have added it since.
        """
        columns = conn.execute("PRAGMA table_info(epss_scores)").fetchall()
        return "utc_offset" in {column[1] for column in columns}

    def _lookup(self, cve: str) -> tuple[bool, EPSSScore | None]:
        """`(cache_answered, score)` for one CVE: two queries, one connection."""
        return self._lookup_many([cve])[cve]

    def _lookup_many(self, cves: list[str]) -> dict[str, tuple[bool, EPSSScore | None]]:
        """`(cache_answered, score)` for each CVE, from one connection.

        The bulk path called `_lookup` once per CVE, a connection each: 100 for
        100 CVEs on a warm cache, measured. `_lookup` had replaced the
        `_get_cached_score` + `_is_cache_valid` pair, which opened two per CVE
        (#849).
        """
        if not cves:
            return {}
        rows: dict[str, tuple[Any, ...]] = {}
        conn = sqlite3.connect(self.cache_path)
        try:
            offset = "utc_offset" if self._has_offset(conn) else "NULL"
            for start in range(0, len(cves), self.LOOKUP_CHUNK_SIZE):
                chunk = cves[start : start + self.LOOKUP_CHUNK_SIZE]
                marks = ",".join("?" * len(chunk))
                query = (
                    "SELECT cve, epss, percentile, date, cached_at, found, "
                    f"{offset} FROM epss_scores WHERE cve IN ({marks})"  # nosec B608 - only "?" and a fixed name or NULL
                )
                for cve, *row in conn.execute(query, chunk):
                    rows[cve] = tuple(row)
        finally:
            conn.close()
        return {cve: self._answer(cve, rows.get(cve)) for cve in cves}

    def _answer(
        self, cve: str, row: tuple[Any, ...] | None
    ) -> tuple[bool, EPSSScore | None]:
        """What one cache row says about a CVE.

        `cache_answered` is True for a valid **negative** entry too, where
        `score` is None. That distinction is the whole point: "we asked and EPSS
        does not know" and "we have not asked" are different states, and
        collapsing them is what produced one HTTP request per finding per run.
        """
        if not row:
            return (False, None)

        epss, percentile, date, cached_at, found, utc_offset = row
        age = self._age(cached_at, utc_offset)
        ttl_days = self.CACHE_TTL_DAYS if found else self.NEGATIVE_CACHE_TTL_DAYS
        if age is None or age >= timedelta(days=ttl_days):
            return (False, None)

        if not found:
            return (True, None)
        return (True, EPSSScore(cve=cve, epss=epss, percentile=percentile, date=date))

    @staticmethod
    def _age(cached_at: Any, utc_offset: Any) -> timedelta | None:
        """How long ago a row was written, or None when that cannot be told.

        `cached_at` is the writer's local time and `utc_offset` the writer's
        offset from UTC (#1912). A row without one, which an older JMo wrote, is
        read as the local time of this machine. An offset inside `cached_at`
        itself comes first.

        When summer time ends, the clock shows one hour twice, and a time in it
        without an offset does not say which of the two it is. The later one is
        taken, so that the entry is not judged older than it is.
        """
        try:
            written = datetime.fromisoformat(cached_at)
            if written.tzinfo is None and utc_offset is not None:
                zone = timezone(timedelta(seconds=utc_offset))
                written = written.replace(tzinfo=zone)
            if written.tzinfo is None:
                readings = (written.replace(fold=0), written.replace(fold=1))
                written = max(reading.astimezone(UTC) for reading in readings)
            return datetime.now(UTC) - written.astimezone(UTC)
        except (TypeError, ValueError, OverflowError, OSError):
            return None

    def get_score(self, cve: str) -> EPSSScore | None:
        """Get EPSS score for a CVE (cache first, then API).

        Args:
            cve: CVE identifier (e.g., "CVE-2024-1234")

        Returns:
            EPSSScore object or None if not found
        """
        answered, cached = self._lookup(cve)
        if answered:
            return cached

        # Fetch from API
        try:
            score = self._fetch_from_api(cve)
        except (
            Exception
        ) as e:  # Acceptable: EPSS API is optional enrichment — graceful degradation
            # Deliberately NOT cached: a network failure is not evidence that
            # EPSS lacks a score, and remembering it as one would suppress the
            # real answer for a whole TTL.
            logger.warning("Failed to fetch EPSS score for %s: %s", cve, e)
            return None

        if score:
            self._try_cache(self._cache_scores, [score])
        else:
            # Remember the miss, so an unknown CVE is asked about once per TTL
            # rather than once per finding per run (#849).
            self._try_cache(self._cache_misses, [cve])
        return score

    def get_scores_bulk(self, cves: list[str]) -> dict[str, EPSSScore]:
        """Get EPSS scores for multiple CVEs (bulk API call).

        Uses bulk API endpoint to fetch scores for multiple CVEs in a single
        request, reducing API calls and improving performance.

        Args:
            cves: List of CVE identifiers

        Returns:
            Dictionary mapping CVE IDs to EPSSScore objects
        """
        scores = {}

        # Check cache first
        uncached_cves = []
        cache = self._lookup_many(cves)
        for cve in cves:
            answered, cached = cache[cve]
            if answered:
                if cached:
                    scores[cve] = cached
                # A valid negative entry answers the question without a
                # request, and without occupying a slot in `scores`.
                continue
            uncached_cves.append(cve)

        # Fetch uncached from API (bulk request)
        if uncached_cves:
            try:
                bulk_scores = self._fetch_bulk_from_api(uncached_cves)
            except Exception as e:  # Acceptable: bulk EPSS fetch is optional enrichment — graceful degradation
                logger.warning("Failed to fetch bulk EPSS scores: %s", e)
                return scores
            scores.update(bulk_scores)
            # One transaction for every score found (#1673). Committing each
            # one separately cost a disk flush per CVE: 100 commits for a
            # 100-CVE fetch, which made the wall time a measure of the disk's
            # sync latency.
            self._try_cache(self._cache_scores, list(bulk_scores.values()))
            # Every CVE we asked about and did not get back is one EPSS does
            # not score. Recording that is what stops the per-finding request
            # storm on the next pass (#849). Written in one transaction rather
            # than one connection each -- at 2000 unknown CVEs that is 1
            # connection instead of 2000.
            self._try_cache(
                self._cache_misses,
                [cve for cve in uncached_cves if cve not in bulk_scores],
            )

        return scores

    def _try_cache(self, write: Callable[[list[Any]], None], rows: list[Any]) -> None:
        """Write `rows` to the cache, or name why it could not be written.

        After the scores are kept: a cache that cannot be written (read-only,
        full, locked) costs the next run a request, never this run's answer.
        The write sat inside the fetch's `try`, before the scores were used, so
        a read-only cache lost every score just fetched (measured: 0 of 99 in
        bulk, None from `get_score`).
        """
        try:
            write(rows)
        except (sqlite3.Error, OSError) as e:
            logger.warning(
                "EPSS cache %s could not be written, so a later run fetches "
                "these %d CVE(s) again: %s",
                self.cache_path,
                len(rows),
                e,
            )

    def _fetch_from_api(self, cve: str) -> EPSSScore | None:
        """Fetch EPSS score from API.

        Args:
            cve: CVE identifier

        Returns:
            EPSSScore object or None if not found
        """
        response = requests.get(f"{self.API_URL}?cve={cve}", timeout=10)
        response.raise_for_status()

        data = response.json()
        if data.get("total", 0) == 0:
            return None

        entry = data["data"][0]
        return EPSSScore(
            cve=entry["cve"],
            epss=float(entry["epss"]),
            percentile=float(entry["percentile"]),
            date=entry["date"],
        )

    def _fetch_bulk_from_api(self, cves: list[str]) -> dict[str, EPSSScore]:
        """Fetch multiple EPSS scores from API.

        EPSS API supports bulk queries by passing comma-separated CVE list.

        Args:
            cves: List of CVE identifiers

        Returns:
            Dictionary mapping CVE IDs to EPSSScore objects
        """
        # EPSS API accepts a comma-separated CVE list in a GET request, but the
        # query string is not unbounded. Joining every CVE into one URL measured
        # **28,038 characters at 2000 CVEs** against a conservative practical
        # limit of 2048 (#849), and past the limit the whole bulk call fails --
        # dropping every finding onto the one-request-each path.
        scores = {}
        for start in range(0, len(cves), self.BULK_CHUNK_SIZE):
            chunk = cves[start : start + self.BULK_CHUNK_SIZE]
            response = requests.get(f"{self.API_URL}?cve={','.join(chunk)}", timeout=30)
            response.raise_for_status()

            for entry in response.json().get("data", []):
                score = EPSSScore(
                    cve=entry["cve"],
                    epss=float(entry["epss"]),
                    percentile=float(entry["percentile"]),
                    date=entry["date"],
                )
                scores[score.cve] = score

        return scores

    def _cache_misses(self, cves: list[str]) -> None:
        """Remember that EPSS has no score for these CVEs (#849), in one
        connection and one transaction.

        Stored as rows with `found = 0`, so `_lookup` can tell "asked, no
        score" from "never asked" and only re-ask once its shorter TTL expires.
        """
        self._store([(cve, None, None, None, 0) for cve in cves])

    def _get_cached_score(self, cve: str) -> EPSSScore | None:
        """Get score from SQLite cache.

        Args:
            cve: CVE identifier

        Returns:
            EPSSScore object or None if not cached
        """
        conn = sqlite3.connect(self.cache_path)
        cursor = conn.cursor()

        cursor.execute(
            "SELECT epss, percentile, date, cached_at FROM epss_scores WHERE cve = ?",
            (cve,),
        )
        row = cursor.fetchone()
        conn.close()

        if not row:
            return None

        return EPSSScore(cve=cve, epss=row[0], percentile=row[1], date=row[2])

    def _cache_score(self, score: EPSSScore):
        """Cache score in SQLite.

        Args:
            score: EPSSScore object to cache
        """
        self._cache_scores([score])

    def _cache_scores(self, scores: list[EPSSScore]) -> None:
        """Record several found scores in one connection and one transaction."""
        self._store([(s.cve, s.epss, s.percentile, s.date, 1) for s in scores])

    def _store(self, rows: list[tuple[Any, ...]]) -> None:
        """Write `(cve, epss, percentile, date, found)` rows, all stamped with
        one reading of the clock, in one connection and one transaction."""
        if not rows:
            return
        now = datetime.now(UTC).astimezone()
        offset = now.utcoffset() or timedelta()
        cached_at = now.replace(tzinfo=None).isoformat()
        stamp: tuple[Any, ...]
        conn = sqlite3.connect(self.cache_path)
        try:
            if self._has_offset(conn):
                stamp = (cached_at, int(offset.total_seconds()))
                insert = (
                    "INSERT OR REPLACE INTO epss_scores "
                    "(cve, epss, percentile, date, found, cached_at, utc_offset) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)"
                )
            else:  # as an older JMo stores it
                stamp = (cached_at,)
                insert = (
                    "INSERT OR REPLACE INTO epss_scores "
                    "(cve, epss, percentile, date, found, cached_at) "
                    "VALUES (?, ?, ?, ?, ?, ?)"
                )
            conn.executemany(insert, [(*row, *stamp) for row in rows])
            conn.commit()
        finally:
            conn.close()

    def _is_cache_valid(self, score: EPSSScore) -> bool:
        """Check if cached score is still valid (within TTL).

        Args:
            score: EPSSScore object to validate

        Returns:
            True if cache is valid, False otherwise
        """
        return self._lookup(score.cve)[0]

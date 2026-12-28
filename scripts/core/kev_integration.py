"""
CISA KEV (Known Exploited Vulnerabilities) Integration.

Integrates with CISA's KEV catalog to identify CVEs that are actively exploited
in the wild. Uses JSON caching with daily refresh to stay current.

KEV Catalog: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import tempfile
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

import requests

logger = logging.getLogger(__name__)


@dataclass
class KEVEntry:
    """CISA KEV catalog entry.

    Attributes:
        cve: CVE identifier (e.g., "CVE-2024-1234")
        vendor: Vendor/project name
        product: Product name
        vulnerability_name: Short descriptive name
        date_added: Date added to KEV catalog (YYYY-MM-DD)
        short_description: Brief description of vulnerability
        required_action: Required action for federal agencies
        due_date: Remediation due date for federal agencies (YYYY-MM-DD)
    """

    cve: str
    vendor: str
    product: str
    vulnerability_name: str
    date_added: str  # YYYY-MM-DD
    short_description: str
    required_action: str
    due_date: str  # YYYY-MM-DD (for federal agencies)


class KEVClient:
    """Client for CISA KEV catalog with daily caching.

    Provides access to CISA's Known Exploited Vulnerabilities catalog with
    automatic daily refresh. Cache is stored as JSON file.

    Example:
        >>> client = KEVClient()
        >>> if client.is_kev("CVE-2024-1234"):
        ...     entry = client.get_entry("CVE-2024-1234")
        ...     print(f"Active exploit! Required action: {entry.required_action}")
    """

    CATALOG_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    CACHE_TTL_DAYS = 1  # Refresh daily

    def __init__(self, cache_dir: Path | None = None):
        """Initialize KEV client.

        Args:
            cache_dir: Directory for JSON cache. Defaults to ~/.jmo/cache
        """
        if cache_dir is None:
            cache_dir = Path.home() / ".jmo" / "cache"
        cache_dir.mkdir(parents=True, exist_ok=True)

        self.cache_path = cache_dir / "kev_catalog.json"
        self.catalog: dict[str, KEVEntry] = {}
        self._load_catalog()

    def _load_catalog(self) -> None:
        """Load KEV catalog (cache first, then download, with stale-cache fallback)."""
        cache_unreadable = False

        # Check cache
        if self.cache_path.exists() and self._is_cache_valid():
            try:
                with open(self.cache_path, encoding="utf-8") as f:
                    data = json.load(f)
                self.catalog = self._parse_catalog(data)
                return
            except (
                OSError,
                json.JSONDecodeError,
                KeyError,
                TypeError,
                ValueError,
            ) as e:
                logger.warning("Failed to load KEV cache: %s", e)
                cache_unreadable = True
                # Fall through to download fresh catalog

        # Download fresh catalog
        try:
            self._download_catalog()
        except Exception as e:  # Acceptable: KEV catalog download is optional enrichment — operate offline
            logger.warning("Failed to download KEV catalog: %s", e)
            if not cache_unreadable and self.cache_path.exists():
                self._load_stale_cache()

    def _load_stale_cache(self) -> None:
        """Load an existing cache file after a download failure and warn with its age."""
        try:
            st_mtime = self.cache_path.stat().st_mtime
            age_s = max(0.0, time.time() - st_mtime)
            age_str = (
                f"{age_s / 86400:.1f} days"
                if age_s >= 86400
                else f"{age_s / 3600:.1f} hours"
            )
            with open(self.cache_path, encoding="utf-8") as f:
                data = json.load(f)
            self.catalog = self._parse_catalog(data)
        except (OSError, json.JSONDecodeError, KeyError, TypeError, ValueError) as e:
            self.catalog = {}
            logger.warning("Failed to load cached KEV catalog: %s", e)
            return

        logger.warning(
            "Using cached KEV catalog (%s old) after download failure", age_str
        )

    def _download_catalog(self) -> None:
        """Download KEV catalog from CISA and write the cache file atomically."""
        response = requests.get(self.CATALOG_URL, timeout=30)
        response.raise_for_status()

        data = response.json()
        parsed = self._parse_catalog(data)

        self.cache_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path: Path | None = None
        try:
            fd, tmp_name = tempfile.mkstemp(
                dir=self.cache_path.parent,
                prefix=f".{self.cache_path.name}.",
                suffix=".part",
            )
            tmp_path = Path(tmp_name)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)
                f.flush()
            os.replace(tmp_path, self.cache_path)
        finally:
            if tmp_path is not None:
                with contextlib.suppress(OSError):
                    tmp_path.unlink(missing_ok=True)

        self.catalog = parsed

    def _parse_catalog(self, data: dict) -> dict[str, KEVEntry]:
        """Parse KEV catalog JSON.

        Args:
            data: KEV catalog JSON data

        Returns:
            Dictionary mapping CVE IDs to KEVEntry objects
        """
        if not isinstance(data, dict):
            raise TypeError("KEV catalog JSON root must be a dictionary")

        if "vulnerabilities" not in data:
            raise ValueError("KEV catalog JSON missing 'vulnerabilities' key")
        vulnerabilities = data["vulnerabilities"]
        if not isinstance(vulnerabilities, list):
            raise TypeError("KEV catalog 'vulnerabilities' field must be a list")

        catalog = {}
        required_str_fields = (
            "vendorProject",
            "product",
            "vulnerabilityName",
            "dateAdded",
            "shortDescription",
            "requiredAction",
        )

        for vuln in vulnerabilities:
            if not isinstance(vuln, dict):
                raise TypeError("KEV catalog entry must be a dictionary")
            cve = vuln["cveID"]
            if not isinstance(cve, str) or not cve:
                raise ValueError("KEV catalog entry 'cveID' must be a non-empty string")
            for field_name in required_str_fields:
                if not isinstance(vuln[field_name], str):
                    raise TypeError(
                        f"KEV catalog entry '{field_name}' must be a string"
                    )
            due_date = vuln.get("dueDate", "")
            if not isinstance(due_date, str):
                raise TypeError("KEV catalog entry 'dueDate' must be a string")
            entry = KEVEntry(
                cve=cve,
                vendor=vuln["vendorProject"],
                product=vuln["product"],
                vulnerability_name=vuln["vulnerabilityName"],
                date_added=vuln["dateAdded"],
                short_description=vuln["shortDescription"],
                required_action=vuln["requiredAction"],
                due_date=due_date,
            )
            catalog[entry.cve] = entry

        return catalog

    def is_kev(self, cve: str) -> bool:
        """Check if CVE is in KEV catalog.

        Args:
            cve: CVE identifier (e.g., "CVE-2024-1234")

        Returns:
            True if CVE is in KEV catalog (actively exploited), False otherwise
        """
        return cve in self.catalog

    def get_entry(self, cve: str) -> KEVEntry | None:
        """Get KEV entry for CVE.

        Args:
            cve: CVE identifier

        Returns:
            KEVEntry object or None if not in catalog
        """
        return self.catalog.get(cve)

    def get_all_cves(self) -> list[str]:
        """Get all CVEs in KEV catalog.

        Returns:
            List of CVE identifiers
        """
        return list(self.catalog.keys())

    def get_catalog_metadata(self) -> dict:
        """Get KEV catalog metadata.

        Returns:
            Dictionary with catalog metadata (title, version, count, etc.)
        """
        if not self.cache_path.exists():
            return {}

        try:
            with open(self.cache_path, encoding="utf-8") as f:
                data = json.load(f)
                return {
                    "title": data.get("title", ""),
                    "catalog_version": data.get("catalogVersion", ""),
                    "date_released": data.get("dateReleased", ""),
                    "count": data.get("count", 0),
                    "total_cves": len(self.catalog),
                }
        except (OSError, json.JSONDecodeError):
            return {}

    def refresh_catalog(self) -> None:
        """Force refresh of KEV catalog regardless of cache TTL.

        Useful for ensuring catalog is up-to-date before important operations.
        """
        try:
            self._download_catalog()
        except Exception as e:  # Acceptable: KEV catalog refresh is optional — use stale cache on failure
            logger.warning("Failed to refresh KEV catalog: %s", e)
            if not self.catalog and self.cache_path.exists():
                self._load_stale_cache()

    def _is_cache_valid(self) -> bool:
        """Check if cached catalog is still valid (within TTL).

        Returns:
            True if cache is valid, False otherwise
        """
        if not self.cache_path.exists():
            return False

        cached_at = datetime.fromtimestamp(self.cache_path.stat().st_mtime, UTC)
        ttl = timedelta(days=self.CACHE_TTL_DAYS)

        return datetime.now(UTC) - cached_at < ttl

"""CISA Known Exploited Vulnerabilities catalog connector (FR-1, issue #3).

Hardened per M1: feed schema validation before normalization (schema drift
is surfaced as a log alert instead of an ingestion crash) and a daily
full-sync check comparing the feed against the kev flags in the database.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime

from .base import Connector, RawRecord

logger = logging.getLogger(__name__)

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

# Minimal contract the feed must honour for normalization to work (issue #3:
# alert on schema drift before it breaks normalization).
REQUIRED_ENTRY_FIELDS = ("cveID", "dateAdded", "vulnerabilityName")
REQUIRED_FEED_FIELDS = ("title", "catalogVersion", "vulnerabilities")

# Sync-integrity check constants.
KEV_SYNC_MIN_COUNT = 100  # a healthy catalog has thousands of entries
KEV_SYNC_MAX_MISSING_RATIO = 0.01  # tolerated missing fraction of feed entries


class KevSchemaError(Exception):
    """Raised when the KEV feed deviates from the expected schema."""


def validate_feed_schema(payload: dict) -> None:
    """Raise KevSchemaError on schema drift, before normalization runs."""
    for field in REQUIRED_FEED_FIELDS:
        if field not in payload:
            raise KevSchemaError(f"kev feed missing top-level field: {field}")
    entries = payload.get("vulnerabilities")
    if not isinstance(entries, list):
        raise KevSchemaError("kev feed 'vulnerabilities' is not a list")
    for index, entry in enumerate(entries[:10]):
        missing = [f for f in REQUIRED_ENTRY_FIELDS if not entry.get(f)]
        if missing:
            raise KevSchemaError(
                f"kev entry #{index} missing fields: {', '.join(missing)} (schema drift?)"
            )


def _parse_date(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


class KevConnector(Connector):
    name = "kev"

    def fetch(self, cves: list[str] | None = None) -> list[RawRecord] | None:
        """Return the catalog records, or None on HTTP 304 (catalog unchanged).

        The stored ETag / Last-Modified validators are re-sent as
        If-None-Match / If-Modified-Since, so an unchanged catalog costs one
        tiny 304 response instead of a full multi-MB download every cycle.
        """
        response = self._client.get(
            KEV_URL, timeout=60, headers=self._conditional_headers()
        )
        if response.status_code == 304:
            return None
        response.raise_for_status()
        self._store_validators(response)
        payload = response.json()
        validate_feed_schema(payload)
        entries = payload.get("vulnerabilities", [])
        if cves:
            wanted = set(cves)
            entries = [e for e in entries if e.get("cveID") in wanted]
        return [
            RawRecord(source="kev", external_id=e["cveID"], payload=e)
            for e in entries
            if e.get("cveID")
        ]


def sync_check(session, feed_cve_ids: set[str]) -> dict:
    """Daily full-sync check (issue #3): compare the feed set against the
    kev flags stored in the database and log discrepancies.

    Returns a summary dict: {"feed": n, "db": n, "missing_in_db": [...],
    "flagged_not_in_feed": [...], "status": "ok"|"suspicious"|"drift"}.
    """
    from sqlalchemy import select

    from ..db.models import Vulnerability

    flagged = set(
        session.scalars(select(Vulnerability.cve_id).where(Vulnerability.kev.is_(True)))
    )
    missing_in_db = sorted(feed_cve_ids - flagged)
    flagged_not_in_feed = sorted(flagged - feed_cve_ids)

    summary = {
        "feed": len(feed_cve_ids),
        "db": len(flagged),
        "missing_in_db": missing_in_db,
        "flagged_not_in_feed": flagged_not_in_feed,
        "status": "ok",
    }

    if len(feed_cve_ids) < KEV_SYNC_MIN_COUNT:
        summary["status"] = "suspicious"
        logger.warning(
            "kev sync check: feed count %d below minimum %d (feed truncated?)",
            len(feed_cve_ids),
            KEV_SYNC_MIN_COUNT,
        )
    elif missing_in_db and len(missing_in_db) / max(len(feed_cve_ids), 1) > (
        KEV_SYNC_MAX_MISSING_RATIO
    ):
        summary["status"] = "drift"
        logger.warning(
            "kev sync check DRIFT: %d feed entries not flagged in db: %s",
            len(missing_in_db),
            ", ".join(missing_in_db[:20]),
        )
    elif missing_in_db:
        logger.info(
            "kev sync check: %d feed entries not yet in db (below tolerance): %s",
            len(missing_in_db),
            ", ".join(missing_in_db[:20]),
        )
    if flagged_not_in_feed:
        logger.info(
            "kev sync check: %d db-flagged CVEs absent from the feed "
            "(entries are never removed; expected only on feed truncation)",
            len(flagged_not_in_feed),
        )
    return summary


def kev_added_at_from_payload(entry: dict) -> datetime:
    """kev_added_at source of truth: the feed's dateAdded.

    The DB merge policy (normalize._kev) only sets kev_added_at when the
    kev flag flips, so re-ingesting the same entry across restarts is
    idempotent and never overwrites the original date.
    """
    return _parse_date(entry.get("dateAdded")) or datetime.now(UTC)

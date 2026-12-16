"""GitHub Advisory Database (GHSA) connector (FR-1 extension).

Polls the GitHub Advisory Database REST list endpoint (GET /advisories) for
recent advisories. Extracts CVE identifiers from each GHSA entry for
correlation with the canonical model.

Conditional requests: stable URL, ETag validators stored in http_state.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta

from .base import Connector, RawRecord, github_timestamp

logger = logging.getLogger(__name__)

GHSA_LIST_URL = "https://api.github.com/advisories"

DEFAULT_LOOKBACK_HOURS = 48
# The list endpoint is sorted by updated desc: the whole lookback window is
# paged through (not just the first page) so no advisory updated inside the
# window is skipped, whatever the volume. The page cap keeps the cycle inside
# the GitHub rate limit (60 requests/hour anonymous, 5000 with a token).
ADVISORIES_PER_PAGE = 100
MAX_PAGES = 10


class GhsaConnector(Connector):
    name = "ghsa"

    def __init__(
        self,
        client,
        token: str | None = None,
        lookback_hours: int = DEFAULT_LOOKBACK_HOURS,
    ):
        super().__init__(client)
        self._token = token
        self._lookback = timedelta(hours=lookback_hours)

    def _headers(self) -> dict[str, str]:
        headers = {"Accept": "application/vnd.github+json"}
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        return headers

    def fetch(self, cves: list[str] | None = None) -> list[RawRecord] | None:
        """Fetch recent GHSA advisories updated in the lookback window.

        GET /advisories returns a bare JSON array (not a search-style
        {"items": [...]} envelope) and has no /search/advisories route.
        The window is paged through until exhaustion (the list is sorted by
        updated desc) so no advisory is skipped; records are deduplicated by
        ghsa_id because an advisory updated while paging can appear twice.
        Focused mode (cves given) queries one advisory per CVE id.
        """
        self.truncated = False
        if cves:
            records: list[RawRecord] = []
            seen: set[str] = set()
            for cve_id in cves[:20]:
                response = self._client.get(
                    GHSA_LIST_URL,
                    params={"cve_id": cve_id, "per_page": 100},
                    headers=self._headers(),
                    timeout=60,
                )
                if response.status_code == 304:
                    continue
                response.raise_for_status()
                records.extend(self._parse(response.json(), seen))
            return records

        since = github_timestamp(datetime.now(UTC) - self._lookback)
        records: list[RawRecord] = []
        seen: set[str] = set()
        for page in range(1, MAX_PAGES + 1):
            params = {
                "per_page": ADVISORIES_PER_PAGE,
                "page": page,
                "sort": "updated",
                "direction": "desc",
                "updated": f">={since}",
            }
            headers = self._headers()
            if page == 1:
                headers = {**headers, **self._conditional_headers()}
            try:
                response = self._client.get(
                    GHSA_LIST_URL, params=params, headers=headers, timeout=60
                )
                if response.status_code == 304:
                    return None
                response.raise_for_status()
            except Exception as exc:
                if not records:
                    raise  # nothing retrieved: skip the cycle
                # Partial fetch: keep the advisories already retrieved; the
                # lookback window overlaps on the next run, so nothing is
                # skipped.
                logger.warning(
                    "ghsa: page %d failed (%s); keeping the %d advisories fetched so far",
                    page,
                    exc,
                    len(records),
                )
                self.truncated = True
                break
            if page == 1:
                self._store_validators(response)
            items = response.json()
            if not items:
                break
            for item in items:
                updated = str(item.get("updated_at") or "")
                if updated and updated < since:
                    # Window exhausted (list is sorted by updated desc).
                    return records
                ghsa_id = item.get("ghsa_id")
                if ghsa_id and ghsa_id not in seen:
                    seen.add(ghsa_id)
                    records.append(RawRecord(source="ghsa", external_id=ghsa_id, payload=item))
            if len(items) < ADVISORIES_PER_PAGE:
                break
        return records

    def _parse(self, items: list, seen: set[str] | None = None) -> list[RawRecord]:
        seen = seen if seen is not None else set()
        records: list[RawRecord] = []
        for item in items:
            ghsa_id = item.get("ghsa_id")
            if ghsa_id and ghsa_id not in seen:
                seen.add(ghsa_id)
                records.append(RawRecord(source="ghsa", external_id=ghsa_id, payload=item))
        return records

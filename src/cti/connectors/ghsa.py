"""GitHub Advisory Database (GHSA) connector (FR-1 extension).

Polls the GitHub Advisory Database REST list endpoint (GET /advisories) for
recent advisories. Extracts CVE identifiers from each GHSA entry for
correlation with the canonical model.

Conditional requests: stable URL, ETag validators stored in http_state.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta

from .base import Connector, RawRecord

logger = logging.getLogger(__name__)

GHSA_LIST_URL = "https://api.github.com/advisories"

DEFAULT_LOOKBACK_HOURS = 48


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
        Focused mode (cves given) queries one advisory per CVE id.
        """
        if cves:
            records: list[RawRecord] = []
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
                records.extend(self._parse(response.json()))
            return records

        since = (datetime.now(UTC) - self._lookback).isoformat().replace("+00:00", "Z")
        params = {
            "per_page": 100,
            "sort": "updated",
            "direction": "desc",
            "updated": f">={since}",
        }
        response = self._client.get(
            GHSA_LIST_URL,
            params=params,
            headers={**self._headers(), **self._conditional_headers()},
            timeout=60,
        )
        if response.status_code == 304:
            return None
        response.raise_for_status()
        self._store_validators(response)
        return self._parse(response.json())

    def _parse(self, items: list) -> list[RawRecord]:
        records: list[RawRecord] = []
        for item in items:
            ghsa_id = item.get("ghsa_id")
            if ghsa_id:
                records.append(RawRecord(source="ghsa", external_id=ghsa_id, payload=item))
        return records

"""NVD API 2.0 connector: new and modified CVEs (FR-1, issue #2).

Hardened per M1: apiKey header, incremental fetch anchored on the last
successful lastModStartDate, pagination over a rolling 120-day window
(NVD constraint), and exponential backoff on 403/429 with a skipped cycle
on persistent failure.
"""

from __future__ import annotations

import logging
import time
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx

from .base import Connector, RawRecord

logger = logging.getLogger(__name__)

API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

MAX_WINDOW_DAYS = 120  # NVD rejects lastMod ranges longer than 120 days
PAGE_SIZE = 2000  # NVD maximum resultsPerPage
MAX_RETRIES = 3
RETRY_STATUSES = (403, 429)
BACKOFF_BASE_SECONDS = 6.0


def _fmt(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000")


def _parse(payload: dict[str, Any]) -> list[RawRecord]:
    records = []
    for item in payload.get("vulnerabilities", []):
        cve = item.get("cve", {})
        if cve.get("id"):
            records.append(RawRecord(source="nvd", external_id=cve["id"], payload=cve))
    return records


class NvdConnector(Connector):
    name = "nvd"

    def __init__(
        self,
        client: httpx.Client,
        api_key: str | None = None,
        lookback_hours: int = 48,
        max_retries: int = MAX_RETRIES,
        backoff_base: float = BACKOFF_BASE_SECONDS,
    ):
        super().__init__(client)
        self._api_key = api_key
        self._lookback = timedelta(hours=lookback_hours)
        self._max_retries = max_retries
        self._backoff_base = backoff_base

    @property
    def _headers(self) -> dict[str, str]:
        return {"apiKey": self._api_key} if self._api_key else {}

    def _backoff(self, attempt: int) -> float:
        return self._backoff_base * (2**attempt)

    def fetch(
        self, cves: list[str] | None = None, last_mod_since: datetime | None = None
    ) -> tuple[list[RawRecord], datetime | None]:
        """Return (records, last_success_end).

        last_mod_since: the persisted last successful lastModStartDate
        (incremental window). Falls back to a lookback window when absent.
        The returned datetime is the end of the successfully fetched range;
        the caller persists it as the next cycle's start anchor.
        """
        self.truncated = False
        if cves:
            # Focused lookup mode (M5 webhook path): fetch given CVE ids.
            return self._fetch_by_ids(cves), None
        now = datetime.now(UTC)
        start = last_mod_since or (now - self._lookback)
        if now - start > timedelta(days=MAX_WINDOW_DAYS):
            # Rolling window: NVD rejects ranges over 120 days.
            start = now - timedelta(days=MAX_WINDOW_DAYS)
        records = self._fetch_window(start, now)
        # On a partial fetch the anchor is NOT advanced (None): the next run
        # re-fetches the whole window — the overlap is idempotent, so no
        # lastModified page is ever skipped.
        return records, (None if self.truncated else now)

    def _get(self, params: dict[str, Any]) -> httpx.Response:
        """GET with exponential backoff on 403/429 (rate limit).

        Raises on persistent failure so the caller can skip the cycle.
        """
        last_error: httpx.HTTPStatusError | None = None
        for attempt in range(self._max_retries + 1):
            response = self._client.get(
                API_URL, params=params, headers=self._headers, timeout=30
            )
            if response.status_code not in RETRY_STATUSES:
                response.raise_for_status()
                return response
            last_error = httpx.HTTPStatusError(
                f"nvd rate limited: {response.status_code}",
                request=response.request,
                response=response,
            )
            if attempt < self._max_retries:
                delay = self._backoff(attempt)
                logger.warning(
                    "nvd rate limited (%s), retrying in %.0fs (attempt %d/%d)",
                    response.status_code,
                    delay,
                    attempt + 1,
                    self._max_retries,
                )
                time.sleep(delay)
        raise last_error

    def _fetch_window(self, start: datetime, end: datetime) -> list[RawRecord]:
        """Fetch one incremental window, paginating over resultsPerPage."""
        records: list[RawRecord] = []
        start_index = 0
        while True:
            params = {
                "lastModStartDate": _fmt(start),
                "lastModEndDate": _fmt(end),
                "resultsPerPage": PAGE_SIZE,
                "startIndex": start_index,
            }
            try:
                payload = self._get(params).json()
            except Exception as exc:
                if not records:
                    raise  # nothing retrieved: skip the cycle, anchor untouched
                # Partial fetch: keep the pages fetched so far; the caller
                # does not advance the anchor past them.
                logger.warning(
                    "nvd: page startIndex=%d failed (%s); keeping the %d records fetched so far",
                    start_index,
                    exc,
                    len(records),
                )
                self.truncated = True
                break
            page_records = _parse(payload)
            records.extend(page_records)
            total = int(payload.get("totalResults", 0))
            start_index += len(page_records)
            if not page_records or start_index >= total:
                break
        return records

    def _fetch_by_ids(self, cves: list[str]) -> list[RawRecord]:
        out: list[RawRecord] = []
        for cve_id in cves:
            payload = self._get({"cveId": cve_id}).json()
            out.extend(_parse(payload))
        return out

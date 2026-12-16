"""Ubuntu Security CVE API connector (ubuntu.com/security/cves.json).

Polls the Ubuntu CVE tracker for one release (CTI_UBUNTU_RELEASE, default
"resolute"), sorted by updated_at descending, resuming from the persisted
cursor (the oldest updated_at processed by a previous run) so no CVE update
is skipped between polls. The API sends no ETag/Last-Modified (only
cache-control), so conditional requests do not apply: the cursor is the only
incremental mechanism.

Differential paging: the feed is sorted by updated_at desc, so the fetch
stops at the first CVE already processed and not updated since the cursor
(strictly older than it) instead of paging through the whole feed — a steady
state cycle is a single page. Records tied exactly on the cursor timestamp
are still re-processed (idempotent upsert), so a tie split across a page
boundary can never be skipped (no holes). Pages are capped per cycle
(MAX_PAGES_PER_CYCLE); a page that fails after earlier pages succeeded does
not abort the run: the records fetched so far are returned with
`truncated=True`, the cursor only advances over them, and the next run
resumes right below it.
"""

from __future__ import annotations

import logging
import time
from datetime import UTC, datetime

import httpx

from .base import Connector, RawRecord

logger = logging.getLogger(__name__)

UBUNTU_CVES_URL = "https://ubuntu.com/security/cves.json"
# The API rejects limit > 20 with 422 ("Must be greater than or equal to 1
# and less than or equal to 20"), so page size is capped at 20.
PAGE_LIMIT = 20
MAX_PAGES_PER_CYCLE = 100  # 100 * 20 = 2000 CVE records max per 30-min cycle

# Ubuntu source packages that map to the linux_kernel CPE so kernel CVEs
# match inventory assets declaring cpe:2.3:o:linux:linux_kernel.
KERNEL_SOURCE_PACKAGES = {"linux", "linux-signed", "linux-meta"}


def _parse_ts(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(UTC).replace(tzinfo=None)
    return parsed


class UbuntuConnector(Connector):
    name = "ubuntu"

    def __init__(self, client, release: str | None = None):
        super().__init__(client)
        if release is None:
            from ..config import get_settings

            release = get_settings().ubuntu_release
        self.release = release

    def _page(self, offset: int) -> dict:
        """One list page, with a single retry on transient 5xx / network
        errors (the API sits behind a gateway that now and then answers 504)."""
        params = {
            "version": self.release,
            "sort_by": "updated",
            "order": "descending",
            "limit": PAGE_LIMIT,
            "offset": offset,
        }
        last_error: Exception | None = None
        for attempt in range(2):
            try:
                response = self._client.get(UBUNTU_CVES_URL, params=params, timeout=60)
            except httpx.HTTPError as exc:
                last_error = exc
            else:
                if response.is_success:
                    return response.json()
                last_error = httpx.HTTPStatusError(
                    f"ubuntu: HTTP {response.status_code}",
                    request=response.request,
                    response=response,
                )
                if response.status_code < 500:
                    raise last_error  # client error (e.g. 422): retrying is pointless
            if attempt == 0:
                logger.warning(
                    "ubuntu: page offset=%d failed (%s), retrying once", offset, last_error
                )
                time.sleep(2)
        raise last_error  # type: ignore[misc]

    def fetch(self, cves: list[str] | None = None) -> list[RawRecord] | None:
        """Return new raw records since the cursor. `cves` = focus list (one
        per-CVE endpoint call each)."""
        self.truncated = False
        if cves:
            records = []
            for cve_id in cves:
                response = self._client.get(
                    f"{UBUNTU_CVES_URL}/{cve_id.upper()}.json", timeout=30
                )
                if response.status_code == 404:
                    continue
                response.raise_for_status()
                records.append(
                    RawRecord(source="ubuntu", external_id=cve_id.upper(), payload=response.json())
                )
            return records

        records: list[RawRecord] = []
        offset = 0
        oldest_new: tuple[datetime, str] | None = None
        cursor_ts = _parse_ts(self.cursor) if self.cursor else None
        for _ in range(MAX_PAGES_PER_CYCLE):
            try:
                data = self._page(offset)
            except Exception as exc:
                if not records:
                    raise  # nothing retrieved: skip the cycle, cursor untouched
                # Partial fetch: keep what was retrieved, do not advance the
                # cursor past it — the next run resumes right below it.
                logger.warning(
                    "ubuntu: page offset=%d failed (%s); keeping the %d records "
                    "fetched so far, next run resumes below cursor=%s",
                    offset,
                    exc,
                    len(records),
                    self.cursor,
                )
                self.truncated = True
                break
            batch = data.get("cves", [])
            if not batch:
                break
            stop = False
            for cve in batch:
                cve_id = cve.get("id")
                if not cve_id:
                    continue
                updated_raw = cve.get("updated_at")
                updated = _parse_ts(updated_raw)
                if cursor_ts is not None and updated is not None and updated < cursor_ts:
                    # Sorted desc: this CVE and everything below it were already
                    # fetched and not updated since the cursor — stop here
                    # instead of paging through the whole feed. Strict `<`:
                    # records tied on the cursor timestamp are still
                    # re-processed (idempotent upsert) so a tie split across a
                    # page boundary can never be skipped (no holes).
                    stop = True
                    break
                records.append(RawRecord(source="ubuntu", external_id=cve_id, payload=cve))
                # cursor = oldest updated_at processed this run, so the next run
                # resumes just below it without skipping anything
                if updated is not None and (oldest_new is None or updated < oldest_new[0]):
                    oldest_new = (updated, updated_raw)
            if stop:
                break
            if len(batch) < PAGE_LIMIT:
                break
            offset += PAGE_LIMIT
        if oldest_new is not None:
            self.cursor = oldest_new[1]
        logger.info(
            "ubuntu: %d new/updated CVE records for %s (cursor=%s%s)",
            len(records),
            self.release,
            self.cursor,
            ", truncated" if self.truncated else "",
        )
        return records

"""Ubuntu Security CVE API connector (ubuntu.com/security/cves.json).

Polls the Ubuntu CVE tracker for one release (CTI_UBUNTU_RELEASE, default
"resolute"), sorted by updated_at descending, resuming from the persisted
cursor (the oldest updated_at processed by a previous run) so no CVE update
is skipped between polls. The API sends no ETag/Last-Modified (only
cache-control), so conditional requests do not apply: the cursor is the only
incremental mechanism. Pages are capped per cycle (MAX_PAGES_PER_CYCLE) and a
truncated cycle resumes on the next run because the cursor only advances over
processed records.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime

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
        response = self._client.get(
            UBUNTU_CVES_URL,
            params={
                "version": self.release,
                "sort_by": "updated",
                "order": "descending",
                "limit": PAGE_LIMIT,
                "offset": offset,
            },
            timeout=60,
        )
        response.raise_for_status()
        return response.json()

    def fetch(self, cves: list[str] | None = None) -> list[RawRecord] | None:
        """Return new raw records since the cursor. `cves` = focus list (one
        per-CVE endpoint call each)."""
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
        for _ in range(MAX_PAGES_PER_CYCLE):
            data = self._page(offset)
            batch = data.get("cves", [])
            if not batch:
                break
            page_has_new = False
            for cve in batch:
                cve_id = cve.get("id")
                if not cve_id:
                    continue
                updated_raw = cve.get("updated_at")
                updated = _parse_ts(updated_raw)
                if self.cursor and updated is not None:
                    cursor_ts = _parse_ts(self.cursor)
                    if cursor_ts is not None and updated <= cursor_ts:
                        continue  # already processed by a previous run
                records.append(RawRecord(source="ubuntu", external_id=cve_id, payload=cve))
                page_has_new = True
                # cursor = oldest updated_at processed this run, so the next run
                # resumes just below it without skipping anything
                if updated is not None and (oldest_new is None or updated < oldest_new[0]):
                    oldest_new = (updated, updated_raw)
            if not page_has_new:
                break  # sorted desc: the rest of the feed is older than the cursor
            if len(batch) < PAGE_LIMIT:
                break
            offset += PAGE_LIMIT
        if oldest_new is not None:
            self.cursor = oldest_new[1]
        logger.info(
            "ubuntu: %d new/updated CVE records for %s (cursor=%s)",
            len(records),
            self.release,
            self.cursor,
        )
        return records

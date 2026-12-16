"""FIRST EPSS connector (FR-1): daily exploitation probability scores."""

from __future__ import annotations

import logging

from .base import Connector, RawRecord

logger = logging.getLogger(__name__)

EPSS_URL = "https://api.first.org/data/v1/epss"


class EpssConnector(Connector):
    name = "epss"

    def fetch(self, cves: list[str] | None = None) -> list[RawRecord]:
        self.truncated = False
        if not cves:
            return []
        records: list[RawRecord] = []
        for chunk_start in range(0, len(cves), 100):
            chunk = cves[chunk_start : chunk_start + 100]
            try:
                response = self._client.get(EPSS_URL, params={"cve": ",".join(chunk)}, timeout=30)
                response.raise_for_status()
            except Exception as exc:
                if not records:
                    raise  # nothing retrieved: skip the cycle
                # Partial fetch: keep the chunks already fetched; EPSS has no
                # cursor and re-queries the full CVE list on the next daily
                # run, so the failed chunks are retried then.
                logger.warning(
                    "epss: chunk at %d failed (%s); keeping the %d records fetched so far",
                    chunk_start,
                    exc,
                    len(records),
                )
                self.truncated = True
                break
            for entry in response.json().get("data", []):
                records.append(
                    RawRecord(source="epss", external_id=entry["cve"], payload=entry)
                )
        return records

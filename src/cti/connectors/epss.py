"""FIRST EPSS connector (FR-1): daily exploitation probability scores."""

from __future__ import annotations

from .base import Connector, RawRecord

EPSS_URL = "https://api.first.org/data/v1/epss"


class EpssConnector(Connector):
    name = "epss"

    def fetch(self, cves: list[str] | None = None) -> list[RawRecord]:
        if not cves:
            return []
        records: list[RawRecord] = []
        for chunk_start in range(0, len(cves), 100):
            chunk = cves[chunk_start : chunk_start + 100]
            response = self._client.get(EPSS_URL, params={"cve": ",".join(chunk)}, timeout=30)
            response.raise_for_status()
            for entry in response.json().get("data", []):
                records.append(
                    RawRecord(source="epss", external_id=entry["cve"], payload=entry)
                )
        return records

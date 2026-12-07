"""OSV.dev connector (FR-1): package-level advisories for inventory packages."""

from __future__ import annotations

from .base import Connector, RawRecord

QUERY_BATCH_URL = "https://api.osv.dev/v1/querybatch"
VULN_URL = "https://api.osv.dev/v1/vulns"


class OsvConnector(Connector):
    name = "osv"

    def fetch(
        self, cves: list[str] | None = None, packages: list[dict] | None = None
    ) -> list[RawRecord]:
        """packages: [{"name": ..., "ecosystem": ...}] taken from the inventory."""
        if not packages:
            return []
        batch = {"queries": [{"package": p} for p in packages]}
        response = self._client.post(QUERY_BATCH_URL, json=batch, timeout=60)
        response.raise_for_status()
        records: list[RawRecord] = []
        for result in response.json().get("results", []):
            for vuln_id in result.get("vulns", []):
                detail = self._client.get(f"{VULN_URL}/{vuln_id}", timeout=30)
                detail.raise_for_status()
                records.append(
                    RawRecord(source="osv", external_id=vuln_id, payload=detail.json())
                )
        return records

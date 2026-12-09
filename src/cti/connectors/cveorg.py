"""CVE.org (CVE List / CVE Services) connector (FR-1 extension).

Polls the official CVE Project CVE List JSON feed for recently published
or modified CVE records. This is the CNA source of truth, faster than NVD
for newly assigned CVEs.

Conditional requests: the cvelistV5 git repo provides ETag via GitHub API;
the JSON feed at cve.org provides Last-Modified validators stored in http_state.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta

from .base import Connector, RawRecord

logger = logging.getLogger(__name__)

# CVE List v5 recent-changes feed (JSON, updated every 2 minutes by CVE Project).
CVEORG_RECENT_URL = "https://cveawg.mitre.org/api/cve/CVE-2026"
# Alternative: cvelistV5 GitHub repo recent commits via GitHub API.
CVELIST_REPO_API = "https://api.github.com/repos/CVEProject/cvelistV5/commits"

DEFAULT_LOOKBACK_HOURS = 48


class CveOrgConnector(Connector):
    name = "cveorg"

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
        headers = {"Accept": "application/json"}
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        return headers

    def fetch(self, cves: list[str] | None = None) -> list[RawRecord] | None:
        """Fetch recently modified CVE records from cvelistV5 via GitHub API.

        Uses the cvelistV5 repo commits endpoint filtered by the lookback window,
        then fetches each modified CVE JSON file. For focused mode (cves given),
        fetches those specific CVE records directly.
        """
        if cves:
            records: list[RawRecord] = []
            for cve_id in cves[:50]:
                url = f"https://cveawg.mitre.org/api/cve/{cve_id}"
                try:
                    response = self._client.get(url, headers=self._headers(), timeout=30)
                    if response.status_code == 200:
                        records.append(
                            RawRecord(source="cveorg", external_id=cve_id, payload=response.json())
                        )
                except Exception as exc:
                    logger.warning("cveorg fetch %s failed: %s", cve_id, exc)
            return records

        since = (datetime.now(UTC) - self._lookback).isoformat().replace("+00:00", "Z")
        params = {"since": since, "per_page": 100}
        response = self._client.get(
            CVELIST_REPO_API,
            params=params,
            headers={**self._headers(), **self._conditional_headers()},
            timeout=60,
        )
        if response.status_code == 304:
            return None
        response.raise_for_status()
        self._store_validators(response)

        commits = response.json()
        records: list[RawRecord] = []
        seen_cves: set[str] = set()
        for commit in commits:
            for file in commit.get("files", []):
                path = file.get("filename", "")
                if not path.startswith("cves/") or not path.endswith(".json"):
                    continue
                cve_id = path.split("/")[-1].replace(".json", "").upper()
                if not cve_id.startswith("CVE-") or cve_id in seen_cves:
                    continue
                seen_cves.add(cve_id)
                url = f"https://cveawg.mitre.org/api/cve/{cve_id}"
                try:
                    detail = self._client.get(url, headers=self._headers(), timeout=30)
                    if detail.status_code == 200:
                        records.append(
                            RawRecord(source="cveorg", external_id=cve_id, payload=detail.json())
                        )
                except Exception as exc:
                    logger.warning("cveorg detail %s failed: %s", cve_id, exc)
        return records

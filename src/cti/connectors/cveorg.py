"""CVE.org (CVE List v5) connector (FR-1 extension).

Polls the official CVE Project cvelistV5 repo for recently modified CVE
records, then fetches each CNA source-of-truth record from cveawg.mitre.org.
Faster than NVD for newly assigned CVEs.

Conditional requests: the GitHub API commits list provides ETag validators
stored in http_state.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta

from .base import Connector, RawRecord

logger = logging.getLogger(__name__)

CVELIST_REPO_API = "https://api.github.com/repos/CVEProject/cvelistV5/commits"
CVE_DETAIL_URL = "https://cveawg.mitre.org/api/cve/{cve_id}"

DEFAULT_LOOKBACK_HOURS = 48
# The commits list endpoint does not return per-commit files: each recent
# commit must be fetched individually, so both the commit and the CVE detail
# counts are capped to keep the cycle bounded (and inside the GitHub rate
# limit, which is 60 requests/hour anonymous).
MAX_COMMITS_PER_CYCLE = 30
MAX_CVE_DETAILS = 200
MAX_FOCUSED_CVES = 50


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
        """Fetch recently modified CVE records from cvelistV5 via the GitHub API.

        Lists recent commits, resolves each commit's changed files through the
        single-commit endpoint, then fetches each modified CVE record from
        cveawg.mitre.org. Focused mode (cves given) fetches those specific CVE
        records directly.
        """
        if cves:
            return self._fetch_cves(cves[:MAX_FOCUSED_CVES])

        since = (datetime.now(UTC) - self._lookback).isoformat().replace("+00:00", "Z")
        params = {"since": since, "per_page": MAX_COMMITS_PER_CYCLE}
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

        cve_ids = self._recent_cve_ids(response.json())
        return self._fetch_cves(cve_ids)

    def _recent_cve_ids(self, commits: list) -> list[str]:
        cve_ids: list[str] = []
        seen: set[str] = set()
        for commit in commits[:MAX_COMMITS_PER_CYCLE]:
            if len(cve_ids) >= MAX_CVE_DETAILS:
                break
            sha = commit.get("sha")
            if not sha:
                continue
            try:
                detail = self._client.get(
                    f"{CVELIST_REPO_API}/{sha}", headers=self._headers(), timeout=30
                )
            except Exception as exc:
                logger.warning("cveorg commit %s failed: %s", sha, exc)
                continue
            if detail.status_code != 200:
                continue
            for file in detail.json().get("files", []) or []:
                path = file.get("filename", "")
                if not path.startswith("cves/") or not path.endswith(".json"):
                    continue
                cve_id = path.split("/")[-1].replace(".json", "").upper()
                if cve_id.startswith("CVE-") and cve_id not in seen:
                    seen.add(cve_id)
                    cve_ids.append(cve_id)
                    if len(cve_ids) >= MAX_CVE_DETAILS:
                        break
        return cve_ids

    def _fetch_cves(self, cve_ids: list[str]) -> list[RawRecord]:
        records: list[RawRecord] = []
        for cve_id in cve_ids:
            url = CVE_DETAIL_URL.format(cve_id=cve_id)
            try:
                response = self._client.get(url, headers=self._headers(), timeout=30)
                if response.status_code == 200:
                    records.append(
                        RawRecord(source="cveorg", external_id=cve_id, payload=response.json())
                    )
            except Exception as exc:
                logger.warning("cveorg fetch %s failed: %s", cve_id, exc)
        return records

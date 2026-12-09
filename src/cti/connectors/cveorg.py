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
# The commits list is paginated (100 per page) until the persisted cursor
# (last commit processed by a previous run), so no commit is ever skipped
# between two polls, whatever the volume of cvelistV5. The commits list
# endpoint does not return per-commit files: each new commit must be fetched
# individually, so the list pages, commit and CVE detail counts are all
# capped to keep the cycle bounded (and inside the GitHub rate limit, which
# is 60 requests/hour anonymous, 5000 with a token). When a cap truncates
# the backlog, the cursor only advances over the processed commits and the
# next run resumes right after them. The lookback window is a safety net for
# the first run or after a state loss (a gap longer than the window is
# covered by NVD anyway).
COMMITS_PER_PAGE = 100
MAX_LIST_PAGES = 10
MAX_COMMITS_PER_CYCLE = 100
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

        Lists commits newer than the persisted cursor (paginated until the
        cursor is reached), resolves each commit's changed files through the
        single-commit endpoint, then fetches each modified CVE record from
        cveawg.mitre.org. The cursor is advanced only over the commits
        actually processed, so a truncated cycle is resumed on the next run.
        Focused mode (cves given) fetches those specific CVE records directly.
        """
        if cves:
            return self._fetch_cves(cves[:MAX_FOCUSED_CVES])

        since = (datetime.now(UTC) - self._lookback).isoformat().replace("+00:00", "Z")
        new_shas = self._list_new_commit_shas(since)
        if new_shas is None:
            return None  # HTTP 304
        if not new_shas:
            return []
        # Oldest first so the cursor advances monotonically even when a cap
        # truncates the backlog.
        cve_ids, last_processed = self._collect_cve_ids(list(reversed(new_shas)))
        if last_processed:
            self.cursor = last_processed
        return self._fetch_cves(cve_ids)

    def _list_new_commit_shas(self, since: str) -> list[str] | None:
        """SHAs of commits newer than the persisted cursor, most recent first.

        Pages through the commits list until the cursor is reached, the
        lookback window is exhausted, or the page cap is hit. Returns None
        on HTTP 304 (list unchanged since the last successful fetch).
        """
        new_shas: list[str] = []
        for page in range(1, MAX_LIST_PAGES + 1):
            params = {"since": since, "per_page": COMMITS_PER_PAGE, "page": page}
            headers = self._headers()
            if page == 1:
                headers = {**headers, **self._conditional_headers()}
            response = self._client.get(
                CVELIST_REPO_API, params=params, headers=headers, timeout=60
            )
            if response.status_code == 304:
                return None
            response.raise_for_status()
            if page == 1:
                self._store_validators(response)
            commits = response.json()
            if not commits:
                break
            for commit in commits:
                sha = commit.get("sha")
                if not sha:
                    continue
                if sha == self.cursor:
                    return new_shas
                new_shas.append(sha)
            if len(commits) < COMMITS_PER_PAGE:
                break
        return new_shas

    def _collect_cve_ids(self, shas_oldest_first: list[str]) -> tuple[list[str], str | None]:
        """Resolve each commit's changed files to CVE ids (deduplicated, capped).

        Returns (cve_ids, last_processed_sha). Stops at the commit cap, the
        CVE cap, or the first commit whose detail fetch fails: the cursor is
        never advanced past an unprocessed commit, so the next run retries it.
        """
        cve_ids: list[str] = []
        seen: set[str] = set()
        processed = 0
        last_processed: str | None = None
        for sha in shas_oldest_first:
            if processed >= MAX_COMMITS_PER_CYCLE or len(cve_ids) >= MAX_CVE_DETAILS:
                break
            try:
                detail = self._client.get(
                    f"{CVELIST_REPO_API}/{sha}", headers=self._headers(), timeout=30
                )
            except Exception as exc:
                logger.warning("cveorg commit %s failed: %s", sha, exc)
                break
            if detail.status_code != 200:
                logger.warning("cveorg commit %s returned %s", sha, detail.status_code)
                break
            processed += 1
            last_processed = sha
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
        return cve_ids, last_processed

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

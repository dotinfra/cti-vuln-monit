"""Connector base classes (FR-1)."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime

import httpx


def github_timestamp(dt: datetime) -> str:
    """ISO 8601 timestamp accepted by the GitHub API date filters (the `updated`
    / `since` query params reject microseconds with HTTP 422)."""
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class RawRecord:
    source: str
    external_id: str
    payload: dict = field(default_factory=dict)


class Connector(ABC):
    """Poll-based source connector. fetch() must be idempotent on (source, external_id).

    Conditional requests: connectors with a stable URL keep their HTTP
    validators (ETag / Last-Modified) in `http_state`, persisted by the
    caller in connector_state between runs. fetch() re-sends them as
    If-None-Match / If-Modified-Since and returns None on HTTP 304: the
    payload is unchanged since the last successful fetch, so re-downloading
    it would be pure bandwidth waste.

    Cursor: connectors whose upstream is a stream of events (not a snapshot)
    keep in `cursor` the id of the last event processed. The caller persists
    it in connector_state between runs so a poll never skips events,
    whatever the volume accumulated between two runs.

    Partial fetches: a paged connector whose page/request fails mid-iteration
    does not raise if it already collected records — it sets `truncated = True`,
    returns the records collected so far (the caller still processes them) and
    only advances its cursor/anchor over those records, so the next run resumes
    right after them without skipping anything (no holes). If the very first
    request fails (nothing retrieved), fetch() still raises and the caller
    skips the cycle with the cursor/anchor untouched. `truncated` is reset at
    the start of every fetch().
    """

    name: str = "base"

    def __init__(self, client: httpx.Client, http_state: dict | None = None):
        self._client = client
        self.http_state: dict = http_state or {}
        self.cursor: str | None = None
        self.truncated: bool = False

    def _conditional_headers(self) -> dict[str, str]:
        """If-None-Match / If-Modified-Since built from the stored validators."""
        headers = {}
        if self.http_state.get("etag"):
            headers["If-None-Match"] = self.http_state["etag"]
        if self.http_state.get("last_modified"):
            headers["If-Modified-Since"] = self.http_state["last_modified"]
        return headers

    def _store_validators(self, response: httpx.Response) -> None:
        """Persist the validators of a non-304 response. Absent headers clear
        the stored value: a server that stops sending them must not keep us
        sending stale validators."""
        self.http_state["etag"] = response.headers.get("etag")
        self.http_state["last_modified"] = response.headers.get("last-modified")

    @abstractmethod
    def fetch(self, cves: list[str] | None = None) -> list[RawRecord] | None:
        """Return new raw records, or None on HTTP 304 (not modified).
        cves: optional focus list (EPSS, OSV)."""

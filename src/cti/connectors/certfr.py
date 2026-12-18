"""CERT-FR (ANSSI) RSS connector: alerts, advisories, and bulletins (FR-1).

Conditional requests: per-feed ETag / Last-Modified validators are kept in
`http_state` (persisted by the caller in connector_state) and passed to
feedparser, which sends them as If-None-Match / If-Modified-Since. A feed
answered with HTTP 304 is skipped: its entries are unchanged and already
ingested (idempotent on source + external_id).
"""

from __future__ import annotations

import logging

import feedparser

from .base import Connector, RawRecord

logger = logging.getLogger(__name__)

FEEDS = {
    "alerte": "https://www.cert.ssi.gouv.fr/alerte/feed/",
    "avis": "https://www.cert.ssi.gouv.fr/avis/feed/",
    "actualite": "https://www.cert.ssi.gouv.fr/actualite/feed/",
}


class CertFrConnector(Connector):
    name = "certfr"

    def fetch(self, cves: list[str] | None = None) -> list[RawRecord] | None:
        self.truncated = False
        records: list[RawRecord] = []
        for kind, url in FEEDS.items():
            state = self.http_state.get(kind) or {}
            try:
                feed = feedparser.parse(
                    url, etag=state.get("etag"), modified=state.get("modified")
                )
            except Exception as exc:
                # One feed failing must not discard the others; its validators
                # are left untouched so the next run re-fetches it fully.
                logger.warning(
                    "certfr %s feed failed (%s); keeping previous validators, retried next run",
                    kind,
                    exc,
                )
                self.truncated = True
                continue
            status = feed.get("status")
            if isinstance(status, int) and status >= 500:
                # Failed feed: keep the previous validators untouched so the
                # next run re-fetches it fully.
                logger.warning(
                    "certfr %s feed answered HTTP %s; keeping previous validators, "
                    "retried next run",
                    kind,
                    status,
                )
                self.truncated = True
                continue
            if feed.get("etag") or feed.get("modified"):
                self.http_state[kind] = {
                    "etag": feed.get("etag"),
                    "modified": feed.get("modified"),
                }
            if status == 304:
                logger.debug("certfr %s: 304 not modified, skipping feed", kind)
                continue
            for entry in feed.entries:
                external_id = entry.get("id") or entry.get("link") or entry.get("title", "")
                if not external_id:
                    continue
                payload = {
                    "kind": kind,
                    "title": entry.get("title", ""),
                    "summary": entry.get("summary", ""),
                    "link": entry.get("link", ""),
                    "published": entry.get("published", ""),
                }
                record = RawRecord(
                    source="certfr", external_id=f"{kind}:{external_id}", payload=payload
                )
                records.append(record)
        return records

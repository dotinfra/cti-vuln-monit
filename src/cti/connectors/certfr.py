"""CERT-FR (ANSSI) RSS connector: alertes, avis and bulletins (FR-1).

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
        records: list[RawRecord] = []
        for kind, url in FEEDS.items():
            state = self.http_state.get(kind) or {}
            feed = feedparser.parse(
                url, etag=state.get("etag"), modified=state.get("modified")
            )
            if feed.get("etag") or feed.get("modified"):
                self.http_state[kind] = {
                    "etag": feed.get("etag"),
                    "modified": feed.get("modified"),
                }
            if feed.get("status") == 304:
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

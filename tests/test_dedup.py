"""Ingestion dedup / idempotence tests (FR-2 merge policy).

Replaying the same raw records (re-poll, cursor retry, multi-page overlap)
must never create duplicate vulnerabilities or source records: one
Vulnerability per CVE id, one SourceRecord per (source, external_id).
"""

from __future__ import annotations

import pytest
from sqlalchemy import func, select

from cti.connectors.base import RawRecord
from cti.db import get_engine, init_db, make_session_factory
from cti.db.models import SourceRecord, Vulnerability
from cti.pipeline.normalize import upsert_vulnerability

CVE_ID = "CVE-2026-124275"

GHSA_RECORD = RawRecord(
    source="ghsa",
    external_id="GHSA-xxxx-yyyy-zzzz",
    payload={
        "ghsa_id": "GHSA-xxxx-yyyy-zzzz",
        "identifiers": [{"type": "CVE", "value": CVE_ID}],
        "summary": "kube-apiserver RCE via data race",
        "severity": "high",
    },
)

CVEORG_RECORD = RawRecord(
    source="cveorg",
    external_id=CVE_ID,
    payload={
        "cve": {
            "id": CVE_ID,
            "descriptions": [{"lang": "en", "value": "kube-apiserver RCE via data race"}],
            "published": "2026-12-09T01:21:41.590Z",
        }
    },
)


@pytest.fixture()
def session(tmp_path):
    engine = get_engine(str(tmp_path / "dedup.db"))
    init_db(engine)
    factory = make_session_factory(engine)
    with factory() as db_session:
        yield db_session


def _counts(session) -> tuple[int, int]:
    vulns = session.scalar(select(func.count(Vulnerability.id)))
    srcs = session.scalar(select(func.count(SourceRecord.id)))
    return vulns, srcs


def test_upsert_same_record_twice_is_idempotent(session):
    upsert_vulnerability(session, GHSA_RECORD)
    upsert_vulnerability(session, GHSA_RECORD)
    session.commit()
    assert _counts(session) == (1, 1)


def test_multiple_sources_same_cve_share_one_vulnerability(session):
    upsert_vulnerability(session, GHSA_RECORD)
    upsert_vulnerability(session, CVEORG_RECORD)
    upsert_vulnerability(session, CVEORG_RECORD)
    session.commit()
    assert _counts(session) == (1, 2)
    srcs = session.scalars(select(SourceRecord)).all()
    assert {(s.source, s.external_id) for s in srcs} == {
        ("ghsa", "GHSA-xxxx-yyyy-zzzz"),
        ("cveorg", CVE_ID),
    }

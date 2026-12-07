"""KEV connector tests (FR-1, issue #3): schema validation, full-sync
check, and kev_added_at idempotency across restarts."""

import httpx
import pytest
import respx
from sqlalchemy import select

from cti.connectors.base import RawRecord
from cti.connectors.kev import (
    KEV_URL,
    KevConnector,
    KevSchemaError,
    kev_added_at_from_payload,
    sync_check,
    validate_feed_schema,
)
from cti.db import get_engine, init_db, make_session_factory
from cti.db.models import ConnectorState, Vulnerability
from cti.pipeline.normalize import upsert_vulnerability


def entry(cve_id="CVE-2026-109618", date_added="2026-10-21T00:00:00.000Z"):
    return {
        "cveID": cve_id,
        "vendorProject": "PHP",
        "product": "PHP",
        "vulnerabilityName": "PHP2Shell RCE",
        "dateAdded": date_added,
        "shortDescription": "Pre-auth RCE over HTTP.",
        "requiredAction": "Patch",
        "dueDate": "2026-11-04",
        "knownRansomwareCampaignUse": "Unknown",
        "notes": "",
        "cwes": [],
    }


def feed(entries=None, count=None):
    entries = entries if entries is not None else [entry()]
    return {
        "title": "CISA Catalog of Known Exploited Vulnerabilities",
        "catalogVersion": "2026.10.23",
        "count": count if count is not None else len(entries),
        "dateReleased": "2026-10-23T00:00:00.000Z",
        "vulnerabilities": entries,
    }


def test_validate_accepts_current_schema():
    validate_feed_schema(feed())


def test_validate_rejects_missing_top_level_field():
    payload = feed()
    del payload["catalogVersion"]
    with pytest.raises(KevSchemaError, match="catalogVersion"):
        validate_feed_schema(payload)


def test_validate_rejects_entry_schema_drift():
    bad = entry()
    del bad["dateAdded"]
    with pytest.raises(KevSchemaError, match="dateAdded"):
        validate_feed_schema(feed([bad]))


@respx.mock
def test_fetch_parses_entries():
    respx.get(KEV_URL).mock(return_value=httpx.Response(200, json=feed()))
    records = KevConnector(httpx.Client()).fetch()
    assert [r.external_id for r in records] == ["CVE-2026-109618"]


@respx.mock
def test_fetch_raises_on_schema_drift_before_ingestion():
    respx.get(KEV_URL).mock(return_value=httpx.Response(200, json={"unexpected": []}))
    connector = KevConnector(httpx.Client())
    with pytest.raises(KevSchemaError):
        connector.fetch()


@respx.mock
def test_fetch_focus_mode_filters():
    respx.get(KEV_URL).mock(
        return_value=httpx.Response(
            200, json=feed([entry("CVE-1"), entry("CVE-2")])
        )
    )
    records = KevConnector(httpx.Client()).fetch(cves=["CVE-2"])
    assert [r.external_id for r in records] == ["CVE-2"]


@respx.mock
def test_fetch_stores_validators_and_304_returns_none():
    """Conditional requests: a 200 stores ETag/Last-Modified in http_state;
    the next fetch re-sends them as If-None-Match/If-Modified-Since and a
    304 answer returns None (nothing to ingest)."""
    route = respx.get(KEV_URL).mock(
        side_effect=[
            httpx.Response(
                200,
                json=feed(),
                headers={
                    "ETag": '"kev-2026.10.23"',
                    "Last-Modified": "Thu, 23 Oct 2026 00:00:00 GMT",
                },
            ),
            httpx.Response(304),
        ]
    )
    connector = KevConnector(httpx.Client())
    records = connector.fetch()
    assert records is not None and [r.external_id for r in records] == ["CVE-2026-109618"]
    assert connector.http_state == {
        "etag": '"kev-2026.10.23"',
        "last_modified": "Thu, 23 Oct 2026 00:00:00 GMT",
    }
    assert connector.fetch() is None
    request = route.calls.last.request
    assert request.headers["If-None-Match"] == '"kev-2026.10.23"'
    assert request.headers["If-Modified-Since"] == "Thu, 23 Oct 2026 00:00:00 GMT"


@respx.mock
def test_fetch_uses_http_state_from_constructor():
    route = respx.get(KEV_URL).mock(return_value=httpx.Response(304))
    connector = KevConnector(httpx.Client(), http_state={"etag": '"kev-old"'})
    assert connector.fetch() is None
    assert route.calls.last.request.headers["If-None-Match"] == '"kev-old"'


@respx.mock
def test_fetch_200_without_validators_clears_stale_state():
    """A server that stops sending ETag must not keep receiving a stale one."""
    respx.get(KEV_URL).mock(return_value=httpx.Response(200, json=feed()))
    connector = KevConnector(
        httpx.Client(),
        http_state={"etag": '"stale"', "last_modified": "Thu, 01 Jan 2026 00:00:00 GMT"},
    )
    assert connector.fetch() is not None
    assert connector.http_state == {"etag": None, "last_modified": None}
    assert connector._conditional_headers() == {}


@pytest.fixture()
def session(tmp_path):
    engine = get_engine(str(tmp_path / "test.db"))
    init_db(engine)
    factory = make_session_factory(engine)
    with factory() as db_session:
        yield db_session


def test_kev_added_at_survives_reingestion(session):
    """Idempotency: re-ingesting the same KEV entry across restarts never
    overwrites the original kev_added_at (merge policy only sets it when
    the flag flips)."""
    record = RawRecord(source="kev", external_id="CVE-2026-109618", payload=entry())
    for _ in range(3):
        upsert_vulnerability(session, record)
    vuln = session.scalar(select(Vulnerability).where(Vulnerability.cve_id == "CVE-2026-109618"))
    assert vuln.kev is True
    assert vuln.kev_added_at.isoformat().startswith("2026-10-21")


def test_kev_added_at_from_payload_parses_date():
    parsed = kev_added_at_from_payload(entry())
    assert parsed.year == 2026 and parsed.month == 10 and parsed.day == 21


def test_sync_check_ok_when_db_matches_feed(session):
    for i in range(120):
        upsert_vulnerability(
            session,
            RawRecord(source="kev", external_id=f"CVE-{i}", payload=entry(f"CVE-{i}")),
        )
    summary = sync_check(session, {f"CVE-{i}" for i in range(120)})
    assert summary["status"] == "ok"
    assert summary["missing_in_db"] == []
    assert summary["flagged_not_in_feed"] == []


def test_sync_check_flags_drift(session):
    feed_ids = {f"CVE-{i}" for i in range(120)}
    for cve_id in list(feed_ids)[:5]:  # 5 of 120 flagged entries missing in db
        upsert_vulnerability(
            session, RawRecord(source="kev", external_id=cve_id, payload=entry(cve_id))
        )
    summary = sync_check(session, feed_ids)
    assert summary["status"] == "drift"
    assert len(summary["missing_in_db"]) == 115


def test_sync_check_suspicious_on_truncated_feed(session):
    summary = sync_check(session, {"CVE-1"})  # far below KEV_SYNC_MIN_COUNT
    assert summary["status"] == "suspicious"


def test_sync_check_tolerates_small_gap(session):
    feed_ids = {f"CVE-{i}" for i in range(120)}
    for cve_id in list(feed_ids)[:119]:  # 1 of 120 below tolerance
        upsert_vulnerability(
            session, RawRecord(source="kev", external_id=cve_id, payload=entry(cve_id))
        )
    summary = sync_check(session, feed_ids)
    assert summary["status"] == "ok"
    assert len(summary["missing_in_db"]) == 1


def test_kev_sync_check_throttled_by_state(session):
    from cti.scheduler import _kev_sync_check_due, _record_kev_sync_check

    assert _kev_sync_check_due(session) is True
    _record_kev_sync_check(session)
    session.commit()
    assert _kev_sync_check_due(session) is False
    state = session.get(ConnectorState, "kev_last_sync_check")
    assert state is not None

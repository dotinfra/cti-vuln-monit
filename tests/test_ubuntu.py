"""Ubuntu CVE tracker connector + normalize handler tests.

The mocks mirror the real ubuntu.com/security/cves.json schema (see
https://github.com/canonical/ubuntu-com-security-api): top-level
{"cves": [...], "offset", "limit", "total_results"}, each CVE with
id/published/updated_at/description/priority/cvss3/impact/packages[].statuses[].
"""

import httpx
import pytest
import respx

from cti.connectors.base import RawRecord
from cti.connectors.ubuntu import MAX_PAGES_PER_CYCLE, PAGE_LIMIT, UBUNTU_CVES_URL, UbuntuConnector
from cti.db import get_engine, init_db, make_session_factory
from cti.db.models import Vulnerability
from cti.pipeline.normalize import upsert_vulnerability


@pytest.fixture()
def session(tmp_path):
    engine = get_engine(str(tmp_path / "ubuntu.db"))
    init_db(engine)
    factory = make_session_factory(engine)
    with factory() as db_session:
        yield db_session


def cve_record(
    cve_id="CVE-2026-142817",
    updated="2026-12-09T02:52:52.007367+00:00",
    priority="medium",
    cvss3=7.8,
    packages=None,
):
    """A tracker record in the real upstream shape."""
    return {
        "id": cve_id,
        "published": "2026-12-07T00:00:00",
        "updated_at": updated,
        "description": "In the Linux kernel, a test bug has been resolved.",
        "ubuntu_description": "",
        "notes": [],
        "codename": None,
        "priority": priority,
        "cvss3": cvss3,
        "headline_cvss": None,
        "impact": {
            "baseMetricV3": {
                "cvssV3": {
                    "version": "3.1",
                    "vectorString": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
                    "baseScore": cvss3,
                }
            }
        },
        "status": "active",
        "mitigation": "",
        "references": ["https://www.cve.org/CVERecord?id=" + cve_id],
        "bugs": [],
        "patches": {"linux": []},
        "tags": {},
        "packages": packages
        if packages is not None
        else [
            {
                "name": "linux",
                "statuses": [
                    {
                        "release_codename": "resolute",
                        "status": "released",
                        "description": "7.0.0-44.44",
                        "component": None,
                        "pocket": "security",
                    }
                ],
            }
        ],
        "notices_ids": ["USN-1234-1"],
        "notices": [],
    }


def page(cves, offset=0, limit=PAGE_LIMIT):
    return {"cves": cves, "offset": offset, "limit": limit, "total_results": 51499}


@respx.mock
def test_fetch_returns_records_and_sets_cursor_to_oldest_updated():
    records_in = [
        cve_record("CVE-2026-200001", updated="2026-12-10T08:00:00+00:00"),
        cve_record("CVE-2026-200002", updated="2026-12-09T08:00:00+00:00"),
    ]
    respx.get(UBUNTU_CVES_URL).mock(return_value=httpx.Response(200, json=page(records_in)))
    connector = UbuntuConnector(httpx.Client(), release="resolute")
    records = connector.fetch()
    assert [r.external_id for r in records] == ["CVE-2026-200001", "CVE-2026-200002"]
    assert all(r.source == "ubuntu" for r in records)
    assert connector.cursor == "2026-12-09T08:00:00+00:00"


@respx.mock
def test_fetch_stops_at_first_not_updated_cve_and_rechecks_cursor_ties():
    """Differential paging: the feed is sorted by updated desc, so the fetch
    stops at the first CVE already fetched and not updated since the cursor
    (strictly older than it) — no further page is requested. Records tied
    exactly on the cursor timestamp are still returned (idempotent upsert),
    so a tie split across a page boundary can never be skipped (no holes)."""
    new = cve_record("CVE-2026-200002", updated="2026-12-10T08:00:00+00:00")
    tie = cve_record("CVE-2026-200001", updated="2026-12-09T08:00:00+00:00")  # == cursor
    older = cve_record("CVE-2026-200000", updated="2026-12-08T08:00:00+00:00")  # < cursor
    route = respx.get(UBUNTU_CVES_URL).mock(
        return_value=httpx.Response(200, json=page([new, tie, older], offset=0))
    )
    connector = UbuntuConnector(httpx.Client(), release="resolute")
    connector.cursor = "2026-12-09T08:00:00+00:00"
    records = connector.fetch()
    assert route.call_count == 1  # stopped at `older`, page 2 never requested
    assert [r.external_id for r in records] == ["CVE-2026-200002", "CVE-2026-200001"]
    assert connector.cursor == "2026-12-09T08:00:00+00:00"  # tie keeps the cursor
    assert connector.truncated is False


@respx.mock
def test_fetch_page_failure_keeps_records_so_far_and_marks_truncated(monkeypatch):
    """A page failing after earlier pages succeeded must not discard the
    records already retrieved: they are returned with truncated=True and the
    cursor only advances over them, so the next run resumes below (no
    holes)."""
    monkeypatch.setattr("cti.connectors.ubuntu.time.sleep", lambda *_: None)
    full = [
        cve_record(f"CVE-2026-8{i:04d}", updated=f"2026-12-10T{10 + i:02d}:00:00+00:00")
        for i in range(PAGE_LIMIT)
    ]
    respx.get(UBUNTU_CVES_URL).mock(
        side_effect=[
            httpx.Response(200, json=page(full, offset=0)),
            httpx.Response(504),
            httpx.Response(504),  # the single retry also fails
        ]
    )
    connector = UbuntuConnector(httpx.Client(), release="resolute")
    records = connector.fetch()
    assert len(records) == PAGE_LIMIT
    assert connector.truncated is True
    # oldest updated_at of the records actually retrieved
    assert connector.cursor == "2026-12-10T10:00:00+00:00"


@respx.mock
def test_fetch_first_page_failure_raises_and_keeps_cursor(monkeypatch):
    """Nothing retrieved at all: fetch() still raises so the caller skips the
    cycle with the cursor untouched."""
    monkeypatch.setattr("cti.connectors.ubuntu.time.sleep", lambda *_: None)
    respx.get(UBUNTU_CVES_URL).mock(
        side_effect=[httpx.Response(504), httpx.Response(504)]
    )
    connector = UbuntuConnector(httpx.Client(), release="resolute")
    connector.cursor = "2026-12-09T08:00:00+00:00"
    with pytest.raises(httpx.HTTPStatusError):
        connector.fetch()
    assert connector.cursor == "2026-12-09T08:00:00+00:00"


@respx.mock
def test_pipeline_processes_partial_ubuntu_fetch_and_persists_cursor(tmp_path, monkeypatch):
    """End to end: ubuntu page 2 answers 504 -> the 20 records of page 1 are
    still ingested, the partial counter is incremented, and the persisted
    cursor is the oldest updated_at of page 1 only, so the next run resumes
    below it without skipping anything."""
    import json

    from sqlalchemy import func, select

    from cti.config import Settings
    from cti.db.models import ConnectorState
    from cti.metrics import get_metrics, reset_metrics
    from cti.notify import dispatcher
    from cti.scheduler import cursor_state_key, run_pipeline_once

    reset_metrics()
    monkeypatch.setattr("cti.connectors.ubuntu.time.sleep", lambda *_: None)
    monkeypatch.setattr(dispatcher.sms_channel, "send_sms", lambda s, body: "sms-1")
    monkeypatch.setattr(dispatcher.email_channel, "send_email", lambda s, subj, body: "email-1")
    page1 = [
        cve_record(f"CVE-2026-9{i:04d}", updated=f"2026-12-10T{10 + i:02d}:00:00+00:00")
        for i in range(PAGE_LIMIT)
    ]
    respx.get(UBUNTU_CVES_URL).mock(
        side_effect=[
            httpx.Response(200, json=page(page1, offset=0)),
            httpx.Response(504),
            httpx.Response(504),
        ]
    )
    settings = Settings(sqlite_path=str(tmp_path / "pipe.db"))
    try:
        summary = run_pipeline_once(settings, sources=["ubuntu"])
        assert summary["ubuntu"] == PAGE_LIMIT
        factory = make_session_factory(get_engine(settings.sqlite_path))
        with factory() as session:
            state = session.get(ConnectorState, cursor_state_key("ubuntu"))
            assert state is not None
            assert json.loads(state.value)["cursor"] == "2026-12-10T10:00:00+00:00"
            count = session.scalar(select(func.count()).select_from(Vulnerability))
            assert count == PAGE_LIMIT
        text = get_metrics().render_prometheus()
        assert 'cti_ingestion_partial_total{source="ubuntu"} 1' in text
    finally:
        reset_metrics()


@respx.mock
def test_fetch_caps_pages_per_cycle():
    full = [
        cve_record(f"CVE-2026-3{i:05d}", updated=f"2026-12-10T{10 + i:02d}:00:00+00:00")
        for i in range(PAGE_LIMIT)
    ]
    route = respx.get(UBUNTU_CVES_URL).mock(return_value=httpx.Response(200, json=page(full)))
    connector = UbuntuConnector(httpx.Client(), release="resolute")
    connector.fetch()
    assert route.call_count == MAX_PAGES_PER_CYCLE


@respx.mock
def test_fetch_never_sends_limit_above_api_max():
    # ubuntu.com/security/cves.json answers 422 when limit > 20.
    route = respx.get(UBUNTU_CVES_URL).mock(
        return_value=httpx.Response(200, json=page([]))
    )
    connector = UbuntuConnector(httpx.Client(), release="resolute")
    connector.fetch()
    assert route.called
    for call in route.calls:
        limit = call.request.url.params.get("limit")
        assert limit is not None and 1 <= int(limit) <= 20
    assert PAGE_LIMIT <= 20


@respx.mock
def test_fetch_focus_mode_calls_per_cve_endpoint():
    rec = cve_record("CVE-2026-142817")
    respx.get(f"{UBUNTU_CVES_URL}/CVE-2026-142817.json").mock(
        return_value=httpx.Response(200, json=rec)
    )
    respx.get(f"{UBUNTU_CVES_URL}/CVE-9999-9999.json").mock(return_value=httpx.Response(404))
    connector = UbuntuConnector(httpx.Client(), release="resolute")
    records = connector.fetch(cves=["cve-2026-142817", "CVE-9999-9999"])
    assert [r.external_id for r in records] == ["CVE-2026-142817"]


def test_ubuntu_handler_released_kernel_sets_version_end_excluding(session):
    record = RawRecord(source="ubuntu", external_id="CVE-2026-142817", payload=cve_record())
    (vuln,) = upsert_vulnerability(session, record)
    assert vuln.cve_id == "CVE-2026-142817"
    assert vuln.cvss_score == 7.8
    assert vuln.cvss_vector.startswith("CVSS:3.1/")
    affected = (vuln.tags or {}).get("affected", [])
    kernel = [e for e in affected if e.get("product") == "linux_kernel"]
    assert kernel and kernel[0]["vendor"] == "linux"
    assert kernel[0]["ranges"] == [{"versionEndExcluding": "7.0.0-44.44"}]
    canonical = [
        e for e in affected if e.get("vendor") == "canonical" and e.get("product") == "linux"
    ]
    assert canonical and canonical[0]["ranges"] == [{"versionEndExcluding": "7.0.0-44.44"}]
    ubuntu_tag = (vuln.tags or {}).get("ubuntu", {})
    assert ubuntu_tag["release"] == "resolute"
    assert ubuntu_tag["packages"][0]["statuses"][0]["status"] == "released"


def test_ubuntu_handler_needed_package_is_all_versions(session):
    payload = cve_record(
        "CVE-2026-76810",
        packages=[
            {
                "name": "wildmidi",
                "statuses": [
                    {
                        "release_codename": "resolute",
                        "status": "needed",
                        "description": "",
                        "component": None,
                        "pocket": "security",
                    }
                ],
            }
        ],
    )
    record = RawRecord(source="ubuntu", external_id="CVE-2026-76810", payload=payload)
    (vuln,) = upsert_vulnerability(session, record)
    affected = (vuln.tags or {}).get("affected", [])
    wm = [e for e in affected if e.get("product") == "wildmidi"]
    assert wm and wm[0].get("all_versions") is True and "ranges" not in wm[0]
    # no linux_kernel entry for a non-kernel package
    assert not [e for e in affected if e.get("product") == "linux_kernel"]


def test_ubuntu_handler_ignores_not_affected(session):
    payload = cve_record(
        "CVE-2026-000001",
        packages=[
            {
                "name": "dbus",
                "statuses": [
                    {
                        "release_codename": "resolute",
                        "status": "not-affected",
                        "description": "",
                        "component": None,
                        "pocket": None,
                    }
                ],
            }
        ],
    )
    record = RawRecord(source="ubuntu", external_id="CVE-2026-000001", payload=payload)
    (vuln,) = upsert_vulnerability(session, record)
    assert (vuln.tags or {}).get("affected", []) == []


def test_ubuntu_handler_merges_with_existing_nvd_affected(session):
    # NVD already declared linux_kernel all_versions: the ubuntu entry must be
    # appended, not replace the NVD bounds.
    nvd = RawRecord(
        source="nvd",
        external_id="CVE-2026-142817",
        payload={
            "id": "CVE-2026-142817",
            "descriptions": [{"lang": "en", "value": "kernel bug"}],
            "metrics": {},
            "published": "2026-12-07T00:00:00Z",
            "lastModified": "2026-12-09T00:00:00Z",
            "configurations": [],
        },
    )
    upsert_vulnerability(session, nvd)
    (vuln,) = upsert_vulnerability(
        session, RawRecord(source="ubuntu", external_id="CVE-2026-142817", payload=cve_record())
    )
    session.commit()
    row = session.query(Vulnerability).filter_by(cve_id="CVE-2026-142817").one()
    products = {(e.get("vendor"), e.get("product")) for e in row.tags.get("affected", [])}
    assert ("canonical", "linux") in products
    assert ("linux", "linux_kernel") in products

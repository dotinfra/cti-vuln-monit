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
def test_fetch_resumes_from_cursor_and_skips_older_pages():
    old = cve_record("CVE-2026-200001", updated="2026-12-09T08:00:00+00:00")
    new = cve_record("CVE-2026-200002", updated="2026-12-10T08:00:00+00:00")
    # Page 1 (offset 0, sorted desc): the new CVE then the old one -> page has
    # new items, continue; page 2: only old items -> break.
    respx.get(UBUNTU_CVES_URL).mock(
        side_effect=[
            httpx.Response(200, json=page([new, old], offset=0)),
            httpx.Response(200, json=page([old], offset=PAGE_LIMIT)),
        ]
    )
    connector = UbuntuConnector(httpx.Client(), release="resolute")
    connector.cursor = "2026-12-09T08:00:00+00:00"
    records = connector.fetch()
    assert [r.external_id for r in records] == ["CVE-2026-200002"]
    assert connector.cursor == "2026-12-10T08:00:00+00:00"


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

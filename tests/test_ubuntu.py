"""Ubuntu OVAL connector + normalize handler tests.

The OVAL mocks mirror the Canonical CVE OVAL schema
(security-metadata.canonical.com/oval/com.ubuntu.<release>.cve.oval.xml.bz2):
definitions reference CVE ids, criteria point at rpminfo tests, each test at a
package object (linux:name) and optionally a state whose linux:evr
(operation="less than") is the fixed version. The tracker-shaped payloads used
by the normalize tests mirror ubuntu.com/security/cves.json (kept for the
focus mode fetch(cves=[...])).
"""

import bz2
import json

import httpx
import pytest
import respx

from cti.connectors.base import RawRecord
from cti.connectors.ubuntu import (
    OVAL_URL_TEMPLATE,
    UBUNTU_CVES_URL,
    UbuntuConnector,
    parse_oval_cves,
)
from cti.db import get_engine, init_db, make_session_factory
from cti.db.models import Vulnerability
from cti.pipeline.normalize import upsert_vulnerability


def oval_url(release):
    return OVAL_URL_TEMPLATE.format(release=release)


def oval_doc(release, definitions):
    """Build a Canonical CVE OVAL document in the real feed shape (verified
    against com.ubuntu.resolute.cve.oval.xml.bz2): linux-def dpkginfo_test,
    package names and fixed versions carried by constant variables and
    referenced via var_ref.

    definitions: list of {"cve", "desc", "packages": [{"name", "fixed"|None}]}.
    fixed=None -> no state (package vulnerable, no fix published).
    """
    defs, tests, objects, states, variables = [], [], [], [], []
    for i, d in enumerate(definitions, start=1):
        criteria = []
        for j, p in enumerate(d["packages"], start=1):
            tst, obj, ste = f"tst:{i}:{j}", f"obj:{i}:{j}", f"ste:{i}:{j}"
            name_var, fixed_var = f"var:name:{i}:{j}", f"var:fixed:{i}:{j}"
            variables.append(
                f'<constant_variable id="oval:com.ubuntu.{release}:{name_var}" version="1">'
                f"<value>{p['name']}</value></constant_variable>"
            )
            state_xml = ""
            if p.get("fixed"):
                variables.append(
                    f'<constant_variable id="oval:com.ubuntu.{release}:{fixed_var}" version="1">'
                    f"<value>{p['fixed']}</value></constant_variable>"
                )
                states.append(
                    f'<linux:dpkginfo_state id="oval:com.ubuntu.{release}:{ste}" version="1">'
                    f'<linux:evr datatype="debian_evr_string" operation="less than" '
                    f'var_ref="oval:com.ubuntu.{release}:{fixed_var}"/>'
                    f"</linux:dpkginfo_state>"
                )
                state_xml = f'<linux:state state_ref="oval:com.ubuntu.{release}:{ste}"/>'
            objects.append(
                f'<linux:dpkginfo_object id="oval:com.ubuntu.{release}:{obj}" version="1">'
                f'<linux:name var_ref="oval:com.ubuntu.{release}:{name_var}"/>'
                f"</linux:dpkginfo_object>"
            )
            tests.append(
                f'<linux:dpkginfo_test id="oval:com.ubuntu.{release}:{tst}" version="1" '
                f'check="at least one" check_existence="at_least_one_exists">'
                f'<linux:object object_ref="oval:com.ubuntu.{release}:{obj}"/>{state_xml}'
                f"</linux:dpkginfo_test>"
            )
            criteria.append(
                f'<criterion test_ref="oval:com.ubuntu.{release}:{tst}" '
                f'comment="{p["name"]} source package in {release}"/>'
            )
        defs.append(
            f'<definition class="vulnerability" id="oval:com.ubuntu.{release}:def:{i}" version="1">'
            f"<metadata><title>{d['cve']}</title><description>{d['desc']}</description>"
            f'<reference ref_id="{d["cve"]}" source="CVE"/></metadata>'
            f'<criteria operator="OR">{"".join(criteria)}</criteria></definition>'
        )
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" '
        'xmlns:linux="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux">'
        f"<definitions>{''.join(defs)}</definitions>"
        f"<tests>{''.join(tests)}</tests>"
        f"<objects>{''.join(objects)}</objects>"
        f"<states>{''.join(states)}</states>"
        f"<variables>{''.join(variables)}</variables>"
        "</oval_definitions>"
    ).encode()


def oval_bz2(release, definitions):
    return bz2.compress(oval_doc(release, definitions))


LAST_MOD = "Wed, 10 Dec 2026 08:00:00 GMT"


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
    """A tracker record in the real upstream shape (focus mode payload)."""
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


def test_parse_oval_keeps_only_vulnerable_not_fixed():
    doc = oval_bz2(
        "resolute",
        [
            # fixed for every package -> not emitted
            {
                "cve": "CVE-2026-000001",
                "desc": "fixed everywhere",
                "packages": [{"name": "dbus", "fixed": "1.16.2-2ubuntu1"}],
            },
            # no fix published -> emitted as needed
            {
                "cve": "CVE-2026-000002",
                "desc": "open",
                "packages": [{"name": "openssl", "fixed": None}],
            },
            # fixed for one package, open for another -> emitted, both kept
            {
                "cve": "CVE-2026-000003",
                "desc": "partial",
                "packages": [
                    {"name": "dbus", "fixed": "1.16.2-2ubuntu1"},
                    {"name": "openssl", "fixed": None},
                ],
            },
        ],
    )
    payloads = parse_oval_cves(doc, "resolute")
    assert [p["id"] for p in payloads] == ["CVE-2026-000002", "CVE-2026-000003"]
    open_pkg = payloads[0]["packages"][0]
    assert open_pkg["name"] == "openssl"
    assert open_pkg["statuses"][0]["status"] == "needed"
    assert open_pkg["statuses"][0]["release_codename"] == "resolute"
    partial = {p["name"]: p["statuses"][0] for p in payloads[1]["packages"]}
    assert partial["dbus"]["status"] == "released"
    assert partial["dbus"]["description"] == "1.16.2-2ubuntu1"
    assert partial["openssl"]["status"] == "needed"
    assert payloads[0]["_release"] == "resolute"


@respx.mock
def test_fetch_oval_emits_records_and_persists_validators_as_cursor():
    route = respx.get(oval_url("resolute")).mock(
        return_value=httpx.Response(
            200,
            content=oval_bz2(
                "resolute",
                [
                    {
                        "cve": "CVE-2026-200001",
                        "desc": "open",
                        "packages": [{"name": "openssl", "fixed": None}],
                    }
                ],
            ),
            headers={"Last-Modified": LAST_MOD, "ETag": '"abc"'},
        )
    )
    connector = UbuntuConnector(httpx.Client(), releases=["resolute"])
    records = connector.fetch()
    assert [r.external_id for r in records] == ["CVE-2026-200001"]
    assert all(r.source == "ubuntu" for r in records)
    assert json.loads(connector.cursor) == {"resolute": LAST_MOD}
    assert connector.http_state["oval"]["resolute"] == {"etag": '"abc"', "last_modified": LAST_MOD}
    assert route.call_count == 1


@respx.mock
def test_fetch_sends_conditional_headers_and_returns_none_on_304():
    route = respx.get(oval_url("resolute")).mock(return_value=httpx.Response(304))
    connector = UbuntuConnector(httpx.Client(), releases=["resolute"])
    connector.cursor = json.dumps({"resolute": LAST_MOD})
    connector.http_state["oval"] = {"resolute": {"etag": None, "last_modified": LAST_MOD}}
    assert connector.fetch() is None
    assert route.call_count == 1
    sent = route.calls[0].request.headers
    assert sent.get("if-modified-since") == LAST_MOD


@respx.mock
def test_fetch_multi_release_partial_failure_keeps_records_and_marks_truncated(monkeypatch):
    """jammy succeeds, resolute fails twice: the jammy records are kept with
    truncated=True and the cursor only advances over jammy."""
    monkeypatch.setattr("cti.connectors.ubuntu.time.sleep", lambda *_: None)
    respx.get(oval_url("jammy")).mock(
        return_value=httpx.Response(
            200,
            content=oval_bz2(
                "jammy",
                [
                    {
                        "cve": "CVE-2026-300001",
                        "desc": "open",
                        "packages": [{"name": "curl", "fixed": None}],
                    }
                ],
            ),
            headers={"Last-Modified": LAST_MOD},
        )
    )
    respx.get(oval_url("resolute")).mock(side_effect=[httpx.Response(504), httpx.Response(504)])
    connector = UbuntuConnector(httpx.Client(), releases=["jammy", "resolute"])
    records = connector.fetch()
    assert [r.external_id for r in records] == ["CVE-2026-300001"]
    assert connector.truncated is True
    assert json.loads(connector.cursor) == {"jammy": LAST_MOD}


@respx.mock
def test_fetch_first_release_failure_raises_and_keeps_cursor(monkeypatch):
    monkeypatch.setattr("cti.connectors.ubuntu.time.sleep", lambda *_: None)
    respx.get(oval_url("resolute")).mock(side_effect=[httpx.Response(504), httpx.Response(504)])
    connector = UbuntuConnector(httpx.Client(), releases=["resolute"])
    connector.cursor = json.dumps({"resolute": LAST_MOD})
    with pytest.raises(httpx.HTTPStatusError):
        connector.fetch()
    assert json.loads(connector.cursor) == {"resolute": LAST_MOD}


@respx.mock
def test_pipeline_processes_oval_fetch_and_persists_cursor(tmp_path, monkeypatch):
    """End to end: the OVAL feed for the inventory release (resolute) yields
    one open CVE and one fixed CVE -> only the open one is ingested, and the
    persisted cursor is the OVAL Last-Modified."""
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
    respx.get(oval_url("resolute")).mock(
        return_value=httpx.Response(
            200,
            content=oval_bz2(
                "resolute",
                [
                    {
                        "cve": "CVE-2026-400001",
                        "desc": "open",
                        "packages": [{"name": "openssl", "fixed": None}],
                    },
                    {
                        "cve": "CVE-2026-400002",
                        "desc": "fixed",
                        "packages": [{"name": "dbus", "fixed": "1.16.2-2ubuntu1"}],
                    },
                ],
            ),
            headers={"Last-Modified": LAST_MOD},
        )
    )
    settings = Settings(sqlite_path=str(tmp_path / "pipe.db"))
    try:
        summary = run_pipeline_once(settings, sources=["ubuntu"])
        assert summary["ubuntu"] == 1
        factory = make_session_factory(get_engine(settings.sqlite_path))
        with factory() as db_session:
            state = db_session.get(ConnectorState, cursor_state_key("ubuntu"))
            assert state is not None
            assert json.loads(state.value)["cursor"] == json.dumps({"resolute": LAST_MOD})
            count = db_session.scalar(select(func.count()).select_from(Vulnerability))
            assert count == 1
        text = get_metrics().render_prometheus()
        assert 'cti_ingestion_records_total{source="ubuntu"} 1' in text
    finally:
        reset_metrics()


@respx.mock
def test_fetch_focus_mode_calls_per_cve_endpoint():
    rec = cve_record("CVE-2026-142817")
    respx.get(f"{UBUNTU_CVES_URL}/CVE-2026-142817.json").mock(
        return_value=httpx.Response(200, json=rec)
    )
    respx.get(f"{UBUNTU_CVES_URL}/CVE-9999-9999.json").mock(return_value=httpx.Response(404))
    connector = UbuntuConnector(httpx.Client(), releases=["resolute"])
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


def test_ubuntu_handler_uses_payload_release_over_settings(session):
    """An OVAL-synthesized record carries its own release in payload["_release"]."""
    payload = cve_record(
        "CVE-2026-500001",
        packages=[
            {
                "name": "openssl",
                "statuses": [
                    {
                        "release_codename": "noble",
                        "status": "needed",
                        "description": "",
                        "component": None,
                        "pocket": None,
                    }
                ],
            }
        ],
    )
    payload["_release"] = "noble"
    record = RawRecord(source="ubuntu", external_id="CVE-2026-500001", payload=payload)
    (vuln,) = upsert_vulnerability(session, record)
    ubuntu_tag = (vuln.tags or {}).get("ubuntu", {})
    assert ubuntu_tag["release"] == "noble"
    affected = (vuln.tags or {}).get("affected", [])
    assert [e for e in affected if e.get("product") == "openssl"][0]["all_versions"] is True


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

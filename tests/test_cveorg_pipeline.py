"""End-to-end cursor persistence for the cveorg connector.

Regression test for the missed CVE-2026-124275: the connector used to poll
only the 30 latest cvelistV5 commits, so any CVE published in an older
commit of the window was skipped forever. With the persisted cursor, a run
resumes right after the last processed commit and never skips one.
"""

from __future__ import annotations

import json
import re

import httpx
import pytest
import respx
from sqlalchemy import select

from cti.config import Settings
from cti.connectors.cveorg import CVE_DETAIL_URL, CVELIST_REPO_API
from cti.db import get_engine, init_db, make_session_factory
from cti.db.models import ConnectorState, Vulnerability
from cti.metrics import reset_metrics
from cti.notify import dispatcher
from cti.scheduler import cursor_state_key, run_pipeline_once


@pytest.fixture(autouse=True)
def _clean_registry():
    reset_metrics()
    yield
    reset_metrics()


def _settings(tmp_path) -> Settings:
    return Settings(sqlite_path=str(tmp_path / "cveorg.db"))


def _list(*shas: str) -> httpx.Response:
    return httpx.Response(200, json=[{"sha": s} for s in shas])


def _commit_detail(*cve_ids: str) -> httpx.Response:
    files = [{"filename": f"cves/2026/1xxx/{c}.json"} for c in cve_ids]
    return httpx.Response(200, json={"files": files})


def _cve(cve_id: str) -> httpx.Response:
    return httpx.Response(
        200, json={"cve": {"id": cve_id, "descriptions": [{"lang": "en", "value": "x"}]}}
    )


@respx.mock
def test_cveorg_cursor_persisted_and_resumed_between_runs(tmp_path, monkeypatch):
    monkeypatch.setattr(dispatcher.sms_channel, "send_sms", lambda s, body: "sms-1")
    monkeypatch.setattr(dispatcher.email_channel, "send_email", lambda s, subj, body: "email-1")
    respx.get(CVELIST_REPO_API).mock(side_effect=[_list("c2", "c1"), _list("c3", "c2")])
    commit_route = respx.get(re.compile(re.escape(CVELIST_REPO_API) + r"/[0-9a-f]+")).mock(
        side_effect=[
            _commit_detail("CVE-2026-111111"),  # c1
            _commit_detail("CVE-2026-222222"),  # c2
            _commit_detail("CVE-2026-333333"),  # c3 (second run only)
        ]
    )
    respx.get(re.compile(re.escape(CVE_DETAIL_URL.split("{cve_id}")[0]) + r"CVE-\d+-\d+")).mock(
        side_effect=[_cve("CVE-2026-111111"), _cve("CVE-2026-222222"), _cve("CVE-2026-333333")]
    )

    settings = _settings(tmp_path)
    summary = run_pipeline_once(settings, sources=["cveorg"])
    assert summary["cveorg"] == 2

    factory = make_session_factory(get_engine(settings.sqlite_path))
    with factory() as session:
        state = session.get(ConnectorState, cursor_state_key("cveorg"))
        assert state is not None
        assert json.loads(state.value)["cursor"] == "c2"
        assert len(session.scalars(select(Vulnerability)).all()) == 2

    # Second run: c2 is the cursor, only c3 is resolved; c1/c2 are NOT re-fetched.
    summary = run_pipeline_once(settings, sources=["cveorg"])
    assert summary["cveorg"] == 1
    assert commit_route.call_count == 3

    with factory() as session:
        state = session.get(ConnectorState, cursor_state_key("cveorg"))
        assert json.loads(state.value)["cursor"] == "c3"
        cve_ids = sorted(v.cve_id for v in session.scalars(select(Vulnerability)).all())
        assert cve_ids == ["CVE-2026-111111", "CVE-2026-222222", "CVE-2026-333333"]


def test_cveorg_normalize_cve_record_v5(tmp_path):
    """cveawg serves CVE Record v5 (cveMetadata + containers.cna): the handler
    must extract title, description, CVSS (cvssV3_1 metrics list), dates and
    the affected products (for CPE matching). Regression test for the
    empty-shell bug that made cveorg-ingested CVEs unmatchable
    (CVE-2026-124275 stayed a keyword-only candidate, never alerting)."""
    from cti.connectors.base import RawRecord
    from cti.pipeline.match import AssetSpec, match_vulnerability
    from cti.pipeline.normalize import upsert_vulnerability

    payload = {
        "dataType": "CVE_RECORD",
        "dataVersion": "5.2",
        "cveMetadata": {
            "cveId": "CVE-2026-124275",
            "assignerShortName": "kubernetes",
            "state": "PUBLISHED",
            "datePublished": "2026-12-09T01:21:41.590Z",
            "dateUpdated": "2026-12-09T02:09:29.603Z",
        },
        "containers": {
            "cna": {
                "title": "kube-apiserver remote code execution via data race",
                "descriptions": [
                    {"lang": "en", "value": "A security issue was discovered in Kubernetes ..."}
                ],
                "metrics": [
                    {
                        "cvssV3_1": {
                            "baseScore": 8.0,
                            "vectorString": "CVSS:3.1/AV:N/AC:H/PR:H/UI:N/S:C/C:H/I:H/A:H",
                        }
                    }
                ],
                "references": [{"url": "http://www.openwall.com/lists/oss-security/2026/12/08/19"}],
                "affected": [
                    {
                        "vendor": "Kubernetes",
                        "product": "kube-apiserver",
                        "defaultStatus": "unaffected",
                        "versions": [
                            {
                                "version": "1.35.0",
                                "lessThan": "1.35.12",
                                "status": "affected",
                                "versionType": "semver",
                            }
                        ],
                    }
                ],
            }
        },
    }
    engine = get_engine(str(tmp_path / "norm.db"))
    init_db(engine)
    factory = make_session_factory(engine)
    with factory() as session:
        record = RawRecord(source="cveorg", external_id="CVE-2026-124275", payload=payload)
        vulns = upsert_vulnerability(session, record)
        session.commit()
        v = vulns[0]
        assert v.cve_id == "CVE-2026-124275"
        assert v.title == "kube-apiserver remote code execution via data race"
        assert v.description.startswith("A security issue")
        assert v.cvss_score == 8.0
        assert v.cvss_vector.startswith("CVSS:3.1/")
        assert v.published_at is not None and v.published_at.year == 2026
        assert v.tags["assigner"] == "kubernetes"
        assert v.tags["affected"][0]["product"] == "kube-apiserver"
        assert v.tags["affected"][0]["ranges"] == [
            {"versionStartIncluding": "1.35.0", "versionEndExcluding": "1.35.12"}
        ]
        # The matching engine confirms against a CPE identifier + version window.
        spec = AssetSpec(
            name="kubernetes",
            keywords=["kubernetes", "k8s"],
            identifiers={"cpe": ["cpe:2.3:a:kubernetes:kube-apiserver:*:*:*:*:*:*:*:*"]},
            version_ranges={"kube-apiserver": "==1.35.10"},
            exposure="internet-facing",
            criticality="high",
        )
        results = match_vulnerability(v, [spec])
        assert len(results) == 1
        assert results[0].confidence == "confirmed"


@respx.mock
def test_last_run_ok_and_failed_persisted_in_connector_state(tmp_path):
    """Each pipeline run records <source>_last_run_ok / <source>_last_run_failed
    (ISO timestamps) in connector_state, exposed by MCP list_sources."""
    from cti.scheduler import last_run_state_key

    settings = _settings(tmp_path)
    # First run: success (empty commits list -> no records, still a completed run)
    respx.get(CVELIST_REPO_API).mock(return_value=_list())
    summary = run_pipeline_once(settings, sources=["cveorg"])
    assert summary["cveorg"] == 0
    factory = make_session_factory(get_engine(settings.sqlite_path))
    with factory() as session:
        ok = session.get(ConnectorState, last_run_state_key("cveorg", True))
        failed = session.get(ConnectorState, last_run_state_key("cveorg", False))
        assert ok is not None and ok.value
        assert failed is None

    # Second run: the fetch raises -> failure timestamp persisted, ok kept
    respx.get(CVELIST_REPO_API).mock(side_effect=httpx.ConnectError("boom"))
    summary = run_pipeline_once(settings, sources=["cveorg"])
    assert summary["cveorg"] == 0
    with factory() as session:
        ok = session.get(ConnectorState, last_run_state_key("cveorg", True))
        failed = session.get(ConnectorState, last_run_state_key("cveorg", False))
        assert ok is not None and ok.value
        assert failed is not None and failed.value

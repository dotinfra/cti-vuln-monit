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
from cti.db import get_engine, make_session_factory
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

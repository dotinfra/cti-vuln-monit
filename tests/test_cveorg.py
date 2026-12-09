"""Tests for the CVE.org connector."""

from __future__ import annotations

from unittest.mock import MagicMock

from cti.connectors.cveorg import CveOrgConnector


def _mock_response(json_data, status_code=200, headers=None):
    resp = MagicMock()
    resp.status_code = status_code
    resp.json.return_value = json_data
    resp.headers = headers or {}
    resp.raise_for_status = MagicMock()
    return resp


def test_cveorg_fetch_commits():
    client = MagicMock()
    # First call: commits list
    client.get.return_value = _mock_response([
        {"files": [{"filename": "cves/2026/1xxx/CVE-2026-124275.json"}]}
    ])
    # Second call: CVE detail
    client.get.side_effect = [
        _mock_response([{"files": [{"filename": "cves/2026/1xxx/CVE-2026-124275.json"}]}]),
        _mock_response({"cve": {"id": "CVE-2026-124275", "descriptions": [{"lang": "en", "value": "RCE in kube-apiserver"}]}}),
    ]
    conn = CveOrgConnector(client)
    records = conn.fetch()
    assert len(records) == 1
    assert records[0].source == "cveorg"
    assert records[0].external_id == "CVE-2026-124275"


def test_cveorg_fetch_focused_mode():
    client = MagicMock()
    client.get.return_value = _mock_response({
        "cve": {"id": "CVE-2026-124275", "descriptions": [{"lang": "en", "value": "test"}]}
    })
    conn = CveOrgConnector(client)
    records = conn.fetch(cves=["CVE-2026-124275"])
    assert len(records) == 1
    assert records[0].external_id == "CVE-2026-124275"


def test_cveorg_fetch_304_returns_none():
    client = MagicMock()
    client.get.return_value = _mock_response({}, status_code=304)
    conn = CveOrgConnector(client)
    assert conn.fetch() is None

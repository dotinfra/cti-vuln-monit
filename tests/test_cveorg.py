"""Tests for the CVE.org connector."""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

import cti.connectors.cveorg as cveorg_module
from cti.connectors.cveorg import COMMITS_PER_PAGE, CveOrgConnector


def _mock_response(json_data, status_code=200, headers=None):
    resp = MagicMock()
    resp.status_code = status_code
    resp.json.return_value = json_data
    resp.headers = headers or {}
    resp.raise_for_status = MagicMock()
    return resp


def _commit_detail(*cve_ids: str):
    return _mock_response(
        {"files": [{"filename": f"cves/2026/1xxx/{c}.json"} for c in cve_ids]}
    )


def _cve_detail(cve_id: str):
    return _mock_response({"cve": {"id": cve_id, "descriptions": [{"lang": "en", "value": "t"}]}})


def test_cveorg_fetch_recent_commits():
    client = MagicMock()
    client.get.side_effect = [
        _mock_response([{"sha": "abc123"}]),
        _mock_response({"files": [{"filename": "cves/2026/1xxx/CVE-2026-124275.json"}]}),
        _mock_response({
            "cve": {
                "id": "CVE-2026-124275",
                "descriptions": [{"lang": "en", "value": "RCE in kube-apiserver"}],
            }
        }),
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


def test_cveorg_cursor_advances_over_processed_commits():
    """First run processes the listed commits and records the newest SHA as cursor."""
    client = MagicMock()
    client.get.side_effect = [
        _mock_response([{"sha": "c3"}, {"sha": "c2"}, {"sha": "c1"}]),
        _commit_detail("CVE-2026-111111"),  # c1 (oldest first)
        _commit_detail(),  # c2
        _commit_detail("CVE-2026-222222"),  # c3
        _cve_detail("CVE-2026-111111"),
        _cve_detail("CVE-2026-222222"),
    ]
    conn = CveOrgConnector(client)
    records = conn.fetch()
    assert [r.external_id for r in records] == ["CVE-2026-111111", "CVE-2026-222222"]
    assert conn.cursor == "c3"


def test_cveorg_cursor_skips_already_processed_commits():
    """Second run lists newer commits plus the cursor: only the new ones are
    resolved through the single-commit endpoint."""
    client = MagicMock()
    client.get.side_effect = [
        _mock_response([{"sha": "c4"}, {"sha": "c3"}, {"sha": "c2"}]),
        _commit_detail("CVE-2026-333333"),  # c4 only; c3 is the cursor
        _cve_detail("CVE-2026-333333"),
    ]
    conn = CveOrgConnector(client)
    conn.cursor = "c3"
    records = conn.fetch()
    assert [r.external_id for r in records] == ["CVE-2026-333333"]
    assert conn.cursor == "c4"
    assert client.get.call_count == 3  # list + 1 commit detail + 1 CVE detail


def test_cveorg_paginates_commit_list_until_cursor(monkeypatch):
    """The commits list is paged (page param) until the cursor is reached,
    even when the cursor is beyond the first page (full pages only)."""
    monkeypatch.setattr(cveorg_module, "MAX_COMMITS_PER_CYCLE", 2)
    page1 = [{"sha": f"c{i:03d}"} for i in range(100, 0, -1)]  # 100 commits: full page
    page2 = [{"sha": "cursor-sha"}, {"sha": "older"}]
    client = MagicMock()
    client.get.side_effect = [
        _mock_response(page1),  # page 1 (full -> keep paging)
        _mock_response(page2),  # page 2: cursor found -> stop listing
        _commit_detail("CVE-2026-111111"),  # c001 (oldest of the new ones)
        _commit_detail("CVE-2026-222222"),  # c002 -- cap reached, c003.. not processed
        _cve_detail("CVE-2026-111111"),
        _cve_detail("CVE-2026-222222"),
    ]
    conn = CveOrgConnector(client)
    conn.cursor = "cursor-sha"
    records = conn.fetch()
    assert len(records) == 2
    assert conn.cursor == "c002"
    list_pages = [c.kwargs["params"].get("page") for c in client.get.call_args_list[:2]]
    assert list_pages == [1, 2]


def test_cveorg_cap_truncates_backlog_and_cursor_stays_behind(monkeypatch):
    """When the commit cap truncates the backlog, the cursor advances only over
    the processed (oldest) commits; the rest is resumed on the next run."""
    monkeypatch.setattr(cveorg_module, "MAX_COMMITS_PER_CYCLE", 2)
    client = MagicMock()
    client.get.side_effect = [
        _mock_response([{"sha": "c3"}, {"sha": "c2"}, {"sha": "c1"}]),
        _commit_detail("CVE-2026-111111"),  # c1
        _commit_detail("CVE-2026-222222"),  # c2 -- cap reached, c3 not processed
        _cve_detail("CVE-2026-111111"),
        _cve_detail("CVE-2026-222222"),
    ]
    conn = CveOrgConnector(client)
    records = conn.fetch()
    assert len(records) == 2
    assert conn.cursor == "c2"


def test_cveorg_failed_commit_is_retried_next_run():
    """A commit whose detail fetch fails must not be skipped: the cursor does
    not advance past it, so the next run retries it."""
    client = MagicMock()
    client.get.side_effect = [
        _mock_response([{"sha": "c2"}, {"sha": "c1"}]),
        Exception("boom"),  # detail of c1 (oldest) fails
    ]
    conn = CveOrgConnector(client)
    conn.cursor = "c0"
    records = conn.fetch()
    assert records == []
    assert conn.cursor == "c0"


def test_cveorg_failed_cve_detail_does_not_advance_cursor_past_commit():
    """A CVE detail fetch that fails (cveawg 429/5xx) must not be lost: the
    cursor stops before the commit that referenced it, so the next run retries
    that commit instead of silently skipping the CVE forever."""
    client = MagicMock()
    client.get.side_effect = [
        _mock_response([{"sha": "c2"}, {"sha": "c1"}]),
        _commit_detail("CVE-2026-111111"),  # c1 (oldest first)
        _commit_detail("CVE-2026-222222"),  # c2
        _mock_response({}, status_code=500),  # detail of CVE-2026-111111 fails
        _cve_detail("CVE-2026-222222"),
    ]
    conn = CveOrgConnector(client)
    conn.cursor = "c0"
    records = conn.fetch()
    assert [r.external_id for r in records] == ["CVE-2026-222222"]
    assert conn.cursor == "c0"  # c1 not advanced past: retried on the next run


def test_cveorg_list_page_failure_returns_shas_so_far_and_marks_truncated():
    """A commits-list page failing after page 1 succeeded must not discard
    the SHAs already listed: they are returned with truncated=True and the
    cursor will only advance over the commits actually processed, so the
    unlisted pages are re-listed on the next run (no holes)."""
    full_page = [{"sha": f"{i:040x}"} for i in range(COMMITS_PER_PAGE)]
    client = MagicMock()
    client.get.side_effect = [_mock_response(full_page), RuntimeError("boom")]
    conn = CveOrgConnector(client)
    shas = conn._list_new_commit_shas("2026-01-01T00:00:00Z")
    assert len(shas) == COMMITS_PER_PAGE
    assert conn.truncated is True


def test_cveorg_list_first_page_failure_raises():
    client = MagicMock()
    client.get.side_effect = RuntimeError("boom")
    conn = CveOrgConnector(client)
    with pytest.raises(RuntimeError):
        conn._list_new_commit_shas("2026-01-01T00:00:00Z")

"""CLI tests: `python -m cti ack <alert_id> [--by ...]` (alert acknowledgment)."""

from __future__ import annotations

import sys

import pytest

from cti import __main__
from cti.db import get_engine, init_db, make_session_factory
from cti.db.models import Alert, Asset, Match, Vulnerability


@pytest.fixture()
def seeded_db(tmp_path, monkeypatch):
    from cti.config import get_settings

    get_settings.cache_clear()  # get_settings is lru_cached: reset between tests
    db_path = str(tmp_path / "cli.db")
    monkeypatch.setenv("CTI_SQLITE_PATH", db_path)
    engine = get_engine(db_path)
    init_db(engine)
    factory = make_session_factory(engine)
    with factory() as session:
        session.add(Vulnerability(cve_id="CVE-2026-000001"))
        session.add(Asset(name="web-01"))
        session.flush()
        session.add(Match(vulnerability_id=1, asset_id=1, confidence="confirmed"))
        session.flush()
        session.add(Alert(match_id=1, priority="P2", kind="alert", reasons=["confirmed match"]))
        session.commit()
    yield db_path
    get_settings.cache_clear()


def _run_cli(monkeypatch, *argv: str) -> None:
    monkeypatch.setattr(sys, "argv", ["cti", *argv])
    __main__.main()


def test_cli_ack_sets_ack_fields(seeded_db, monkeypatch, capsys):
    _run_cli(monkeypatch, "ack", "1", "--by", "nicolas")
    engine = get_engine(seeded_db)
    with make_session_factory(engine)() as session:
        alert = session.get(Alert, 1)
        assert alert.acknowledged_by == "nicolas"
        assert alert.acknowledged_at is not None
        assert alert.superseded_by is None  # still active, just flagged
    out = capsys.readouterr().out
    assert "acknowledged alert 1" in out
    assert "CVE-2026-000001" in out and "web-01" in out


def test_cli_ack_default_by_is_cli(seeded_db, monkeypatch):
    _run_cli(monkeypatch, "ack", "1")
    with make_session_factory(get_engine(seeded_db))() as session:
        assert session.get(Alert, 1).acknowledged_by == "cli"


def test_cli_ack_unknown_alert_exits_1(seeded_db, monkeypatch, capsys):
    with pytest.raises(SystemExit) as exc:
        _run_cli(monkeypatch, "ack", "999")
    assert exc.value.code == 1
    assert "no active alert with id 999" in capsys.readouterr().out


def test_cli_ack_superseded_alert_exits_1(seeded_db, monkeypatch):
    with make_session_factory(get_engine(seeded_db))() as session:
        alert = session.get(Alert, 1)
        alert.superseded_by = alert.id  # self-superseded: not active anymore
        session.commit()
    with pytest.raises(SystemExit) as exc:
        _run_cli(monkeypatch, "ack", "1")
    assert exc.value.code == 1


def test_cli_assets_lists_inventory(seeded_db, monkeypatch, capsys):
    import json

    _run_cli(monkeypatch, "assets")
    out = json.loads(capsys.readouterr().out)
    assert out[0]["name"] == "web-01"
    assert out[0]["matches"] == 1


def test_cli_alerts_lists_and_filters(seeded_db, monkeypatch, capsys):
    import json

    _run_cli(monkeypatch, "alerts")
    out = json.loads(capsys.readouterr().out)
    assert len(out) == 1 and out[0]["cve_id"] == "CVE-2026-000001" and out[0]["asset"] == "web-01"

    _run_cli(monkeypatch, "alerts", "--priority", "P1")
    assert json.loads(capsys.readouterr().out) == []

    _run_cli(monkeypatch, "alerts", "--unacknowledged")
    assert len(json.loads(capsys.readouterr().out)) == 1
    _run_cli(monkeypatch, "alerts", "--acknowledged")
    assert json.loads(capsys.readouterr().out) == []


def test_cli_alert_detail(seeded_db, monkeypatch, capsys):
    import json

    _run_cli(monkeypatch, "alert", "1")
    out = json.loads(capsys.readouterr().out)
    assert out["id"] == 1
    assert out["cve_id"] == "CVE-2026-000001"
    assert out["notification_history"] == []


def test_cli_alert_unknown_exits_1(seeded_db, monkeypatch, capsys):
    with pytest.raises(SystemExit) as exc:
        _run_cli(monkeypatch, "alert", "99999")
    assert exc.value.code == 1
    assert "no alert with id 99999" in capsys.readouterr().out

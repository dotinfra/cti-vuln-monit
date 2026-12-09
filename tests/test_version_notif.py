"""Tests for the version-change notification (src/cti/version_notif.py)."""

from __future__ import annotations

import json
from unittest.mock import patch

from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from cti import __version__
from cti.config import Settings
from cti.db.models import Base, ConnectorState
from cti.version_notif import VERSION_STATE_KEY, check_and_notify_version_change


def _session(tmp_path) -> Session:
    engine = create_engine(f"sqlite:///{tmp_path}/t.db")
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine)()


def _settings() -> Settings:
    return Settings(
        smtp_host="smtp.example.com",
        email_to=["ops@example.com"],
        email_from="cti@example.com",
        image_tag="v1.2.0",
    )


def test_first_boot_sends_nothing_but_persists(tmp_path):
    session = _session(tmp_path)
    with patch("cti.version_notif.email_channel.send_email") as send:
        result = check_and_notify_version_change(session, _settings())
    assert result is None
    send.assert_not_called()
    state = session.get(ConnectorState, VERSION_STATE_KEY)
    assert json.loads(state.value) == {"app": __version__, "image": "v1.2.0"}


def test_version_change_sends_email_and_updates_state(tmp_path):
    session = _session(tmp_path)
    previous = json.dumps({"app": "1.1.2", "image": "v1.1.2"})
    session.add(ConnectorState(key=VERSION_STATE_KEY, value=previous))
    session.commit()
    with patch("cti.version_notif.email_channel.send_email", return_value="<id>") as send:
        result = check_and_notify_version_change(session, _settings())
    assert result == {"app": "1.1.2", "image": "v1.1.2"}
    send.assert_called_once()
    subject = send.call_args.args[1]
    assert "1.1.2" in subject and __version__ in subject
    state = session.get(ConnectorState, VERSION_STATE_KEY)
    assert json.loads(state.value)["app"] == __version__


def test_same_version_does_nothing(tmp_path):
    session = _session(tmp_path)
    current = json.dumps({"app": __version__, "image": "v1.2.0"})
    session.add(ConnectorState(key=VERSION_STATE_KEY, value=current))
    session.commit()
    with patch("cti.version_notif.email_channel.send_email") as send:
        result = check_and_notify_version_change(session, _settings())
    assert result is None
    send.assert_not_called()


def test_email_failure_never_raises(tmp_path):
    session = _session(tmp_path)
    previous = json.dumps({"app": "0.0.0", "image": "v0"})
    session.add(ConnectorState(key=VERSION_STATE_KEY, value=previous))
    session.commit()
    with patch("cti.version_notif.email_channel.send_email", side_effect=OSError("smtp down")):
        result = check_and_notify_version_change(session, _settings())
    assert result == {"app": "0.0.0", "image": "v0"}
    state = session.get(ConnectorState, VERSION_STATE_KEY)
    assert json.loads(state.value)["app"] == __version__

"""Notify (email) when the running app version changes (deploy / helm upgrade).

At boot the current (app, image) pair is compared with the last one persisted
in connector_state. On the very first boot nothing is sent (no previous
version); on any later change an email is sent to the configured recipients.
Best effort: a notification failure never prevents the app from starting.
"""

from __future__ import annotations

import json
import logging

from sqlalchemy.orm import Session

from . import __version__
from .config import Settings
from .db.models import ConnectorState, utcnow
from .metrics import get_metrics
from .notify import email as email_channel

logger = logging.getLogger(__name__)

VERSION_STATE_KEY = "app_version"


def current_version(settings: Settings) -> dict:
    return {"app": __version__, "image": settings.image_tag or "unknown"}


def check_and_notify_version_change(session: Session, settings: Settings) -> dict | None:
    """Compare the running version with the persisted one; on change, send the
    notification email and persist the new version. Returns the previous
    version dict when a change was notified, else None."""
    current = current_version(settings)
    state = session.get(ConnectorState, VERSION_STATE_KEY)
    previous = json.loads(state.value) if state and state.value else None
    if previous == current:
        return None
    if previous is not None:
        subject = f"cti-vuln-monit updated: {previous.get('app')} -> {current['app']}"
        body = (
            "cti-vuln-monit changed version.\n\n"
            f"- app: {previous.get('app')} -> {current['app']}\n"
            f"- image: {previous.get('image')} -> {current['image']}\n"
        )
        metrics = get_metrics()
        try:
            email_channel.send_email(settings, subject, body)
            metrics.inc_counter("cti_version_change_notifications_total", {"status": "sent"})
            logger.info("version change notified: %s", subject)
        except Exception:  # noqa: BLE001 - best effort, never block startup
            metrics.inc_counter("cti_version_change_notifications_total", {"status": "failed"})
            logger.exception("version change email failed")
    if state is None:
        state = ConnectorState(key=VERSION_STATE_KEY)
        session.add(state)
    state.value = json.dumps(current)
    state.updated_at = utcnow()
    session.commit()
    return previous

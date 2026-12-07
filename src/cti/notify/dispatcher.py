"""Notification dispatch (FR-6).

P0 -> SMS + email immediately; P1 -> email immediately; P2 -> queued in the
daily digest. Dedup: a Notification row is only sent once per (alert, channel);
re-notification happens only on priority escalation (architecture doc, section 9).
For P0/P1, once the AI analysis is available after the immediate send, an
enriched copy is re-sent once per channel as "<channel>_enriched" (PRD U1).
"""

from __future__ import annotations

import logging

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import Settings
from ..db.models import Alert, Asset, Match, Notification, Vulnerability, utcnow
from ..metrics import get_metrics
from . import email as email_channel
from . import sms as sms_channel

logger = logging.getLogger(__name__)


def build_subject(alert: Alert, vuln: Vulnerability, asset: Asset) -> str:
    return f"[{alert.priority}] {vuln.cve_id} on {asset.name}"


def build_sms_body_enriched(alert: Alert, vuln: Vulnerability, asset: Asset, ai: dict) -> str:
    """SMS body with the one-line AI summary first (PRD U1), kept short enough
    for the 480-char SMS cap (send_sms truncates anyway)."""
    summary = " ".join((ai.get("summary") or "").split())
    return f"[{alert.priority}] {vuln.cve_id} on {asset.name} — {summary}"


def build_body(
    alert: Alert, vuln: Vulnerability, asset: Asset, decision=None, ai: dict | None = None
) -> str:
    lines = [
        f"Priority: {alert.priority}",
        f"CVE: {vuln.cve_id}",
        f"Title: {vuln.title}",
        f"Asset: {asset.name} ({asset.exposure})",
        f"CVSS: {vuln.cvss_score} | EPSS: {vuln.epss_score} | KEV: {vuln.kev} "
        f"| CERT-FR: {vuln.certfr_alert}",
        f"Reasons: {', '.join(alert.reasons or [])}",
        "",
        vuln.description[:2000],
    ]
    if ai:
        lines += ["", f"AI summary: {ai.get('summary', '')}"]
    return "\n".join(lines)


def _public_error(exc: Exception) -> str:
    """Client-safe error text: exception type + provider HTTP status if any.

    Never the raw str(exc): provider exceptions can embed the request URL
    (e.g. the SMS API key in the query string of the Free Mobile endpoint) or
    internal hosts/paths, and Notification.error is served back by
    GET /v1/alerts/{id} — echoing it is an information exposure (CodeQL
    flags it). The full detail stays in the server logs.
    """
    code = getattr(exc, "status_code", None)
    if code is None:
        response = getattr(exc, "response", None)  # httpx.HTTPError
        code = getattr(response, "status_code", None)
    suffix = f" (HTTP {code})" if code else ""
    return f"{type(exc).__name__}{suffix}"


def _record(
    session: Session,
    alert: Alert,
    channel: str,
    status: str,
    provider_message_id: str = "",
    error: str = "",
) -> None:
    session.add(
        Notification(
            alert_id=alert.id,
            channel=channel,
            status=status,
            provider_message_id=provider_message_id,
            error=error,
            sent_at=utcnow() if status in ("sent", "skipped") else None,
        )
    )
    session.flush()
    get_metrics().inc_counter(
        "cti_notifications_total",
        {"channel": channel, "status": status, "priority": alert.priority},
    )


def _already_sent(session: Session, alert_id: int, channel: str) -> bool:
    return (
        session.scalar(
            select(Notification).where(
                Notification.alert_id == alert_id,
                Notification.channel == channel,
                Notification.status == "sent",
            )
        )
        is not None
    )


def _send(session, settings, channel, alert, vuln, asset, decision, ai) -> None:
    # Enriched re-sends use the "<channel>_enriched" name; the provider channel
    # is the name without the suffix.
    provider = channel.removesuffix("_enriched")
    subject = build_subject(alert, vuln, asset)
    if channel != provider:
        subject = f"{subject} [AI]"
    if channel == "sms_enriched":
        body = build_sms_body_enriched(alert, vuln, asset, ai or {})
    else:
        body = build_body(alert, vuln, asset, decision, ai)
    try:
        if provider == "sms":
            provider_id = sms_channel.send_sms(settings, body)
        else:
            provider_id = email_channel.send_email(settings, subject, body)
        status = "sent" if provider_id else "skipped"
        _record(session, alert, channel, status, provider_id or "")
    except sms_channel.SmsError as exc:  # noqa: BLE001 - never break dispatch
        retryable = exc.retryable
        if retryable:
            logger.warning(
                "SMS rate limited for alert %s: %s (retry next escalation; "
                "email fallback carries the alert)",
                alert.id,
                exc,
            )
        else:
            logger.error("SMS rejected for alert %s: %s", alert.id, exc)
        _record(session, alert, channel, "failed", error=_public_error(exc))
        if retryable and provider == "sms" and alert.priority == "P0":
            # 402 fallback: send the email reminder immediately instead of
            # waiting for the normal P0 email, and note the fallback in the row.
            _send_email_fallback(session, settings, alert, subject, body, reason=_public_error(exc))
    except Exception as exc:  # noqa: BLE001 - a failing channel must never break dispatch
        logger.exception("%s notification failed for alert %s", channel, alert.id)
        _record(session, alert, channel, "failed", error=_public_error(exc))


def _send_email_fallback(
    session, settings, alert, subject: str, body: str, reason: str
) -> None:
    """Email reminder sent when the SMS channel is rate limited (402)."""
    try:
        provider_id = email_channel.send_email(settings, f"{subject} (SMS indisponible)", body)
        _record(
            session,
            alert,
            "email",
            "sent",
            provider_id or "",
            error=f"sms fallback after: {reason[:400]}",
        )
    except Exception as exc:  # noqa: BLE001
        logger.exception("email fallback failed for alert %s", alert.id)
        _record(session, alert, "email", "failed", error=_public_error(exc))


def dispatch_alert(
    session, settings: Settings, alert, vuln, asset, decision=None, ai=None
) -> list[str]:
    """Dispatch one alert according to its priority. Returns the channels attempted."""
    attempted: list[str] = []
    if alert.priority == "P0":
        for channel in ("sms", "email"):
            if not _already_sent(session, alert.id, channel):
                attempted.append(channel)
                _send(session, settings, channel, alert, vuln, asset, decision, ai)
    elif alert.priority == "P1":
        if not _already_sent(session, alert.id, "email"):
            attempted.append("email")
            _send(session, settings, "email", alert, vuln, asset, decision, ai)
    elif not _already_sent(session, alert.id, "digest"):
        session.add(Notification(alert_id=alert.id, channel="digest", status="pending"))
        session.flush()
        attempted.append("digest")
    return attempted


def dispatch_alert_enriched(
    session, settings: Settings, alert, vuln, asset, decision, ai: dict
) -> list[str]:
    """Re-send the alert notifications with the AI summary, once per (alert, channel).

    Called after the immediate dispatch for P0/P1 once the AI analysis is
    available (PRD U1): the immediate notification is never delayed by the AI
    call. Each channel is recorded as "<channel>_enriched", so the FR-6 dedup
    applies to the enriched variant exactly like to the plain one. P0 re-sends
    SMS + email, P1 re-sends email only (same routing as the immediate send).
    """
    attempted: list[str] = []
    channels = ("sms", "email") if alert.priority == "P0" else ("email",)
    for channel in channels:
        enriched = f"{channel}_enriched"
        if not _already_sent(session, alert.id, enriched):
            attempted.append(enriched)
            _send(session, settings, enriched, alert, vuln, asset, decision, ai)
    return attempted


def send_test_notifications(settings: Settings) -> dict:
    """Send one test SMS and one test email through the configured channels.

    Operator smoke test (POST /v1/admin/test-notifications, MCP
    test_notifications): verifies credentials, relays and routing without
    creating an alert. Never raises — each channel failure is reported in its
    own entry. No Notification rows are written (these are not alerts).
    """
    from .. import __version__

    results = {}
    sms_body = f"cti-vuln-monit test SMS (app v{__version__}) — notification channel check."
    try:
        provider_id = sms_channel.send_sms(settings, sms_body) or ""
        results["sms"] = {
            "status": "sent" if provider_id else "skipped",
            "provider_message_id": provider_id,
        }
    except Exception as exc:  # noqa: BLE001 - a failing channel must not block the other
        logger.warning("test SMS failed: %s", exc)
        results["sms"] = {"status": "failed", "error": _public_error(exc)}
    subject = f"cti-vuln-monit test email (app v{__version__})"
    body = (
        "Test email from cti-vuln-monit — notification channel check.\n\n"
        f"app version: {__version__}\n"
        f"sms provider: {settings.sms_provider}\n"
        f"smtp host: {settings.smtp_host}\n"
    )
    try:
        provider_id = email_channel.send_email(settings, subject, body) or ""
        results["email"] = {
            "status": "sent" if provider_id else "skipped",
            "provider_message_id": provider_id,
        }
    except Exception as exc:  # noqa: BLE001
        logger.warning("test email failed: %s", exc)
        results["email"] = {"status": "failed", "error": _public_error(exc)}
    for channel, res in results.items():
        get_metrics().inc_counter(
            "cti_test_notifications_total", {"channel": channel, "status": res["status"]}
        )
    return results


def send_daily_digest(session: Session, settings: Settings) -> int:
    """Send all pending digest notifications as one email. Returns the item count.

    Issue #36: candidate alerts (unconfirmed keyword-only matches,
    kind="candidate") are excluded from the digest — their pending
    notifications are marked "skipped" and replaced by a single summary line
    counting all active unconfirmed matches.
    """
    from sqlalchemy import func

    pending = list(
        session.scalars(
            select(Notification).where(
                Notification.channel == "digest", Notification.status == "pending"
            )
        )
    )
    listed = []
    skipped = 0
    for notification in pending:
        alert = session.get(Alert, notification.alert_id)
        if alert is None:
            continue
        if alert.kind == "candidate":
            notification.status = "skipped"
            notification.sent_at = utcnow()
            skipped += 1
            continue
        listed.append(notification)
    candidates = (
        session.scalar(
            select(func.count()).select_from(Match).where(Match.confidence != "confirmed")
        )
        or 0
    )
    if not listed:
        session.flush()
        return 0
    lines = []
    for notification in listed:
        alert = session.get(Alert, notification.alert_id)
        if alert is None:
            continue
        match = session.get(Match, alert.match_id)
        vuln = session.get(Vulnerability, match.vulnerability_id) if match else None
        asset = session.get(Asset, match.asset_id) if match else None
        cve = vuln.cve_id if vuln else "unknown"
        name = asset.name if asset else "unknown"
        title = (vuln.title if vuln else "")[:120]
        lines.append(f"[{alert.priority}] {cve} on {name} - {title}")
    if candidates:
        lines.append(f"... {candidates} unconfirmed candidate(s) (no inventory match) not listed")
    subject = f"cti-vuln-monit daily digest - {len(lines) - (1 if candidates else 0)} alert(s)"
    body = "Daily vulnerability digest.\n\n" + "\n".join(lines)
    provider_id = ""
    try:
        provider_id = email_channel.send_email(settings, subject, body) or ""
        status = "sent"
    except Exception as exc:  # noqa: BLE001
        logger.exception("digest email failed")
        status = "failed"
        logger.warning("digest failure: %s", exc)
    for notification in listed:
        notification.status = status
        if status == "sent":
            notification.sent_at = utcnow()
            notification.provider_message_id = provider_id
    session.flush()
    get_metrics().inc_counter("cti_digest_items_total", {"status": status}, len(listed))
    if skipped:
        get_metrics().inc_counter("cti_digest_candidates_skipped_total", {}, skipped)
    return len(listed)

"""Shared read queries for the REST API, the MCP tools and the CLI.

Single source of truth for list_assets / list_alerts / get_alert_detail so the
three surfaces always return the same shape (surface alignment, enforced by
CROSS_SURFACE_FEATURES in tests/test_release_rules.py).
"""

from __future__ import annotations

from sqlalchemy import func, select

from .db.models import Alert, Asset, Match, Notification, Vulnerability


def list_assets(session, limit: int = 50, offset: int = 0) -> list[dict]:
    """Active inventory assets with match and unconfirmed-candidate counts."""
    assets = session.scalars(
        select(Asset)
        .where(Asset.active.is_(True))
        .order_by(Asset.id.asc())
        .limit(limit)
        .offset(offset)
    ).all()
    counts = dict(
        session.execute(select(Match.asset_id, func.count()).group_by(Match.asset_id)).all()
    )
    candidate_counts = dict(
        session.execute(
            select(Match.asset_id, func.count())
            .where(Match.confidence != "confirmed")
            .group_by(Match.asset_id)
        ).all()
    )
    return [
        {
            "name": a.name,
            "kind": a.kind,
            "exposure": a.exposure,
            "criticality": a.criticality,
            "owner": a.owner,
            "matches": counts.get(a.id, 0),
            "unconfirmed_candidates": candidate_counts.get(a.id, 0),
        }
        for a in assets
    ]


def list_alerts(
    session,
    priority: str | None = None,
    asset: str | None = None,
    confirmed_only: bool = True,
    acknowledged: bool | None = None,
    limit: int = 50,
    offset: int = 0,
) -> list[dict]:
    """Active (non-superseded) alerts.

    confirmed_only (issue #36, default True) excludes candidate alerts
    (unconfirmed keyword-only matches, kind="candidate"). acknowledged=True
    returns only acknowledged alerts, False only unacknowledged ones.
    asset filters on the asset name (Match/Asset join).
    """
    query = select(Alert).where(Alert.superseded_by.is_(None))
    if confirmed_only:
        query = query.where(Alert.kind == "alert")
    if priority:
        query = query.where(Alert.priority == priority)
    if asset:
        query = query.join(Match, Match.id == Alert.match_id).join(
            Asset, Asset.id == Match.asset_id
        ).where(Asset.name == asset)
    if acknowledged is True:
        query = query.where(Alert.acknowledged_at.is_not(None))
    elif acknowledged is False:
        query = query.where(Alert.acknowledged_at.is_(None))
    query = query.order_by(Alert.id.desc()).limit(limit).offset(offset)
    out = []
    for alert in session.scalars(query):
        match = session.get(Match, alert.match_id)
        vuln = session.get(Vulnerability, match.vulnerability_id) if match else None
        asset = session.get(Asset, match.asset_id) if match else None
        out.append(
            {
                "id": alert.id,
                "priority": alert.priority,
                "kind": alert.kind,
                "reasons": alert.reasons,
                "created_at": alert.created_at,
                "acknowledged_at": alert.acknowledged_at,
                "acknowledged_by": alert.acknowledged_by,
                "cve_id": vuln.cve_id if vuln else None,
                "cvss_score": vuln.cvss_score if vuln else None,
                "asset": asset.name if asset else None,
            }
        )
    return out


def get_alert_detail(session, alert_id: int) -> dict | None:
    """One alert with its match, CVE, asset and notification history."""
    alert = session.get(Alert, alert_id)
    if alert is None:
        return None
    match = session.get(Match, alert.match_id)
    vuln = session.get(Vulnerability, match.vulnerability_id) if match else None
    asset = session.get(Asset, match.asset_id) if match else None
    notifications = session.scalars(
        select(Notification)
        .where(Notification.alert_id == alert.id)
        .order_by(Notification.id.asc())
    )
    return {
        "id": alert.id,
        "priority": alert.priority,
        "kind": alert.kind,
        "reasons": alert.reasons,
        "created_at": alert.created_at,
        "superseded_by": alert.superseded_by,
        "acknowledged_at": alert.acknowledged_at,
        "acknowledged_by": alert.acknowledged_by,
        "cve_id": vuln.cve_id if vuln else None,
        "cvss_score": vuln.cvss_score if vuln else None,
        "asset": asset.name if asset else None,
        "notification_history": [
            {
                "channel": n.channel,
                "status": n.status,
                "provider_message_id": n.provider_message_id,
                "sent_at": n.sent_at,
                "error": n.error,
            }
            for n in notifications
        ],
    }

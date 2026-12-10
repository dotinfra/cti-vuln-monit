"""REST routes (FR-7, FR-8): read endpoints, inventory reload, snapshot trigger."""

from __future__ import annotations

import logging
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import PlainTextResponse
from sqlalchemy import func, select

from .. import __version__
from ..db.models import Alert, Asset, Match, Notification, Vulnerability, utcnow
from ..metrics import get_metrics, record_db_gauges
from ..scheduler import reload_inventory as reload_inventory_full
from .auth import require_token

logger = logging.getLogger(__name__)

router = APIRouter()


@router.get("/v1/health")
def health() -> dict:
    """Unauthenticated liveness probe."""
    return {"status": "ok"}


@router.get("/v1/version")
def version(request: Request) -> dict:
    """Unauthenticated version report: app code, deployed image tag, Helm chart.

    app = cti.__version__ (single source: src/cti/__init__.py, also read by
    pyproject as a hatch dynamic version), image = CTI_IMAGE_TAG injected by
    the chart from .Chart.AppVersion, chart = CTI_CHART_VERSION from
    .Chart.Version.
    """
    settings = request.app.state.settings
    return {
        "app": __version__,
        "image": settings.image_tag or "unknown",
        "chart": settings.chart_version or "unknown",
    }


@router.get("/v1/vulnerabilities", dependencies=[Depends(require_token)])
def list_vulnerabilities(
    request: Request,
    cve_id: str | None = None,
    kev: bool | None = None,
    http_exploitable: bool | None = None,
    asset: str | None = None,
    priority: str | None = None,
    confirmed_only: bool = True,
    since: datetime | None = None,
    limit: int = Query(default=50, le=200),
    offset: int = Query(default=0, ge=0),
) -> list[dict]:
    """List vulnerabilities with advanced filters (FR-7, issue #10).

    asset: only CVEs matched against this asset name (Match join).
    priority: only CVEs with an active alert at this priority (Alert join).
    confirmed_only (issue #36, default True): with the asset/priority filters,
    exclude unconfirmed keyword-only matches (candidates, "no inventory match").
    since: only vulnerabilities updated after this ISO timestamp.
    """
    session = request.app.state.session_factory()
    try:
        query = select(Vulnerability)
        if cve_id:
            query = query.where(Vulnerability.cve_id == cve_id.upper())
        if kev is not None:
            query = query.where(Vulnerability.kev == kev)
        if http_exploitable is not None:
            query = query.where(Vulnerability.http_exploitable == http_exploitable)
        if since is not None:
            # DB datetimes are naive UTC (SQLite); normalize the parameter.
            since_naive = (
                since.astimezone(tz=UTC).replace(tzinfo=None)
                if since.tzinfo is not None
                else since
            )
            query = query.where(Vulnerability.updated_at >= since_naive)
        if asset or priority:
            query = query.join(Match, Match.vulnerability_id == Vulnerability.id)
            if asset:
                query = query.join(Asset, Match.asset_id == Asset.id).where(
                    Asset.name == asset
                )
                if confirmed_only:
                    query = query.where(Match.confidence == "confirmed")
            if priority:
                query = query.join(
                    Alert, Alert.match_id == Match.id
                ).where(Alert.priority == priority, Alert.superseded_by.is_(None))
                if confirmed_only:
                    query = query.where(Alert.kind == "alert")
            query = query.distinct()
        query = query.order_by(Vulnerability.id.desc()).limit(limit).offset(offset)
        return [
            {
                "cve_id": v.cve_id,
                "title": v.title,
                "cvss_score": v.cvss_score,
                "epss_score": v.epss_score,
                "kev": v.kev,
                "certfr_alert": v.certfr_alert,
                "http_exploitable": v.http_exploitable,
                "updated_at": v.updated_at,
            }
            for v in session.scalars(query)
        ]
    finally:
        session.close()


@router.get("/v1/assets", dependencies=[Depends(require_token)])
def list_assets(
    request: Request,
    limit: int = Query(default=50, le=200),
    offset: int = Query(default=0, ge=0),
) -> list[dict]:
    session = request.app.state.session_factory()
    try:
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
    finally:
        session.close()


@router.get("/v1/alerts", dependencies=[Depends(require_token)])
def list_alerts(
    request: Request,
    priority: str | None = None,
    confirmed_only: bool = True,
    acknowledged: bool | None = None,
    limit: int = Query(default=50, le=200),
    offset: int = Query(default=0, ge=0),
) -> list[dict]:
    """Active alerts. confirmed_only (issue #36, default True) excludes
    candidate alerts (unconfirmed keyword-only matches); pass
    confirmed_only=false to include them (kind="candidate"). acknowledged=true
    returns only acknowledged alerts, false only unacknowledged ones."""
    session = request.app.state.session_factory()
    try:
        query = select(Alert).where(Alert.superseded_by.is_(None))
        if confirmed_only:
            query = query.where(Alert.kind == "alert")
        if priority:
            query = query.where(Alert.priority == priority)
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
    finally:
        session.close()


@router.get("/v1/alerts/{alert_id}", dependencies=[Depends(require_token)])
def get_alert(request: Request, alert_id: int) -> dict:
    """Alert detail with its notification history (FR-7, issue #10)."""
    session = request.app.state.session_factory()
    try:
        alert = session.get(Alert, alert_id)
        if alert is None:
            raise HTTPException(status_code=404, detail="alert not found")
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
    finally:
        session.close()


@router.post("/v1/alerts/{alert_id}/ack", dependencies=[Depends(require_token)])
def ack_alert(alert_id: int, request: Request, payload: dict | None = None) -> dict:
    """Acknowledge an active alert. The alert stays active and in history, but
    is flagged (acknowledged_at/acknowledged_by) and is never re-notified at the
    same or a lower priority; an escalation still supersedes it and notifies
    (FR-6). Optional JSON body: {"by": "<operator>"}."""
    session = request.app.state.session_factory()
    try:
        alert = session.scalar(
            select(Alert).where(Alert.id == alert_id, Alert.superseded_by.is_(None))
        )
        if alert is None:
            raise HTTPException(status_code=404, detail="active alert not found")
        alert.acknowledged_at = utcnow()
        alert.acknowledged_by = str((payload or {}).get("by") or "api")[:64]
        session.commit()
        get_metrics().inc_counter("cti_admin_actions_total", {"action": "alert_ack"})
        match = session.get(Match, alert.match_id)
        vuln = session.get(Vulnerability, match.vulnerability_id) if match else None
        asset = session.get(Asset, match.asset_id) if match else None
        return {
            "id": alert.id,
            "priority": alert.priority,
            "kind": alert.kind,
            "acknowledged_at": alert.acknowledged_at,
            "acknowledged_by": alert.acknowledged_by,
            "cve_id": vuln.cve_id if vuln else None,
            "asset": asset.name if asset else None,
        }
    finally:
        session.close()


@router.post("/v1/inventory/reload", dependencies=[Depends(require_token)])
def reload_inventory(request: Request) -> dict:
    """Hot-reload the Tier A inventory and re-correlate all known CVEs (FR-4).

    Assets are upserted, every vulnerability is re-matched against the new
    inventory, alerts whose match no longer applies are superseded, and
    priority/dispatch is re-evaluated (FR-6 dedup: only new or escalated
    alerts notify).
    """
    settings = request.app.state.settings
    session = request.app.state.session_factory()
    try:
        result = reload_inventory_full(session, settings)
        session.commit()
        get_metrics().inc_counter("cti_admin_actions_total", {"action": "inventory_reload"})
        return result
    finally:
        session.close()


@router.get("/metrics", dependencies=[Depends(require_token)])
def metrics(request: Request) -> PlainTextResponse:
    """Prometheus text exposition: DB gauges + in-process business metrics (NFR-4).

    Requires the bearer token (FR-7): the metrics reveal internal posture
    (alert counts, versions, API routes). The Cockpit push is outbound and
    does not use this endpoint.
    """
    registry = get_metrics()
    record_db_gauges(registry, request.app.state.session_factory)
    return PlainTextResponse(registry.render_prometheus(), media_type="text/plain; version=0.0.4")


@router.post("/v1/admin/test-notifications", dependencies=[Depends(require_token)])
def test_notifications(request: Request) -> dict:
    """Send one test SMS and one test email through the configured channels.

    Operator smoke test: verifies credentials, relays and routing. Returns
    per-channel results; a failing channel is reported (status "failed") but
    does not fail the request or block the other channel.
    """
    from ..notify import dispatcher

    settings = request.app.state.settings
    result = dispatcher.send_test_notifications(settings)
    get_metrics().inc_counter("cti_admin_actions_total", {"action": "test_notifications"})
    return result


@router.post("/v1/admin/snapshot", dependencies=[Depends(require_token)])
def admin_snapshot(request: Request) -> dict:
    """Trigger a SQLite snapshot to Object Storage (used by the daily CronJob)."""
    from ..storage.snapshots import snapshot_sqlite

    try:
        key = snapshot_sqlite(request.app.state.settings)
    except FileNotFoundError:
        raise HTTPException(status_code=503, detail="database file not found") from None
    except Exception:  # noqa: BLE001
        # Never echo str(exc) in the response: a storage exception can embed
        # the endpoint, bucket or signed-request details (information exposure
        # flagged by CodeQL). Full detail goes to the server logs only.
        logger.exception("snapshot failed")
        raise HTTPException(status_code=502, detail="snapshot failed") from None
    get_metrics().inc_counter("cti_admin_actions_total", {"action": "snapshot"})
    return {"snapshot": key}

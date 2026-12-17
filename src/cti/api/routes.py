"""REST routes (FR-7, FR-8): HAL/HATEOAS API (application/hal+json).

Single response format: HAL. GET / is the entry point; every resource carries
_links (self + related + actions with their HTTP method); clients only follow
links, never build URLs. Uniform query conventions on collections:
limit/offset (pagination with next/prev links), sort=-<field>, fields=a,b,c.
Errors share one shape: {"error": {"status", "code", "message"}}.
GET /metrics stays Prometheus text (observability endpoint, not part of HAL).
"""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import PlainTextResponse
from sqlalchemy import func, select

from .. import __version__, queries
from ..db.models import Alert, Asset, Match, Vulnerability, utcnow
from ..metrics import get_metrics, record_db_gauges
from ..sbom import SbomParseError, components_to_asset_specs, parse_sbom
from ..scheduler import reload_inventory as reload_inventory_full
from .auth import require_token
from .hal import (
    HALResponse,
    apply_sort_fields,
    collection_body,
    link,
    page_info,
    page_links,
    resource,
    self_link,
)

logger = logging.getLogger(__name__)

router = APIRouter()


def _base(request: Request) -> str:
    return str(request.base_url).rstrip("/")


@router.get("/", include_in_schema=False)
def root(request: Request) -> HALResponse:
    """API entry point (HATEOAS): the starting links. Clients follow _links only."""
    base = _base(request)
    return HALResponse(
        resource(
            {"name": "cti-vuln-monit", "version": __version__},
            {
                "self": self_link(request),
                "health": link(f"{base}/v1/health"),
                "version": link(f"{base}/v1/version"),
                "vulnerabilities": link(f"{base}/v1/vulnerabilities"),
                "assets": link(f"{base}/v1/assets"),
                "alerts": link(f"{base}/v1/alerts"),
                "metrics": link(f"{base}/metrics"),
                "inventory:reload": link(
                    f"{base}/v1/inventory/reload",
                    method="POST",
                    title="hot-reload the Tier A inventory and re-correlate",
                ),
                "admin:snapshot": link(
                    f"{base}/v1/admin/snapshot",
                    method="POST",
                    title="snapshot SQLite to Object Storage",
                ),
                "admin:test-notifications": link(
                    f"{base}/v1/admin/test-notifications",
                    method="POST",
                    title="send one test SMS and one test email",
                ),
            },
        )
    )


@router.get("/v1/health")
def health(request: Request) -> HALResponse:
    """Unauthenticated liveness probe."""
    return HALResponse(
        resource(
            {"status": "ok"},
            {"self": self_link(request), "root": link(_base(request) + "/")},
        )
    )


@router.get("/v1/version", dependencies=[Depends(require_token)])
def version(request: Request) -> HALResponse:
    """Version report (bearer token required since the security review: it
    discloses the deployed app/image/chart versions).

    app = cti.__version__ (single source: src/cti/__init__.py, also read by
    pyproject as a hatch dynamic version), image = CTI_IMAGE_TAG injected by
    the chart from .Chart.AppVersion, chart = CTI_CHART_VERSION from
    .Chart.Version.

    app = cti.__version__ (single source: src/cti/__init__.py, also read by
    pyproject as a hatch dynamic version), image = CTI_IMAGE_TAG injected by
    the chart from .Chart.AppVersion, chart = CTI_CHART_VERSION from
    .Chart.Version.
    """
    settings = request.app.state.settings
    return HALResponse(
        resource(
            {
                "app": __version__,
                "image": settings.image_tag or "unknown",
                "chart": settings.chart_version or "unknown",
            },
            {"self": self_link(request), "root": link(_base(request) + "/")},
        )
    )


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
    sort: str | None = None,
    fields: str | None = None,
    limit: int = Query(default=50, le=200),
    offset: int = Query(default=0, ge=0),
) -> HALResponse:
    """List vulnerabilities with advanced filters (FR-7, issue #10).

    asset: only CVEs matched against this asset name (Match join).
    priority: only CVEs with an active alert at this priority (Alert join).
    confirmed_only (issue #36, default True): with the asset/priority filters,
    exclude unconfirmed keyword-only matches (candidates, "no inventory match").
    since: only vulnerabilities updated after this ISO timestamp.
    Uniform conventions: sort=-updated_at, fields=cve_id,cvss_score, limit/offset.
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
        total = session.scalar(select(func.count()).select_from(query.subquery())) or 0
        query = query.order_by(Vulnerability.id.desc()).limit(limit).offset(offset)
        items = [
            resource(
                {
                    "cve_id": v.cve_id,
                    "title": v.title,
                    "cvss_score": v.cvss_score,
                    "epss_score": v.epss_score,
                    "kev": v.kev,
                    "certfr_alert": v.certfr_alert,
                    "http_exploitable": v.http_exploitable,
                    "updated_at": v.updated_at,
                },
                {
                    "self": link(
                        f"{_base(request)}/v1/vulnerabilities?cve_id={v.cve_id}"
                    ),
                    "collection": link(f"{_base(request)}/v1/vulnerabilities"),
                },
            )
            for v in session.scalars(query)
        ]
        items = apply_sort_fields(items, sort, fields)
        base = _base(request)
        return HALResponse(
            collection_body(
                "vulnerabilities",
                items,
                {
                    "self": self_link(request),
                    **page_links(request, total, limit, offset),
                    "root": link(f"{base}/"),
                },
                page_info(total, limit, offset),
            )
        )
    finally:
        session.close()


@router.get("/v1/assets", dependencies=[Depends(require_token)])
def list_assets(
    request: Request,
    sort: str | None = None,
    fields: str | None = None,
    limit: int = Query(default=50, le=200),
    offset: int = Query(default=0, ge=0),
) -> HALResponse:
    session = request.app.state.session_factory()
    try:
        total = (
            session.scalar(
                select(func.count()).select_from(Asset).where(Asset.active.is_(True))
            )
            or 0
        )
        items = [
            resource(
                a,
                {
                    "self": link(f"{_base(request)}/v1/assets/{a['name']}"),
                    "alerts": link(f"{_base(request)}/v1/alerts?asset={a['name']}"),
                    "collection": link(f"{_base(request)}/v1/assets"),
                },
            )
            for a in queries.list_assets(session, limit=limit, offset=offset)
        ]
        items = apply_sort_fields(items, sort, fields)
        base = _base(request)
        return HALResponse(
            collection_body(
                "assets",
                items,
                {
                    "self": self_link(request),
                    **page_links(request, total, limit, offset),
                    "root": link(f"{base}/"),
                },
                page_info(total, limit, offset),
            )
        )
    finally:
        session.close()


@router.get("/v1/assets/{asset_name}", dependencies=[Depends(require_token)])
def get_asset(request: Request, asset_name: str) -> HALResponse:
    """One inventory asset (HAL resource) with its alert collection link."""
    session = request.app.state.session_factory()
    try:
        assets = [a for a in queries.list_assets(session, limit=10000) if a["name"] == asset_name]
        if not assets:
            raise HTTPException(status_code=404, detail=f"unknown asset {asset_name!r}")
        base = _base(request)
        return HALResponse(
            resource(
                assets[0],
                {
                    "self": self_link(request),
                    "collection": link(f"{base}/v1/assets"),
                    "alerts": link(f"{base}/v1/alerts?asset={asset_name}"),
                    "root": link(f"{base}/"),
                },
            )
        )
    finally:
        session.close()


@router.get("/v1/alerts", dependencies=[Depends(require_token)])
def list_alerts(
    request: Request,
    priority: str | None = None,
    asset: str | None = None,
    confirmed_only: bool = True,
    acknowledged: bool | None = None,
    sort: str | None = None,
    fields: str | None = None,
    limit: int = Query(default=50, le=200),
    offset: int = Query(default=0, ge=0),
) -> HALResponse:
    """Active alerts. confirmed_only (issue #36, default True) excludes
    candidate alerts (unconfirmed keyword-only matches); pass
    confirmed_only=false to include them (kind="candidate"). acknowledged=true
    returns only acknowledged alerts, false only unacknowledged ones.
    Uniform conventions: sort=-created_at, fields=id,cve_id, limit/offset."""
    session = request.app.state.session_factory()
    try:
        total = session.scalar(
            select(func.count())
            .select_from(Alert)
            .where(Alert.superseded_by.is_(None))
            .where(Alert.kind == "alert" if confirmed_only else True)
        ) or 0
        items = [
            resource(
                a,
                {
                    "self": link(f"{_base(request)}/v1/alerts/{a['id']}"),
                    "ack": link(
                        f"{_base(request)}/v1/alerts/{a['id']}/ack",
                        method="POST",
                        title="acknowledge this alert",
                    ),
                    "collection": link(f"{_base(request)}/v1/alerts"),
                },
            )
            for a in queries.list_alerts(
                session,
                priority=priority,
                asset=asset,
                confirmed_only=confirmed_only,
                acknowledged=acknowledged,
                limit=limit,
                offset=offset,
            )
        ]
        items = apply_sort_fields(items, sort, fields)
        base = _base(request)
        return HALResponse(
            collection_body(
                "alerts",
                items,
                {
                    "self": self_link(request),
                    **page_links(request, total, limit, offset),
                    "root": link(f"{base}/"),
                },
                page_info(total, limit, offset),
            )
        )
    finally:
        session.close()


@router.get("/v1/alerts/{alert_id}", dependencies=[Depends(require_token)])
def get_alert(request: Request, alert_id: int) -> HALResponse:
    """Alert detail (HAL resource) with its notification history, the embedded
    asset and vulnerability, and the ack action (FR-7, issue #10)."""
    session = request.app.state.session_factory()
    try:
        detail = queries.get_alert_detail(session, alert_id)
        if detail is None:
            raise HTTPException(status_code=404, detail="alert not found")
        base = _base(request)
        links = {
            "self": self_link(request),
            "collection": link(f"{base}/v1/alerts"),
            "root": link(f"{base}/"),
        }
        embedded = {}
        if detail.get("asset"):
            links["asset"] = link(f"{base}/v1/assets/{detail['asset']}")
            embedded["asset"] = {"name": detail["asset"]}
        if detail.get("cve_id"):
            links["vulnerability"] = link(f"{base}/v1/vulnerabilities?cve_id={detail['cve_id']}")
            embedded["vulnerability"] = {
                "cve_id": detail["cve_id"],
                "cvss_score": detail.get("cvss_score"),
            }
        if detail.get("superseded_by") is None:
            links["ack"] = link(
                f"{base}/v1/alerts/{alert_id}/ack", method="POST", title="acknowledge this alert"
            )
        return HALResponse(resource(detail, links, embedded or None))
    finally:
        session.close()


@router.post("/v1/alerts/{alert_id}/ack", dependencies=[Depends(require_token)])
def ack_alert(alert_id: int, request: Request, payload: dict | None = None) -> HALResponse:
    """Acknowledge an active alert (FR-6: never re-notified at same/lower priority)."""
    session = request.app.state.session_factory()
    try:
        alert = session.scalar(
            select(Alert).where(Alert.id == alert_id, Alert.superseded_by.is_(None))
        )
        if alert is None:
            raise HTTPException(status_code=404, detail="no active alert with this id")
        by = ((payload or {}).get("by") or "api")[:64]
        alert.acknowledged_at = utcnow()
        alert.acknowledged_by = by
        session.commit()
        get_metrics().inc_counter("cti_admin_actions_total", {"action": "alert_ack"})
        base = _base(request)
        return HALResponse(
            resource(
                {
                    "id": alert.id,
                    "acknowledged_at": alert.acknowledged_at,
                    "acknowledged_by": alert.acknowledged_by,
                },
                {
                    "self": link(str(request.url), method="POST"),
                    "alert": link(f"{base}/v1/alerts/{alert_id}"),
                    "collection": link(f"{base}/v1/alerts"),
                },
            )
        )
    finally:
        session.close()


@router.post("/v1/inventory/reload", dependencies=[Depends(require_token)])
def reload_inventory(request: Request) -> HALResponse:
    """Hot-reload the Tier A inventory and re-correlate all known CVEs (FR-4).

    Re-reads the mounted inventory.yaml, upserts assets, re-matches the scoped
    vulnerabilities, supersedes alerts whose match no longer applies, and
    re-evaluates priority/dispatch (FR-6 dedup: only new or escalated alerts
    notify).
    """
    session = request.app.state.session_factory()
    try:
        # reload_inventory_full takes db.write_lock internally: do not wrap it again.
        result = reload_inventory_full(session, request.app.state.settings)
        session.commit()
        get_metrics().inc_counter("cti_admin_actions_total", {"action": "inventory_reload"})
        base = _base(request)
        return HALResponse(
            resource(
                result,
                {
                    "self": link(str(request.url), method="POST"),
                    "assets": link(f"{base}/v1/assets"),
                    "alerts": link(f"{base}/v1/alerts"),
                    "root": link(f"{base}/"),
                },
            )
        )
    finally:
        session.close()


@router.get("/metrics", dependencies=[Depends(require_token)])
def metrics(request: Request) -> PlainTextResponse:
    """Prometheus text exposition (observability endpoint, outside HAL)."""
    registry = get_metrics()
    record_db_gauges(registry, request.app.state.session_factory)
    return PlainTextResponse(registry.render_prometheus(), media_type="text/plain; version=0.0.4")


@router.post("/v1/admin/test-notifications", dependencies=[Depends(require_token)])
def test_notifications(request: Request) -> HALResponse:
    from ..notify import dispatcher

    settings = request.app.state.settings
    result = dispatcher.send_test_notifications(settings)
    get_metrics().inc_counter("cti_admin_actions_total", {"action": "test_notifications"})
    base = _base(request)
    return HALResponse(
        resource(
            result,
            {"self": link(str(request.url), method="POST"), "root": link(f"{base}/")},
        )
    )


@router.post("/v1/admin/snapshot", dependencies=[Depends(require_token)])
def admin_snapshot(request: Request) -> HALResponse:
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
    base = _base(request)
    return HALResponse(
        resource(
            {"snapshot": key},
            {"self": link(str(request.url), method="POST"), "root": link(f"{base}/")},
        )
    )


@router.post("/v1/sbom", dependencies=[Depends(require_token)])
async def ingest_sbom(request: Request) -> HALResponse:
    """Ingest a SBOM document (CycloneDX JSON or SPDX JSON, issue #27).

    Accepts either a direct JSON upload (Content-Type: application/json) or a
    JSON body with a {"url": "..."} field to fetch the SBOM from a URL.
    Components are deduplicated against the existing inventory and then
    correlated through the standard matching pipeline.
    """
    import httpx

    from ..pipeline.match import persist_assets, rematch_inventory
    from ..scheduler import process_new_vulnerabilities

    settings = request.app.state.settings
    session = request.app.state.session_factory()
    try:
        content_type = request.headers.get("content-type", "")
        if "application/json" in content_type:
            body = await request.body()
            try:
                payload = json.loads(body)
            except json.JSONDecodeError:
                raise HTTPException(status_code=422, detail="invalid JSON body") from None
        else:
            payload = await request.json()
        if (
            isinstance(payload, dict)
            and payload.get("url")
            and not payload.get("bomFormat")
            and not payload.get("spdxVersion")
        ):
            from .ssrf import UnsafeUrlError, validate_fetch_url

            sbom_url = payload["url"]
            allowlist = tuple(settings.sbom_url_allowlist or ())
            try:
                validate_fetch_url(sbom_url, allowlist)
                resolved_sbom_url = next((u for u in allowlist if u == sbom_url), None)
                if resolved_sbom_url is None:
                    raise UnsafeUrlError("URL is not in the configured allowlist")
            except UnsafeUrlError as exc:
                raise HTTPException(status_code=422, detail=f"unsafe SBOM URL: {exc}") from None
            async with httpx.AsyncClient(timeout=30.0) as client:
                resp = await client.get(resolved_sbom_url)
                resp.raise_for_status()
                raw = resp.text
        else:
            raw = json.dumps(payload) if isinstance(payload, dict) else str(payload)
        try:
            doc = parse_sbom(raw)
        except SbomParseError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from None
        specs = components_to_asset_specs(doc, owner="sbom")
        with session.begin():
            persist_assets(session, specs)
            rematch_inventory(session, specs)
            vulns = session.scalars(select(Vulnerability)).all()
            counts = process_new_vulnerabilities(session, settings, vulns, specs)
        get_metrics().inc_counter(
            "cti_ingestion_records_total", {"source": "sbom"}, len(doc.components)
        )
        get_metrics().inc_counter("cti_admin_actions_total", {"action": "sbom_ingest"})
        base = _base(request)
        return HALResponse(
            resource(
                {
                    "format": doc.format,
                    "spec_version": doc.spec_version,
                    "components": len(doc.components),
                    "assets": len(specs),
                    "matches": counts.get("matches", 0),
                    "notified": counts.get("notified", 0),
                },
                {
                    "self": link(str(request.url), method="POST"),
                    "assets": link(f"{base}/v1/assets"),
                    "alerts": link(f"{base}/v1/alerts"),
                    "root": link(f"{base}/"),
                },
            )
        )
    finally:
        session.close()

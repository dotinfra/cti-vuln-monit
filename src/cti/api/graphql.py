"""GraphQL API mounted at /graphql, next to the REST API.

Same principles as the REST surface, adapted to GraphQL:
- same data (shared queries in cti.queries), same bearer token: the whole
  /graphql mount sits behind the auth middleware — only GET /v1/health (REST)
  stays public;
- introspection is enabled (explicitly requested), GraphiQL served at GET /graphql;
- uniform errors: GraphQL standard {"errors": [...]} shape with a uniform
  extensions.code (NOT_FOUND / UNAVAILABLE / UPSTREAM_ERROR);
- collections take limit/offset args (same convention as REST).
"""

from __future__ import annotations

import strawberry
from graphql import GraphQLError
from starlette.requests import Request
from starlette.responses import Response
from strawberry.fastapi import GraphQLRouter
from strawberry.types import Info

from .. import __version__, queries

# strawberry resolves annotated types from the module scope: all types are
# declared here at module level, and resolvers get session_factory/settings
# from the GraphQL context (info.context).


@strawberry.type
class VersionInfo:
    app: str
    image: str
    chart: str


@strawberry.type
class Asset:
    name: str
    kind: str
    exposure: str
    criticality: str
    owner: str
    matches: int
    unconfirmed_candidates: int


@strawberry.type
class Alert:
    id: int
    priority: str
    kind: str
    reasons: list[str]
    created_at: str
    acknowledged_at: str | None
    acknowledged_by: str | None
    cve_id: str | None
    cvss_score: float | None
    asset: str | None


@strawberry.type
class Vulnerability:
    cve_id: str
    title: str
    cvss_score: float
    epss_score: float
    kev: bool
    certfr_alert: bool
    http_exploitable: bool
    updated_at: str | None


@strawberry.type
class SourceInfo:
    source: str
    last_state_updated: str | None
    last_run_ok: str | None
    last_run_failed: str | None
    log_available: bool


@strawberry.type
class ReloadResult:
    assets: int
    vulnerabilities: int
    matches: int
    superseded_alerts: int
    removed_matches: int
    candidates: int
    notified: int


@strawberry.type
class SnapshotResult:
    snapshot: str


@strawberry.type
class ChannelResult:
    channel: str
    status: str
    detail: str | None = None


@strawberry.type
class TestNotificationsResult:
    channels: list[ChannelResult]


def gql_error(code: str, message: str, http_status: int = 400) -> Exception:
    """Uniform GraphQL error: standard shape + extensions.code / extensions.http."""
    return GraphQLError(message, extensions={"code": code, "http": http_status})


def _ctx(info: Info) -> dict:
    return info.context  # {"session_factory": ..., "settings": ...}


def _asset_type(a: dict) -> Asset:
    return Asset(
        name=a["name"],
        kind=a["kind"],
        exposure=a["exposure"],
        criticality=a["criticality"],
        owner=a["owner"],
        matches=a["matches"],
        unconfirmed_candidates=a["unconfirmed_candidates"],
    )


def _alert_type(a: dict) -> Alert:
    return Alert(
        id=a["id"],
        priority=a["priority"],
        kind=a["kind"],
        reasons=list(a.get("reasons") or []),
        created_at=str(a["created_at"]),
        acknowledged_at=str(a["acknowledged_at"]) if a.get("acknowledged_at") else None,
        acknowledged_by=a.get("acknowledged_by"),
        cve_id=a.get("cve_id"),
        cvss_score=a.get("cvss_score"),
        asset=a.get("asset"),
    )


def _state_value(session, key: str) -> str | None:
    from ..db.models import ConnectorState

    row = session.get(ConnectorState, key)
    return row.value if row else None


def _sources(session, settings) -> list[SourceInfo]:
    from ..connectors.logs import LOGS_PREFIX
    from ..db.models import ConnectorState
    from ..metrics import INGESTION_SOURCES
    from ..scheduler import cursor_state_key, http_state_key, last_run_state_key
    from ..storage.object_storage import ObjectStorage

    log_keys: set[str] = set()
    if settings.s3_access_key:
        try:
            log_keys = set(ObjectStorage(settings).list_keys(f"{LOGS_PREFIX}/"))
        except Exception:  # noqa: BLE001 - listing is best effort
            log_keys = set()
    out = []
    for name in INGESTION_SOURCES:
        state_row = session.get(ConnectorState, http_state_key(name)) or session.get(
            ConnectorState, cursor_state_key(name)
        )
        out.append(
            SourceInfo(
                source=name,
                last_state_updated=state_row.value if state_row else None,
                last_run_ok=_state_value(session, last_run_state_key(name, True)),
                last_run_failed=_state_value(session, last_run_state_key(name, False)),
                log_available=any(k.endswith(f"{name}.log") for k in log_keys),
            )
        )
    return out


@strawberry.type
class Query:
    @strawberry.field
    def version(self, info: Info) -> VersionInfo:
        settings = _ctx(info)["settings"]
        return VersionInfo(
            app=__version__,
            image=settings.image_tag or "unknown",
            chart=settings.chart_version or "unknown",
        )

    @strawberry.field
    def assets(self, info: Info, limit: int = 50, offset: int = 0) -> list[Asset]:
        with _ctx(info)["session_factory"]() as session:
            return [_asset_type(a) for a in queries.list_assets(session, limit, offset)]

    @strawberry.field
    def asset(self, info: Info, name: str) -> Asset | None:
        with _ctx(info)["session_factory"]() as session:
            found = [a for a in queries.list_assets(session, limit=10000) if a["name"] == name]
        return _asset_type(found[0]) if found else None

    @strawberry.field
    def alerts(
        self,
        info: Info,
        priority: str | None = None,
        asset: str | None = None,
        confirmed_only: bool = True,
        acknowledged: bool | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[Alert]:
        with _ctx(info)["session_factory"]() as session:
            return [
                _alert_type(a)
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

    @strawberry.field
    def alert(self, info: Info, id: int) -> Alert:
        with _ctx(info)["session_factory"]() as session:
            detail = queries.get_alert_detail(session, id)
        if detail is None:
            raise gql_error("NOT_FOUND", f"alert {id} not found", 404)
        return _alert_type(detail)

    @strawberry.field
    def vulnerabilities(
        self,
        info: Info,
        cve_id: str | None = None,
        kev: bool | None = None,
        asset: str | None = None,
        priority: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[Vulnerability]:
        from sqlalchemy import select

        from ..db.models import Alert as AlertModel
        from ..db.models import Asset as AssetModel
        from ..db.models import Match
        from ..db.models import Vulnerability as VulnModel

        with _ctx(info)["session_factory"]() as session:
            query = select(VulnModel)
            if cve_id:
                query = query.where(VulnModel.cve_id == cve_id.upper())
            if kev is not None:
                query = query.where(VulnModel.kev == kev)
            if asset or priority:
                query = query.join(Match, Match.vulnerability_id == VulnModel.id)
                if asset:
                    query = query.join(AssetModel, Match.asset_id == AssetModel.id).where(
                        AssetModel.name == asset
                    )
                if priority:
                    query = query.join(AlertModel, AlertModel.match_id == Match.id).where(
                        AlertModel.priority == priority,
                        AlertModel.superseded_by.is_(None),
                    )
                query = query.distinct()
            query = query.order_by(VulnModel.id.desc()).limit(limit).offset(offset)
            return [
                Vulnerability(
                    cve_id=v.cve_id,
                    title=v.title,
                    cvss_score=v.cvss_score,
                    epss_score=v.epss_score,
                    kev=v.kev,
                    certfr_alert=v.certfr_alert,
                    http_exploitable=v.http_exploitable,
                    updated_at=str(v.updated_at) if v.updated_at else None,
                )
                for v in session.scalars(query)
            ]

    @strawberry.field
    def sources(self, info: Info) -> list[SourceInfo]:
        ctx = _ctx(info)
        with ctx["session_factory"]() as session:
            return _sources(session, ctx["settings"])


@strawberry.type
class Mutation:
    @strawberry.mutation
    def ack_alert(self, info: Info, id: int, by: str = "api") -> Alert:
        from sqlalchemy import select

        from ..db.models import Alert as AlertModel
        from ..db.models import utcnow
        from ..metrics import get_metrics

        ctx = _ctx(info)
        with ctx["session_factory"]() as session:
            alert = session.scalar(
                select(AlertModel).where(AlertModel.id == id, AlertModel.superseded_by.is_(None))
            )
            if alert is None:
                raise gql_error("NOT_FOUND", f"no active alert with id {id}", 404)
            alert.acknowledged_at = utcnow()
            alert.acknowledged_by = (by or "api")[:64]
            session.commit()
            get_metrics().inc_counter("cti_admin_actions_total", {"action": "alert_ack"})
            detail = queries.get_alert_detail(session, id)
        return _alert_type(detail)

    @strawberry.mutation
    def reload_inventory(self, info: Info) -> ReloadResult:
        from ..metrics import get_metrics
        from ..scheduler import reload_inventory as reload_inventory_full

        ctx = _ctx(info)
        with ctx["session_factory"]() as session:
            result = reload_inventory_full(session, ctx["settings"])
            session.commit()
        get_metrics().inc_counter("cti_admin_actions_total", {"action": "inventory_reload"})
        return ReloadResult(**result)

    @strawberry.mutation
    def snapshot(self, info: Info) -> SnapshotResult:
        from ..metrics import get_metrics
        from ..storage.snapshots import snapshot_sqlite

        settings = _ctx(info)["settings"]
        try:
            key = snapshot_sqlite(settings)
        except FileNotFoundError:
            raise gql_error("UNAVAILABLE", "database file not found", 503) from None
        except Exception:  # noqa: BLE001 - never echo storage internals
            raise gql_error("UPSTREAM_ERROR", "snapshot failed", 502) from None
        get_metrics().inc_counter("cti_admin_actions_total", {"action": "snapshot"})
        return SnapshotResult(snapshot=key)

    @strawberry.mutation
    def test_notifications(self, info: Info) -> TestNotificationsResult:
        from ..metrics import get_metrics
        from ..notify import dispatcher

        settings = _ctx(info)["settings"]
        result = dispatcher.send_test_notifications(settings)
        get_metrics().inc_counter("cti_admin_actions_total", {"action": "test_notifications"})
        channels = result.get("channels", result) if isinstance(result, dict) else result
        if isinstance(channels, dict):
            channels = [
                ChannelResult(
                    channel=k,
                    status=v.get("status", "unknown"),
                    detail=v.get("error") or v.get("detail"),
                )
                for k, v in channels.items()
            ]
        return TestNotificationsResult(channels=channels)


def build_graphql_router(session_factory, settings) -> GraphQLRouter:
    """Build the /graphql router. session_factory/settings ride in the context."""
    schema = strawberry.Schema(query=Query, mutation=Mutation)

    async def get_context(request: Request, response: Response) -> dict:
        return {"session_factory": session_factory, "settings": settings, "request": request}

    # introspection stays enabled (explicitly requested); GraphiQL at GET /graphql.
    return GraphQLRouter(
        schema, path="/graphql", context_getter=get_context, graphql_ide="graphiql"
    )

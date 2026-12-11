"""HTTP API factory (FR-7, FR-8, FR-9): REST, webhooks, optional MCP mount."""

from __future__ import annotations

import asyncio
import logging
import time
from contextlib import asynccontextmanager

import anyio
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from starlette.middleware.base import BaseHTTPMiddleware

from .. import __version__
from ..config import Settings, get_settings
from ..db import get_engine, init_db, make_session_factory
from ..metrics import CockpitPusher, cockpit_push_loop, get_metrics, init_metric_series
from . import routes, webhooks

logger = logging.getLogger(__name__)


class ApiMetricsMiddleware(BaseHTTPMiddleware):
    """Counts API requests and durations per route template (NFR-4)."""

    async def dispatch(self, request: Request, call_next):
        started = time.perf_counter()
        try:
            response = await call_next(request)
        except (anyio.EndOfStream, RuntimeError) as exc:
            # Client (LB/gateway) went away mid-request — e.g. gateway timeout
            # on a long-running endpoint. Nothing to send back; log quietly
            # instead of an ERROR traceback. Re-raise real bugs.
            if isinstance(exc, RuntimeError) and "No response returned" not in str(exc):
                raise
            logger.info("client disconnected during %s %s", request.method, request.url.path)
            response = PlainTextResponse("client disconnected", status_code=499)
        route = request.scope.get("route")
        # Never label a series with the raw request path: on unmatched (404)
        # routes it is attacker-controlled and each unique path would create a
        # permanent series in the in-process registry (cardinality DoS). Collapse
        # them to one "unmatched" series; matched routes keep their template.
        path = getattr(route, "path", None) or "unmatched"
        # Mounted sub-apps (e.g. /mcp) have their own state: use the process-wide
        # registry, which is the same object as app.state.metrics on the main app.
        metrics = getattr(request.app.state, "metrics", None) or get_metrics()
        metrics.inc_counter(
            "cti_api_requests_total", {"route": path, "status": str(response.status_code)}
        )
        metrics.observe_histogram(
            "cti_api_request_duration_seconds", time.perf_counter() - started, {"route": path}
        )
        return response


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    engine = get_engine(settings.sqlite_path)
    init_db(engine)
    session_factory = make_session_factory(engine)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        from ..version_notif import check_and_notify_version_change

        with session_factory() as session:
            check_and_notify_version_change(session, settings)
        scheduler = None
        if settings.scheduler_enabled:
            from ..scheduler import build_scheduler

            scheduler = build_scheduler(settings)
            scheduler.start()
            logger.info("scheduler started")
        push_task = None
        if CockpitPusher(settings).enabled:
            push_task = asyncio.create_task(
                cockpit_push_loop(settings, session_factory=session_factory)
            )
            logger.info(
                "cockpit metrics push started (every %ss)",
                settings.cockpit_push_interval_seconds,
            )
        mcp_manager = None
        mcp_cm = None
        from .mcp import mcp_session_manager

        mcp_subapp = getattr(app.state, "mcp_subapp", None)
        if mcp_subapp is not None:
            mcp_manager = mcp_session_manager(mcp_subapp)
            if mcp_manager is not None:
                mcp_cm = mcp_manager.run()
                await mcp_cm.__aenter__()
                logger.info("mcp session manager started")
        yield
        if push_task is not None:
            push_task.cancel()
            try:
                await push_task
            except asyncio.CancelledError:
                pass
            logger.info("cockpit metrics push stopped")
        if mcp_cm is not None:
            await mcp_cm.__aexit__(None, None, None)
            logger.info("mcp session manager stopped")
        if scheduler is not None:
            scheduler.shutdown(wait=False)
            logger.info("scheduler stopped")

    # Security review: the FastAPI docs pages (/docs, /redoc, /openapi.json)
    # are NOT public — they are re-registered below behind the bearer token.
    app = FastAPI(
        title="cti-vuln-monit",
        version=__version__,
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    from fastapi import Depends
    from fastapi.openapi.docs import get_redoc_html, get_swagger_ui_html

    from .auth import require_token

    @app.get("/docs", include_in_schema=False, dependencies=[Depends(require_token)])
    def swagger_docs() -> HTMLResponse:
        return get_swagger_ui_html(openapi_url="/openapi.json", title="cti-vuln-monit")

    @app.get("/redoc", include_in_schema=False, dependencies=[Depends(require_token)])
    def redoc_docs() -> HTMLResponse:
        return get_redoc_html(openapi_url="/openapi.json", title="cti-vuln-monit")

    @app.get("/openapi.json", include_in_schema=False, dependencies=[Depends(require_token)])
    def openapi_schema(request: Request) -> JSONResponse:
        return JSONResponse(app.openapi())
    app.state.settings = settings
    app.state.engine = engine
    app.state.session_factory = session_factory
    app.state.metrics = get_metrics()
    app.add_middleware(ApiMetricsMiddleware)
    app.include_router(routes.router)
    app.include_router(webhooks.router)

    # Uniform error shape for the whole API: {"error": {"status", "code",
    # "message"}} served as application/hal+json (HAL is JSON), whatever the
    # route raised (HTTPException, unknown path 404, query validation 422).
    from fastapi.exceptions import RequestValidationError
    from starlette.exceptions import HTTPException as StarletteHTTPException

    from .hal import HALResponse, error_body

    _ERROR_CODES = {
        400: "bad_request",
        401: "unauthorized",
        403: "forbidden",
        404: "not_found",
        422: "validation_error",
        502: "upstream_error",
        503: "unavailable",
    }

    @app.exception_handler(StarletteHTTPException)
    async def _http_exception_handler(request, exc):
        code = _ERROR_CODES.get(exc.status_code, "error")
        return HALResponse(
            error_body(exc.status_code, code, str(exc.detail)), status_code=exc.status_code
        )

    @app.exception_handler(RequestValidationError)
    async def _validation_exception_handler(request, exc):
        return HALResponse(
            error_body(422, "validation_error", "invalid or missing query parameters"),
            status_code=422,
        )

    mcp_app = None
    try:
        from .mcp import build_mcp_app

        mcp_app = build_mcp_app(session_factory, settings)
    except ImportError:
        logger.info("mcp package not installed, MCP endpoint disabled")

    # Token decision (issue #11): MCP and GraphQL inherit the API bearer
    # token — one secret to rotate, one client config. Only GET /v1/health
    # (REST) stays public; every other surface requires the token.
    from .auth import check_token

    class _BearerAuthASGI:
        """Wrap a sub-app so every HTTP request carries a valid bearer token."""

        def __init__(self, app_asgi):
            self.app_asgi = app_asgi

        async def __call__(self, scope, receive, send):
            if scope["type"] == "http":
                request = Request(scope, receive)
                auth = request.headers.get("authorization", "")
                token = auth.removeprefix("Bearer ").strip() if auth else ""
                try:
                    check_token(request, token)
                except HTTPException as exc:
                    from .hal import HALResponse, error_body

                    response = HALResponse(
                        error_body(exc.status_code, "unauthorized", str(exc.detail)),
                        status_code=exc.status_code,
                    )
                    await response(scope, receive, send)
                    return
            await self.app_asgi(scope, receive, send)

    if mcp_app is not None:
        app.state.mcp_subapp = mcp_app  # raw sub-app, for the lifespan
        app.mount("/mcp", _BearerAuthASGI(mcp_app))
        logger.info("MCP server mounted at /mcp (bearer token required)")

    try:
        from .graphql import build_graphql_router

        graphql_router = build_graphql_router(session_factory, settings)
    except ImportError:
        graphql_router = None
        logger.info("strawberry-graphql not installed, GraphQL endpoint disabled")
    if graphql_router is not None:
        # Auth on every GraphQL route via the FastAPI dependency (uniform 401
        # error shape through the app-level exception handler); only
        # GET /v1/health (REST) stays public.
        from fastapi import Depends

        from .auth import require_token

        app.include_router(graphql_router, dependencies=[Depends(require_token)])
        logger.info("GraphQL API mounted at /graphql (bearer token required, introspection on)")

    # Store the MCP sub-app so the lifespan can start its session manager
    # (mcp 2.x requires an explicit task group; 1.x apps self-manage).

    # Pre-create every in-process cti_* series at 0: the registry is
    # in-process, so after a pod restart the series would be missing from
    # /metrics and Cockpit pushes (Grafana "no data") until their first event
    # in the process. Dynamic labels are seeded from the boot context.
    init_metric_series(
        app.state.metrics,
        settings,
        assets=_inventory_asset_names(settings),
        webhook_sources=_webhook_source_names(),
        # app.routes holds lazy _IncludedRouter entries (no .path): read the
        # route templates straight from the included routers instead.
        api_routes=sorted(
            {
                route.path
                for router in (routes.router, webhooks.router)
                for route in router.routes
                if getattr(route, "path", None)
            }
        ),
    )

    return app


def _inventory_asset_names(settings: Settings) -> list[str]:
    """Asset names of the Tier A inventory, for cti_candidates_total{asset}.

    Best effort: an unreadable/invalid inventory file (e.g. in tests) just
    means no per-asset series is pre-created; they appear on first candidate.
    """
    try:
        from ..pipeline.match import load_inventory

        return [spec.name for spec in load_inventory(settings.inventory_path)]
    except Exception:  # noqa: BLE001 - boot init must never break the app
        return []


def _webhook_source_names() -> list[str]:
    """Declared webhook sources (rules/webhooks.yaml), best effort (see above)."""
    try:
        from .webhooks import load_webhook_schemas

        return sorted(load_webhook_schemas().get("webhooks", {}))
    except Exception:  # noqa: BLE001
        return []

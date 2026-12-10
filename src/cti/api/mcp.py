"""Optional MCP server (FR-8): tools exposed over streamable HTTP, mounted at /mcp.

The mcp package is an optional dependency; when absent the app simply starts
without the mount (architecture doc, section 6.4). Supports both the 1.x
FastMCP and 2.x MCPServer APIs of the mcp package.
"""

from __future__ import annotations

from typing import Any


def _make_mcp_server():
    """Create the MCP server across mcp package versions.

    mcp 2.x renamed FastMCP to MCPServer (mcp.server.mcpserver); 1.x exposes
    mcp.server.fastmcp.FastMCP. Returns (server, None) on success or
    (None, reason) when the package is absent.
    """
    try:
        from mcp.server.fastmcp import FastMCP

        return FastMCP("cti-vuln-monit"), None
    except ImportError:
        pass
    try:
        from mcp.server.mcpserver import MCPServer

        return MCPServer("cti-vuln-monit"), None
    except ImportError as exc:
        # Type name only, never str(exc): the message can embed local paths.
        return None, f"mcp import failed: {type(exc).__name__}"


def build_mcp_app(session_factory, settings) -> Any | None:
    mcp, reason = _make_mcp_server()
    if mcp is None:
        _MCP_IMPORT_ERROR = reason  # noqa: N806 - kept for diagnostics
        return None

    from sqlalchemy import select

    from ..db.models import Alert, Asset, Match, Vulnerability

    @mcp.tool()
    def get_version() -> dict:
        """App, image and chart versions of the running cti-vuln-monit.

        app = code version (src/cti/__init__.py, single source of truth),
        image = CTI_IMAGE_TAG (chart .Chart.AppVersion),
        chart = CTI_CHART_VERSION (chart .Chart.Version).
        """
        from .. import __version__

        return {
            "app": __version__,
            "image": settings.image_tag or "unknown",
            "chart": settings.chart_version or "unknown",
        }

    @mcp.tool()
    def query_vulnerabilities(cve_id: str = "", limit: int = 20) -> list[dict]:
        """Query known vulnerabilities, optionally filtered by CVE id prefix."""
        with session_factory() as session:
            query = select(Vulnerability)
            if cve_id:
                query = query.where(Vulnerability.cve_id.like(cve_id.upper() + "%"))
            query = query.order_by(Vulnerability.id.desc()).limit(min(limit, 100))
            return [
                {
                    "cve_id": v.cve_id,
                    "title": v.title,
                    "cvss_score": v.cvss_score,
                    "epss_score": v.epss_score,
                    "kev": v.kev,
                    "certfr_alert": v.certfr_alert,
                    "http_exploitable": v.http_exploitable,
                    "description": v.description[:1000],
                }
                for v in session.scalars(query)
            ]

    @mcp.tool()
    def get_asset_exposure(asset_name: str, confirmed_only: bool = True) -> dict:
        """Get one asset and its active alerts.

        confirmed_only (default True, issue #36): unconfirmed keyword-only
        matches ("no inventory match") are excluded from the alert list and
        only counted in `unconfirmed_candidates`. Pass confirmed_only=False
        to include them, tagged kind="candidate".
        """
        with session_factory() as session:
            asset = session.scalar(select(Asset).where(Asset.name == asset_name))
            if asset is None:
                return {"error": "unknown asset"}
            matches = list(
                session.scalars(select(Match).where(Match.asset_id == asset.id))
            )
            alerts = []
            unconfirmed = 0
            for match in matches:
                alert = session.scalar(
                    select(Alert).where(Alert.match_id == match.id, Alert.superseded_by.is_(None))
                )
                vuln = session.get(Vulnerability, match.vulnerability_id)
                if alert is not None and alert.kind == "candidate":
                    unconfirmed += 1
                    if confirmed_only:
                        continue
                elif alert is None and match.confidence != "confirmed":
                    # issue #36: unconfirmed match without an alert (candidate)
                    unconfirmed += 1
                    if confirmed_only:
                        continue
                    alert = None  # synthesized below as a P3 candidate entry
                if vuln is None:
                    continue
                if alert is not None:
                    alerts.append(
                        {
                            "cve_id": vuln.cve_id,
                            "priority": alert.priority,
                            "cvss": vuln.cvss_score,
                            "kind": alert.kind,
                            "reasons": alert.reasons,
                        }
                    )
                else:
                    # unconfirmed match, no alert yet: shown as a P3 candidate
                    alerts.append(
                        {
                            "cve_id": vuln.cve_id,
                            "priority": "P3",
                            "cvss": vuln.cvss_score,
                            "kind": "candidate",
                            "reasons": ["no inventory match"],
                        }
                    )
            return {
                "name": asset.name,
                "kind": asset.kind,
                "exposure": asset.exposure,
                "criticality": asset.criticality,
                "alerts": alerts,
                "unconfirmed_candidates": unconfirmed,
            }

    @mcp.tool()
    def list_assets(limit: int = 50, offset: int = 0) -> list[dict]:
        """List the Tier A inventory assets with match and unconfirmed-candidate
        counts (same as GET /v1/assets)."""
        from ..queries import list_assets as list_assets_query

        with session_factory() as session:
            return list_assets_query(session, limit=limit, offset=offset)

    @mcp.tool()
    def list_alerts(
        priority: str = "",
        asset: str = "",
        confirmed_only: bool = True,
        acknowledged: bool | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[dict]:
        """List active (non-superseded) alerts with cve_id / asset (same as
        GET /v1/alerts). priority="P1" and asset="web-01" filter; confirmed_only=False
        includes unconfirmed keyword-only candidates (kind="candidate");
        acknowledged=True/False filters by ack state."""
        from ..queries import list_alerts as list_alerts_query

        with session_factory() as session:
            return list_alerts_query(
                session,
                priority=priority or None,
                asset=asset or None,
                confirmed_only=confirmed_only,
                acknowledged=acknowledged,
                limit=limit,
                offset=offset,
            )

    @mcp.tool()
    def get_alert(alert_id: int) -> dict:
        """One alert with its match, CVE, asset and notification history
        (same as GET /v1/alerts/{alert_id})."""
        from ..queries import get_alert_detail

        with session_factory() as session:
            detail = get_alert_detail(session, alert_id)
        return detail if detail is not None else {"error": "alert not found"}

    @mcp.tool()
    def get_alert_history(cve_id: str) -> list[dict]:
        """Get the alert history for one CVE across all assets."""
        with session_factory() as session:
            upper_id = cve_id.upper()
            vuln = session.scalar(select(Vulnerability).where(Vulnerability.cve_id == upper_id))
            if vuln is None:
                return []
            out = []
            for match in session.scalars(select(Match).where(Match.vulnerability_id == vuln.id)):
                asset = session.get(Asset, match.asset_id)
                for alert in session.scalars(select(Alert).where(Alert.match_id == match.id)):
                    out.append(
                        {
                            "asset": asset.name if asset else None,
                            "priority": alert.priority,
                            "reasons": alert.reasons,
                            "created_at": str(alert.created_at),
                            "superseded_by": alert.superseded_by,
                            "acknowledged_at": (
                                str(alert.acknowledged_at) if alert.acknowledged_at else None
                            ),
                            "acknowledged_by": alert.acknowledged_by,
                        }
                    )
            return out

    @mcp.tool()
    def acknowledge_alert(alert_id: int, by: str = "") -> dict:
        """Acknowledge an active alert (same as POST /v1/alerts/{id}/ack): the
        alert stays in history but is flagged and never re-notified at the same
        or a lower priority; an escalation still notifies (FR-6)."""
        from ..db.models import utcnow
        from ..metrics import get_metrics

        with session_factory() as session:
            alert = session.scalar(
                select(Alert).where(Alert.id == alert_id, Alert.superseded_by.is_(None))
            )
            if alert is None:
                return {"error": f"active alert {alert_id} not found"}
            alert.acknowledged_at = utcnow()
            alert.acknowledged_by = (by or "mcp")[:64]
            session.commit()
            get_metrics().inc_counter("cti_admin_actions_total", {"action": "alert_ack"})
            match = session.get(Match, alert.match_id)
            vuln = session.get(Vulnerability, match.vulnerability_id) if match else None
            asset = session.get(Asset, match.asset_id) if match else None
            return {
                "id": alert.id,
                "priority": alert.priority,
                "acknowledged_at": str(alert.acknowledged_at),
                "acknowledged_by": alert.acknowledged_by,
                "cve_id": vuln.cve_id if vuln else None,
                "asset": asset.name if asset else None,
            }

    @mcp.tool()
    def test_notifications() -> dict:
        """Send one test SMS and one test email through the configured channels.

        Operator smoke test (same as POST /v1/admin/test-notifications):
        returns per-channel results (sent / skipped / failed + error); a
        failing channel does not block the other. No alert is created.
        """
        from ..metrics import get_metrics
        from ..notify import dispatcher

        result = dispatcher.send_test_notifications(settings)
        get_metrics().inc_counter("cti_admin_actions_total", {"action": "test_notifications"})
        return result

    @mcp.tool()
    def list_sources() -> dict:
        """List the ingestion sources/connectors (nvd, kev, osv, certfr, epss, ubuntu,
        ghsa, cveorg) with their last persisted state update, the timestamps of
        their last completed (last_run_ok) and last failed (last_run_failed)
        pipeline run (connector_state <source>_last_run_ok / _last_run_failed),
        and whether a captured log file is available on the bucket
        (logs/<source>.log, written only when the connector logged something
        during the run)."""
        from ..connectors.logs import LOGS_PREFIX, connector_log_key
        from ..db.models import ConnectorState
        from ..metrics import INGESTION_SOURCES
        from ..scheduler import cursor_state_key, http_state_key, last_run_state_key
        from ..storage.object_storage import ObjectStorage

        with session_factory() as session:
            log_keys = set()
            if settings.s3_access_key:
                try:
                    log_keys = set(ObjectStorage(settings).list_keys(f"{LOGS_PREFIX}/"))
                except Exception:  # noqa: BLE001 - listing is best effort
                    log_keys = set()
            out = []
            for name in INGESTION_SOURCES:
                state = session.get(ConnectorState, http_state_key(name)) or session.get(
                    ConnectorState, cursor_state_key(name)
                )
                ok_state = session.get(ConnectorState, last_run_state_key(name, True))
                fail_state = session.get(ConnectorState, last_run_state_key(name, False))
                out.append(
                    {
                        "source": name,
                        "last_state_updated": str(state.updated_at) if state else None,
                        "last_run_ok": ok_state.value if ok_state else None,
                        "last_run_failed": fail_state.value if fail_state else None,
                        "log_available": connector_log_key(name) in log_keys,
                    }
                )
            return {"sources": out}

    @mcp.tool()
    def get_connector_log(source: str, max_lines: int = 200) -> dict:
        """Read the captured log of one ingestion connector: logs/<source>.log
        on the bucket, rewritten at each pipeline run. Returns the last
        max_lines lines (default 200)."""
        from ..connectors.logs import connector_log_key, read_connector_log
        from ..metrics import INGESTION_SOURCES

        name = source.strip().lower()
        if name not in INGESTION_SOURCES:
            return {"error": f"unknown source {source!r}", "sources": list(INGESTION_SOURCES)}
        if not settings.s3_access_key:
            return {"error": "object storage not configured (no CTI_S3_ACCESS_KEY)"}
        try:
            text = read_connector_log(settings, name)
        except Exception:  # noqa: BLE001 - missing object = no log yet
            return {
                "error": f"no log stored for source {name!r} yet",
                "key": connector_log_key(name),
            }
        lines = text.splitlines()
        return {
            "source": name,
            "key": connector_log_key(name),
            "total_lines": len(lines),
            "lines": lines[-max(1, min(max_lines, 1000)) :],
        }

    @mcp.tool()
    def reload_inventory() -> dict:
        """Hot-reload the Tier A inventory and re-correlate all known CVEs (issue #29, FR-4).

        Re-matches every known vulnerability against the new inventory, supersedes
        alerts whose match no longer applies, and re-evaluates priority/dispatch
        (dedup: only new or escalated alerts notify).
        """
        from ..scheduler import reload_inventory as reload_inventory_full

        with session_factory() as session:
            result = reload_inventory_full(session, settings)
            session.commit()
            return result

    # The sub-app owns its route path ("/mcp" by default, which would nest
    # under the mount as /mcp/mcp); a root path keeps the documented
    # /mcp endpoint on both the 1.x and 2.x APIs.
    transport_security = None
    try:
        from mcp.server.transport_security import TransportSecuritySettings

        transport_security = TransportSecuritySettings(
            enable_dns_rebinding_protection=bool(settings.mcp_allowed_hosts),
            allowed_hosts=settings.mcp_allowed_hosts,
        )
    except ImportError:
        pass
    try:
        app = mcp.streamable_http_app(
            streamable_http_path="/", transport_security=transport_security
        )
    except TypeError:  # 1.x signature without these parameters
        app = mcp.streamable_http_app()
    # mcp 2.x requires the session manager task group to run for the app's
    # lifetime; the main app lifespan starts it (see create_app). 1.x manages
    # it internally and exposes no session_manager attribute.
    session_manager = getattr(mcp, "session_manager", None)
    if session_manager is not None:
        app.state.mcp_session_manager = session_manager
    return app


def mcp_session_manager(mcp_app) -> Any | None:
    """Session manager of the MCP sub-app (mcp 2.x), or None on 1.x."""
    return getattr(getattr(mcp_app, "state", None), "mcp_session_manager", None)

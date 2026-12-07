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
                        }
                    )
            return out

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

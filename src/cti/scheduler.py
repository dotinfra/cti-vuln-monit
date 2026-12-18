"""Scheduler and one-shot pipeline orchestration (FR-3, NFR-1).

Cadences (architecture doc, section 3): CERT-FR 15 min, NVD + KEV 30 min,
OSV 120 min, EPSS daily, digest daily 08:00 UTC, Tier C archive consolidation
daily 02:30 UTC (issue #20), SQLite snapshot daily 03:30 UTC.
"""

from __future__ import annotations

import json
import logging
import time
from datetime import UTC, datetime, timedelta

import httpx
from sqlalchemy import or_, select

from .analyzer import Analyzer
from .config import Settings, get_settings
from .connectors.certfr import CertFrConnector
from .connectors.cveorg import CveOrgConnector
from .connectors.epss import EpssConnector
from .connectors.ghsa import GhsaConnector
from .connectors.kev import KevConnector
from .connectors.kev import sync_check as kev_sync_check
from .connectors.logs import ListHandler, connector_logger_name, upload_connector_log
from .connectors.nvd import NvdConnector
from .connectors.osv import OsvConnector
from .connectors.ubuntu import UbuntuConnector
from .db import get_engine, init_db, make_session_factory, write_lock
from .db.models import Asset, ConnectorState, Match, Vulnerability
from .metrics import INGESTION_SOURCES, flush_metrics, get_metrics
from .notify import dispatcher
from .pipeline.match import (
    inventory_ubuntu_releases,
    load_inventory,
    match_vulnerability,
    persist_assets,
    persist_match,
    rematch_inventory,
)
from .pipeline.normalize import upsert_vulnerability
from .pipeline.priority import apply_decision, compute_priority
from .storage.archive import archive_records, consolidate_completed_months
from .storage.object_storage import ObjectStorage
from .storage.snapshots import snapshot_sqlite

logger = logging.getLogger(__name__)

ALL_SOURCES = INGESTION_SOURCES  # single source of truth lives in metrics.py

NVD_STATE_KEY = "nvd_last_mod_start"


def _parse_anchor(value: str) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


def _get_nvd_anchor(session) -> datetime | None:
    state = session.get(ConnectorState, NVD_STATE_KEY)
    return _parse_anchor(state.value) if state else None


def _set_nvd_anchor(session, value: datetime) -> None:
    state = session.get(ConnectorState, NVD_STATE_KEY)
    if state is None:
        state = ConnectorState(key=NVD_STATE_KEY)
        session.add(state)
    state.value = value.isoformat()


def http_state_key(source: str) -> str:
    """connector_state key holding a connector's HTTP validators (ETag /
    Last-Modified per feed for certfr, flat for the others), as JSON."""
    return f"{source}_http_state"


def cursor_state_key(source: str) -> str:
    """connector_state key holding a connector's stream cursor (id of the last
    event processed), as JSON. Event-stream connectors (cveorg) resume where
    the previous run stopped instead of skipping events between polls."""
    return f"{source}_cursor"


def last_run_state_key(source: str, ok: bool) -> str:
    """connector_state key holding the ISO-8601 UTC timestamp of a source's
    last completed (ok=True) or last failed (ok=False) pipeline run, as a
    plain string. Exposed by MCP list_sources (last_run_ok / last_run_failed)."""
    return f"{source}_last_run_{'ok' if ok else 'failed'}"


def _set_state(session, key: str, value: str) -> None:
    state = session.get(ConnectorState, key)
    if state is None:
        state = ConnectorState(key=key)
        session.add(state)
    state.value = value


def _get_json_state(session, key: str) -> dict:
    state = session.get(ConnectorState, key)
    if not state or not state.value:
        return {}
    try:
        data = json.loads(state.value)
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def _set_json_state(session, key: str, value: dict) -> None:
    state = session.get(ConnectorState, key)
    if state is None:
        state = ConnectorState(key=key)
        session.add(state)
    state.value = json.dumps(value)


KEV_SYNC_STATE_KEY = "kev_last_sync_check"
KEV_SYNC_INTERVAL_HOURS = 24


def _kev_sync_check_due(session) -> bool:
    state = session.get(ConnectorState, KEV_SYNC_STATE_KEY)
    if state is None:
        return True
    try:
        last = datetime.fromisoformat(state.value)
    except ValueError:
        return True
    now = datetime.now(last.tzinfo) if last.tzinfo else datetime.now(UTC)
    return now - last >= timedelta(hours=KEV_SYNC_INTERVAL_HOURS)


def _record_kev_sync_check(session) -> None:
    state = session.get(ConnectorState, KEV_SYNC_STATE_KEY)
    if state is None:
        state = ConnectorState(key=KEV_SYNC_STATE_KEY)
        session.add(state)
    state.value = datetime.now(UTC).isoformat()


def _decide(vuln, asset, ai_analysis: dict | None = None, match_confirmed: bool = True):
    return compute_priority(
        kev=vuln.kev,
        certfr_alert=vuln.certfr_alert,
        http_exploitable=vuln.http_exploitable,
        cvss_score=vuln.cvss_score,
        epss_score=vuln.epss_score,
        exposure=asset.exposure,
        match_confirmed=match_confirmed,
        ai_analysis=ai_analysis,
    )


def process_new_vulnerabilities(session, settings, vulns, specs, analyzer=None) -> dict:
    """Match, prioritize and dispatch a set of vulnerabilities. The caller commits.

    Issue #36: unconfirmed (keyword-only) matches stay candidates — the Match
    row is persisted but no alert is created and nothing is dispatched; the
    alert appears only if the match later becomes confirmed (escalation from
    "no alert" still notifies, FR-6 dedup applies to confirmed alerts only).
    """
    metrics = get_metrics()
    counts = {"vulnerabilities": 0, "matches": 0, "candidates": 0, "notified": 0}
    for vuln in vulns:
        counts["vulnerabilities"] += 1
        for result in match_vulnerability(vuln, specs):
            match = persist_match(session, vuln, result)
            counts["matches"] += 1
            asset = session.get(Asset, match.asset_id)
            confirmed = match.confidence == "confirmed"
            if not confirmed:
                counts["candidates"] += 1
                metrics.inc_counter(
                    "cti_candidates_total", {"asset": asset.name if asset else "unknown"}
                )
                continue
            decision = _decide(vuln, asset, match_confirmed=confirmed)
            ai_result = None
            if analyzer is not None and decision.level not in ("P0", "P1"):
                ai_result = analyzer.analyze_match(vuln, match, asset, decision)
                if ai_result:
                    new_decision = _decide(
                        vuln, asset, match_confirmed=confirmed, ai_analysis=ai_result
                    )
                    if new_decision.level == "P3" and decision.level == "P2":
                        # AI false-positive filter: confident "not relevant"
                        # downgrades the confirmed P2 to P3 (alert superseded,
                        # nothing notified).
                        metrics.inc_counter(
                            "cti_ai_false_positives_total",
                            {"asset": asset.name if asset else "unknown"},
                        )
                    decision = new_decision
            alert, notify_now = apply_decision(session, match, decision, kind="alert")
            if notify_now:
                metrics.inc_counter(
                    "cti_alerts_total", {"priority": decision.level, "kind": "alert"}
                )
                dispatcher.dispatch_alert(
                    session, settings, alert, vuln, asset, decision, ai_result
                )
                counts["notified"] += 1
                if analyzer is not None and decision.level in ("P0", "P1"):
                    # P0/P1 (PRD U1): the immediate notification above is never
                    # delayed by the AI call; once the analysis is available, an
                    # enriched copy is re-sent once per channel.
                    try:
                        ai_result = analyzer.analyze_match(vuln, match, asset, decision)
                    except Exception:  # noqa: BLE001 - AI must never break dispatch
                        logger.exception("AI analysis failed for alert %s", alert.id)
                        ai_result = None
                    if ai_result:
                        dispatcher.dispatch_alert_enriched(
                            session, settings, alert, vuln, asset, decision, ai_result
                        )
    return counts


def _rematch_scope(session, settings) -> list | None:
    """Vulnerabilities re-correlated synchronously on a hot reload.

    Scoped to keep the reload inside the API gateway timeout on large DBs:
    vulnerabilities with an existing match, updated within
    settings.rematch_window_days, or KEV/CERT-FR flagged. Returns None for a
    full re-correlation (rematch_window_days = 0). Older untouched CVEs are
    re-evaluated anyway by each pipeline run as the sources re-report them.
    """
    if settings.rematch_window_days <= 0:
        return None
    cutoff = (datetime.now(UTC) - timedelta(days=settings.rematch_window_days)).replace(tzinfo=None)
    return session.scalars(
        select(Vulnerability)
        .outerjoin(Match, Match.vulnerability_id == Vulnerability.id)
        .where(
            or_(
                Match.id.is_not(None),
                Vulnerability.updated_at >= cutoff,
                Vulnerability.kev.is_(True),
                Vulnerability.certfr_alert.is_(True),
            )
        )
        .distinct()
        .execution_options(yield_per=500)
    ).all()


def reload_inventory(session, settings) -> dict:
    """Hot-reload the Tier A inventory and re-correlate the scoped vulnerabilities.

    FR-4: assets are upserted, the scoped vulnerabilities are re-matched against
    the new specs (stale matches superseded — see rematch_inventory), then
    priority and dispatch are re-evaluated for them. FR-6 dedup applies: only
    new or escalated alerts notify. AI re-analysis is skipped here (the
    content-hash cache would no-op anyway); it happens on the next pipeline run.
    The caller commits.
    """
    # Hold the in-process write lock for the whole reload: the pod also runs
    # the scheduler and webhook tasks against the same SQLite file, and a
    # concurrent writer would make this fail with "database is locked".
    with write_lock:
        specs = load_inventory(settings.inventory_path)
        assets = persist_assets(session, specs)
        vulns = _rematch_scope(session, settings)
        rematch = rematch_inventory(session, specs, vulns=vulns)
        if vulns is None:
            vulns = session.scalars(
                select(Vulnerability)
                .join(Match, Match.vulnerability_id == Vulnerability.id)
                .distinct()
            ).all()
        counts = process_new_vulnerabilities(session, settings, vulns, specs)
    return {
        "assets": assets,
        "vulnerabilities": rematch["vulnerabilities"],
        "matches": rematch["matches"],
        "superseded_alerts": rematch["superseded_alerts"],
        "removed_matches": rematch["removed_matches"],
        "candidates": counts["candidates"],
        "notified": counts["notified"],
    }


def run_pipeline_once(settings: Settings | None = None, sources: list[str] | None = None) -> dict:
    """One full ingestion + correlation cycle. Returns a summary count dict."""
    settings = settings or get_settings()
    wanted = set(sources or ALL_SOURCES)
    metrics = get_metrics()
    run_started = time.perf_counter()
    engine = get_engine(settings.sqlite_path)
    init_db(engine)
    session_factory = make_session_factory(engine)
    summary = {name: 0 for name in ALL_SOURCES}
    summary.update({"vulnerabilities": 0, "matches": 0, "candidates": 0, "notified": 0})
    specs = load_inventory(settings.inventory_path)
    # One writer at a time in this process (pipeline vs webhook/reload): see
    # db.write_lock. Readers are never blocked (WAL).
    with write_lock, session_factory() as session, httpx.Client(timeout=30.0) as client:
        # Persist every declared asset up front (issue #29): get_asset_exposure
        # must see all inventory assets, even those without any match yet.
        persist_assets(session, specs)
        connectors = {
            "nvd": NvdConnector(client, api_key=settings.nvd_api_key),
            "kev": KevConnector(client),
            "osv": OsvConnector(client),
            "certfr": CertFrConnector(client),
            "ghsa": GhsaConnector(client, token=settings.github_token),
            "cveorg": CveOrgConnector(client, token=settings.github_token),
            "epss": EpssConnector(client),
            # OVAL feeds are fetched per Ubuntu release declared in the
            # inventory; CTI_UBUNTU_RELEASE is only the fallback when no asset
            # declares os: {family: ubuntu, ...}.
            "ubuntu": UbuntuConnector(
                client,
                releases=sorted(inventory_ubuntu_releases(specs) or {settings.ubuntu_release}),
            ),
        }
        # Restore the persisted HTTP validators (ETag / Last-Modified) so the
        # stable-URL connectors can send conditional requests (304 = skip),
        # and the stream cursors so event-stream connectors resume where the
        # previous run stopped.
        for name, connector in connectors.items():
            connector.http_state = _get_json_state(session, http_state_key(name))
            cursor = _get_json_state(session, cursor_state_key(name)).get("cursor")
            if cursor:
                connector.cursor = cursor
        seen: dict[str, Vulnerability] = {}
        for name in ("nvd", "kev", "osv", "certfr", "ghsa", "cveorg", "ubuntu"):
            if name not in wanted:
                continue
            fetch_started = time.perf_counter()
            log_handler = ListHandler()
            logging.getLogger(connector_logger_name(name)).addHandler(log_handler)
            try:
                try:
                    if name == "nvd":
                        records, anchor = connectors[name].fetch(
                            last_mod_since=_get_nvd_anchor(session)
                        )
                        not_modified = False
                    else:
                        records = connectors[name].fetch()
                        not_modified = records is None  # HTTP 304
                        records = records or []
                except Exception as exc:  # noqa: BLE001 - one source failing must not stop the others
                    # Skip the cycle: the anchor is not advanced, so the next run
                    # re-fetches the same window (idempotent ingestion, NFR-2).
                    metrics.inc_counter("cti_ingestion_failures_total", {"source": name})
                    logger.warning("%s fetch failed: %s", name, exc)
                    _set_state(
                        session, last_run_state_key(name, False), datetime.now(UTC).isoformat()
                    )
                    session.commit()
                    continue
                if getattr(connectors[name], "truncated", False):
                    # Partial fetch: the records already retrieved are still
                    # processed below; the connector advanced its cursor/anchor
                    # only over them, so the next run resumes right after them
                    # without skipping anything (no holes).
                    metrics.inc_counter("cti_ingestion_partial_total", {"source": name})
                    logger.warning(
                        "%s: partial fetch, %d records processed, "
                        "next run resumes below the cursor",
                        name,
                        len(records),
                    )
                if not_modified:
                    # Conditional request answered 304: payload unchanged, only a
                    # tiny response crossed the wire. Validators are kept as-is.
                    metrics.inc_counter("cti_ingestion_not_modified_total", {"source": name})
                metrics.observe_histogram(
                    "cti_ingestion_fetch_duration_seconds",
                    time.perf_counter() - fetch_started,
                    {"source": name},
                )
                metrics.inc_counter("cti_ingestion_records_total", {"source": name}, len(records))
                metrics.set_gauge(
                    "cti_source_last_success_timestamp_seconds", time.time(), {"source": name}
                )
                summary[name] = len(records)
                if records and settings.s3_access_key:
                    # Tier C archive (issue #4): best effort, never blocks ingestion.
                    archive_records(records, settings, ObjectStorage(settings))
                for record in records:
                    for vuln in upsert_vulnerability(session, record):
                        seen[vuln.cve_id] = vuln
                if name == "nvd" and anchor is not None:
                    _set_nvd_anchor(session, anchor)
                if name == "kev" and not not_modified and _kev_sync_check_due(session):
                    # On 304 the feed ids are unknown; the check stays due and
                    # runs on the next non-304 fetch.
                    feed_ids = {r.external_id for r in records}
                    summary["kev_sync"] = kev_sync_check(session, feed_ids)
                    _record_kev_sync_check(session)
                if connectors[name].http_state:
                    _set_json_state(session, http_state_key(name), connectors[name].http_state)
                if connectors[name].cursor:
                    _set_json_state(
                        session, cursor_state_key(name), {"cursor": connectors[name].cursor}
                    )
                _set_state(session, last_run_state_key(name, True), datetime.now(UTC).isoformat())
                session.commit()
            finally:
                # Capture the connector's own logs for this run and store one
                # file per connector on the bucket (logs/<source>.log).
                logging.getLogger(connector_logger_name(name)).removeHandler(log_handler)
                if log_handler.lines:
                    upload_connector_log(settings, name, log_handler.lines)
        if "epss" in wanted:
            cve_ids = list(seen.keys())
            if not cve_ids:
                cve_ids = list(session.scalars(select(Vulnerability.cve_id).limit(5000)))
            if cve_ids:
                fetch_started = time.perf_counter()
                try:
                    records = connectors["epss"].fetch(cves=cve_ids)
                    summary["epss"] = len(records)
                    if getattr(connectors["epss"], "truncated", False):
                        # Partial fetch: EPSS has no cursor and re-queries the
                        # full CVE list on the next daily run, so the failed
                        # chunks are retried then.
                        metrics.inc_counter("cti_ingestion_partial_total", {"source": "epss"})
                        logger.warning("epss: partial fetch, %d records processed", len(records))
                    for record in records:
                        for vuln in upsert_vulnerability(session, record):
                            seen[vuln.cve_id] = vuln
                    _set_state(
                        session, last_run_state_key("epss", True), datetime.now(UTC).isoformat()
                    )
                    session.commit()
                except Exception as exc:  # noqa: BLE001
                    metrics.inc_counter("cti_ingestion_failures_total", {"source": "epss"})
                    logger.warning("epss fetch failed: %s", exc)
                    _set_state(
                        session, last_run_state_key("epss", False), datetime.now(UTC).isoformat()
                    )
                    session.commit()
                else:
                    metrics.observe_histogram(
                        "cti_ingestion_fetch_duration_seconds",
                        time.perf_counter() - fetch_started,
                        {"source": "epss"},
                    )
                    metrics.inc_counter(
                        "cti_ingestion_records_total", {"source": "epss"}, len(records)
                    )
                    metrics.set_gauge(
                        "cti_source_last_success_timestamp_seconds", time.time(), {"source": "epss"}
                    )
        if seen:
            analyzer = Analyzer(session, settings)
            summary.update(
                process_new_vulnerabilities(session, settings, list(seen.values()), specs, analyzer)
            )
            session.commit()
    metrics.observe_histogram("cti_pipeline_duration_seconds", time.perf_counter() - run_started)
    for key in ("vulnerabilities", "matches", "candidates", "notified"):
        metrics.inc_counter(f"cti_pipeline_{key}_total", value=summary.get(key, 0))
    logger.info("pipeline run summary: %s", summary)
    # One-shot CLI mode (cti run / rebuild) has no periodic pusher: flush now.
    # In the serve pod this is redundant with the periodic push and harmless
    # (counters are cumulative in-process, pushes are snapshots, never resets).
    flush_metrics(settings, session_factory)
    return summary


def run_archive_consolidation_once(settings: Settings | None = None) -> list[dict]:
    """Bundle completed months of the Tier C archive into cold tar.zst (issue #20)."""
    settings = settings or get_settings()
    if not settings.s3_access_key:
        logger.info("archive consolidation skipped: no S3 credentials configured")
        return []
    results = consolidate_completed_months(settings, ObjectStorage(settings))
    logger.info("archive consolidation summary: %s", results)
    return results


def run_digest_once(settings: Settings | None = None) -> int:
    """Send the pending daily digest. Returns the number of items."""
    settings = settings or get_settings()
    engine = get_engine(settings.sqlite_path)
    session_factory = make_session_factory(engine)
    with write_lock, session_factory() as session:
        count = dispatcher.send_daily_digest(session, settings)
        session.commit()
    flush_metrics(settings, session_factory)
    return count


def build_scheduler(settings: Settings | None = None):
    """APScheduler wired to the cadences defined in the architecture doc."""
    from apscheduler.schedulers.asyncio import AsyncIOScheduler
    from apscheduler.triggers.cron import CronTrigger
    from apscheduler.triggers.interval import IntervalTrigger

    settings = settings or get_settings()
    # A missed run (pod restart, node failure) is executed once on wake-up
    # instead of piling up: coalesce merges the backlog, max_instances=1 keeps
    # the single-writer discipline, misfire_grace_time gives the job a window
    # to still run after its scheduled time (NFR-2).
    scheduler = AsyncIOScheduler(timezone="UTC", job_defaults={"misfire_grace_time": 300})
    scheduler.add_job(
        lambda: run_pipeline_once(settings, sources=["certfr"]),
        IntervalTrigger(minutes=settings.poll_certfr_minutes),
        id="certfr",
        max_instances=1,
        coalesce=True,
    )
    scheduler.add_job(
        lambda: run_pipeline_once(settings, sources=["nvd", "kev", "ghsa", "cveorg", "ubuntu"]),
        IntervalTrigger(minutes=settings.poll_nvd_minutes),
        id="nvd-kev-ghsa-cveorg-ubuntu",
        max_instances=1,
        coalesce=True,
    )
    scheduler.add_job(
        lambda: run_pipeline_once(settings, sources=["osv"]),
        IntervalTrigger(minutes=settings.poll_osv_minutes),
        id="osv",
        max_instances=1,
        coalesce=True,
    )
    scheduler.add_job(
        lambda: run_pipeline_once(settings, sources=["epss"]),
        CronTrigger(hour=4, minute=15),
        id="epss",
        max_instances=1,
        coalesce=True,
    )
    scheduler.add_job(
        lambda: run_digest_once(settings),
        CronTrigger(hour=8, minute=0),
        id="digest",
        max_instances=1,
        coalesce=True,
    )
    # Cold Tier C bundles (issue #20): well before the 90-day Glacier transition.
    scheduler.add_job(
        lambda: run_archive_consolidation_once(settings),
        CronTrigger(hour=2, minute=30),
        id="archive-consolidate",
        max_instances=1,
        coalesce=True,
    )
    if settings.snapshot_enabled:
        scheduler.add_job(
            lambda: snapshot_sqlite(settings),
            CronTrigger.from_crontab(settings.snapshot_schedule, timezone="UTC"),
            id="snapshot",
            max_instances=1,
            coalesce=True,
        )
    return scheduler

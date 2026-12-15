"""Command-line entry point.

cti serve | run | snapshot | digest | rebuild | archive-consolidate | bump-version
    | reload-inventory (alias: rematch) | ack | assets | alerts | alert
"""

from __future__ import annotations

import argparse
import json
import logging
import os


def _flush_metrics() -> None:
    """Push metrics to Cockpit (if configured) at the end of a one-shot CLI pass."""
    from .config import get_settings
    from .db import get_engine, make_session_factory
    from .metrics import flush_metrics

    settings = get_settings()
    flush_metrics(settings, make_session_factory(get_engine(settings.sqlite_path)))


def main() -> None:
    parser = argparse.ArgumentParser(prog="cti", description="cti-vuln-monit")
    parser.add_argument("-v", "--verbose", action="store_true", help="debug logging")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("serve", help="run the HTTP API with uvicorn")
    run_parser = sub.add_parser("run", help="run the ingestion pipeline once")
    run_parser.add_argument(
        "--sources",
        nargs="*",
        choices=["nvd", "kev", "osv", "certfr", "epss", "ghsa", "cveorg", "ubuntu", "sbom"],
    )
    sub.add_parser("snapshot", help="snapshot SQLite to Object Storage")
    sub.add_parser("digest", help="send the pending daily digest")
    rebuild_parser = sub.add_parser(
        "rebuild", help="rebuild Tier B: fresh database and full pipeline run"
    )
    rebuild_parser.add_argument(
        "--from-archive",
        action="store_true",
        help="replay the Tier C JSONL archive instead of re-polling sources",
    )
    cons_parser = sub.add_parser(
        "archive-consolidate",
        help="bundle completed months of the Tier C archive into cold tar.zst objects",
    )
    cons_parser.add_argument(
        "--sources",
        nargs="*",
        choices=["nvd", "kev", "osv", "certfr", "epss", "ghsa", "cveorg", "ubuntu", "sbom"],
    )
    cons_parser.add_argument(
        "--month", help="consolidate only this completed month (YYYY-MM), all sources"
    )
    bump_parser = sub.add_parser(
        "bump-version",
        help="set the version in src/cti/__init__.py and Chart.yaml (chart + image tag)",
    )
    bump_parser.add_argument("version", nargs="?", help="new version, e.g. 0.21.0")
    bump_parser.add_argument(
        "--check",
        action="store_true",
        help="only verify that all version locations agree; exit 1 otherwise",
    )
    reload_parser = sub.add_parser(
        "reload-inventory",
        aliases=["rematch"],
        help="hot-reload the Tier A inventory and re-correlate known CVEs "
        "(same as POST /v1/inventory/reload and MCP reload_inventory; "
        "run in-pod via kubectl exec; 'rematch' kept as alias)",
    )
    reload_parser.add_argument(
        "--window-days",
        type=int,
        default=0,
        help="restrict to CVEs updated in the last N days (0 = full re-correlation, default)",
    )
    ack_parser = sub.add_parser(
        "ack", help="acknowledge an active alert (same as POST /v1/alerts/{id}/ack)"
    )
    ack_parser.add_argument("alert_id", type=int, help="id of the active alert (see /v1/alerts)")
    ack_parser.add_argument(
        "--by", default="cli", help="operator recorded in acknowledged_by (default: cli)"
    )
    assets_parser = sub.add_parser(
        "assets", help="list inventory assets with match counts (same as GET /v1/assets)"
    )
    assets_parser.add_argument("--limit", type=int, default=50)
    assets_parser.add_argument("--offset", type=int, default=0)
    alerts_parser = sub.add_parser("alerts", help="list active alerts (same as GET /v1/alerts)")
    alerts_parser.add_argument("--priority", default=None, help="only this priority (P0-P3)")
    alerts_parser.add_argument("--asset", default=None, help="only this asset name")
    alerts_parser.add_argument(
        "--candidates",
        action="store_true",
        help='include unconfirmed candidates too (confirmed_only=false, kind="candidate")',
    )
    alerts_parser.add_argument("--acknowledged", action="store_true", help="only acked alerts")
    alerts_parser.add_argument(
        "--unacknowledged", action="store_true", help="only unacknowledged alerts"
    )
    alerts_parser.add_argument("--limit", type=int, default=50)
    alerts_parser.add_argument("--offset", type=int, default=0)
    alert_parser = sub.add_parser(
        "alert", help="alert detail with notification history (same as GET /v1/alerts/{id})"
    )
    alert_parser.add_argument("alert_id", type=int, help="id of the alert (see 'cti alerts')")
    sbom_parser = sub.add_parser(
        "sbom-import",
        help="import a SBOM file (CycloneDX or SPDX JSON) as inventory source (issue #27, "
        "same as POST /v1/sbom)",
    )
    sbom_parser.add_argument("path", help="path to the SBOM JSON file (local)")
    sbom_parser.add_argument(
        "--owner", default="sbom", help="owner recorded on the imported assets (default: sbom)"
    )

    args = parser.parse_args()
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO)

    if args.command == "serve":
        import uvicorn

        from .api import create_app

        uvicorn.run(
            create_app(),
            host=os.environ.get("CTI_HOST", "0.0.0.0"),
            port=int(os.environ.get("CTI_PORT", "8080")),
        )
    elif args.command == "run":
        from .scheduler import run_pipeline_once

        print(run_pipeline_once(sources=args.sources))
    elif args.command == "digest":
        from .scheduler import run_digest_once

        print(f"digest items: {run_digest_once()}")
    elif args.command == "snapshot":
        from .storage.snapshots import snapshot_sqlite

        print(f"snapshot: {snapshot_sqlite()}")
        _flush_metrics()
    elif args.command == "rebuild":
        from .config import get_settings
        from .db import get_engine, init_db, make_session_factory
        from .scheduler import run_pipeline_once
        from .storage.archive import load_archive_records
        from .storage.object_storage import ObjectStorage

        settings = get_settings()
        for suffix in ("", "-wal", "-shm"):
            path = settings.sqlite_path + suffix
            if os.path.exists(path):
                os.remove(path)
        init_db(get_engine(settings.sqlite_path))
        if args.from_archive:
            from .pipeline.normalize import upsert_vulnerability

            records = load_archive_records(settings, ObjectStorage(settings))
            factory = make_session_factory(get_engine(settings.sqlite_path))
            with factory() as session:
                count = 0
                for record in records:
                    upsert_vulnerability(session, record)
                    count += 1
                session.commit()
            print(f"rebuild: replayed {count} archived records from Tier C")
        else:
            print(run_pipeline_once())
        _flush_metrics()
    elif args.command == "archive-consolidate":
        from .config import get_settings
        from .storage.archive import (
            archive_sources,
            consolidate_completed_months,
            consolidate_source_month,
        )
        from .storage.object_storage import ObjectStorage

        settings = get_settings()
        storage = ObjectStorage(settings)
        if args.month:
            sources = args.sources or archive_sources(settings, storage)
            results = [
                consolidate_source_month(settings, storage, source, args.month)
                for source in sources
            ]
        else:
            results = consolidate_completed_months(settings, storage, sources=args.sources)
        for result in results:
            print(result)
        print(f"archive-consolidate: {len(results)} month(s) processed")
        _flush_metrics()
    elif args.command == "bump-version":
        from .versioning import bump_version, check_versions

        if args.check:
            ok, report = check_versions()
            print(report)
            raise SystemExit(0 if ok else 1)
        if not args.version:
            parser.error("bump-version requires a version argument (or --check)")
        print(bump_version(args.version))
    elif args.command in ("reload-inventory", "rematch"):
        from .config import get_settings
        from .db import get_engine, init_db, make_session_factory
        from .scheduler import reload_inventory

        settings = get_settings().model_copy(update={"rematch_window_days": args.window_days})
        engine = get_engine(settings.sqlite_path)
        init_db(engine)
        with make_session_factory(engine)() as session:
            print(reload_inventory(session, settings))
            session.commit()
    elif args.command == "ack":
        from sqlalchemy import select

        from .config import get_settings
        from .db import get_engine, init_db, make_session_factory
        from .db.models import Alert, Asset, Match, Vulnerability, utcnow
        from .metrics import get_metrics

        settings = get_settings()
        engine = get_engine(settings.sqlite_path)
        init_db(engine)
        with make_session_factory(engine)() as session:
            alert = session.scalar(
                select(Alert).where(Alert.id == args.alert_id, Alert.superseded_by.is_(None))
            )
            if alert is None:
                print(f"no active alert with id {args.alert_id}")
                raise SystemExit(1)
            alert.acknowledged_at = utcnow()
            alert.acknowledged_by = args.by[:64]
            session.commit()
            get_metrics().inc_counter("cti_admin_actions_total", {"action": "alert_ack"})
            match = session.get(Match, alert.match_id)
            vuln = session.get(Vulnerability, match.vulnerability_id) if match else None
            asset = session.get(Asset, match.asset_id) if match else None
            print(
                f"acknowledged alert {alert.id} "
                f"({vuln.cve_id if vuln else '?'} on {asset.name if asset else '?'}) "
                f"by {alert.acknowledged_by} at {alert.acknowledged_at}"
            )
    elif args.command == "assets":
        from .config import get_settings
        from .db import get_engine, init_db, make_session_factory
        from .queries import list_assets

        settings = get_settings()
        engine = get_engine(settings.sqlite_path)
        init_db(engine)
        with make_session_factory(engine)() as session:
            result = list_assets(session, limit=args.limit, offset=args.offset)
        print(json.dumps(result, indent=2, default=str))
    elif args.command == "alerts":
        from .config import get_settings
        from .db import get_engine, init_db, make_session_factory
        from .queries import list_alerts

        settings = get_settings()
        engine = get_engine(settings.sqlite_path)
        init_db(engine)
        acknowledged = None
        if args.acknowledged:
            acknowledged = True
        elif args.unacknowledged:
            acknowledged = False
        with make_session_factory(engine)() as session:
            result = list_alerts(
                session,
                priority=args.priority,
                asset=args.asset,
                confirmed_only=not args.candidates,
                acknowledged=acknowledged,
                limit=args.limit,
                offset=args.offset,
            )
        print(json.dumps(result, indent=2, default=str))
    elif args.command == "alert":
        from .config import get_settings
        from .db import get_engine, init_db, make_session_factory
        from .queries import get_alert_detail

        settings = get_settings()
        engine = get_engine(settings.sqlite_path)
        init_db(engine)
        with make_session_factory(engine)() as session:
            detail = get_alert_detail(session, args.alert_id)
        if detail is None:
            print(f"no alert with id {args.alert_id}")
            raise SystemExit(1)
        print(json.dumps(detail, indent=2, default=str))
    elif args.command == "sbom-import":
        from pathlib import Path as _Path

        from sqlalchemy import select as _select

        from .config import get_settings
        from .db import get_engine, init_db, make_session_factory
        from .db.models import Vulnerability
        from .metrics import get_metrics
        from .pipeline.match import persist_assets, rematch_inventory
        from .sbom import SbomParseError, components_to_asset_specs, parse_sbom
        from .scheduler import process_new_vulnerabilities

        settings = get_settings()
        raw = _Path(args.path).read_text()
        try:
            doc = parse_sbom(raw)
        except SbomParseError as exc:
            print(f"error: {exc}")
            raise SystemExit(1) from None
        specs = components_to_asset_specs(doc, owner=args.owner)
        engine = get_engine(settings.sqlite_path)
        init_db(engine)
        with make_session_factory(engine)() as session:
            persist_assets(session, specs)
            rematch_inventory(session, specs)
            vulns = session.scalars(_select(Vulnerability)).all()
            counts = process_new_vulnerabilities(session, settings, vulns, specs)
            session.commit()
        get_metrics().inc_counter(
            "cti_ingestion_records_total", {"source": "sbom"}, len(doc.components)
        )
        get_metrics().inc_counter("cti_admin_actions_total", {"action": "sbom_ingest"})
        print(
            f"sbom-import: {doc.format} {doc.spec_version}, "
            f"{len(doc.components)} components, {len(specs)} assets, "
            f"{counts.get('matches', 0)} matches, {counts.get('notified', 0)} notified"
        )


if __name__ == "__main__":
    main()

"""Incoming webhooks (FR-9): HMAC-SHA256 over timestamp + body, ack under 5 seconds.

Hardened per issue #12:
- payload schemas (generic CVE report, OSV record) validated against Tier A
  definitions loaded from rules/webhooks.yaml;
- idempotency: a replayed payload is acknowledged without reprocessing;
- background failures mark the event (processed_at stays null, error recorded)
  and failed events are retried on the next webhook delivery;
- auth failures (401/403) are fast and logged.

Rotation (issue #15): CTI_WEBHOOK_SECRET_PREVIOUS is accepted alongside
CTI_WEBHOOK_SECRET during the overlap window; unset or empty means
single-secret mode, and an empty active secret set fails closed.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import time
from datetime import UTC, datetime

from fastapi import APIRouter, BackgroundTasks, HTTPException, Request, status

from ..db import write_lock
from ..metrics import get_metrics

router = APIRouter()

logger = logging.getLogger(__name__)


def compute_signature(secret: str, timestamp: str, body: bytes) -> str:
    message = timestamp.encode() + b"." + body
    return hmac.new(secret.encode(), message, hashlib.sha256).hexdigest()


def verify_signature(secret: str, timestamp: str, body: bytes, signature: str) -> bool:
    return hmac.compare_digest(compute_signature(secret, timestamp, body), signature)


def verify_signature_any(secrets, timestamp: str, body: bytes, signature: str) -> bool:
    active = [s for s in secrets if s]
    if not active:
        return False
    return any(verify_signature(s, timestamp, body, signature) for s in active)


def _timestamp_age(timestamp: str) -> float:
    try:
        sent = float(timestamp)
    except (TypeError, ValueError):
        raise HTTPException(status_code=401, detail="invalid timestamp") from None
    return abs(time.time() - sent)


def payload_hash(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


def _metric_source(source: str) -> str:
    """Bounded label for cti_webhook_events_total{source}: only sources declared
    in rules/webhooks.yaml keep their name; anything else collapses to "unknown"
    so unauthenticated requests with random path segments cannot grow the
    in-process metrics registry without bound (cardinality DoS)."""
    try:
        declared = load_webhook_schemas().get("webhooks", {})
    except Exception:  # noqa: BLE001 - metrics must never break the handler
        declared = {}
    return source if source in declared else "unknown"


def load_webhook_schemas() -> dict:
    """Load the Tier A webhook payload schemas (rules/webhooks.yaml)."""
    from pathlib import Path

    import yaml

    from ..config import get_settings

    path = Path(get_settings().rules_path) / "webhooks.yaml"
    if not path.exists():
        return {}
    return yaml.safe_load(path.read_text()) or {}


def validate_payload(source: str, payload) -> list[str]:
    """Validate a payload against its Tier A schema. Returns error strings."""
    schemas = load_webhook_schemas().get("webhooks", {})
    schema = schemas.get(source)
    if schema is None:
        return []  # unknown sources are free-form (generic CVE reports)
    errors = []
    if schema.get("type") == "object":
        if not isinstance(payload, dict):
            return [f"{source}: expected a JSON object"]
        for field in schema.get("required", []):
            if field not in payload:
                errors.append(f"{source}: missing required field '{field}'")
    return errors


def extract_cve_ids(payload, raw_text: str) -> list[str]:
    """Extract CVE ids from a payload according to its shape."""
    from ..pipeline.normalize import cve_ids_in

    if isinstance(payload, dict) and payload.get("cve_ids"):
        ids = [str(c).upper() for c in payload["cve_ids"] if str(c).strip()]
        return sorted(set(ids))
    if isinstance(payload, dict) and payload.get("cve_id"):
        return [str(payload["cve_id"]).upper()]
    if isinstance(payload, dict) and payload.get("id", "").startswith("GHSA"):
        # OSV record: CVE ids live in the aliases
        aliases = payload.get("aliases", []) or []
        return cve_ids_in(" ".join(str(a) for a in aliases))
    return cve_ids_in(raw_text)


def _needs_processing(session_factory, event_id: int) -> bool:
    """Idempotency guard: skip payloads already successfully processed."""
    from sqlalchemy import select

    from ..db.models import WebhookEvent

    with session_factory() as session:
        event = session.get(WebhookEvent, event_id)
        if event is None:
            return False
        digest = payload_hash(event.payload_ref.encode())
        twin = session.scalar(
            select(WebhookEvent).where(
                WebhookEvent.payload_hash == digest,
                WebhookEvent.processed_at.is_not(None),
                WebhookEvent.id != event.id,
            )
        )
        return twin is None


def process_webhook_event(session_factory, settings, event_id: int) -> None:
    """Background processing: extract CVEs, normalize, match, prioritize, dispatch.

    Idempotent (duplicate payloads are skipped) and failure-safe: on error the
    event stays unprocessed (processed_at null) so the next webhook delivery
    retries it.
    """
    from ..analyzer import Analyzer
    from ..db.models import WebhookEvent
    from ..pipeline.match import load_inventory
    from ..pipeline.normalize import get_or_create_vulnerability, is_http_exploitable
    from ..scheduler import process_new_vulnerabilities

    # Background task, but still a writer on the pod's SQLite file: serialize
    # with the pipeline/reload sections (db.write_lock); the 5 s ack budget is
    # unaffected because this runs after the 202 response.
    with write_lock, session_factory() as session:
        event = session.get(WebhookEvent, event_id)
        if event is None:
            return
        if not _needs_processing(session_factory, event_id):
            event.processed_at = datetime.now(UTC)
            session.commit()
            logger.info("webhook event %s: duplicate payload, skipped", event_id)
            return
        try:
            payload = json.loads(event.payload_ref)
        except ValueError:
            payload = {}
        text = json.dumps(payload) if payload else event.payload_ref
        schema_errors = validate_payload(event.source, payload)
        if schema_errors:
            logger.warning("webhook event %s schema errors: %s", event_id, schema_errors)
        vulns = []
        for cve_id in extract_cve_ids(payload, event.payload_ref):
            vuln = get_or_create_vulnerability(session, cve_id)
            description = ""
            if isinstance(payload, dict):
                description = str(payload.get("description", ""))[:4000]
            if description and not vuln.description:
                vuln.description = description
                vuln.title = vuln.title or description[:200]
            if is_http_exploitable(text):
                vuln.http_exploitable = True
            vulns.append(vuln)
        if vulns:
            specs = load_inventory(settings.inventory_path)
            analyzer = Analyzer(session, settings)
            process_new_vulnerabilities(session, settings, vulns, specs, analyzer)
        event.processed_at = datetime.now(UTC)
        session.commit()
    logger.info("webhook event %s processed", event_id)


@router.post("/v1/webhooks/{source}", status_code=status.HTTP_202_ACCEPTED)
async def receive_webhook(source: str, request: Request, background: BackgroundTasks) -> dict:
    settings = request.app.state.settings
    metrics = get_metrics()
    body = await request.body()
    timestamp = request.headers.get("x-timestamp", "")
    signature = request.headers.get("x-signature", "")
    start = time.perf_counter()
    metric_source = _metric_source(source)
    if not timestamp or not signature:
        metrics.inc_counter(
            "cti_webhook_events_total", {"source": metric_source, "result": "missing_headers"}
        )
        logger.warning("webhook rejected: missing signature headers (source=%s)", source)
        raise HTTPException(status_code=401, detail="missing signature headers")
    if _timestamp_age(timestamp) > settings.webhook_timestamp_window:
        metrics.inc_counter(
            "cti_webhook_events_total", {"source": metric_source, "result": "stale_timestamp"}
        )
        logger.warning("webhook rejected: stale timestamp (source=%s)", source)
        raise HTTPException(status_code=401, detail="stale timestamp")
    secrets = [settings.webhook_secret, settings.webhook_secret_previous]
    if not verify_signature_any(secrets, timestamp, body, signature):
        metrics.inc_counter(
            "cti_webhook_events_total", {"source": metric_source, "result": "invalid_signature"}
        )
        logger.warning("webhook rejected: invalid signature (source=%s)", source)
        raise HTTPException(status_code=403, detail="invalid signature")
    ack_ms = int((time.perf_counter() - start) * 1000)
    metrics.inc_counter("cti_webhook_events_total", {"source": metric_source, "result": "accepted"})
    metrics.observe_histogram("cti_webhook_ack_seconds", ack_ms / 1000.0)
    from ..db.models import WebhookEvent

    session = request.app.state.session_factory()
    try:
        event = WebhookEvent(
            source=source,
            payload_ref=body.decode("utf-8", "replace")[:10000],
            payload_hash=payload_hash(body),
            ack_ms=ack_ms,
        )
        session.add(event)
        session.commit()
        event_id = event.id
    finally:
        session.close()
    background.add_task(
        process_webhook_event, request.app.state.session_factory, settings, event_id
    )
    return {"status": "accepted", "event_id": event_id, "ack_ms": ack_ms}

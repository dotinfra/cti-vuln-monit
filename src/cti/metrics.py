"""Business metrics and Scaleway Cockpit push (NFR-4 observability).

Two sinks, both best effort (a metrics failure never blocks the pipeline, NFR-2):

- GET /metrics: Prometheus text exposition, also scrapable;
- push to the Scaleway Cockpit metrics data source over the Prometheus
  remote-write protocol: a prometheus.WriteRequest protobuf, snappy-compressed,
  POSTed to CTI_COCKPIT_PUSH_URL (the push URL of the metrics data source, e.g.
  https://<data-source-id>.metrics.cockpit.fr-par.scw.cloud/api/v1/push).
  Auth is by IAM API key (the scaleway_cockpit_token resource is deprecated in
  favor of IAM authentication): each request sends CTI_COCKPIT_SECRET_KEY in the
  X-Auth-Token header, the only scheme the push endpoint accepts (the X-Scw-*
  request signature is for api.scaleway.com and gets a 401 here). The key's IAM
  policy needs the Cockpit ObservabilityFullAccess permission set.
  All unset (default) disables the push.

The remote-write payload is encoded by hand (stdlib only, no new dependency):
protobuf wire format for WriteRequest, snappy block format in literal-only
mode (a valid snappy stream made of literals only). Wire format is remote-write
**1.0** (what Grafana Alloy sends and what the Cockpit push endpoint expects):
the body is the plain snappy stream, with NO 4-byte CRC32C prefix — that prefix
belongs to the experimental remote-write 2.0 and makes a 1.0 receiver reject
the request with HTTP 400 — and the request carries
X-Prometheus-Remote-Write-Version: 0.1.0.

Metric names (all prefixed cti_):
- ingestion: cti_ingestion_records_total{source}, cti_ingestion_failures_total{source},
  cti_ingestion_partial_total{source} (fetch interrupted mid-way: the records already
  retrieved were still processed, the cursor/anchor only advanced over them),
  cti_ingestion_fetch_duration_seconds{source} (histogram),
  cti_source_last_success_timestamp_seconds{source} (gauge, freshness NFR-4)
- pipeline: cti_pipeline_duration_seconds (histogram), cti_pipeline_vulnerabilities_total,
  cti_pipeline_matches_total, cti_pipeline_candidates_total, cti_pipeline_notified_total,
  cti_alerts_total{priority,kind}, cti_candidates_total{asset} (issue #36: unconfirmed
  keyword-only matches, counted but never alerted)
- webhooks: cti_webhook_events_total{source,result},
  cti_webhook_ack_seconds (histogram, NFR-5 5 s budget)
- notifications: cti_notifications_total{channel,status,priority}, cti_digest_items_total{status},
  cti_digest_candidates_skipped_total (issue #36: candidates excluded from the digest)
- AI analyzer: cti_ai_analyses_total{status}, cti_ai_tokens_total{direction},
  cti_ai_tokens_used_today (gauge)

All in-process series (everything above except the DB-derived gauges) are
pre-created at 0 at app boot by init_metric_series (called from create_app):
the registry is in-process, so after a pod restart the series would otherwise
be absent from GET /metrics and Cockpit pushes — Grafana renders that as
"no data" instead of 0 until the first event of the process.
- API/actions: cti_api_requests_total{route,status}, cti_api_request_duration_seconds{route}
  (histogram), cti_admin_actions_total{action} (inventory_reload, snapshot,
  test_notifications), cti_test_notifications_total{channel,status} (per-channel
  result of the admin notification smoke test), cti_snapshots_total,
  cti_snapshot_failures_total, cti_snapshot_duration_seconds (histogram)
- push itself: cti_metrics_push_total{status}, cti_metrics_push_duration_seconds (histogram)
- version: cti_version_info{version} (info-style gauge, always 1 — the
  Prometheus convention for version info, like node_uname_info) carrying the
  app code version (__version__); image/chart versions stay on GET /v1/version
  and MCP get_version. Rendered as the top widget of the Grafana dashboard.

Current-state gauges (cti_vulnerabilities_total, cti_alerts{priority,kind,acknowledged},
cti_candidates) are DB-derived: record_db_gauges() refreshes them in the
registry before each GET /metrics render and each Cockpit push, so they are
scrapable and pushable alike. cti_candidates counts active unconfirmed
matches (issue #36). The cti_alerts gauge carries an acknowledged label
(false|true, FR-6 manual ack) so dashboards can show active alerts only
(acknowledged="false") and a dedicated acknowledged widget
(acknowledged="true"). cti_ai_daily_token_budget is the configured token
budget, for ratio panels in Grafana.
"""

from __future__ import annotations

import logging
import struct
import threading
import time

import httpx

from .config import Settings, get_settings

logger = logging.getLogger(__name__)

DEFAULT_BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0)


def _fmt(value: float) -> str:
    if value == int(value) and abs(value) < 1e15:
        return str(int(value))
    return repr(value)


def _escape_label_value(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _render_labels(labels: dict, extra: dict | None = None) -> str:
    merged = {**labels, **(extra or {})}
    if not merged:
        return ""
    return (
        "{"
        + ",".join(f'{k}="{_escape_label_value(str(v))}"' for k, v in sorted(merged.items()))
        + "}"
    )


class MetricsRegistry:
    """Thread-safe in-process registry of counters, gauges and histograms."""

    def __init__(self, buckets: tuple[float, ...] = DEFAULT_BUCKETS):
        self._buckets = tuple(sorted(buckets)) + (float("inf"),)
        self._lock = threading.Lock()
        # (kind, name, labels_key) -> float | {"count", "sum", "buckets": {le: count}}
        self._series: dict[tuple, object] = {}

    def clear(self) -> None:
        with self._lock:
            self._series.clear()

    def inc_counter(self, name: str, labels: dict | None = None, value: float = 1.0) -> None:
        key = ("counter", name, tuple(sorted((labels or {}).items())))
        with self._lock:
            self._series[key] = float(self._series.get(key, 0.0)) + value

    def set_gauge(self, name: str, value: float, labels: dict | None = None) -> None:
        key = ("gauge", name, tuple(sorted((labels or {}).items())))
        with self._lock:
            self._series[key] = float(value)

    def observe_histogram(self, name: str, value: float, labels: dict | None = None) -> None:
        key = ("histogram", name, tuple(sorted((labels or {}).items())))
        with self._lock:
            state = self._series.get(key)
            if state is None:
                state = {
                    "count": 0,
                    "sum": 0.0,
                    "buckets": {le: 0 for le in self._buckets},
                }
                self._series[key] = state
            state["count"] += 1
            state["sum"] += value
            for le in self._buckets:
                if value <= le:
                    state["buckets"][le] += 1

    def init_counter(self, name: str, labels: dict | None = None) -> None:
        """Register a counter series at 0 without counting anything."""
        self.inc_counter(name, labels, 0.0)

    def init_gauge(self, name: str, value: float, labels: dict | None = None) -> None:
        """Register a gauge series at a fixed boot value."""
        self.set_gauge(name, value, labels)

    def init_histogram(self, name: str, labels: dict | None = None) -> None:
        """Register a histogram series at zero (count=0, sum=0, all buckets 0)."""
        key = ("histogram", name, tuple(sorted((labels or {}).items())))
        with self._lock:
            if key not in self._series:
                self._series[key] = {
                    "count": 0,
                    "sum": 0.0,
                    "buckets": {le: 0 for le in self._buckets},
                }

    def snapshot(self) -> list[dict]:
        """Flat list of {name, labels, value} series (histograms expanded)."""
        with self._lock:
            items = sorted(self._series.items())
        series = []
        for (kind, name, lkey), state in items:
            labels = dict(lkey)
            if kind == "histogram":
                for le, count in sorted(state["buckets"].items()):
                    le_str = "+Inf" if le == float("inf") else repr(le)
                    series.append(
                        {
                            "name": f"{name}_bucket",
                            "labels": {**labels, "le": le_str},
                            "value": float(count),
                        }
                    )
                series.append({"name": f"{name}_sum", "labels": labels, "value": state["sum"]})
                series.append(
                    {"name": f"{name}_count", "labels": labels, "value": float(state["count"])}
                )
            else:
                series.append({"name": name, "labels": labels, "value": float(state)})
        return series

    def render_prometheus(self) -> str:
        """Prometheus text exposition format (0.0.4)."""
        with self._lock:
            items = sorted(self._series.items())
        lines: list[str] = []
        current: tuple | None = None
        for (kind, name, lkey), state in items:
            if (kind, name) != current:
                lines.append(f"# TYPE {name} {kind}")
                current = (kind, name)
            labels = dict(lkey)
            if kind == "histogram":
                for le, count in sorted(state["buckets"].items()):
                    le_str = "+Inf" if le == float("inf") else repr(le)
                    lines.append(
                        f"{name}_bucket{_render_labels(labels, {'le': le_str})} {_fmt(count)}"
                    )
                lines.append(f"{name}_sum{_render_labels(labels)} {_fmt(state['sum'])}")
                lines.append(f"{name}_count{_render_labels(labels)} {_fmt(state['count'])}")
            else:
                lines.append(f"{name}{_render_labels(labels)} {_fmt(state)}")
        return "\n".join(lines) + "\n" if lines else ""


# --------------------------------------------------------------- protobuf (prometheus.WriteRequest)


def _varint(value: int) -> bytes:
    out = bytearray()
    while True:
        bits = value & 0x7F
        value >>= 7
        if value:
            out.append(bits | 0x80)
        else:
            out.append(bits)
            return bytes(out)


def _field_bytes(field: int, data: bytes) -> bytes:
    return _varint((field << 3) | 2) + _varint(len(data)) + data


def _field_varint(field: int, value: int) -> bytes:
    return _varint((field << 3) | 0) + _varint(value)


def _field_double(field: int, value: float) -> bytes:
    return _varint((field << 3) | 1) + struct.pack("<d", value)


def _encode_label(name: str, value: str) -> bytes:
    return _field_bytes(1, name.encode()) + _field_bytes(2, value.encode())


def _encode_sample(value: float, timestamp_ms: int) -> bytes:
    return _field_double(1, value) + _field_varint(2, timestamp_ms)


def encode_write_request(series: list[dict], timestamp_ms: int | None = None) -> bytes:
    """Encode a prometheus.WriteRequest message (proto3 wire format)."""
    timestamp_ms = timestamp_ms if timestamp_ms is not None else int(time.time() * 1000)
    timeseries = b""
    for sample in series:
        labels = [("__name__", sample["name"]), *sorted(sample["labels"].items())]
        msg = b"".join(_field_bytes(1, _encode_label(k, v)) for k, v in labels)
        msg += _field_bytes(2, _encode_sample(float(sample["value"]), timestamp_ms))
        timeseries += _field_bytes(1, msg)
    return timeseries


# ------------------------------------------------------- snappy (literal-only)
# Remote-write 1.0 body: plain snappy block stream, no checksum prefix (the
# masked-CRC32C 4-byte prefix is remote-write 2.0 only and gets a 400 here).


def snappy_compress(data: bytes) -> bytes:
    """Compress into a valid snappy block stream using literal elements only."""
    out = bytearray()
    out += _varint(len(data))  # preamble: uncompressed length
    pos = 0
    while pos < len(data):
        chunk = data[pos : pos + 65536]
        pos += len(chunk)
        length = len(chunk) - 1
        if length < 60:
            out.append(length << 2)
        else:
            if length < 0x100:
                nbytes = 1
            elif length < 0x10000:
                nbytes = 2
            elif length < 0x1000000:
                nbytes = 3
            else:
                nbytes = 4
            out.append((59 + nbytes) << 2)
            out += length.to_bytes(nbytes, "little")
        out += chunk
    return bytes(out)


# ---------------------------------------------------------------------- Cockpit push


def record_version_gauge(registry: MetricsRegistry) -> None:
    """Expose the app version as an info-style gauge (always 1, Prometheus
    convention for version info): cti_version_info{version="<app version>"}.

    Only the app code version is exported here; the image tag and chart version
    (chart-injected CTI_IMAGE_TAG / CTI_CHART_VERSION) stay on GET /v1/version
    and MCP get_version, which report all three.
    """
    from . import __version__

    registry.set_gauge("cti_version_info", 1.0, {"version": __version__})


def record_db_gauges(registry: MetricsRegistry, session_factory) -> None:
    """Refresh the DB-derived current-state gauges in the registry.

    Called before each GET /metrics render and each Cockpit push so the same
    gauges are exposed to scrapers and to the push. Cheap COUNT queries.
    Also refreshes the cti_version_info gauge.
    """
    from sqlalchemy import func, select

    from .db.models import Alert, Match, Vulnerability

    with session_factory() as session:
        total = session.scalar(select(func.count()).select_from(Vulnerability))
        registry.set_gauge("cti_vulnerabilities_total", float(total or 0))
        # issue #36: alerts carry a kind label (alert|candidate); FR-6 ack adds
        # an acknowledged label (false|true). Keep every priority x kind x ack
        # series at 0 when empty so dashboards stay stable.
        for level in ("P0", "P1", "P2", "P3"):
            for kind in ("alert", "candidate"):
                for ack in ("false", "true"):
                    registry.set_gauge(
                        "cti_alerts",
                        0.0,
                        {"priority": level, "kind": kind, "acknowledged": ack},
                    )
        rows = session.execute(
            select(
                Alert.priority,
                Alert.kind,
                Alert.acknowledged_at.is_(None),
                func.count(),
            )
            .where(Alert.superseded_by.is_(None))
            # Group on the boolean, not the raw timestamp: each distinct
            # acknowledged_at value would form its own group and, since
            # set_gauge overwrites, the acknowledged="true" series would keep
            # only the last group's count instead of the total.
            .group_by(Alert.priority, Alert.kind, Alert.acknowledged_at.is_(None))
        ).all()
        for level, kind, unacknowledged, count in rows:
            registry.set_gauge(
                "cti_alerts",
                float(count),
                {
                    "priority": level,
                    "kind": kind,
                    "acknowledged": "false" if unacknowledged else "true",
                },
            )
        candidates = session.scalar(
            select(func.count()).select_from(Match).where(Match.confidence != "confirmed")
        )
        registry.set_gauge("cti_candidates", float(candidates or 0))
    record_version_gauge(registry)


# All in-process series are pre-created at boot (init_metric_series): the registry
# is in-process, so a pod restart drops every series until it is recorded again —
# without this, Grafana renders "no data" instead of 0 for every panel whose
# series has not been touched since the process start. The DB-derived gauges
# (cti_vulnerabilities_total, cti_alerts{priority,kind,acknowledged}, cti_candidates,
# cti_version_info) are exempt: record_db_gauges re-creates them at 0 before each
# GET /metrics render and each Cockpit push.
INGESTION_SOURCES = ("nvd", "kev", "osv", "certfr", "epss", "ghsa", "cveorg", "ubuntu", "sbom")
PRIORITIES = ("P0", "P1", "P2", "P3")
WEBHOOK_RESULTS = ("accepted", "missing_headers", "stale_timestamp", "invalid_signature")
NOTIFICATION_CHANNELS = ("sms", "email", "sms_enriched", "email_enriched", "digest")
NOTIFICATION_STATUSES = ("sent", "skipped", "failed")
DIGEST_ITEM_STATUSES = ("sent", "failed")
TEST_NOTIFICATION_CHANNELS = ("sms", "email")
ADMIN_ACTIONS = ("inventory_reload", "snapshot", "test_notifications")
PUSH_STATUSES = ("ok", "error")
AI_ANALYSIS_STATUSES = ("ok", "error", "cache_hit", "budget_exhausted")
AI_TOKEN_DIRECTIONS = ("prompt", "completion")


def init_ai_metric_series(registry: MetricsRegistry, settings: Settings) -> None:
    """Pre-create the AI analyzer series at 0 / at the configured budget.

    Counters are created at 0 (inc_counter with value 0 still registers the
    series), gauges at their boot value: used-today at 0, budget at the
    configured value so the "vs budget" panel shows the budget line even with
    no analysis yet.
    """
    for status in AI_ANALYSIS_STATUSES:
        registry.init_counter("cti_ai_analyses_total", {"status": status})
    for direction in AI_TOKEN_DIRECTIONS:
        registry.init_counter("cti_ai_tokens_total", {"direction": direction})
    registry.init_gauge("cti_ai_tokens_used_today", 0.0)
    registry.init_gauge("cti_ai_daily_token_budget", float(settings.ai_daily_token_budget))


def init_metric_series(
    registry: MetricsRegistry,
    settings: Settings,
    *,
    assets: list[str] | tuple[str, ...] = (),
    webhook_sources: list[str] | tuple[str, ...] = (),
    api_routes: list[str] | tuple[str, ...] = (),
) -> None:
    """Pre-create every in-process cti_* series at 0 so dashboards show 0, not
    "no data", after a pod restart. Called once from create_app.

    Dynamic label values are seeded from the boot context: inventory asset
    names (cti_candidates_total{asset}), declared webhook sources
    (cti_webhook_events_total{source}), and the API route templates
    (cti_api_requests_total{route,status="200"}, cti_api_request_duration_seconds).
    cti_source_last_success_timestamp_seconds is seeded at the boot time: no
    fetch has succeeded in this process yet, so the freshness panel shows the
    age since process start until the first successful fetch.
    """
    init_ai_metric_series(registry, settings)
    for source in INGESTION_SOURCES:
        registry.init_counter("cti_ingestion_records_total", {"source": source})
        registry.init_counter("cti_ingestion_failures_total", {"source": source})
        registry.init_counter("cti_ingestion_partial_total", {"source": source})
        registry.init_counter("cti_ingestion_not_modified_total", {"source": source})
        registry.init_histogram("cti_ingestion_fetch_duration_seconds", {"source": source})
        registry.init_gauge(
            "cti_source_last_success_timestamp_seconds", time.time(), {"source": source}
        )
    for key in ("vulnerabilities", "matches", "candidates", "notified"):
        registry.init_counter(f"cti_pipeline_{key}_total")
    registry.init_histogram("cti_pipeline_duration_seconds")
    for priority in PRIORITIES:
        registry.init_counter("cti_alerts_total", {"priority": priority, "kind": "alert"})
    for asset in assets:
        registry.init_counter("cti_candidates_total", {"asset": asset})
    for source in webhook_sources:
        for result in WEBHOOK_RESULTS:
            registry.init_counter("cti_webhook_events_total", {"source": source, "result": result})
    registry.init_histogram("cti_webhook_ack_seconds")
    for channel in NOTIFICATION_CHANNELS:
        for status in NOTIFICATION_STATUSES:
            for priority in PRIORITIES:
                registry.init_counter(
                    "cti_notifications_total",
                    {"channel": channel, "status": status, "priority": priority},
                )
    for status in DIGEST_ITEM_STATUSES:
        registry.init_counter("cti_digest_items_total", {"status": status})
    registry.init_counter("cti_digest_candidates_skipped_total")
    for channel in TEST_NOTIFICATION_CHANNELS:
        for status in NOTIFICATION_STATUSES:
            registry.init_counter(
                "cti_test_notifications_total", {"channel": channel, "status": status}
            )
    for action in ADMIN_ACTIONS:
        registry.init_counter("cti_admin_actions_total", {"action": action})
    for route in api_routes:
        registry.init_counter("cti_api_requests_total", {"route": route, "status": "200"})
        registry.init_histogram("cti_api_request_duration_seconds", {"route": route})
    registry.init_counter("cti_snapshots_total")
    registry.init_counter("cti_snapshot_failures_total")
    registry.init_histogram("cti_snapshot_duration_seconds")
    for status in PUSH_STATUSES:
        registry.init_counter("cti_metrics_push_total", {"status": status})
    registry.init_histogram("cti_metrics_push_duration_seconds")


class CockpitPusher:
    """Best-effort push of the registry to a Scaleway Cockpit metrics data source."""

    def __init__(
        self,
        settings: Settings | None = None,
        registry: MetricsRegistry | None = None,
        session_factory=None,
    ):
        self.settings = settings or get_settings()
        self.registry = registry or get_metrics()
        self.session_factory = session_factory

    @property
    def enabled(self) -> bool:
        # Only the secret key is sent (X-Auth-Token); access key / project id
        # are accepted in config for reference but not needed by the endpoint.
        return bool(self.settings.cockpit_push_url and self.settings.cockpit_secret_key)

    def build_payload(self) -> bytes:
        """snappy-compressed WriteRequest of the current registry snapshot."""
        if self.session_factory is not None:
            record_db_gauges(self.registry, self.session_factory)
        return snappy_compress(encode_write_request(self.registry.snapshot()))

    def push_once(self) -> bool:
        """Push one snapshot; True on HTTP 2xx. Never raises (NFR-2)."""
        if not self.enabled:
            return False
        payload = self.build_payload()
        started = time.perf_counter()
        ok = False
        try:
            with httpx.Client(timeout=10.0) as client:
                response = client.post(
                    self.settings.cockpit_push_url,
                    content=payload,
                    headers={
                        "Content-Type": "application/x-protobuf",
                        "Content-Encoding": "snappy",
                        # Remote-write 1.0, exactly what Grafana Alloy sends to
                        # this endpoint (a 2.0 body or a CRC prefix gets a 400).
                        "X-Prometheus-Remote-Write-Version": "0.1.0",
                        # Scaleway Cockpit push endpoint auth: IAM API key secret
                        # in X-Auth-Token (per the official docs); X-Scw-* signed
                        # requests are rejected with 401 on this endpoint.
                        "X-Auth-Token": self.settings.cockpit_secret_key or "",
                    },
                )
            ok = 200 <= response.status_code < 300
            if not ok:
                logger.warning("Cockpit push failed: HTTP %s", response.status_code)
        except Exception as exc:  # noqa: BLE001 - metrics push is best effort
            logger.warning("Cockpit push failed: %s", exc)
        # Recorded after the payload is built: visible from the next push on.
        self.registry.observe_histogram(
            "cti_metrics_push_duration_seconds", time.perf_counter() - started
        )
        self.registry.inc_counter("cti_metrics_push_total", {"status": "ok" if ok else "error"})
        return ok


_DEFAULT_REGISTRY = MetricsRegistry()


def get_metrics() -> MetricsRegistry:
    """Process-wide registry (single-process design: one pod, one CLI pass)."""
    return _DEFAULT_REGISTRY


def reset_metrics() -> None:
    """Drop all recorded series (tests)."""
    _DEFAULT_REGISTRY.clear()


def flush_metrics(settings: Settings | None = None, session_factory=None) -> bool:
    """Push the registry to Cockpit when configured (one-shot CLI mode)."""
    return CockpitPusher(settings, session_factory=session_factory).push_once()


async def cockpit_push_loop(
    settings: Settings, registry: MetricsRegistry | None = None, session_factory=None
) -> None:
    """Periodic push loop for the serve pod; cancel the task on shutdown."""
    import asyncio

    pusher = CockpitPusher(settings, registry, session_factory=session_factory)
    while True:
        await asyncio.sleep(max(5, settings.cockpit_push_interval_seconds))
        await asyncio.to_thread(pusher.push_once)

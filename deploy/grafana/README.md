# Grafana dashboards for cti-vuln-monit (Scaleway Cockpit)

`cti-vuln-monit-business-metrics.json` is a ready-to-import dashboard for the
business metrics pushed to Scaleway Cockpit (Prometheus remote write,
`CTI_COCKPIT_PUSH_URL` — see docs/architecture.md section 12.2 for the metric
reference).

Import it in the Cockpit-managed Grafana:

1. Scaleway console: Cockpit > your metrics data source > **Open dashboards**
   (Grafana).
2. Grafana: **Dashboards > Import > Upload JSON file**, select
   `deploy/grafana/cti-vuln-monit-business-metrics.json`.
3. Pick the Cockpit metrics data source for the `DS` variable (the dashboard
   uses a datasource variable, so it is portable across environments) and
   import.

The dashboard uses only `cti_`-prefixed metrics and covers, in rows:
version (top row: stat panel, single latest `cti_version_info{version}` in large text via legendFormat — instant query `topk(1, timestamp(cti_version_info))`: evaluated at "now" only, it keeps just the most recently pushed version series, so a rolling update showing several versions at once still renders one),
ingestion per source (volume, failures + partial fetches — `cti_ingestion_partial_total`, fetch interrupted mid-way but the records already retrieved were still processed — fetch duration p95, freshness age),
pipeline runs, pipeline items incl. unconfirmed candidates, alerts by priority
(current, filtered `kind="alert"` and `acknowledged="false"` so only active non-acknowledged alerts count; rates); acknowledged alerts get their own widget (`cti_alerts{kind="alert",acknowledged="true"}` by priority) plus a dedicated candidates line
(current `cti_candidates` gauge and per-asset `cti_candidates_total` rate, issue #36),
webhook events and ack latency quantiles against the 5 s NFR-5 budget,
notifications per channel/status with failure and digest counters (incl.
`cti_digest_candidates_skipped_total`, issue #36; since 0.25 the P0/P1 AI
re-sends appear as the `<channel>_enriched` channel values), AI analyzer usage vs the
daily token budget, and API/admin/push health (admin panel incl.
`cti_test_notifications_total` per-channel results of the notification smoke
test). Default time range: last 6 h, refresh 30 s.

## Règles de mise à jour (metrics ↔ dashboard)

Whenever the `cti_*` metrics change in `src/cti/metrics.py` (new metric, added /
renamed / removed label), update together, in the same PR:

1. the metric reference table in `docs/architecture.md` section 12.2;
2. this dashboard JSON — panels whose PromQL must exclude a new label set
   (e.g. `cti_alerts{kind="alert",acknowledged="false"}`) need an explicit edit; plain
   `sum by (...)` aggregations keep working when a label is only added;
3. the row description above in this README;
4. the changelog at the top of `docs/architecture.md`.

Sanity check after editing: the file must stay valid JSON
(`python -c "import json; json.load(open('deploy/grafana/cti-vuln-monit-business-metrics.json'))"`)
and panel `id`s must stay unique (currently max 36). Re-import the dashboard
in the Cockpit-managed Grafana (same 3 steps as above) to apply the changes.

# Architecture — cti-vuln-monit

Related: docs/prd.md. Current version: the changelog below, or `GET /v1/version`
on a running instance. The version is configured in exactly two files:
`src/cti/__init__.py` (app) and `deploy/helm/cti-vuln-monit/Chart.yaml` (chart + image tag).

## Changelog

### 2.5.0

The daily SQLite snapshot now runs in the application scheduler instead of a Helm CronJob. `CTI_SNAPSHOT_ENABLED` and `CTI_SNAPSHOT_SCHEDULE` control the job. The default schedule is `30 3 * * *` UTC. The application scheduler must be enabled. The `snapshot.curlImage` and `snapshot.apiTokenSecretName` Helm values are removed. `POST /v1/admin/snapshot` remains available for on-demand snapshots. The release workflow now syncs `main` and SemVer tags to GitLab after the GitHub release. GitLab CI publishes the MkDocs site to GitLab Pages and creates GitLab releases. Release artifacts stay on GitHub and GHCR. Tooling updates include Python 3.15 in the docs workflows, `uv` 0.14.0, dependency updates, and Markdown lint.

### 2.4.0

Default Mistral model changed to mistral-5-nano (1M context, was mistral-small-latest with 256k), with reasoning effort set to high (the API default). Mistral 5 Nano is an open-weight 95B (6.7B active) MoE model built for high-volume, latency- and cost-sensitive workloads. The max level remains available as an override for workloads that need more reasoning. Updated config defaults, Helm values, tests, and documentation.

### 2.3.1

Fix: the `ubuntu` OVAL parser resolved no package criterion on the real Canonical feed (`with_package_criteria: 0`, hence 0 records ingested) because package names and fixed versions are carried by `<constant_variable>` entries and referenced via `var_ref` (objects are `dpkginfo_object` with `<name var_ref=...>`, not inline text). `parse_oval_cves` now resolves `var_ref` through the `<variables>` section; the test fixture was aligned on the real `dpkginfo` + `constant_variable` shape (verified by dumping `com.ubuntu.resolute.cve.oval.xml.bz2`: 24 456 definitions, 3 386 tests).

### 2.3.0

The `ubuntu` connector now polls the Canonical OVAL CVE feed instead of `ubuntu.com/security/cves.json`: one conditional GET (ETag/Last-Modified, 304 = unchanged) per Ubuntu release declared in the inventory (`os: {family: ubuntu, release: <codename>}` per asset; `CTI_UBUNTU_RELEASE` stays the fallback when no asset declares one), `security-metadata.canonical.com` added to the egress allowlist. Only CVEs whose release is vulnerable and not yet fixed are emitted (OVAL package criterion without a fixed-version state); packages with a published fix keep status `released` + `versionEndExcluding`. Records use the tracker payload shape, so the normalizer is unchanged apart from reading the per-record release (`payload["_release"]`). The per-release cursor is the JSON map of the OVAL validators; partial multi-release failures keep the fetched records with `truncated=True`. Focus mode `fetch(cves=[...])` still uses the per-CVE `cves.json` endpoint. Egress host `security-metadata.canonical.com` added to `networkPolicy.hosts`.

### 2.2.3

Resilient, differential source fetching (ubuntu was timing out with HTTP 504 mid-paging and the whole cycle was then lost, cursor untouched). All paged connectors (ubuntu, ghsa, cveorg commits list, nvd window, epss chunks, osv details, certfr feeds) now return the records already retrieved when a later page/request fails — flagged `truncated=True` on the connector, counted by the new `cti_ingestion_partial_total{source}` metric — and the scheduler still ingests them; cursors/anchors only advance over the returned records (NVD returns no anchor on a partial fetch), so the next run resumes right after them without skipping anything (no holes). If the very first request fails, `fetch()` still raises and the cycle is skipped with the cursor untouched. Ubuntu specifically: the fetch now stops at the first CVE already fetched and not updated since the cursor (feed sorted by updated desc; strict `<` so records tied on the cursor timestamp are re-processed, never skipped), so a steady-state cycle is a single page instead of up to 100, and each page is retried once on transient 5xx. Dashboard panel "Source fetch failures" now also counts partials (`cti_ingestion_failures_total + cti_ingestion_partial_total`); metric table, deploy/grafana/README.md and this changelog updated per the metrics↔dashboard rule. Tests: early stop + cursor ties, partial/first-page-failure per connector, end-to-end pipeline run on a 504 page 2 (records ingested, partial counter incremented, persisted cursor = oldest retrieved), init of the new series.

### 2.2.2

Fix: the `cti_alerts{acknowledged="true"}` gauge undercounted acknowledged alerts. `record_db_gauges()` grouped by the raw `acknowledged_at` timestamp, so each distinct ack timestamp formed its own SQL group and — `set_gauge()` being overwrite-only — the series kept just the last group's count (typically 1). The Grafana widget "Acknowledged alerts by priority" (`cti_alerts{kind="alert",acknowledged="true"}`) and the Cockpit remote-write push showed that wrong value as soon as two alerts of the same priority were acked at different times; the "Active alerts" widget (`acknowledged="false"`) was unaffected because all NULLs group together. The GROUP BY now uses the boolean `acknowledged_at IS NULL`. Regression test `test_record_db_gauges_sums_multiple_acknowledged_same_priority` (fails on 2.2.1, passes on 2.2.2).

### 2.2.1

Security fix (CodeQL full SSRF): the `POST /v1/sbom` `{"url": "..."}` fetch path validated nothing before calling httpx, letting an authenticated caller target internal services or non-HTTP schemes. New `src/cti/api/ssrf.py` with `validate_fetch_url()` — http/https scheme allowlist, DNS resolution rejecting private/loopback/link-local/reserved/unspecified IPs, optional domain allowlist via `CTI_SBOM_URL_ALLOWLIST`; unsafe URLs now get HTTP 422. Hardened (PR #36): `resolve_fetch_url()` additionally requires an exact full-URL match against `CTI_SBOM_URL_ALLOWLIST` and only the configured string is fetched (no user-tainted data reaches httpx); an empty allowlist disables URL-based SBOM ingestion, direct JSON uploads are unaffected. Tests: 15 SSRF tests (unit + endpoint).

### 2.2.0

SBOM ingestion as an inventory source (issue #27, PR #28). New `src/cti/sbom.py` module with CycloneDX JSON (>= 1.5) and SPDX JSON (>= 2.3) parsers producing the same normalized component list, so both formats yield the same inventory. New `POST /v1/sbom` endpoint (direct JSON upload or `{"url": "..."}` fetch, unknown formats rejected with HTTP 422) and the CLI twin `python -m cti sbom-import <file> [--owner <name>]`. Every SBOM component becomes a versioned inventory asset (`sbom:<name>`) with purl/cpe/exact-version identifiers and flows through the standard matching, priority (P0-P3) and notification pipeline; ingestion is idempotent (re-importing the same SBOM creates no duplicates). Source `sbom` added to `INGESTION_SOURCES` (metrics label, normalize handler, `cti run --sources` choices, MCP `list_sources`). Docs: `docs/usage.md` (SBOM section + CLI), section 9 of this file (REST route), README, index, PRD, pyproject description, mkdocs site_description. Tests: 22 parser unit tests + 6 end-to-end integration tests (REST endpoint, auth, idempotence, CLI).

### 2.1.0

Acknowledged alerts are now split from active alerts in the business metrics and the Grafana dashboard (PR #25). The `cti_alerts` current-state gauge gains an `acknowledged` label (false|true, FR-6 manual ack): `record_db_gauges()` groups active (non-superseded) alerts by priority x kind x ack state and pre-creates every series at 0, so the views stay stable after a pod restart; the label is exposed both on GET /metrics and in the Cockpit remote-write pushes. In `deploy/grafana/cti-vuln-monit-business-metrics.json` the "current" alert panels now filter `acknowledged="false"` (Active P0/P1 stat, Active alerts by priority) and a new widget (panel id 36, next to them) plots acknowledged alerts by priority with `acknowledged="true"` — re-import the dashboard JSON in the Cockpit-managed Grafana to apply. Docs updated per the metrics<->dashboard update rule: deploy/grafana/README.md (row description, panel id max 36) and this file, section 12.2 (metric table, gauge description, update-rule example). Tests: new `test_record_db_gauges_splits_acknowledged` (active vs acked vs superseded) plus updated label assertions in tests/test_metrics.py and tests/test_issue36_candidates.py.

### 2.0.2

Security fixes from the Sunfire scan (7 HIGH findings closed). Default credentials removed: `secrets.apiToken` / `secrets.webhookSecret` are now required at Helm render time (`required` in `templates/secret.yaml` when `externalSecretName` is empty) and the app refuses the formerly shipped default `"change-me"` at boot (validator in `src/cti/config.py`; empty token/secret fails closed). Release workflow: the invalid-tag error path echoes the tag name via `printf %s` so a crafted tag like `v$(cmd)` can no longer execute in the runner (was command injection with a `contents:write`/`packages:write` token). Unauthenticated metric-cardinality DoS closed: `cti_webhook_events_total{source}` is bounded to the sources declared in `rules/webhooks.yaml` (anything else collapses to `unknown`) and unmatched 404 paths collapse to one `unmatched` series instead of the raw request path.

### 2.0.1

Fix ingestion source `ubuntu`: the Ubuntu CVE API (`ubuntu.com/security/cves.json`) rejects `limit > 20` with HTTP 422 ("Must be greater than or equal to 1 and less than or equal to 20"), so every page request failed and the source reported no records. `PAGE_LIMIT` is now 20 (API max) and `MAX_PAGES_PER_CYCLE` raised to 100 to keep the same ~2000 records per 30-min cycle cap; regression test asserts the `limit` query param never exceeds 20.

### 2.0.0

Major: the REST API switches to HAL/HATEOAS (`application/hal+json`) — BREAKING for REST clients (responses are now HAL resources/collections instead of flat arrays). `GET /` is the public entry point with the starting `_links`; every resource carries `_links` (self + related + actions with their HTTP method) and `_embedded`; collections use uniform `limit`/`offset` (next/prev links + `page`), `sort=-<field>`, `fields=a,b,c`; errors share `{"error": {"status", "code", "message"}}` with coherent HTTP status. Security hardening (HTTP exposure review): the FastAPI docs pages (`/docs`, `/redoc`, `/openapi.json`) and `GET /v1/version` now require the bearer token — only `GET /` (links only) and `GET /v1/health` stay public. New GraphQL API at `/graphql` (strawberry, introspection on, GraphiQL on GET), fully behind the bearer token: queries version/assets/asset/alerts/alert/vulnerabilities/sources, mutations ackAlert/reloadInventory/snapshot/testNotifications. New ingestion source `ubuntu` (Ubuntu CVE tracker, `CTI_UBUNTU_RELEASE` default `resolute`, cursor on updated_at, per-release package statuses, egress `ubuntu.com`). Direct DB access without exec into the pod: shared `cti.queries` module powering REST, MCP (`list_assets`, `list_alerts`, `get_alert`) and CLI (`cti assets`, `cti alerts [--priority|--asset|--candidates|--acknowledged]`, `cti alert <id>`), pinned by `CROSS_SURFACE_FEATURES`.

### 1.5.0

CLI surface aligned with REST/MCP for the inventory hot-reload + CPython 3.15.3. New `python -m cti reload-inventory [--window-days N]` subcommand — the exact CLI twin of `POST /v1/inventory/reload` and the MCP `reload_inventory()` tool (same `scheduler.reload_inventory()`: reload `inventory.yaml`, upsert assets, re-correlate scoped CVEs, supersede stale alerts, re-evaluate priority/dispatch with FR-6 dedup); the previous `rematch` subcommand is kept as an alias so existing `kubectl exec ... cti rematch` invocations keep working. The feature is now pinned in `CROSS_SURFACE_FEATURES` (tests/test_release_rules.py) so CLI/REST/MCP stay aligned, and documented in `usage.md` + this file. Dockerfile: `PYTHON_VERSION=3.15.3` with the official python.org SHA-256 — Python 3.15.3 (2026-12-08) fixes both P2 alerts on the `python` asset: CVE-2026-6100 (gh-148395, dangling pointer in lzma/bz2/gzip/zlib decompressors on `MemoryError`) and CVE-2026-4786 (gh-148169, `%action` dash-prefix bypass in `webbrowser.open()`).

### 1.4.2

Last-run timestamps per ingestion source, persisted in `connector_state` as `<source>_last_run_ok` / `<source>_last_run_failed` (plain ISO-8601 UTC strings, set on every completed or failed pipeline run of the source, epss included) and exposed by MCP `list_sources()` as `last_run_ok` / `last_run_failed` — so connector liveness is visible in the DB/MCP without writing empty log files to the bucket (`logs/<source>.log` is still only written when the connector actually logged something during the run).

### 1.4.1

CLI + docs for alert acknowledgment: new `python -m cti ack <alert_id> [--by <name>]` subcommand (same effect as `POST /v1/alerts/{id}/ack`, run in the pod against the production SQLite; exit 1 when no active alert has this id), documented in `usage.md` together with the REST and MCP forms (dedicated "Acknowledge an alert" section with curl / kubectl exec / MCP examples and the ack semantics: flagged in history, never re-notified at same/lower priority, escalation still notifies).

### 1.4.0

Alert acknowledgment + AI false-positive filter. `alerts` gains `acknowledged_at` / `acknowledged_by` (additive columns, auto-migrated on existing databases); new `POST /v1/alerts/{alert_id}/ack` (bearer token, optional `{"by": "..."}` body) and MCP `acknowledge_alert(alert_id, by="")`; `GET /v1/alerts` exposes the ack state and an `acknowledged=true|false` filter. An acknowledged alert stays active and in history but is never re-notified at the same or lower priority — an escalation still supersedes it and notifies (FR-6). On the triage side, a confident (`confidence >= 0.8`) `relevant=false` verdict from the AI analyzer now downgrades a would-be P2 confirmed match to P3: the active alert is self-superseded (history kept), no new alert is created, nothing is notified (metric `cti_ai_false_positives_total{asset}`); KEV/CERT-FR and all P1 signals are never downgraded. The verdict is content-hash cached, so a re-ingested CVE keeps its downgrade.

### 1.3.1

cveorg fixes (regression CVE-2026-124275, missed during the 2026-12-09 pod outage) + backlog caps + inventory docs: `_cveorg` now parses the real cveawg payload (CVE Record v5: `cveMetadata` + `containers.cna`) instead of the legacy `{"cve": ...}` wrapper — cveorg-ingested CVEs used to land as empty shells (no title/description/CVSS/dates) and could never reach a confirmed match; `containers.cna.affected` is converted to `tags["affected"]` (same shape as the NVD CPE bounds) so CPE+version matching works, CVSS comes from the `cvssV3_1`/`cvssV4_0` metrics list. A failed cveawg detail fetch (non-200/exception) no longer advances the commit cursor past its commit: failed CVE ids are reported and retried on the next run instead of being silently dropped. Backlog caps raised to drain faster after an outage: `MAX_LIST_PAGES` 10→30, `MAX_COMMITS_PER_CYCLE` 100→300, `MAX_CVE_DETAILS` 200→600 (still inside the authenticated GitHub rate limit at the 30-min cadence). Docs: `usage.md` now states that alerts only fire on confirmed matches and shows a `identifiers.cpe` example (keyword-only hits stay candidates, issue #36); the demo inventory declares CPEs (php, go).

### 1.3.0

per-connector logs on the bucket + MCP access: each pipeline run captures the log records a connector emits during its fetch and uploads them as `logs/<source>.log` on Object Storage (one file per connector, overwritten each run; best effort, never blocks ingestion). New MCP tools: `list_sources()` (ingestion sources with last state update + log availability) and `get_connector_log(source, max_lines)` (tail of `logs/<source>.log`). New `src/cti/connectors/logs.py`, wired in the scheduler fetch loop.

### 1.2.1

fixes: the GHSA `updated` date filter and the cvelistV5 `since` param are now sent as `YYYY-MM-DDTHH:MM:SSZ` (GitHub rejects microseconds with HTTP 422, which made every ghsa poll fail); the release workflow sets `create-storage-record: false` on `actions/attest` (the SBOM artifact lives in the docker job, so the org-level storage record always failed with a warning — the OCI attestation itself is still pushed to GHCR).

### 1.2.0

version-change notification: at boot the running (app, image) version is compared with the last one persisted in `connector_state` (`app_version`); on a change (deploy / helm upgrade) an email is sent to the configured recipients and the new version is persisted (first boot sends nothing). Best effort (a failure never blocks startup), metric `cti_version_change_notifications_total{status}`. New `src/cti/version_notif.py`, called from the app lifespan. Also adds project skills under `skills/` (release, add-ingestion-source, review-pr, debug-ingestion), referenced from `AGENTS.md`.

### 1.1.2

no more skipped events between polls (PR #6, regression for CVE-2026-124275): the cveorg connector persists a cursor (last processed cvelistV5 commit SHA) in `connector_state` and pages the commits list (100/page) until the cursor, so no commit is ever skipped whatever the volume; the cursor only advances over processed commits, so a cycle truncated by the rate-limit caps resumes on the next run and a failed commit detail is retried. The GHSA connector pages the whole `updated >= 48h` window of `GET /advisories` (sorted by updated desc) instead of the first page only, deduplicating by `ghsa_id` across pages. `Connector` gains an optional `cursor` attribute, restored/persisted by the scheduler next to the HTTP validators. New tests: cursor advance/skip/pagination/cap/retry, end-to-end cursor persistence across two pipeline runs, upsert idempotence.

### 1.1.1

fixes around the 1.1.0 sources: the GHSA connector now calls `GET /advisories` (the `/search/advisories` route does not exist and returned 404 in prod; response is a bare array, focused lookups use `cve_id`), the release workflow `manifest` job gains `artifact-metadata: write` so the SBOM attestation is actually attached to the published image, the per-source scheduler cadences are documented in section 8, and the changelog/source lists are kept in sync (enforced by `tests/test_release_rules.py` + `AGENTS.md`). Dead settings `poll_kev_minutes` removed.

### 1.1.0

new ingestion sources (PR #4): GitHub Advisory Database (GHSA, `api.github.com/search/advisories`) and CVE.org CVE List v5 (recent `cvelistV5` commits, resolved per-commit through the GitHub single-commit API, CNA records fetched from `cveawg.mitre.org`), polled every 30 min alongside NVD/KEV. Closes the detection gap for CNA advisories published outside NVD/OSV (e.g. CVE-2026-124275, kube-apiserver RCE). Optional `CTI_GITHUB_TOKEN` (any read-only token) raises the GitHub rate limit from 60 to 5000 requests/hour. New connectors `src/cti/connectors/ghsa.py` / `cveorg.py`, normalization handlers in `pipeline/normalize.py`, new `ghsa`/`cveorg` metric label values, egress allowlist entries `api.github.com` + `cveawg.mitre.org`.

### 1.0.5

security fix (CodeQL information exposure through exceptions): raw `str(exc)` is never returned to API/MCP clients anymore. `POST /v1/admin/snapshot` answers a static 502 (full exception in server logs only), the MCP bootstrap reports the ImportError type name only, and notification errors (dispatch + smoke test, stored in `Notification.error` and served by `GET /v1/alerts/{id}`) are sanitized to `<ExceptionType> (HTTP <status>)` via a new `_public_error()` helper — `SmsError` now carries `status_code`. Provider exceptions can embed the request URL (e.g. the SMS API key in the query string); the detailed operator message stays in the logs. Tests assert the sanitized format and that raw messages no longer leak.

### 1.0.4

dependency bumps (Dependabot): `actions/setup-python` 6.0.0 → 7.1.0, `docker/login-action` 3.2.0 → 4.8.0 (CI workflows only, no runtime impact).

### 1.0.3

metrics boot init: `init_metric_series()` (called once from `create_app`) pre-creates every in-process `cti_*` series at 0 (counters, histograms, gauges; dynamic labels seeded from the boot context: inventory assets, declared webhook sources, API route templates), so the Grafana dashboard shows 0 instead of "no data" after a pod restart until each series records its first event. `cti_source_last_success_timestamp_seconds` is seeded at boot time; `cti_ai_daily_token_budget` at the configured budget. No metric name or label changed (dashboard unchanged); DB-derived gauges stay handled by `record_db_gauges()`. Details in section 12.2. Tests in tests/test_metrics.py.

### 0.26

bandwidth-efficient re-fetches via HTTP conditional requests: connectors with a stable URL (CISA KEV, CERT-FR RSS feeds) persist their ETag / Last-Modified validators in `connector_state` (`<source>_http_state`, JSON, restored into `Connector.http_state` on each run) and re-send them as `If-None-Match` / `If-Modified-Since`; a `304 Not Modified` answer makes `fetch()` return None and skips ingestion entirely (payload unchanged, already deduplicated on source + external_id). KEV: one tiny 304 instead of the full multi-MB catalog every 30 min (the daily kev sync_check stays due until the next non-304 fetch); CERT-FR: per-feed validators handed to feedparser, a 304 feed is skipped. NVD needs no validators (its API sends none) — the incremental `lastModStartDate` window already limits downloads; EPSS/OSV URLs are query-dependent (OSV is a POST), so conditional requests do not apply. Validators are cleared when a 200 stops carrying them (no stale validators sent). New metric `cti_ingestion_not_modified_total{source}`. Tests in tests/test_kev.py, tests/test_epss_certfr.py, tests/test_metrics.py.

### 0.25

enriched re-notification for P0/P1 (PRD U1, FR-6): the immediate SMS/email is never delayed by the AI call; once the Mistral analysis is available, an enriched copy is re-sent once per (alert, channel) as `<channel>_enriched` (SMS leads with the one-line AI summary, email subject suffixed `[AI]`, body gains the AI summary paragraph). FR-6 dedup applies to the enriched variant; the AI still never sets P0, and a failing/exhausted analysis never blocks or re-sends anything. Metrics: `cti_notifications_total` gains the `<channel>_enriched` channel values (the Grafana notifications panel aggregates `sum by (channel, status)`, so the new series show up without a dashboard change).

### 0.24.1

SQLite write-lock hardening (prod incident: MCP `reload_inventory` failed with `database is locked` while a pipeline run held the write lock): every connection now sets `busy_timeout=30s` (connect `timeout=30`, `PRAGMA busy_timeout=30000`) so a writer waits for the lock instead of failing — this also covers external writers (`kubectl exec cti rematch`, one-shot CLI) — and the pod's long write sections (pipeline run, inventory reload, digest, webhook background processing) are serialized in-process with `db.write_lock` (a `threading.Lock`), so they never contend with each other. The webhook fast-ack path stays lock-free (busy_timeout only) to protect the 5 s NFR-5 budget. Tests in tests/test_db_lock.py, incl. an acceptance test where an external writer holds the lock for 1 s during a reload.

### 0.24

second external secret for API keys + notification smoke test: the Helm chart accepts `externalApiKeysSecretName` (a second `envFrom` secretRef after `externalSecretName`; prod uses `cti-external-api-keys` holding `CTI_MISTRAL_API_KEY` / `CTI_NVD_API_KEY` / optional `CTI_GITHUB_TOKEN`), and the chart-managed secret no longer emits those two keys when empty. New admin smoke test: `POST /v1/admin/test-notifications` and MCP tool `test_notifications()` send one test SMS and one test email through the configured channels and return per-channel results (a failing channel never blocks the other); metrics `cti_test_notifications_total{channel,status}` and `cti_admin_actions_total{action="test_notifications"}` (shown in the dashboard's admin panel).

### 0.23

issue #36: unconfirmed keyword-only matches ("no inventory match") are candidates, not alerts. `Alert.kind` (alert|candidate) distinguishes them; a boot migration in `init_db` reclassifies pre-existing P3 rows on older databases. The pipeline persists the Match but creates no alert and dispatches nothing until the match becomes confirmed (escalation from candidate still notifies; FR-6 dedup applies to alerts); `persist_match` now updates `confidence` on re-match, so a keyword-only match can become confirmed on inventory reload. Exposure surfaces exclude candidates by default with an explicit opt-in: MCP `get_asset_exposure(asset_name, confirmed_only=True)` also returns an `unconfirmed_candidates` count, REST `/v1/alerts` and `/v1/vulnerabilities` accept `confirmed_only` (default true), `/v1/assets` reports `unconfirmed_candidates`, and alert payloads carry `kind`. The daily digest skips candidate notifications (marked `skipped`) and prints a single "N unconfirmed candidate(s) (no inventory match) not listed" line. Metrics: `cti_alerts{priority,kind}`, `cti_candidates` gauge, `cti_candidates_total{asset}`, `cti_digest_candidates_skipped_total`; the Grafana dashboard (`deploy/grafana/cti-vuln-monit-business-metrics.json`) gains candidate panels (current gauge, per-asset rate, digest-skipped stat) and the alerts panel filters `kind="alert"` (per the metrics↔dashboard update rule, section 12.2).

### 0.22.2

`cti_version_info` now carries a single `version` label (app code version only; image/chart stay on GET /v1/version and MCP get_version) and the Grafana top widget is a stat panel showing just that latest version in large text (`legendFormat: "{{version}}"`).

### 0.22.1

GET /metrics now requires the bearer token (the metrics reveal internal posture: alert counts, versions, API routes; the Cockpit push is outbound and unaffected); the Grafana version widget moved to the top of the dashboard as a stat panel showing only the latest app version in large text (`last_over_time(cti_version_info[10m])`, `legendFormat: "{{version}}"`, `textMode: "name"`; `cti_version_info` carries a single `version` label — the info-gauge pattern, value always 1, image/chart versions stay on GET /v1/version and MCP get_version).

### 0.22

version observability + ops hardening: `cti_version_info{app,image,chart}` info gauge (always 1) exposed on GET /metrics and pushed to Cockpit (`record_version_gauge`), with a Grafana dashboard widget (`deploy/grafana/...-business-metrics.json`, table panel on `cti_version_info` with labelsToFields); the API metrics middleware now answers 499 at INFO on client disconnect (gateway timeout on a long endpoint) instead of an ERROR traceback; `cti rematch [--window-days N]` runs the full CVE re-correlation in-pod via `kubectl exec`, bypassing the HTTP gateway timeout. `GET /metrics` now requires the bearer token (it exposes internal posture) and the Grafana version widget moved to the top of the dashboard, showing latest values only (`last_over_time(cti_version_info[10m])`).

### 0.21

hot inventory reload + version reporting + single-source versioning: the Deployment pod template carries a `checksum/config` annotation so a `helm upgrade` changing `tierA` rolls the pod (the ConfigMap is mounted with `subPath`, never hot-updated by kubelet); `POST /v1/inventory/reload` and the MCP `reload_inventory()` re-read the mounted file AND re-correlate the scoped CVEs (`rematch_inventory` in `pipeline/match.py`, `reload_inventory` in `scheduler.py`): matches are upserted, stale matches supersede their active alert (self-reference, FK-safe) and are deleted when alert-free, priority/dispatch re-evaluated with FR-6 dedup (only new or escalated alerts notify). The reload is scoped (existing matches, last `CTI_REMATCH_WINDOW_DAYS` = 30 days, KEV/CERT-FR flagged; `0` = full re-correlation) so it fits the API gateway timeout on large DBs. GET /v1/version and the MCP `get_version` tool expose the app, image (`CTI_IMAGE_TAG` = `.Chart.AppVersion`) and chart (`CTI_CHART_VERSION`) versions. The version is configured in exactly two files — `src/cti/__init__.py` (app; pyproject.toml reads it as a hatch dynamic version) and `Chart.yaml` (chart + image tag); `cti bump-version X.Y.Z` sets both at once, `--check` verifies alignment (usable in CI). `cti rematch` runs the full re-correlation in-pod (`kubectl exec deploy/cti-vuln-monit -n cti -- python -m cti rematch`), bypassing the HTTP gateway timeout that bounds the scoped `POST /v1/inventory/reload`.

### 0.20

patch-level version matching (FR-4): the asset's `version_ranges` window (SemVer, parsed as PEP 440 specifiers; exact pin `==x.y.z` recommended) is intersected with the CVE's affected CPE bounds (`ranges_overlap` in `pipeline/match.py`); a CVE whose affected range does not overlap the deployed window is filtered out instead of alerting — conservative: unparseable or missing version info never suppresses an alert. Exact `identifiers.versions` take precedence over `version_ranges`. The prod inventory (private environment values file) is pinned to the exact deployed versions.

### 0.19

observability (NFR-4): business metrics recorded at ingestion, webhooks, alerts, notifications, AI analysis and API/admin actions; exposed on GET /metrics (Prometheus text) and pushed to the Scaleway Cockpit metrics data source via Prometheus remote write (CTI_COCKPIT_PUSH_URL, every CTI_COCKPIT_PUSH_INTERVAL_SECONDS); requests authenticate with the IAM API key secret in the X-Auth-Token header (the only scheme the push endpoint accepts — X-Scw-* signatures get 401; the Cockpit token resource is deprecated in favor of IAM auth); push is best effort and never blocks the pipeline; egress allowlist extended with `**.cockpit.fr-par.scw.cloud`. Details in section 12.2.

### 0.18

Kapsule CNI is Calico, not Cilium (operator's Terraform k8s configuration): the CiliumNetworkPolicy (toFQDNs) was removed; only the vanilla port-based egress NetworkPolicy remains, and networkPolicy.hosts in values.yaml is the documented allowlist.

### 0.17

egress filtering enforced by the Helm chart (issue #13): a vanilla egress NetworkPolicy (kube-dns + HTTPS/SMTP ports, templates/networkpolicy.yaml) and, on Cilium clusters such as Kapsule, a CiliumNetworkPolicy toFQDNs host allowlist (templates/ciliumnetworkpolicy.yaml, `networkPolicy.fqdn.enabled: true` in the private environment values file).

Secret rotation runbook (issue #15): the webhook HMAC verification accepts an optional previous secret (CTI_WEBHOOK_SECRET_PREVIOUS) during the rotation overlap window; unset or empty previous keeps single-secret mode, and an empty active secret set fails closed (403). Rotation procedure and verification checklist in section 12.1.

### 0.16

Default Mistral model set to mistral-small-latest: 256k context is enough for the analyzer prompts (descriptions truncated to 2000 chars).

### 0.15

issue #29 fixed: inventory assets are persisted on every pipeline run and by MCP reload_inventory (shared persist_assets), so get_asset_exposure returns all declared assets, not only matched ones.

### 0.14

mistralai 3.x can return message.content as a list of content chunks (not a str); the analyzer now reassembles text chunks before json.loads (regression test added).

### 0.13

the Docker image is built from the committed lockfile: the Dockerfile installs uv and runs `uv sync --locked --extra s3 --extra mcp`, so image dependencies == uv.lock exactly (pip resolution is no longer used in the image).

### 0.12

moved to the mistralai SDK 3.x, pinned >=3,<4: the client import is now version-aware (top-level Mistral < 3.x, mistralai.client.Mistral in 3.x); chat.complete API unchanged.

### 0.11

mistralai pinned to >=1.0,<2: version 3.x removed the top-level Mistral export (from mistralai import Mistral fails with "unknown location"), which broke the analyzer at runtime and in CI.

### 0.10

Tier A configuration moved into the chart values (tierA block in values.yaml); the ConfigMap is rendered from values, no separate chart files. The no-op `run --once` flag was removed (run is already a single pass).

### 0.9

Tier A configuration (files/inventory.yaml, files/rules/*.yaml in the chart) deployed as a ConfigMap mounted at /app/inventory.yaml and /app/rules; the Docker image no longer embeds inventory/rules, so updating them is a helm upgrade, not a rebuild. The no-op `run --once` flag was removed (run is already a single pass).

### 0.8

CI image build switched from docker to podman (`podman build`; the Dockerfile is plain OCI, unchanged); no CI push yet, the image is pushed manually to the private registry with the operator's own key (a ci_push IAM application can be added later in the operator's Terraform registry configuration when CI push is needed).

### 0.7

Default Mistral model pinned to mistral-large, alias of mistral-large-4-0 (config default and Helm values).

### 0.6

Email channel routed through the Scaleway Transactional Email relay (smtp.tem.scaleway.com:587, STARTTLS, Project ID + IAM secret key), reused from the existing cluster setup; sender address constrained to the TEM-validated domain.

### 0.5

SMS channel switched to the Free Mobile "Notifications par SMS" API (single recipient: the operator's own line; account login and API key via Kubernetes Secret); the generic HTTP gateway is kept as a fallback provider (CTI_SMS_PROVIDER=generic).

### 0.4

M0 skeleton implemented; deployment packaged as a Helm chart (deploy/helm/cti-vuln-monit) replacing raw manifests; the daily snapshot CronJob calls the authenticated POST /v1/admin/snapshot endpoint instead of mounting the RWO PVC a second time; CI workflow (ruff, pytest, docker build, helm lint) added.

### 0.3

hosting on the operator's existing Scaleway Kapsule cluster (PAR-2): Deployment + PVC + snapshot CronJob replace the standalone instance; Mistral access under the operator's Pro subscription; snapshot policy fixed at daily; cost model is storage-only.

### 0.2

adds the Mistral AI analyzer; storage moves to SQLite + Scaleway Object Storage with an explicit data tier policy; webhook fast-ack path specified.

## 1. Context and constraints

Python application, self-hosted on the operator's existing Scaleway Kapsule cluster (PAR-2), single tenant, cost-optimized. Constraints from the PRD: storage-only marginal cost (compute reuses the cluster); webhook acknowledgment under 5 seconds is the only latency requirement; all operational data must be rebuildable from public sources and repository-committed configuration; Mistral access comes from the operator's Pro subscription. Consequences: no managed database service, no serverless, one always-on pod with an in-process scheduler, SQLite on a Persistent Volume, Object Storage for archives and snapshots.

## 2. High-level view

```mermaid
flowchart LR
  subgraph POD[Kapsule pod - PAR-2, one replica]
    S[Scheduler] -.polls.-> C[Source connectors]
    S -.daily snapshot.-> SNAP[Snapshot function]
    SNAP -.uploads.-> OBJ[(Object Storage fr-par)]
    C --> N[Normalizer]
    W[Webhook receiver - ack 5s] --> N
    N --> DB[(SQLite WAL on PVC)]
    N -.raw.-> OBJ
    I[(inventory.yaml in git)] --> M[Matching engine]
    DB --> M
    M --> P[Priority rules]
    M --> AN[AI analyzer]
    AN --> D[Notification dispatcher]
    P --> D
    D --> SMS[Free Mobile SMS API - P0]
    D --> MAIL[Scaleway TEM SMTP relay - P1 P2]
    A[API: REST + MCP] --> DB
  end
  NVD[NVD API] --> C
  KEV[CISA KEV] --> C
  EPSS[EPSS API] --> C
  OSV[OSV.dev] --> C
  CFR[CERT-FR RSS] --> C
  MIS[Mistral API - Pro subscription] -.analysis.-> AN
  U[REST clients / AI agents] --> A
  T[Third-party tools] --> W
```

## 3. Components

| Component | Technology | Responsibility |
|---|---|---|
| Deployment (1 replica) | Python, Uvicorn + APScheduler in one pod | Hosts API, scheduler, and webhook receiver; single process avoids multi-writer SQLite |
| Connectors | httpx, feedparser | Fetch NVD API 2.0, KEV JSON, EPSS, OSV.dev, CERT-FR RSS, GHSA search, cvelistV5 commits + cveawg.mitre.org CVE records, Ubuntu CVE OVAL feed (security-metadata.canonical.com, per inventory release); SBOM ingestion (CycloneDX / SPDX upload, issue #27) feeds the inventory; return raw source records |
| Normalizer | Pure functions | Map source records to canonical model; dedup by CVE ID and GHSA alias; archive raw payloads to Object Storage |
| Storage | SQLite (WAL mode) on a PVC (RWO), SQLAlchemy, Alembic | Canonical vulnerability model, inventory cache, matches, alerts, notifications, AI analyses |
| Object Storage client | S3-compatible client (boto3 or scaleway SDK) | Raw record archive (JSONL), daily DB snapshots; bucket in the Paris region; Glacier lifecycle after 90 days |
| Matching engine | Pure functions | Match vulnerabilities against inventory (identifiers, version ranges, keywords); emit confidence |
| Priority engine | Pure functions | Compute P0-P3 per (vulnerability, asset) with machine-readable reasons |
| AI analyzer | mistralai SDK (Mistral API, Pro subscription) | Relevance verification, HTTP-exploitability assessment, summaries, digest drafting |
| Notification dispatcher | smtplib (Scaleway Transactional Email relay), Free Mobile SMS API client (generic gateway fallback) | Routing P0/P1/P2 to SMS/email; dedup and escalation rules; retry with backoff |
| Observability | stdlib metrics registry (src/cti/metrics.py) | Business metrics on GET /metrics (Prometheus text) and pushed to Scaleway Cockpit via remote write (section 12.2) |
| cti-api | FastAPI | REST endpoints, MCP server (streamable HTTP), webhook receiver with fast-ack path |
| Snapshot job | APScheduler, snapshot_sqlite | Runs daily in the application pod; uploads the WAL-consistent SQLite backup to Object Storage with retention |
| Config | pydantic-settings, Kubernetes Secrets | Environment-based configuration; no secrets in code |

## 4. Data tiers (normative)

| Tier | Medium | Content | Durability |
|---|---|---|---|
| A — Configuration | Git repository, in the Helm chart values (tierA block of deploy/helm/cti-vuln-monit/values.yaml), mounted in the pod via a ConfigMap | inventory, keyword lists, priority rules, notification templates, webhook schemas | Versioned, backed up by the platform |
| B — Operational state | SQLite on Kubernetes PVC (RWO, Paris region) | vulnerabilities, matches, alerts, notifications, ai_analyses, webhook_events | Rebuildable; daily snapshot to Object Storage |
| C — Archives | Scaleway Object Storage, bucket fr-par (One Zone, Glacier after 90 days) | Raw source payloads (JSONL), daily DB snapshots | Cheap, retained for audit and fast rebuild |

Rebuild principle: every Tier B row is derivable from Tier A plus public sources (or Tier C archives for speed). Losing the PVC costs at most one re-ingestion cycle. The rebuild procedure is a first-class command (cti rebuild) that re-polls sources from scratch or replays the Tier C archive (cti rebuild --from-archive).

Tier C raw archive layout (implemented), in two segments:

- Hot: one JSONL object per source per day, `archive/<source>/<YYYY-MM-DD>.jsonl`, one line per raw record (`source`, `external_id`, `payload`, `archived_at`). Archive writes are best effort: a storage failure is logged and never blocks ingestion (NFR-2).
- Cold: once a month is complete, the consolidation job (`cti archive-consolidate`, also scheduled daily at 02:30 UTC in the serve pod) bundles all its daily objects into a single `archive/cold/<source>-<YYYY-MM>.tar.zst` per source (tar members keep their `<source>/<YYYY-MM-DD>.jsonl` names, zstd-compressed). The daily objects are deleted only after the uploaded bundle has been read back and verified byte-for-byte against them; re-runs are idempotent and a failed verification never deletes anything.

`cti rebuild --from-archive` reads hot JSONL objects and cold tar.zst bundles transparently (streaming zstd decompression over the S3 body), so the replay path is identical whichever segment holds the data. Bucket lifecycle rule (managed by the operator's Terraform, on the workspace bucket `<workspace>-cti` in fr-par — one rule per prefix): transition objects under `archive/` and `snapshots/` from Standard One Zone to the Glacier storage class 90 days after creation. Cold bundles are written at most ~one month after their data, so the rule moves only the large bundles instead of thousands of daily objects (Glacier bills per object and per restore request). Restore implication: rebuilding from data older than 90 days requires a Glacier restore first (restore delay of hours, initiated from the Scaleway console or S3 API), then `cti rebuild --from-archive` works unchanged on the restored objects.

## 5. Data model (SQLite)

- vulnerabilities: cve_id (unique), title, description, cvss_score, cvss_vector, published_at, updated_at, kev (bool), kev_added_at, epss_score, epss_updated_at, http_exploitable (bool), certfr_alert (bool), tags.
- source_records: id, source, external_id, raw_ref (object storage key), fetched_at, vulnerability_id (nullable).
- assets: id, name, kind, identifiers (json: cpe, purl, keywords), version_ranges (json), exposure, criticality, owner, active. Mirrors inventory.yaml on reload.
- matches: id, vulnerability_id, asset_id, confidence, matched_identifiers (json), created_at, updated_at.
- alerts: id, match_id, priority, kind, reasons (json), created_at, superseded_by (nullable alert id, used on escalation), acknowledged_at, acknowledged_by (nullable).
- notifications: id, alert_id, channel, status, provider_message_id, sent_at, error.
- ai_analyses: id, vulnerability_id, asset_id (nullable), kind, model, content_hash, verdict, confidence, summary, tokens_in, tokens_out, created_at.
- webhook_events: id, source, signature_valid (bool), payload_ref (object storage key), received_at, processed_at, ack_ms.

### 6.4bis MCP server client configuration (FR-8, issue #11)

Token decision: **MCP inherits the API bearer token** (`CTI_API_TOKEN`). One
secret to rotate, one client configuration, and the tool surface is strictly
read-mostly queries over the same data as the REST API — a separate token adds
rotation overhead without security gain in this single-tenant deployment.

The endpoint is mounted at `/mcp` (streamable HTTP, mcp package >= 1.0; both
the 1.x FastMCP and 2.x MCPServer APIs are supported) and requires the same
`Authorization: Bearer <CTI_API_TOKEN>` header as the REST API. The Host
header is validated against `CTI_MCP_ALLOWED_HOSTS` (DNS-rebinding protection;
empty disables the check, for local testing only).

Claude Desktop / MCP client configuration example:

```json
{
  "mcpServers": {
    "cti-vuln-monit": {
      "type": "streamable-http",
      "url": "https://cti.example.com/mcp",
      "headers": {"Authorization": "Bearer <CTI_API_TOKEN>"}
    }
  }
}
```

Exposed tools: `query_vulnerabilities`, `get_asset_exposure`,
`get_alert_history`, `reload_inventory`, `list_sources`, `get_connector_log`,
`list_assets`, `list_alerts`, `get_alert`.

Each pipeline run captures the log records emitted by a connector while it
fetches and stores them as one file per connector on the bucket
(`logs/<source>.log`, overwritten each run; requires S3 credentials).
`list_sources` returns the ingestion sources with their last persisted state
update and whether a log file is available; `get_connector_log(source)`
returns the tail of that file.

When the `mcp` package is not installed (`pip install .` without the extra),
the app starts normally and `/mcp` is simply absent — the REST API and
webhooks are unaffected (graceful absence, section 6.4).

## 6.2 SMS channel production notes (Free Mobile)

Error handling (issue #9):

- 402 (rate limit): logged as a retryable `SmsError`; the notification row records the failure and a P0 immediately triggers the email fallback (subject suffixed "SMS indisponible", fallback noted in the row error) — the parallel email channel is never blocked.
- 403 (wrong credentials / option not activated): logged as a non-retryable `SmsError` with an operator-facing message (check "Gérer mes options" on the subscription to activate "Notifications par SMS" and obtain the API key).

Live validation procedure (requires the operator's real line, cannot run in CI):

1. Activate "Notifications par SMS" in the Free Mobile subscriber account; copy the API key.
2. Set `CTI_SMS_USER` (account login) and `CTI_SMS_PASSWORD` (API key) in the Helm secret.
3. Simulate a P0 (e.g. inject the KEV-only record fixture for a CVE matched by an internet-facing inventory asset) and confirm the SMS arrives on the line within seconds.
4. Check the `notifications` table: one `sms` row (`status=sent`) and one `email` row per P0.

## 6. AI analysis service (Mistral, Pro subscription)

- Integration: official Python SDK, pinned to mistralai>=3,<4 (3.x = Speakeasy SDK; the client import is version-aware: top-level `Mistral` below 3.x, `mistralai.client.Mistral` in 3.x where the package became a namespace package; the <4 bound guards against the next breaking major); client Mistral(api_key=MISTRAL_API_KEY); access under the operator's Mistral Pro subscription; default model mistral-5-nano (1M context) with reasoning effort high, pinned in config; JSON-structured outputs.
- Position in the pipeline: after matching. For P2/P3 the analysis runs before notification and may feed the P1 rule branch; for P0/P1 it runs after the immediate notification has been sent — the emergency send is never delayed by the AI call — and triggers one enriched re-send per channel (see section 7). Trigger: confirmed inventory matches only and digest drafting — never the full CVE stream.
- Tasks and outputs: relevance_check (verdict + confidence, feeds false-positive filtering), http_exploitability (verdict + rationale, feeds the P1 rule branch), summary (one line for SMS, one paragraph for email), digest_draft (daily email synthesis). The summary also powers the enriched P0/P1 re-send (`<channel>_enriched` notifications, PRD FR-6).
- Cost controls: content-hash cache (no re-analysis of unchanged input); daily usage budget with circuit breaker — when exceeded, the analyzer is bypassed for the rest of the day (subscription plans still carry rate limits); token usage recorded per analysis and exported as a metric.
- Failure handling: API errors, timeouts, or budget exhaustion degrade the pipeline to keyword-only enrichment; no alert is blocked by AI unavailability.
- Data minimization: only advisory text and asset metadata (kind, exposure) are sent; no hostnames, IP addresses, or credentials.
- Priority interplay: AI never sets P0; P0 remains deterministic. AI exploitability confirmation may contribute to P1 as one explicit rule branch, logged in alert reasons.

## 7. Priority algorithm (normative pseudocode)

```python
def compute_priority(vuln, asset, match, ai_analysis):
    kev_signal = vuln.kev or vuln.certfr_alert
    http_exploitable = vuln.http_exploitable or keyword_match(vuln, PREAUTH_KEYWORDS)
    if match.confirmed and kev_signal and asset.exposure == "internet-facing":
        return "P0", ["KEV/CERT-FR alert", "internet-facing exposure", "confirmed match"]
    if match.confirmed and (
        kev_signal
        or (vuln.cvss_score >= 8.0 and vuln.epss_score >= 0.1)
        or (http_exploitable and vuln.cvss_score >= 9.0)
        or (ai_analysis and ai_analysis.http_exploitable and ai_analysis.confidence >= 0.8 and vuln.cvss_score >= 8.0)
    ):
        return "P1", [...]
    if match.confirmed and ai_analysis and not ai_analysis.relevant and ai_analysis.confidence >= 0.8:
        # AI false-positive filter: a confident "not relevant" downgrades a
        # would-be P2 to P3 (active alert self-superseded, nothing notified).
        # KEV/CERT-FR and the P1 branches above are never downgraded.
        return "P3", ["AI: not relevant for this asset"]
    if match.confirmed:
        return "P2", ["confirmed match"]
    return "P3", ["no inventory match"]
```

Alert acknowledgment: `alerts.acknowledged_at` / `acknowledged_by` (additive columns, auto-migrated), set via `POST /v1/alerts/{id}/ack` (optional body `{"by": "..."}`) or MCP `acknowledge_alert`. An acknowledged alert stays active and in history, is exposed by the `acknowledged` filter on `GET /v1/alerts`, and is never re-notified at the same or lower priority; an escalation still supersedes it and notifies (FR-6).

Issue #36: the P3 branch ("no inventory match") is no longer persisted as an
alert. The Match row stays as an unconfirmed candidate and no alert exists
until the match becomes confirmed (`persist_match` updates `confidence` on
re-match); alerts carry `kind = alert|candidate` and candidate alerts — only
possible on databases predating 0.23, reclassified by the boot migration — are
excluded from exposure views and the digest by default.

Escalation: when new source data raises the priority of an existing alert (e.g., CVE enters KEV), the alert is superseded and a new notification is emitted for the higher priority only. A candidate that becomes confirmed creates a fresh alert and notifies (same FR-6 rule: new alert = notify).

Enriched re-send (P0/P1, PRD U1): after the immediate SMS/email has been sent, the AI analysis (section 6) is awaited without blocking the send; when available, an enriched copy is re-sent once per (alert, channel) under the `<channel>_enriched` channel name — the SMS leads with the one-line AI summary, the email subject is suffixed "[AI]" and its body gains the AI summary paragraph. The FR-6 dedup applies to the enriched variant exactly like to the plain one; if the analysis fails or the budget is exhausted, no enriched copy is sent and nothing else is affected.

## 8. Ingestion and webhook flows

1. Scheduler triggers a connector; connector fetches its feed/API page. For stable-URL sources (KEV, CERT-FR RSS feeds, GHSA list, cvelistV5 commits list) the fetch is conditional: the ETag / Last-Modified validators are persisted in `connector_state` (`<source>_http_state`) and re-sent as `If-None-Match` / `If-Modified-Since`; a `304 Not Modified` answer returns no records and skips ingestion (the payload is unchanged and already deduplicated on source + external_id). NVD needs no validators (its API sends none) — the incremental `lastModStartDate` window already limits downloads; EPSS/OSV URLs are query-dependent (OSV is a POST), so conditional requests do not apply there. Event-stream sources additionally persist a cursor in `connector_state` (`<source>_cursor`); each pipeline run also records the source's last completed / failed run as plain ISO timestamps in `<source>_last_run_ok` / `<source>_last_run_failed` (exposed by MCP `list_sources` as `last_run_ok` / `last_run_failed`): the cveorg connector pages the cvelistV5 commits list until the cursor (last commit processed by a previous run) so no commit is ever skipped between two polls, whatever the volume — the cursor only advances over processed commits, so a truncated cycle resumes on the next run; the GHSA connector pages the whole `updated >= lookback` window (sorted by updated desc) instead of the first page only, deduplicating advisories by `ghsa_id` across pages. The lookback window (48 h) is only a safety net for the first run or after a state loss; gaps longer than the window are covered by NVD.
1b. Partial fetches (all paged sources): a page/request failing mid-fetch does not abort the run if records were already retrieved — the connector returns them with `truncated=True`, the scheduler still ingests them and counts `cti_ingestion_partial_total{source}`, and the cursor/anchor only advances over the returned records (NVD returns no anchor at all on a partial fetch), so the next run resumes right after them without skipping anything (no holes). If the very first request fails, `fetch()` raises and the cycle is skipped with the cursor/anchor untouched. The Ubuntu connector additionally stops at the first CVE already fetched and not updated since the cursor (feed sorted by updated desc — strict `<` so records tied on the cursor timestamp are re-processed, never skipped), making a steady-state cycle a single page, and retries each page once on transient 5xx (the API gateway answers 504 now and then).
2. Each record is written to source_records (idempotent on source + external_id) with the raw payload archived to Object Storage, then normalized.
3. Normalizer upserts the canonical vulnerability entry (CVE merge policy: keep max CVSS, latest EPSS, OR-combine flags).
4. Matching engine evaluates new or changed vulnerabilities against the cached inventory. Version agreement is patch-level (SemVer/PEP 440): the asset's `version_ranges` window is intersected with the CVE's affected CPE bounds and a CVE outside the deployed window is filtered out (conservative — see `ranges_overlap` in `pipeline/match.py`); exact `identifiers.versions` take precedence when declared.
5. AI analyzer enriches confirmed matches (Section 6).
6. Priority engine classifies each match; dispatcher routes notifications per FR-6 of the PRD (P0/P1: immediate send first, then one enriched re-send per channel once the AI analysis lands).

Webhook fast-ack path (the only 5-second budget): verify HMAC, persist webhook_events (raw payload to Object Storage, row to SQLite), respond HTTP 202 — all synchronously, in well under a second at this scale; correlation and AI analysis happen asynchronously in a background task. The ack_ms field records the measured acknowledgment time.

Scheduler jobs and cadences (APScheduler, `build_scheduler` in `src/cti/scheduler.py`; all cron times UTC):

| Job id | Sources / task | Trigger | Setting |
|---|---|---|---|
| `certfr` | CERT-FR | every `CTI_POLL_CERTFR_MINUTES` (default 15 min) | `poll_certfr_minutes` |
| `nvd-kev-ghsa-cveorg-ubuntu` | NVD, CISA KEV, GHSA, CVE.org, Ubuntu OVAL | every `CTI_POLL_NVD_MINUTES` (default 30 min) | `poll_nvd_minutes` |
| `osv` | OSV.dev | every `CTI_POLL_OSV_MINUTES` (default 120 min) | `poll_osv_minutes` |
| `epss` | FIRST EPSS | cron 04:15 | — |
| `digest` | daily notification digest | cron 08:00 | — |
| `archive-consolidate` | Tier C cold bundles | cron 02:30 | — |
| `snapshot` | SQLite backup to Object Storage | cron 03:30 UTC | `snapshot_enabled`, `snapshot_schedule` |

The snapshot job uses `CTI_SNAPSHOT_ENABLED` and `CTI_SNAPSHOT_SCHEDULE`. It runs only when the application scheduler is enabled.

All jobs run with `max_instances=1` and `coalesce=True`: a missed run (pod restart) executes once on wake-up and the backlog is merged, never piled up.

Scheduler placement: the default keeps the scheduler in the always-on pod (single writer on SQLite). An alternative Kubernetes-idiomatic mode runs ingestion as a CronJob (python -m cti run, one pass per invocation); it requires the RWO volume to be attached to a single pod at a time and is acceptable because ingestion cadence (minutes) does not collide with the pod's webhook writes if run outside the always-on pod's process. The final choice is an M0 decision recorded in the PRD open questions; the single-pod design is the reference.

Write-lock discipline (0.24.1): even in the single-pod design, several writers share the SQLite file in one process (scheduler jobs, webhook background tasks, API/MCP handlers). Two layers prevent `database is locked` failures: (1) `db.write_lock`, a `threading.Lock` held around every long write section (`run_pipeline_once`, `reload_inventory`, `run_digest_once`, `process_webhook_event`), serializing in-pod writers — readers are never blocked (WAL); (2) `busy_timeout=30 s` on every connection (`get_engine`), so any remaining writer (in-pod short writes like the webhook ack path, or external ones like `kubectl exec cti rematch`) waits for the write lock up to 30 s instead of failing.

## 9. API and MCP surface

REST — **HAL (`application/hal+json`) is the single response format** (HATEOAS):
`GET /` is the public entry point and returns the starting `_links`; every
resource carries `_links` (self + related + actions with their HTTP `method`),
related resources are embedded in `_embedded`, and clients never build URLs
themselves. Collections share uniform query conventions: `limit`/`offset`
(pagination with `next`/`prev` links and a `page` object), `sort=-<field>`,
`fields=a,b,c`. Errors share one shape: `{"error": {"status", "code",
"message"}}` with a coherent HTTP status (401/404/422/502/503). Versioning stays
under `/v1` (no version in the URL beyond that; breaking changes bump the app
version, deprecations are announced in links and headers); the media type is
negotiated by content negotiation (`application/hal+json`). `GET /metrics`
stays Prometheus text (observability, outside HAL).

- GET / — public entry point: starting links (health, version, vulnerabilities, assets, alerts, metrics, and the POST actions inventory:reload, admin:snapshot, admin:test-notifications)
- GET /v1/vulnerabilities — filters: cve_id, kev, http_exploitable, asset, priority, confirmed_only (issue #36, default true: asset/priority filters only consider confirmed matches/alerts), since; conventions sort/fields/limit/offset; HAL collection `_embedded.vulnerabilities`
- GET /v1/assets — inventory collection `_embedded.assets` with match counts, including `unconfirmed_candidates` per asset; item `_links.self` points to the detail resource
- GET /v1/assets/{asset_name} — one asset resource (404 uniform error if unknown), with `alerts` related link
- GET /v1/alerts — active alerts collection `_embedded.alerts` with `kind` (alert|candidate), reasons and ack state; filters `confirmed_only` (issue #36, default true), `acknowledged=true|false`, `priority`, `asset`; each item links to its detail (`_links.self`) and its ack action (`_links.ack`, method POST)
- GET /v1/alerts/{alert_id} — alert resource: `_links` self/collection/asset/vulnerability/ack (POST), `_embedded` asset + vulnerability, notification history in the body
- POST /v1/alerts/{alert_id}/ack — acknowledge an active alert (body optional `{"by": "..."}`); 404 if no active alert with this id; HAL response with `self` (method POST) + `alert` link
- GET /v1/health — public liveness probe. GET /v1/version — bearer token required (security review: it discloses app/image/chart versions); app from `src/cti/__init__.py`, image = CTI_IMAGE_TAG = chart `.Chart.AppVersion`, chart = CTI_CHART_VERSION = `.Chart.Version`. The FastAPI docs pages `/docs`, `/redoc`, `/openapi.json` are re-registered behind the same token (never public)
- GET /metrics — bearer token required since 0.22.1 (the metrics reveal internal posture: alert counts, versions, API routes); the Cockpit push is outbound and does not use it
- POST /v1/inventory/reload — reload inventory.yaml without restart and re-correlate the scoped CVEs (existing matches, last `CTI_REMATCH_WINDOW_DAYS` = 30 days, KEV/CERT-FR flagged; `0` = full), returning counts; scoped to stay inside the API gateway timeout on large DBs
- POST /v1/sbom — ingest a SBOM document (CycloneDX JSON >= 1.5 or SPDX JSON >= 2.3, issue #27): direct JSON upload or `{"url": "..."}` fetch; components are deduplicated into the inventory as `sbom:<name>` assets and correlated through the standard matching pipeline; unknown formats rejected with HTTP 422
- POST /v1/admin/snapshot — trigger an on-demand SQLite snapshot to Object Storage
- POST /v1/admin/test-notifications — operator smoke test: send one test SMS and one test email through the configured channels, returns per-channel results (`sent`/`skipped`/`failed` + error); a failing channel does not fail the request

MCP (read-only tools, same token auth):

- get_version: app / image / chart versions of the running instance
- query_vulnerabilities: filter by CVE ID, asset name, priority, or recency; returns matches with priority reasons and AI summaries
- get_asset_exposure(asset_name, confirmed_only=true): known vulnerable packages/runtimes for an asset; issue #36 — unconfirmed keyword-only matches are excluded from `alerts` by default and only counted in `unconfirmed_candidates`; pass `confirmed_only=false` to list them as `kind="candidate"` entries
- list_assets(limit=50, offset=0): Tier A inventory assets with match/candidate counts (same as GET /v1/assets)
- list_alerts(priority="", asset="", confirmed_only=true, acknowledged=None, limit=50, offset=0): active alerts (same as GET /v1/alerts)
- get_alert(alert_id): one alert with match, CVE, asset and notification history (same as GET /v1/alerts/{alert_id})
- get_alert_history: past alerts and notifications for an asset or CVE (includes ack state)
- acknowledge_alert(alert_id, by=""): acknowledge an active alert (same as POST /v1/alerts/{id}/ack); the alert is never re-notified at the same or lower priority, an escalation still notifies
- reload_inventory: administrative reload (scoped re-correlation, same as the REST endpoint)
- test_notifications: send one test SMS and one test email (same smoke test as POST /v1/admin/test-notifications)

GraphQL (mounted at `/graphql`, strawberry): same data and bearer token as
REST/MCP/CLI — **every GraphQL route requires the token** (only `GET /v1/health`
stays public), introspection enabled, GraphiQL served on GET. Queries: `version`,
`assets`, `asset(name)`, `alerts(...)`, `alert(id)`, `vulnerabilities(...)`,
`sources`; mutations: `ackAlert`, `reloadInventory`, `snapshot`,
`testNotifications`. Collections take `limit`/`offset`; errors use the GraphQL
shape with a uniform `extensions.code` (`NOT_FOUND`, `UNAVAILABLE`,
`UPSTREAM_ERROR`). Schema in `src/cti/api/graphql.py`, mounted in
`create_app` with `Depends(require_token)`.

## 10. Webhook contract

- Endpoint: POST /v1/webhooks/{source}. Auth: HMAC-SHA256 signature header over the raw body; shared secret per source; replay window of 5 minutes on timestamp.
- Generic payload:

```json
{
  "schema": "1.0",
  "source": "custom-scanner",
  "findings": [
    {"cve_id": "CVE-2026-109618", "asset": "web-01", "version": "8.3.12"}
  ]
}
```

- Accepted schemas: generic CVE report, OSV record, custom scanner finding. Unknown schemas: stored raw with signature_valid flag, surfaced in logs.

## 11. Hosting and cost model (Scaleway Kapsule, PAR-2)

Deployment on the operator's existing Kapsule cluster in PAR-2:

| Item | Choice | Indicative cost (pre-tax, 2026-10) |
|---|---|---|
| Compute | Existing Kapsule cluster, one pod (requests ~250m CPU / 512Mi) | 0 — reuses existing pool capacity |
| Persistent Volume | Block storage PVC (RWO), ~10 GB, Paris region | about 1 EUR/month (on the order of 0.10 EUR/GB/month) |
| Archives and snapshots | Object Storage bucket fr-par, Standard One Zone (about 0.008 EUR/GB/month), Glacier after 90 days | well under 1 EUR/month for a few GB |
| Egress | Intra-Paris traffic to Object Storage is free; 75 GB/month free to internet | negligible |
| Managed database | None — SQLite | 0 |
| Total marginal | Storage only | under 5 EUR/month (NFR-8 target) |

Kubernetes objects, packaged as a Helm chart (deploy/helm/cti-vuln-monit):

```text
helm upgrade --install cti deploy/helm/cti-vuln-monit --namespace cti --create-namespace

# Deployment: 1 replica (Recreate strategy), Uvicorn serving API + in-process APScheduler
# PVC: SQLite database, ReadWriteOnce, 10 GB (values: persistence)
# Secret: API token, webhook HMAC secret, Scaleway TEM SMTP credentials (Project ID + secret key), Free Mobile API key, MISTRAL_API_KEY, S3 credentials
# Scheduler: daily snapshot (default 03:30 UTC) in the application pod;
#            no second pod, curl image, or API token is needed for the job
# Ingress: exposes /v1 (REST, MCP, webhooks) through the cluster's existing entry point
```

Pod sizing stays small (requests 250m/512Mi, limits 1 CPU/1Gi); a single replica is mandatory while SQLite on an RWO volume is the state layer — horizontal scaling is explicitly out of scope at this scale. Exposed endpoints require TLS termination at the ingress.

Deployment parity: docker-compose.yml (single app service) remains for local development. One-shot mode: python -m cti run executes a full pipeline pass and exits, suitable for a CronJob or manual replay. Backup: daily snapshot per the fixed policy; restore or rebuild is documented (cti rebuild).

## 12. Security considerations

- Bearer-token authentication on all API and MCP endpoints; webhooks authenticated by HMAC, never by IP allowlisting alone.
- Secrets via Kubernetes Secrets, mounted as environment variables; never in the repository; MISTRAL_API_KEY and S3 credentials treated identically.
- Outbound calls limited to allowlisted source hosts (NVD, KEV, EPSS, OSV, CERT-FR, Mistral, Free Mobile SMS API, Scaleway TEM SMTP relay, Scaleway S3, Scaleway Cockpit metrics push) — enforced by the Helm chart with a vanilla egress NetworkPolicy (templates/networkpolicy.yaml: kube-dns on 53 + TCP 443 + SMTP 587/2465). Kapsule runs Calico, which cannot filter egress by DNS name (no toFQDNs), so the host allowlist lives in `networkPolicy.hosts` in values.yaml as documentation (`**.cockpit.fr-par.scw.cloud` covers the Cockpit data-source push endpoints) and must be kept in sync with the connector/notify/metrics URLs.
- Data sent to Mistral minimized per FR-11 (advisory text and asset metadata only).
- Admin operations (inventory reload) audited in logs.

### 12.1 Secret rotation runbook (issue #15)

Secrets inventory and location:

- `cti-credentials` (external secret, Terraform-provisioned, injected via `envFrom`): `CTI_API_TOKEN`, `CTI_WEBHOOK_SECRET`, S3 access/secret keys, TEM SMTP user/password, Free Mobile SMS user/password.
- Helm-managed secret (`secrets.*` values, `--set-string`): `MISTRAL_API_KEY`, optional `NVD_API_KEY`; when `externalSecretName` is not used, the chart-managed secret carries the API token and webhook secrets via `secrets.apiToken` / `secrets.webhookSecret` / `secrets.webhookSecretPrevious`. `secrets.apiToken` and `secrets.webhookSecret` are required in that case (the render fails on an empty value) and the app refuses the formerly shipped default `"change-me"` at boot (validator in `src/cti/config.py`).

Webhook HMAC rotation (the only rotation that must not drop deliveries while senders are updated):

1. Generate a new secret; keep the old one.
2. Set `CTI_WEBHOOK_SECRET_PREVIOUS` = old and `CTI_WEBHOOK_SECRET` = new (add both keys to `cti-credentials`, or use `secrets.webhookSecretPrevious` / `secrets.webhookSecret` with the chart-managed secret), then `kubectl rollout restart deployment -n cti`. Both secrets are accepted from this point.
3. Update the webhook sender(s) to the new secret; verify one test delivery returns 202.
4. Remove `CTI_WEBHOOK_SECRET_PREVIOUS` and roll out again; the old secret is rejected from this point.

Fail-closed behavior: with no previous secret configured (unset or empty), only `CTI_WEBHOOK_SECRET` is accepted; if the active secret set is empty, all webhooks are rejected with 403.

All other secrets (API token, Mistral key, NVD key, S3 keys, TEM SMTP, Free Mobile SMS): update the value in `cti-credentials` (or the Helm values) and `kubectl rollout restart deployment -n cti`; consumers of `CTI_API_TOKEN` (MCP client and other API clients) must be updated to the new token.

Post-rotation verification checklist:

- `GET /v1/health` returns 200;
- one signed test webhook returns 202 and is processed (visible in logs);
- one test email and one test SMS are delivered;
- no 401/403 spike in the API logs after the rollout.

Scaleway IAM practice (org-level): dedicated API keys per service with least-privilege permission sets, so a leaked key is scoped to a single service.

### 12.2 Observability: business metrics and Scaleway Cockpit push (NFR-4)

One in-process registry (`src/cti/metrics.py`, stdlib only — no new dependency) records business metrics at every meaningful action, with two sinks:

- `GET /metrics` — Prometheus text exposition (0.0.4), unauthenticated by default (network-policy scope), combining DB gauges (`cti_vulnerabilities_total`, `cti_alerts{priority,kind,acknowledged}`) with the in-process registry;
- **push to Scaleway Cockpit** — the registry snapshot is sent to the Cockpit metrics data source over the Prometheus remote-write protocol: a `prometheus.WriteRequest` protobuf, snappy block-compressed (literal-only encoder), all hand-encoded in stdlib, POSTed as remote-write **1.0** — `Content-Type: application/x-protobuf`, `Content-Encoding: snappy`, `X-Prometheus-Remote-Write-Version: 0.1.0`, body = plain snappy stream with no CRC prefix (a masked-CRC32C 4-byte prefix is remote-write 2.0 only and gets a 400), plus the `X-Auth-Token` header carrying the IAM API key secret (the push endpoint rejects X-Scw-* signed requests with 401). Config: `CTI_COCKPIT_PUSH_URL` (push URL of the metrics data source, Scaleway console: Cockpit > Data sources > metrics, e.g. `https://<data-source-id>.metrics.cockpit.fr-par.scw.cloud/api/v1/push`) and `CTI_COCKPIT_SECRET_KEY` (IAM API key whose policy grants Cockpit `ObservabilityFullAccess`, Helm `secrets.cockpitSecretKey` or the external `cti-credentials` secret). Both unset (default) disables the push. In the serve pod the push runs every `CTI_COCKPIT_PUSH_INTERVAL_SECONDS` (default 60 s) as a lifespan task; one-shot CLI passes (`cti run`, `digest`, `snapshot`, `rebuild`, `archive-consolidate`) flush once at the end. Counters are cumulative in-process and pushes are snapshots (never resets), so overlapping pushes never double-count. Dashboards and alerts are then built in the Cockpit-managed Grafana.

Push is best effort (NFR-2): any failure is logged and counted (`cti_metrics_push_total{status}`, `cti_metrics_push_duration_seconds`) and never blocks ingestion, dispatch or the API. Egress to the Cockpit endpoint is allowlisted in the Helm chart (`**.cockpit.fr-par.scw.cloud` in `networkPolicy.fqdn.hosts`, rendered as a matchPattern).

Current-state gauges (`cti_vulnerabilities_total`, `cti_alerts{priority,kind,acknowledged}`, `cti_candidates`) are DB-derived: `record_db_gauges()` refreshes them in the registry before every `GET /metrics` render and every Cockpit push, so the same series are scrapable and pushable. The `acknowledged` label (false|true) on `cti_alerts` splits active vs manually acknowledged alerts (FR-6): the Grafana dashboard shows active alerts with `acknowledged="false"` and a dedicated acknowledged widget with `acknowledged="true"`. A ready-to-import Grafana dashboard for Cockpit lives in `deploy/grafana/cti-vuln-monit-business-metrics.json` (datasource variable `DS`; import via the Cockpit-managed Grafana, see deploy/grafana/README.md).

The registry is in-process, so a pod restart drops every series until it is recorded again — Grafana would render "no data" instead of 0. To avoid that, `init_metric_series()` (called once from `create_app` at boot) pre-creates every in-process `cti_*` series at 0: counters and histograms (count/sum/buckets at 0) for all known label values (sources, priorities, webhook results, notification channel/status/priority, admin actions, push statuses, AI statuses/directions), plus the dynamic labels seeded from the boot context (inventory asset names for `cti_candidates_total{asset}`, declared webhook sources, API route templates). `cti_source_last_success_timestamp_seconds` is seeded at boot time (no fetch has succeeded in this process yet, so the freshness panel shows the age since process start); `cti_ai_daily_token_budget` is seeded at the configured budget so the "vs budget" panel always shows the budget line. The DB-derived gauges above are exempt — `record_db_gauges()` already re-creates them at 0.

**Update rule (metrics ↔ dashboard):** every change to the `cti_*` metrics in `src/cti/metrics.py` — new metric, new/renamed label, removed metric — must be mirrored in (1) the metric table below, (2) `deploy/grafana/cti-vuln-monit-business-metrics.json`, (3) the row description in `deploy/grafana/README.md`, and noted in the changelog. PromQL aggregations keep old panels working when a label is *added* (`sum by (...)` ignores unmentioned labels), but panels that should exclude a new label set (e.g. `kind="alert",acknowledged="false"`) must be updated explicitly. See deploy/grafana/README.md, "Update rules".

Business metrics (all `cti_`-prefixed):

| Metric | Type | Labels | Emitted at |
|---|---|---|---|
| `cti_ingestion_records_total` | counter | `source` | per fetched source batch (nvd, kev, osv, certfr, epss, sbom) |
| `cti_ingestion_failures_total` | counter | `source` | per failed source fetch (anchor not advanced, retried next run) |
| `cti_ingestion_partial_total` | counter | `source` | per source fetch interrupted mid-way: the records already retrieved were still processed, the cursor/anchor advanced only over them and the next run resumes below |
| `cti_ingestion_not_modified_total` | counter | `source` | per source fetch answered 304 Not Modified (conditional request, nothing re-downloaded) |
| `cti_ingestion_fetch_duration_seconds` | histogram | `source` | per source fetch |
| `cti_source_last_success_timestamp_seconds` | gauge | `source` | freshness per source (NFR-4) |
| `cti_pipeline_duration_seconds` | histogram | — | per `run_pipeline_once` |
| `cti_pipeline_vulnerabilities_total` / `cti_pipeline_matches_total` / `cti_pipeline_candidates_total` / `cti_pipeline_notified_total` | counter | — | per pipeline run summary (candidates = unconfirmed keyword-only matches, issue #36) |
| `cti_alerts_total` | counter | `priority`, `kind` (alert\|candidate) | new or escalated alert (P0-P3) |
| `cti_candidates_total` | counter | `asset` | unconfirmed match kept as candidate (issue #36: counted, never alerted) |
| `cti_webhook_events_total` | counter | `source`, `result` (accepted / missing_headers / stale_timestamp / invalid_signature) | webhook receiver |
| `cti_webhook_ack_seconds` | histogram | — | webhook fast-ack path (NFR-5: p95 < 5 s) |
| `cti_notifications_total` | counter | `channel` (`sms` / `email` / `digest` / `<channel>_enriched`), `status`, `priority` | dispatcher, one per notification row |
| `cti_digest_items_total` | counter | `status` | daily digest send |
| `cti_digest_candidates_skipped_total` | counter | — | candidate notifications skipped by the digest (issue #36) |
| `cti_ai_analyses_total` | counter | `status` (ok / cache_hit / budget_exhausted / error) | Mistral analyzer |
| `cti_ai_tokens_total` | counter | `direction` (prompt / completion) | Mistral analyzer usage (NFR-4) |
| `cti_ai_tokens_used_today` | gauge | — | daily token budget consumption |
| `cti_ai_daily_token_budget` | gauge | — | configured daily budget (ratio panels) |
| `cti_version_info` | gauge (info, always 1) | `version` (app code version) | refreshed with the DB gauges before each GET /metrics render and Cockpit push; top stat widget in deploy/grafana shows only this label |
| `cti_vulnerabilities_total` / `cti_alerts{priority,kind,acknowledged}` / `cti_candidates` | gauge | `priority`, `kind` (alert\|candidate), `acknowledged` (false\|true) | current DB state, refreshed before each render/push; `cti_candidates` counts active unconfirmed matches (issue #36); `acknowledged="true"` counts manually acked alerts (FR-6), `acknowledged="false"` the active ones the dashboard alert panels show |
| `cti_api_requests_total` | counter | `route`, `status` | API middleware, per route template |
| `cti_api_request_duration_seconds` | histogram | `route` | API middleware |
| `cti_admin_actions_total` | counter | `action` (inventory_reload / snapshot / test_notifications) | admin endpoints |
| `cti_test_notifications_total` | counter | `channel`, `status` | per-channel result of the admin notification smoke test (POST /v1/admin/test-notifications, MCP test_notifications) |
| `cti_snapshots_total` / `cti_snapshot_failures_total` / `cti_snapshot_duration_seconds` | counter / counter / histogram | — | SQLite snapshot to Object Storage |
| `cti_metrics_push_total` / `cti_metrics_push_duration_seconds` | counter / histogram | `status` | Cockpit push self-observability |

## 13. Testing strategy

- Unit: matching, priority, escalation, and AI-degradation logic (pure functions), with golden fixtures: PHP2Shell (CVE-2026-109618/109619), CVE-2024-4577 (PHP-CGI), a Log4Shell-class case.
- AI analyzer: mocked Mistral client for unit tests; offline degradation path tested explicitly (budget exhausted, API error).
- Integration: connector fixtures replayed against SQLite; webhook signature verification; webhook ack latency test asserting p95 < 5 s.
- E2E: the MVP acceptance test of the PRD (PHP2Shell replay producing a P0 SMS + email, with and without the AI service available).
- Rebuild: a test that destroys the Tier B database and asserts cti rebuild restores equivalent state.

## 14. Project layout

```text
cti-vuln-monit/
  docs/                # prd.md, architecture.md
  src/cti/
    __main__.py        # CLI: serve | run [--sources] | digest | snapshot | rebuild | archive-consolidate | bump-version [--check] | reload-inventory [--window-days N] (alias: rematch) | ack
    | assets | alerts | alert
    versioning.py      # dev tooling: keep pyproject/__init__/Chart.yaml/architecture.md versions aligned (checked by bump-version --check)
    config.py          # pydantic-settings
    db/                # __init__.py (engine, SQLite WAL pragmas), models.py
    connectors/        # base.py, nvd.py, kev.py, epss.py, osv.py, certfr.py, ghsa.py, cveorg.py, ubuntu.py
    pipeline/          # normalize.py, match.py, priority.py
    analyzer/          # mistral.py, prompts.py, budget.py, cache.py
    notify/            # dispatcher.py, email.py, sms.py
    api/               # routes.py, mcp.py, webhooks.py, auth.py
    metrics.py         # business metrics registry, /metrics exposition, Cockpit remote-write push
    scheduler.py
    storage/           # object_storage.py (S3 client), archive.py (JSONL raw archive), snapshots.py
  deploy/helm/cti-vuln-monit/  # Chart.yaml, values.yaml, templates/ (deployment, pvc, secret, service, ingress, cronjob)
  deploy/grafana/        # ready-to-import Grafana dashboard for the Cockpit metrics (cti-vuln-monit-business-metrics.json)
  .github/workflows/   # ci.yml: ruff, Markdown lint, pytest, helm lint + template, MCP smoke tests; podman build on the default branch only
  deploy/helm/cti-vuln-monit/values.yaml  # Tier A lives in the tierA block; deployed as a ConfigMap (inventory.yaml + rules/*.yaml)
  tests/               # conftest.py, test_priority.py, test_match.py, test_webhook.py
  docker-compose.yml   # single app service, for local parity
  Dockerfile
  pyproject.toml
```

## 15. Future evolutions

- GreyNoise integration for internet-wide exploitation signal.
- Vendor advisory connectors (BSI, CERT-EU, NCSC-NL tracking repos).
- SBOM-based inventory (import CycloneDX/SPDX instead of manual YAML).
- Migration path if load grows: swap SQLite for Scaleway Managed PostgreSQL without pipeline changes (SQLAlchemy isolation); the rebuild principle makes the migration a rebuild, not a migration.

## 16. Sources

- [Scaleway Virtual Instances pricing](https://www.scaleway.com/en/pricing/virtual-instances/): context; compute now reused from the existing cluster.
- [Scaleway Storage pricing](https://www.scaleway.com/fr/tarifs/storage/): Object Storage One Zone about 0.00803 EUR/GB/month, Glacier about 0.00254 EUR/GB/month, 75 GB free egress; Block Storage on the order of 0.10 EUR/GB/month per third-party reviews of the official page.
- [Scaleway Transactional Email SMTP configuration](https://www.scaleway.com/en/docs/transactional-email/reference-content/smtp-configuration/): relay smtp.tem.scaleway.com, ports 587 STARTTLS / 2465 TLS, Project ID as username, IAM secret key as password.
- Mistral AI SDK documentation: [SDK resources](https://docs.mistral.ai/resources/sdks) and [Python client](https://github.com/mistralai/client-python) (pip install mistralai, Mistral client, model identifiers such as mistral-5-nano).
- Prices are indicative, pre-tax, and subject to change; the NFR-8 storage-only budget target absorbs minor price drift.

# Usage guide — cti-vuln-monit

Day-to-day operations: deploy, query, maintain the inventory, push webhooks,
operate the CLI. Product/architecture references stay in [prd.md](prd.md) and
[architecture.md](architecture.md).

## 1. Deploy

Prerequisites (applied once, e.g. with Terraform): namespace `cti`, secret
`cti-credentials` (S3, SMTP, generated `CTI_API_TOKEN` and `CTI_WEBHOOK_SECRET`,
and SMS), pull secret if the registry is private, the S3 bucket, and the DNS
record + TLS certificate for the ingress host. All environment-specific values
(bucket, host, registry, addresses, inventory, external secret names) live in
your own environment values file (e.g. a private `values-prod.yaml` kept out
of the repository — it is gitignored; the committed `values.yaml` is the
provider-neutral default).

The container image is published to GHCR by the release workflow (see section
9); there is no manual push anymore.

```bash
helm repo add cti-vuln-monit https://dotinfra.github.io/cti-vuln-monit
helm upgrade --install cti-vuln-monit cti-vuln-monit/cti-vuln-monit \
  --namespace cti --create-namespace \
  -f my-prod-values.yaml
```

The app is served at `https://<ingress-host>` (TLS termination depends on your
setup). Only the secrets that are not in an external secret are passed with
`--set-string`; every other credential comes from the provisioned
`cti-credentials` secret (`externalSecretName` in the values file), and the
third-party API keys (`CTI_MISTRAL_API_KEY`, `CTI_NVD_API_KEY`, optional
`CTI_GITHUB_TOKEN`) from the `cti-external-api-keys` secret
(`externalApiKeysSecretName`).

Egress is restricted by the chart (issue #13): a vanilla NetworkPolicy
(`templates/networkpolicy.yaml`) allows only kube-dns plus HTTPS (443) and SMTP
(587/2465) ports. Kapsule runs **Calico** (not Cilium), which cannot filter
egress by DNS name, so the host allowlist is documented in
`networkPolicy.hosts` in values.yaml: NVD, CISA KEV, FIRST EPSS, OSV.dev,
CERT-FR, `api.github.com`, `cveawg.mitre.org`, `ubuntu.com`,
`security-metadata.canonical.com`, `api.mistral.ai`,
`smsapi.free-mobile.fr`, `s3.fr-par.scw.cloud`, `smtp.tem.scaleway.com`.

Optional NVD API key: request a free one on the
[NVD developer portal](https://nvd.nist.gov/developers/request-an-api-key) and pass it with
`--set-string secrets.nvdApiKey=...` (env `CTI_NVD_API_KEY`). It raises the NVD
API 2.0 rate limit from ~5 to 50 requests/30 s; without it the connector runs
anonymously and backs off on 429.

Ubuntu releases tracked by the `ubuntu` connector: the connector polls the
Canonical OVAL feed (`security-metadata.canonical.com/oval/com.ubuntu.<release>.cve.oval.xml.bz2`)
for every release declared in the inventory (`os: {family: ubuntu, release: <codename>}`
on each asset) and keeps only the CVEs that are vulnerable and not yet fixed for
that release. `CTI_UBUNTU_RELEASE` (default `resolute`, e.g. `noble`) is only the
fallback used when no inventory asset declares an Ubuntu OS.

Optional GitHub token for the GHSA and CVE.org connectors: add the key
`CTI_GITHUB_TOKEN` to the `cti-external-api-keys` secret. Any read-only token
works: a classic PAT with the `public_repo` scope, or a fine-grained PAT with
"Contents: Read-only" on the `CVEProject/cvelistV5` repository. It raises the
GitHub API rate limit from 60 to 5000 requests/hour (one pipeline cycle uses
at most ~31 GitHub requests: 1 advisory search + up to 30 commit lookups; CVE
records themselves are fetched from `cveawg.mitre.org`, outside the GitHub
quota). Without it the connectors run anonymously.

Retrieve the API token (REST + MCP bearer):

```bash
kubectl get secret cti-credentials -n cti -o jsonpath='{.data.CTI_API_TOKEN}' | base64 -d
```

## 2. REST API (HAL / HATEOAS)

Base URL: `https://<ingress-host>`. Auth: `Authorization: Bearer <CTI_API_TOKEN>`
(same token for REST, MCP and GraphQL). Only `GET /` (HAL entry point, links
only — no data) and `GET /v1/health` are public. `GET /v1/version`,
`GET /metrics`, and the API docs (`/docs`, `/redoc`, `/openapi.json`) all
require the bearer token; `/metrics` stays Prometheus text.

**Single response format: HAL (`application/hal+json`).** `GET /` is the entry
point and returns the starting links — clients follow `_links` and never build
URLs themselves. Every resource carries `_links` (at least `self`, plus related
links and possible actions with their HTTP `method`); related resources are in
`_embedded` when needed. Collections use uniform query conventions:
`limit`/`offset` (with `next`/`prev` links and a `page` object), `sort=-<field>`,
`fields=a,b,c` (partial fields). Errors share one shape:
`{"error": {"status", "code", "message"}}` with a coherent HTTP status.

```bash
TOKEN=$(kubectl get secret cti-credentials -n cti -o jsonpath='{.data.CTI_API_TOKEN}' | base64 -d)
BASE=https://<ingress-host>

# entry point: starting links (follow _links from there — do not hardcode paths)
curl -s "$BASE/"
# -> _links: health, version, vulnerabilities, assets, alerts, metrics,
#    inventory:reload (POST), admin:snapshot (POST), admin:test-notifications (POST)

curl -s -H "Authorization: Bearer $TOKEN" "$BASE/v1/health"
# app / image / chart versions — bearer token required (version disclosure)
curl -s -H "Authorization: Bearer $TOKEN" "$BASE/v1/version"
# KEV-listed, internet-exploitable, seen since a date — top 50 by default;
# uniform conventions: sort=-cvss_score, fields=cve_id,cvss_score, limit/offset
curl -s -H "Authorization: Bearer $TOKEN" \
  "$BASE/v1/vulnerabilities?kev=true&http_exploitable=true&since=2026-11-30T00:00:00Z&sort=-cvss_score&limit=20"
# CVEs matched against one asset, with active P0/P1 alerts
curl -s -H "Authorization: Bearer $TOKEN" \
  "$BASE/v1/vulnerabilities?asset=nextcloud&priority=P0"
# asset collection; one asset: GET /v1/assets/{asset_name} (link in each item's _links.self)
curl -s -H "Authorization: Bearer $TOKEN" "$BASE/v1/assets"
# active alerts; candidates (unconfirmed keyword-only matches, issue #36) are
# excluded by default — add confirmed_only=false to list them (kind="candidate")
curl -s -H "Authorization: Bearer $TOKEN" "$BASE/v1/alerts?limit=50"
curl -s -H "Authorization: Bearer $TOKEN" "$BASE/v1/alerts?confirmed_only=false&asset=nextcloud&acknowledged=false"
# one alert: _links.self points here from the collection, plus ack (POST), asset, vulnerability
curl -s -H "Authorization: Bearer $TOKEN" "$BASE/v1/alerts/42"
# actions (declared as links with method=POST from GET / and from each alert):
# reload the inventory without restarting the pod: re-correlates the scoped CVEs
# (existing matches, last 30 days, KEV/CERT-FR — tune with CTI_REMATCH_WINDOW_DAYS,
# 0 = full re-correlation) and returns counts
curl -s -X POST -H "Authorization: Bearer $TOKEN" "$BASE/v1/inventory/reload"
# immediate SQLite snapshot to Object Storage (the daily CronJob does the same at 03:30 UTC)
curl -s -X POST -H "Authorization: Bearer $TOKEN" "$BASE/v1/admin/snapshot"
# smoke-test the notification channels: one test SMS + one test email, per-channel results
curl -s -X POST -H "Authorization: Bearer $TOKEN" "$BASE/v1/admin/test-notifications"
# acknowledge an active alert (stays in history, flagged, never re-notified at
# same/lower priority — an escalation still supersedes it and notifies, FR-6)
curl -s -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"by": "nicolas"}' "$BASE/v1/alerts/42/ack"
```

### Acknowledge an alert

An active alert (listed by `GET /v1/alerts`, `acknowledged_at` null) can be
acknowledged from the REST API, the MCP server or the CLI (run in the pod for
the production database):

```bash
# REST
curl -s -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"by": "nicolas"}' "$BASE/v1/alerts/42/ack"
# CLI, in the pod (same SQLite file as the API)
kubectl exec deploy/cti-vuln-monit -n cti -- python -m cti ack 42 --by nicolas
# MCP
# acknowledge_alert(alert_id=42, by="nicolas")
```

The alert keeps its row and its notification history, appears with
`acknowledged=true` on `GET /v1/alerts?acknowledged=true`, and is excluded from
`GET /v1/alerts?acknowledged=false`. Re-ingesting the same CVE at the same or a
lower priority does not re-notify; only an escalation does. Acknowledging an
unknown or already-superseded alert returns 404 (REST) / an error payload
(MCP) / exit code 1 (CLI).

## 3. MCP server (ask your AI assistant "is my stack affected?")

Mounted at `/mcp` (streamable HTTP), same bearer token. Claude Desktop /
MCP client configuration:

```json
{
  "mcpServers": {
    "cti-vuln-monit": {
      "type": "streamable-http",
      "url": "https://<ingress-host>/mcp",
      "headers": { "Authorization": "Bearer <CTI_API_TOKEN>" }
    }
  }
}
```

Tools: `get_version()`, `query_vulnerabilities(cve_id, limit)`,
`get_asset_exposure(asset_name, confirmed_only=true)`,
`list_assets(limit=50, offset=0)`,
`list_alerts(priority="", confirmed_only=true, acknowledged=None, limit=50, offset=0)`,
`get_alert(alert_id)`, `get_alert_history(cve_id)`,
`acknowledge_alert(alert_id, by="")`,
`list_sources()`, `get_connector_log(source, max_lines=200)`,
`reload_inventory()`, `test_notifications()`
(sends one test SMS + one test email, returns per-channel results).
`list_sources()` / `get_connector_log()` inspect the ingestion connectors:
`list_sources()` reports per source the last state update, the timestamps of
the last completed (`last_run_ok`) and last failed (`last_run_failed`) pipeline
run (persisted in `connector_state` as `<source>_last_run_ok` /
`<source>_last_run_failed`), and whether a captured log file exists on the
bucket (`log_available`); `get_connector_log()` reads `logs/<source>.log`
(written only when the connector logged something during the run).

To acknowledge an alert: `POST /v1/alerts/{id}/ack` with the bearer token
(optional body `{"by": "nicolas"}`), or the MCP `acknowledge_alert` tool.
An acknowledged alert stays in history but is flagged (`acknowledged=true`
filter on `GET /v1/alerts`) and is not re-notified unless the priority
escalates.

`get_asset_exposure` excludes unconfirmed keyword-only matches ("no inventory
match", issue #36) from `alerts` by default and only counts them in
`unconfirmed_candidates`; pass `confirmed_only=false` to list them as
`kind="candidate"` entries.

## 3b. GraphQL API

Mounted at `/graphql` (POST for queries/mutations, GET serves GraphiQL).
**Everything requires the bearer token** — only `GET /v1/health` (REST) stays
public. Introspection is enabled (`{ __schema { ... } }` works).

Same data as REST/MCP/CLI (shared `cti.queries`), same conventions adapted to
GraphQL: collections take `limit`/`offset` args, filters as arguments
(`alerts(priority, asset, confirmedOnly, acknowledged)`), and errors use the
GraphQL shape `{"errors": [{"message", "extensions": {"code", "http"}}]}`
with a uniform `code` (`NOT_FOUND`, `UNAVAILABLE`, `UPSTREAM_ERROR`).

```bash
# introspect the schema
curl -s -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"query": "{ __schema { queryType { name } mutationType { name } } }"}' "$BASE/graphql"

# read
curl -s -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"query": "{ assets { name matches } alerts(limit: 20) { id priority cveId asset acknowledgedBy } }"}' \
  "$BASE/graphql"

# mutations (same actions as REST)
curl -s -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"query": "mutation { ackAlert(id: 42, by: \"nicolas\") { id acknowledgedBy } }"}' "$BASE/graphql"
```

Query fields: `version`, `assets(limit, offset)`, `asset(name)`,
`alerts(priority, asset, confirmedOnly, acknowledged, limit, offset)`,
`alert(id)`, `vulnerabilities(cveId, kev, asset, priority, limit, offset)`,
`sources`. Mutations: `ackAlert(id, by)`, `reloadInventory`, `snapshot`,
`testNotifications`.

## 4. Inventory (Tier A)

The inventory is the `tierA.inventory` block of the Helm values:
`values.yaml` holds a demo (web-01 PHP / api-01 Go), your private environment
values file overrides it with the real stack. It is rendered into a ConfigMap
(`templates/configmap.yaml`) mounted at `/app/inventory.yaml` — **changing it
is a values edit + `helm upgrade`, no image rebuild**.

Asset fields: `name`, `kind` (runtime|package|appliance), `identifiers`
(`cpe` / `purl` for confirmed matching, `keywords` as fallback, optional
`versions` for exact deployed versions), `version_ranges` (per-technology
version window), `exposure` (internet-facing|http-service|internal),
`criticality`, `owner`.

**Alerts only fire on confirmed matches.** A match is `confirmed` when the
asset declares an `identifiers.cpe` whose vendor/product matches one of the
CVE's affected products (NVD CPE configurations or cveawg
`containers.cna.affected`, stored in `tags.affected`) and whose version
window overlaps the affected bounds. Keyword-only hits stay `low`-confidence
candidates: persisted as Match rows and counted in `unconfirmed_candidates`,
but never alerted (issue #36). An inventory without any `cpe` therefore never
raises alerts — declare at least one CPE per asset:

```yaml
  - name: kubernetes
    kind: runtime
    identifiers:
      keywords: [kubernetes, k8s]
      cpe: ["cpe:2.3:a:kubernetes:kube-apiserver:*:*:*:*:*:*:*:*"]
    version_ranges:
      kube-apiserver: "==1.35.10"  # key = CPE product name, not the asset name
    exposure: internet-facing
    criticality: high
    owner: dotinfra
```

`version_ranges` is matched at **patch precision** (SemVer versions, parsed as
PEP 440 specifiers): pin the exact deployed version when it is known —
`php: "==8.5.13"` — or keep a window (`nextcloud: ">=35.0,<36"`). The matching
engine intersects this window with the CVE's affected version bounds (NVD CPE
`versionStart*/versionEnd*`): a CVE that only affects versions outside the
deployed window (e.g. already fixed by the running patch release, like PHP
security releases) is filtered out instead of alerting. Filtering is
conservative: missing or unparseable version info never suppresses an alert.
When `identifiers.versions` lists exact deployed versions alongside a CPE,
those exact versions take precedence over `version_ranges`.

### SBOM ingestion (issue #27)

A SBOM (CycloneDX JSON >= 1.5 or SPDX JSON >= 2.3) can be ingested as an
inventory source, complementing the hand-written `inventory.yaml`. Every
component listed in the SBOM becomes a versioned inventory asset
(`sbom:<component-name>`) and is correlated against the existing CVE alerts
through the standard matching pipeline (CPE + version-range matching, then
keyword fallback). Ingestion is **idempotent**: re-importing the same SBOM
does not duplicate assets — the source is attached to the existing entry.

REST: `POST /v1/sbom` accepts a direct JSON upload (`Content-Type:
application/json`) or a JSON body `{"url": "https://.../sbom.json"}` to fetch
the SBOM from a URL. URL fetching requires `CTI_SBOM_URL_ALLOWLIST` to contain
the **exact full URL** (scheme + host + path) of the SBOM to fetch: only
configured URLs are ever fetched (SSRF protection), an empty allowlist disables
URL ingestion (direct JSON uploads keep working), and fetched hosts must still
resolve to public IPs. Unsafe or non-allowlisted URLs get HTTP 422. Unknown
formats are rejected with HTTP 422.

```bash
curl -s -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  --data @sbom.cdx.json "$BASE/v1/sbom"
```

CLI (same effect, for use outside the API):

```bash
python -m cti sbom-import path/to/sbom.json
python -m cti sbom-import path/to/sbom.spdx.json --owner my-team
```

Both parsers (CycloneDX and SPDX) produce the same normalized component list,
so a CycloneDX and an SPDX SBOM describing the same software yield the same
inventory. Transitive dependencies listed in the SBOM are ingested as
components too.

Priorities derive from exposure + KEV/CERT-FR + CVSS/EPSS
(see architecture doc section 7): a KEV CVE on an internet-facing asset is P0
(SMS + email), etc. After editing the values, `helm upgrade` rolls the pod
(the Deployment carries a `checksum/config` annotation; the ConfigMap is
mounted with `subPath`, so a running pod never sees the new file) and the next
pipeline run picks the new inventory up. To apply a change **without a
restart**, `POST /v1/inventory/reload` (or the MCP `reload_inventory()` tool)
re-reads the mounted file **and re-correlates the scoped CVEs** against it
(CVEs with an existing match, updated within `CTI_REMATCH_WINDOW_DAYS` — 30 by
default, `0` = all — or KEV/CERT-FR flagged; older CVEs are re-evaluated by the
regular pipeline runs as sources re-report them): matches are recomputed with
the new version pins, alerts whose match no longer applies are superseded, and
only new or escalated alerts notify (FR-6 dedup). The response returns the
counts (`assets`, `vulnerabilities`, `matches`, `superseded_alerts`,
`removed_matches`, `notified`).

## 5. Webhooks (push findings from a scanner)

`POST /v1/webhooks/{source}` — acknowledged with HTTP 202 in under 5 s;
processing is asynchronous. Auth: HMAC-SHA256, headers `x-timestamp` (unix
seconds, 5-minute replay window) and `x-signature` =
`HMAC_SHA256(webhook_secret, timestamp + "." + raw_body)`.

```bash
BODY='{"schema":"1.0","source":"custom-scanner","findings":[{"cve_id":"CVE-2026-109618","asset":"web-01","version":"8.3.12"}]}'
TS=$(date +%s)
SECRET=$(kubectl get secret cti-credentials -n cti -o jsonpath='{.data.CTI_WEBHOOK_SECRET}' | base64 -d)
SIG=$(printf '%s.%s' "$TS" "$BODY" | openssl dgst -sha256 -hmac "$SECRET" -hex | awk '{print $2}')
curl -s -o /dev/null -w '%{http_code} %{time_total}s\n' -X POST \
  -H "x-timestamp: $TS" -H "x-signature: $SIG" -H 'Content-Type: application/json' \
  -d "$BODY" "$BASE/v1/webhooks/custom-scanner"
```

Schemas are declared in `tierA.rules.webhooks` (cve-report, cve-report-batch,
osv); unknown schemas are stored raw and logged.

## 6. Notifications

- P0: SMS (Free Mobile API, `CTI_SMS_USER`/`CTI_SMS_PASSWORD` in
  `cti-credentials`) + immediate email.
- P1: immediate email. P2: daily digest (03:30 UTC snapshot; digest via
  `cti digest` / scheduler).
- Email: Scaleway TEM relay `smtp.tem.scaleway.com`. Environment values
  (sender/recipients, port 587 STARTTLS or 2465 implicit TLS) are set in the
  your private environment values file; credentials come from the
  `cti-credentials` secret (`CTI_SMTP_USER` = project ID, `CTI_SMTP_PASSWORD`
  = IAM secret key).
- Dedup: one notification per (vulnerability, asset, priority); re-notify only
  on escalation.

## 7. CLI operations

```bash
python -m cti serve                  # API + scheduler + webhooks on :8080
python -m cti run                    # one full ingestion + correlation pass
python -m cti run --sources nvd kev  # restrict to some sources
python -m cti digest                 # send the pending daily digest
python -m cti snapshot               # SQLite snapshot to Object Storage
python -m cti rebuild                # wipe Tier B and re-poll all sources
python -m cti rebuild --from-archive # replay the Tier C archive instead (hot JSONL + cold tar.zst)
python -m cti archive-consolidate    # bundle completed months into archive/cold/<source>-<YYYY-MM>.tar.zst
python -m cti archive-consolidate --month 2026-10 --sources kev nvd  # one month only
python -m cti bump-version 0.21.0    # set the version in the only two locations: src/cti/__init__.py and Chart.yaml (chart + image tag)
python -m cti bump-version --check    # verify only (CI): exit 1 if app and chart/image versions disagree
python -m cti ack 42 --by nicolas     # acknowledge an active alert (id from GET /v1/alerts); exit 1 if not found
python -m cti reload-inventory      # hot-reload inventory.yaml + re-correlate known CVEs (same as POST /v1/inventory/reload / MCP reload_inventory)
python -m cti reload-inventory --window-days 7  # restrict the re-correlation to CVEs updated in the last 7 days (0 = full, default)
# alias kept for backward compatibility: `python -m cti rematch [--window-days N]`
# full CVE re-correlation after an inventory change, run IN THE POD (no HTTP
# gateway timeout) — the HTTP reload stays scoped to recent/matched/flagged CVEs:
kubectl exec deploy/cti-vuln-monit -n cti -- python -m cti reload-inventory
kubectl exec deploy/cti-vuln-monit -n cti -- python -m cti ack 42 --by nicolas
python -m cti assets                 # list inventory assets with match counts (same as GET /v1/assets)
python -m cti alerts                 # active alerts (same as GET /v1/alerts)
python -m cti alerts --priority P1   # only P1
python -m cti alerts --candidates    # include unconfirmed keyword-only candidates
python -m cti alerts --unacknowledged  # only unacknowledged alerts
python -m cti alert 42               # one alert with notification history (same as GET /v1/alerts/42)
python -m cti sbom-import sbom.json  # import a SBOM (CycloneDX or SPDX JSON) as inventory source (same as POST /v1/sbom, issue #27)
python -m cti sbom-import sbom.json --owner my-team  # override the asset owner (default: sbom)
```

After an inventory change in production: `helm upgrade` (the `checksum/config`
annotation rolls the pod onto the new ConfigMap), then either
`POST /v1/inventory/reload` (scoped, fast) or, for a full re-correlation,
`kubectl exec deploy/cti-vuln-monit -n cti -- python -m cti reload-inventory`.

## 8. Local development

```bash
pip install -e ".[dev,s3,mcp]"
# extract the Tier A demo config from the chart values for local runs:
yq '.tierA.inventory' deploy/helm/cti-vuln-monit/values.yaml > inventory.yaml
mkdir -p rules && for r in keywords priority webhooks; do
  yq ".tierA.rules.$r" deploy/helm/cti-vuln-monit/values.yaml > "rules/$r.yaml"
done
pytest
python -m cti run
# or full parity with the prod image:
podman compose up --build
```

## 9. CI, lockfile and image

Use Python 3.15 or later. Use `uv` 0.14.0 or later.
Dependencies are locked in `uv.lock` (`uv lock`, commit it; `uv sync --all-extras`
reproduces the dev venv). The Docker image is built **from the lockfile**: the
Dockerfile installs `uv` and runs `uv sync --locked --extra s3 --extra mcp`
(`--locked` fails the build if `uv.lock` is stale), so the image ships exactly
the locked versions.

GitHub Actions on every push and PR: ruff, Markdown lint, pytest, a Docker image build
(`docker/build-push-action`, load only), helm lint + template, MCP smoke tests.
Releases are SemVer tags (`vX.Y.Z`): the release workflow validates the tag,
pushes the image to GHCR and publishes the Helm chart to the GitHub Pages
repository (see README, *Releases*). `mistralai` is pinned `>=3,<4` (3.x =
Speakeasy SDK, client import via `mistralai.client`).

## 10. Observability (Scaleway Cockpit)

Business metrics (ingestion per source, pipeline runs, webhook ack latency,
alerts, notifications, AI tokens, API/admin actions — full list in
[architecture.md](architecture.md) section 12.2) are served on `GET /metrics`
(Prometheus text) and pushed to Scaleway Cockpit via Prometheus remote write.

Enable the push once per environment:

1. Scaleway console: Cockpit > create a metrics data source (region fr-par),
   then IAM > create an application + API key whose policy grants the
   **Resource management > Cockpit > ObservabilityFullAccess** permission set
   (the Cockpit token resource is deprecated in favor of IAM auth). The data
   source URL (Data sources tab) is the base URL; the remote-write push path is
   `/api/v1/push` appended to it, e.g.
   `https://<data-source-id>.metrics.cockpit.fr-par.scw.cloud/api/v1/push`.
2. The environment values file sets the push URL (`CTI_COCKPIT_PUSH_URL`,
   e.g. `https://<data-source-id>.metrics.cockpit.fr-par.scw.cloud/api/v1/push`);
   add `CTI_COCKPIT_SECRET_KEY` (the IAM API key secret key) to the
   provisioned `cti-credentials` secret (never in git), then
   `helm upgrade`. Each push request sends the secret key in the `X-Auth-Token`
   header — the only scheme the push endpoint accepts, see
   `src/cti/metrics.py::CockpitPusher` (X-Scw-* signed requests get a 401
   there). `CTI_COCKPIT_ACCESS_KEY` / `CTI_COCKPIT_PROJECT_ID` are accepted for
   reference but not sent. The chart allowlists
   `**.cockpit.fr-par.scw.cloud` in the documented egress host list, which covers
   this data source. Push cadence: `CTI_COCKPIT_PUSH_INTERVAL_SECONDS`
   (default 60 s); one-shot CLI passes flush once at the end.
3. Verify: in the Cockpit Grafana, query `cti_metrics_push_total{status="ok"}`
   (push self-check), `cti_webhook_ack_seconds` (p95 vs the 5 s NFR-5 budget),
   `cti_source_last_success_timestamp_seconds` (per-source freshness),
   `cti_ingestion_failures_total{source}`, `cti_notifications_total{status="failed"}`,
   `cti_ai_tokens_used_today` (vs `cti_ai_daily_token_budget`). Locally, scrape
   `curl -s -H "Authorization: Bearer $CTI_API_TOKEN" localhost:8080/metrics`
   with no Cockpit configured.

Ready-made dashboard: import
[deploy/grafana/cti-vuln-monit-business-metrics.json](https://github.com/dotinfra/cti-vuln-monit/blob/main/deploy/grafana/cti-vuln-monit-business-metrics.json)
in the Cockpit Grafana (**Dashboards > Import > Upload JSON file**, then pick the
Cockpit metrics data source for the `DS` variable). It covers ingestion per
source (volume, failures, fetch p95, freshness age), pipeline runs, alerts by
priority (current + rates), webhook ack quantiles against the 5 s budget,
notifications per channel/status, AI token usage vs budget, and API/admin/push
health. See [deploy/grafana/README.md](https://github.com/dotinfra/cti-vuln-monit/blob/main/deploy/grafana/README.md).

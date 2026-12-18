# Product Requirements Document — cti-vuln-monit

| Field | Value |
|---|---|
| Version | 1.0 (Draft) |
| Date | 2026-12-17 |
| Owner | dotinfra |
| Status | Open for review |

Changelog: 1.0 — Default Mistral model changed to mistral-5-nano (1M context; was mistral-small-latest), with reasoning effort high.
Changelog: 0.8 — Tier A configuration (inventory, rules) moved into the Helm chart values (tierA block in values.yaml) and deployed as a ConfigMap mounted at /app; the image does not embed them.
Changelog: 0.7 — Tier A files (inventory, rules) moved into the Helm chart (deploy/helm/cti-vuln-monit/files/) and deployed as a ConfigMap mounted at /app; the image no longer embeds them.
Changelog: 0.9 — Default Mistral model set to mistral-small-latest (256k context is enough for the analyzer prompts; was mistral-large-4-0).
Changelog: 0.6 — Default Mistral model changed to mistral-large, alias of mistral-large-4-0 (was mistral-small-latest).
Changelog: 0.5 — Email provider fixed: Scaleway Transactional Email relay (SMTP, smtp.tem.scaleway.com:587 STARTTLS, Project ID + IAM secret key), already operated for the other cluster services; sender must be on the TEM-validated domain.
Changelog: 0.4 — SMS provider fixed: the Free Mobile "Notifications par SMS" API (delivers to the operator's own line; activate the option in the subscriber account to obtain the API key); the generic SMS HTTP gateway is kept as a fallback provider.
Changelog: 0.3 — Mistral access through the operator's Pro subscription; hosting moved to the existing Scaleway Kapsule cluster (PAR-2); snapshot policy fixed at one snapshot per day; cost model now storage-only.
Changelog: 0.2 — adds Mistral AI analysis service (FR-11), data tier policy (FR-12), Scaleway hosting and cost requirements; webhook latency tightened to 5 s, other latency targets relaxed.

## 1. Overview

cti-vuln-monit is a self-hosted cyber threat intelligence and vulnerability monitoring application. It continuously aggregates public vulnerability sources (NVD, CISA KEV, FIRST EPSS, OSV.dev, CERT-FR, GitHub Advisory Database, CVE.org) and ingests SBOMs (CycloneDX / SPDX) as inventory sources, normalizes them into a single CVE-centric model, correlates them with a declarative technology inventory, and delivers prioritized notifications: email for routine alerts, SMS for emergencies. An AI analysis service (Mistral API, under the operator's Pro subscription) enriches findings with relevance checks, exploitability assessment, and plain-language summaries. Results are exposed through a REST API and an MCP server so that humans and AI assistants can answer the question "is my stack affected?" in near real time, and the system accepts incoming webhooks from third-party tools. The application runs as a single always-on pod on the operator's existing Scaleway Kapsule cluster (PAR-2), adding storage-only marginal cost.

## 2. Problem statement

- Volume: tens of thousands of CVEs are published per year (18,352 in 2020, growing since). Manual watch does not scale.
- Signal vs noise: severity scores alone do not express operational risk. Confirmed exploitation (KEV) and exploitation probability (EPSS), correlated with asset exposure, do.
- Correlation gap: the hard part is not collecting advisories but matching them against what is actually deployed, including hidden runtimes embedded in appliances (the PHP2Shell lesson: most affected operators did not know they ran PHP).
- Analysis gap: keyword matching over generalizes; a CVE description needs reading to confirm true asset relevance and HTTP exploitability.
- Channel gap: a critical event warrants immediate attention (SMS), while routine findings must be batched (email digest) to avoid alert fatigue.

Reference scenario: PHP2Shell (CVE-2026-109618 / CVE-2026-109619, October 21, 2026) — pre-auth remote code execution in the PHP core, exploitable over a plain HTTP request, with CERT-FR alert CERTFR-2026-ALE-014 published the same day. An operator relying on manual media watch learned about it a day late.

## 3. Goals and non-goals

Goals (v1):

1. Aggregate seven authoritative public sources within 30 minutes of publication.
2. Correlate advisories with a declarative inventory using a transparent, auditable priority model (P0–P3).
3. Route P0 emergencies by SMS and P1/P2 findings by email, with deduplication and escalation.
4. Enrich findings with AI analysis (Mistral, Pro subscription): relevance verification, HTTP-exploitability assessment, concise summaries.
5. Expose results via REST API and MCP server (read-only, token-authenticated).
6. Accept authenticated incoming webhooks (HMAC-verified) from third-party tools, acknowledged within 5 seconds.
7. Run on the existing Scaleway Kapsule cluster (PAR-2) with storage-only marginal cost: configuration data committed to the repository, operational state rebuildable on a Kubernetes volume, archives in low-cost Object Storage.

Non-goals (v1):

- Internet-scale scanning, honeypots, or exploit detection (GreyNoise-class features) — later.
- Host vulnerability scanning (Nessus/Nuclei-class) — out of scope.
- Ticketing or WAF integrations.
- Multi-tenancy.
- Sub-second API latency: response time is not a requirement except for webhook acknowledgment (5 s).

## 4. Target users

Primary: infrastructure, platform, and SecOps engineers of small teams (dotinfra use case). Secondary: their AI assistant, querying the MCP server. The operator maintains the inventory file, receives notifications, and queries the API. No dedicated security team is assumed.

## 5. User stories

- U1 — Emergency: as an on-call operator, I receive an SMS within minutes when a KEV-entry vulnerability matching an internet-facing technology in my inventory is published, so I can patch the same day. The immediate SMS is never delayed by the AI call; an enriched SMS carrying a one-line AI-generated summary of what is affected and how follows as soon as the analysis is available.
- U2 — Digest: I receive a daily email summarizing new vulnerabilities matching my inventory, with an AI-drafted synthesis section.
- U3 — Ask the assistant: I ask my AI assistant "is my stack affected by CVE-2026-109618?" and get an immediate answer with matching assets, priority, AI summary, and references, via MCP.
- U4 — Ingest: I push findings from a dependency scanner via webhook; the request is acknowledged in under 5 seconds and the findings land in the same correlation pipeline.
- U5 — Query: I list vulnerabilities affecting a given asset, sorted by EPSS, via REST.
- U6 — Audit: I can see the history of alerts, the exact reasons why a priority was assigned, and the AI analysis that accompanied it.

## 6. Functional requirements

- FR-1 Source connectors (poll-based): NVD API 2.0 (new/modified CVEs), CISA KEV catalog (JSON), FIRST EPSS scores (API), OSV.dev (package-level advisories, all languages), CERT-FR RSS feeds (alerts, advisories, and bulletins), Ubuntu CVE OVAL feed (security-metadata.canonical.com, per inventory release, vulnerable & not-yet-fixed filter).
- FR-2 Normalization: merge records from all sources into a canonical vulnerability entry, deduplicate on CVE identifiers and GHSA aliases, keep per-source attribution and raw payloads.
- FR-3 Inventory: declarative inventory, committed to the repository in the Helm chart values (tierA.inventory in deploy/helm/cti-vuln-monit/values.yaml) and deployed as a ConfigMap, describing assets: name, kind (runtime, package, appliance), identifiers (CPE, PURL, keywords), version range (SemVer, patch-level precision; exact pin `==x.y.z` recommended when the deployed version is known), exposure (internet-facing, http-service, internal), criticality, owner, optional per-asset notification overrides.
- FR-4 Matching: identifier- and version-range-based matching with keyword fallback and a confidence level per match. Version agreement is patch-level: the asset's declared version window (`version_ranges`, or exact `identifiers.versions` when present, which take precedence) is intersected with the CVE's affected version bounds; a CVE affecting only versions outside the deployed window is filtered out. Filtering is conservative: missing or unparseable version info never suppresses an alert.
- FR-5 Prioritization, computed per (vulnerability, asset) by deterministic rules:
  - P0 EMERGENCY: KEV entry (or CERT-FR alert) AND confirmed inventory match AND internet-facing exposure.
  - P1 HIGH: confirmed inventory match AND (in KEV, OR CVSS >= 8.0 AND EPSS >= 0.1, OR HTTP-exploitable with CVSS >= 9.0).
  - P2 ROUTINE: confirmed inventory match below P1 thresholds.
  - P3 BACKLOG: no inventory match; kept as an unconfirmed candidate (Match row only, no alert — issue #36), excluded from exposure views and the digest by default, visible via an explicit `confirmed_only=false` opt-in.
  - The keyword list behind the HTTP-exploitability signal is documented and versioned in the repository.
- FR-6 Notifications:
  - P0: immediate SMS and email. P1: immediate email. P2: daily digest email.
  - Dedup: at most one notification per (vulnerability, asset, priority); re-notify only on escalation (e.g., P2 promoted to P0 when the CVE enters KEV).
  - Enriched re-send (AI, P0/P1 only): once the AI analysis is available after the immediate send, an enriched copy is re-sent at most once per (alert, channel) as `<channel>_enriched` — the SMS leads with the one-line AI summary, the email subject is suffixed "[AI]" and its body gains the AI summary paragraph. The immediate notification is never delayed by the AI call, and the dedup applies to the enriched variant exactly like to the plain one.
  - Providers: Scaleway Transactional Email (SMTP relay smtp.tem.scaleway.com, port 587 STARTTLS) for email; Free Mobile "Notifications par SMS" API for SMS (single recipient: the operator's own line; login and API key as secrets); any SMS HTTP gateway remains usable as a fallback provider.
- FR-7 REST API (read + admin): GET /v1/vulnerabilities (filters: cve_id, asset, priority, kev, since, confirmed_only — issue #36), GET /v1/assets (with unconfirmed_candidates), GET /v1/alerts (with kind, confirmed_only — issue #36, acknowledged filter), GET /v1/alerts/{id}, POST /v1/alerts/{id}/ack (acknowledge an active alert; never re-notified at same/lower priority, escalation still notifies), GET /v1/health, GET /metrics, POST /v1/inventory/reload, POST /v1/admin/snapshot, POST /v1/admin/test-notifications (one test SMS + one test email, per-channel results).
- FR-8 MCP server (read-only + admin tools, bearer-token authenticated): query_vulnerabilities, get_asset_exposure(asset_name, confirmed_only — issue #36), get_alert_history, acknowledge_alert, reload_inventory, test_notifications.
- FR-11b AI false-positive filter: a confident (`confidence >= 0.8`) `relevant=false` verdict on a confirmed match downgrades the would-be P2 alert to P3 — the active alert is self-superseded, no new alert is created and nothing is notified; KEV/CERT-FR and P1 signals are never downgraded.
- FR-9 Incoming webhooks: POST /v1/webhooks/{source}, HMAC signature verification, supported schemas: generic CVE report, OSV record, custom scanner finding; rate-limited; raw payloads retained for audit; acknowledgment (HTTP 202) within 5 seconds, processing asynchronous.
- FR-10 Operations: idempotent ingestion (safe re-runs), notification log, structured logs, metrics endpoint.
- FR-11 AI analysis service (Mistral, Pro subscription):
  - Access through the operator's Mistral Pro subscription (API key issued under the Pro plan); official Python SDK (mistralai package); default model mistral-5-nano (1M context) with reasoning effort high, pinned and configurable.
  - Scope: analysis is restricted to confirmed inventory matches (candidates for P0/P1) — not the full CVE stream — to bound usage.
  - Tasks: (a) relevance verification of keyword matches, to reduce false positives; (b) HTTP-exploitability assessment beyond static keywords; (c) concise summary of the finding (English or French) for SMS, email, and API/MCP responses; (d) drafting of the daily digest synthesis; (e) for P0/P1, after the immediate notification has been sent, re-send an enriched copy carrying the summary (the immediate send is never delayed by the AI call).
  - Cost and safety controls: content-hash caching (unchanged input is never re-analyzed); daily usage budget with circuit breaker (subscription plans still carry rate limits); graceful degradation to the deterministic keyword pipeline on API failure, timeout, or budget exhaustion; results stored and attributed (model, verdict, confidence, token usage).
  - Priority interplay: AI output never triggers P0 on its own; P0 remains rule-based. AI exploitability confirmation may contribute to P1 as one explicit, logged rule branch.
  - Data minimization: only advisory text and asset metadata (kind, exposure) are sent to the API; no hostnames, IPs, credentials, or secrets.
- FR-12 Data tier policy:
  - Tier A — repository (git-committed, versioned, in the Helm chart values tierA block and mounted via ConfigMap): inventory, keyword lists, priority rule configuration, notification templates, webhook schema definitions.
  - Tier B — rebuildable operational state: a single SQLite database file on a Kubernetes Persistent Volume (RWO) (vulnerabilities, matches, alerts, notifications, AI analyses, webhook events). Fully rebuildable from public sources and Tier A data; no managed database service is used.
  - Tier C — archives: raw source payloads (JSONL) and daily database snapshots stored in Scaleway Object Storage (S3-compatible, bucket in the Paris region); lifecycle rule moves objects older than 90 days to the Glacier class. Snapshot policy: one snapshot per day (fixed).

## 7. Non-functional requirements

- NFR-1 Freshness: new items ingested within 30 minutes of publication. Poll cadences: CERT-FR RSS 15 min, NVD, KEV and Ubuntu tracker 30 min, OSV.dev 2 h, EPSS daily.
- NFR-2 Reliability: failed polls retried with exponential backoff; ingestion idempotent; no data loss on re-run; loss of the volume is recoverable (snapshot restore or full rebuild).
- NFR-3 Security: secrets via Kubernetes Secrets (including MISTRAL_API_KEY); bearer-token auth on API and MCP; HMAC on webhooks; no admin action without authentication.
- NFR-4 Observability: structured JSON logs, Prometheus-format metrics, per-job and per-source freshness metrics, AI token usage metrics.
- NFR-5 Latency: webhook acknowledgment within 5 seconds (p95), measured at request receipt. No other latency service level; API responses are best effort.
- NFR-6 Data retention: 24 months for normalized data; raw archives tiered to Glacier after 90 days.
- NFR-7 Hosting (Scaleway Kapsule, PAR-2, existing cluster): a single always-on Deployment pod (one replica — the RWO volume and the single-writer SQLite design preclude horizontal scaling, which is not needed at this scale) hosting API, scheduler, and webhook receiver; operational state in SQLite (WAL mode) on a Persistent Volume; the application scheduler runs a daily job that uploads the database snapshot to Object Storage; ingestion may also run as a Kubernetes CronJob using the run entry point (`python -m cti run` is one pass), provided a single-writer discipline is maintained; the webhook endpoint is exposed through the cluster's existing ingress; a documented full-rebuild procedure (cti rebuild) re-polls all sources from scratch.
- NFR-8 Cost (storage-only marginal): compute reuses the existing Kapsule cluster — no additional compute unit is provisioned; marginal cost is limited to the Persistent Volume block storage and Object Storage, with a target under 5 EUR per month, pre-tax.

## 8. MVP and milestones

| Milestone | Scope |
|---|---|
| M0 Bootstrap | Repo layout, CI, Kubernetes manifests (Deployment, PVC, Secret, ingress), application scheduler, config, migrations |
| M1 Ingest | NVD + KEV connectors, normalization, SQLite storage, raw archive to Object Storage |
| M2 Correlation | Inventory, matching, priority engine, email notifications, daily digest |
| M3 Emergency + AI | EPSS + CERT-FR connectors, SMS routing, escalation logic, Mistral analyzer |
| M4 Interfaces | REST API + MCP server |
| M5 Ingestion inbound | Webhook receiver, fast-ack path, payload schemas |

MVP acceptance test: replay the PHP2Shell timeline (KEV/CERT-FR records of 2026-10-21) against a demo inventory containing an internet-facing PHP 8.3 asset and a Go 1.23 asset; the system must produce a P0 alert with SMS and email for PHP only, the SMS containing a one-line AI summary; with the Mistral API mocked as unavailable, the same test must still pass with keyword-only enrichment.

## 9. Success metrics

- Time-to-alert: median delay between source publication and notification < 30 min.
- Coverage: percentage of inventory assets correctly matched (manual quarterly audit).
- Precision: false-positive match rate < 5%, measured with and without the AI relevance check to quantify its contribution.
- Signal discipline: zero duplicate notifications for the same (vulnerability, asset, priority).
- Webhook: acknowledgment p95 < 5 s.
- Cost: storage-only marginal spend under the NFR-8 target; monthly AI usage tracked and reported.

## 10. Assumptions, risks, open questions

- Assumptions: single tenant; inventory maintained manually in inventory.yaml (committed); a notification channel (Scaleway Transactional Email domain validated, Free Mobile subscription with the "Notifications par SMS" option enabled) is available; a Mistral Pro subscription with API access is available; the existing Kapsule cluster in PAR-2 has spare capacity for one small pod and can expose an ingress endpoint; Scaleway Object Storage access is available in the Paris region.
- Risks: upstream API rate limits (NVD) and schema changes; keyword-based HTTP-exploitability detection producing false positives (mitigated by FR-11); SMS cost on noisy weeks (mitigated by dedup and P0-only routing); loss of the Persistent Volume (mitigated by rebuildability and daily snapshots); AI hallucination (mitigated by advisory-only role and deterministic priorities); cluster node failure forces pod rescheduling with volume reattach (brief downtime, acceptable for this workload); subscription rate limits under the Pro plan (mitigated by the budget breaker).
- Open questions: whether ingestion stays in the always-on pod or moves to a Kubernetes CronJob (decision deferred to M0, single-writer discipline preserved either way).

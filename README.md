# cti-vuln-monit

Self-hosted cyber threat intelligence and vulnerability monitoring. Aggregates public vulnerability sources (NVD, CISA KEV, FIRST EPSS, OSV.dev, CERT-FR, GitHub Advisory Database, CVE.org, Ubuntu CVE tracker) and SBOM ingestion (CycloneDX / SPDX), correlates them with a declarative technology inventory, and delivers prioritized notifications — SMS for P0 emergencies, email for P1/P2 findings. An AI analyzer (Mistral, Pro subscription) enriches findings with relevance checks and summaries. Results are exposed via REST API and MCP, and incoming webhooks are accepted with a 5-second acknowledgment budget.

Documentation: [dotinfra.github.io/cti-vuln-monit](https://dotinfra.github.io/cti-vuln-monit) —
published on GitHub Pages from the same `gh-pages` branch that serves the Helm chart repository.

Status: M0 skeleton — specification in [docs/prd.md](docs/prd.md) (v0.5) and [docs/architecture.md](docs/architecture.md) (v0.6).

## Quickstart

Use Python 3.15 or later. Use `uv` 0.14.0 or later.

```bash
uv sync --all-extras        # dev venv from the committed uv.lock (or: pip install -e ".[dev,s3,mcp]")
pytest
# extract the Tier A config (inventory + rules) from the chart values for local runs:
yq '.tierA.inventory' deploy/helm/cti-vuln-monit/values.yaml > inventory.yaml
mkdir -p rules && for r in keywords priority webhooks; do
  yq ".tierA.rules.$r" deploy/helm/cti-vuln-monit/values.yaml > "rules/$r.yaml"
done
python -m cti run     # one full ingestion + correlation pass
python -m cti serve          # API + scheduler, listens on :8080
```

## Configuration

All settings come from environment variables with the CTI_ prefix (see src/cti/config.py). Secrets (API token, webhook HMAC secret, Mistral key, S3 credentials, SMTP/SMS credentials) are provided via Kubernetes Secrets in production. Secret rotation, including the dual-secret webhook HMAC overlap window (`CTI_WEBHOOK_SECRET_PREVIOUS`), is documented in [docs/architecture.md](docs/architecture.md) section 12.1.

Optional: an NVD API key raises the NVD API 2.0 rate limit (anonymous ~5 req/30 s, with key 50 req/30 s). Request a free key on the [NVD developer portal](https://nvd.nist.gov/developers/request-an-api-key), then set `CTI_NVD_API_KEY` (Helm: `secrets.nvdApiKey`). Without it the connector works anonymously with backoff on 429.

Optional: a GitHub token raises the GitHub API rate limit used by the GHSA and CVE.org connectors (60 requests/hour anonymous, 5000/hour with a token; one pipeline cycle uses at most ~31 GitHub requests: 1 advisory search + up to 30 commit lookups). Create a classic PAT with the read-only `public_repo` scope (or a fine-grained PAT with "Contents: Read-only" on the `CVEProject/cvelistV5` repo), then add `CTI_GITHUB_TOKEN` to the `cti-external-api-keys` Kubernetes secret. Without it the connectors still work, but the hourly anonymous quota can be exhausted.

SMS for P0 alerts uses the Free Mobile "Notifications par SMS" API by default: activate the option in the subscriber account, then set CTI_SMS_USER (account login) and CTI_SMS_PASSWORD (API key). A generic HTTP gateway remains available with CTI_SMS_PROVIDER=generic.

Transactional email uses the Scaleway Transactional Email relay (smtp.tem.scaleway.com, port 587, STARTTLS): set CTI_SMTP_USER to the Scaleway Project ID owning the TEM domain, CTI_SMTP_PASSWORD to the secret key of an IAM API key allowed to send, and CTI_EMAIL_FROM to an address on the domain validated in TEM.

## Observability (Scaleway Cockpit)

Business metrics are recorded at ingestion (per-source records, failures, fetch duration, freshness), pipeline runs, webhook acknowledgments (the 5 s budget), alerts by priority, notifications per channel/status, AI token usage, and API/admin actions. They are exposed on `GET /metrics` (Prometheus text format) and pushed to [Scaleway Cockpit](https://www.scaleway.com/en/cockpit/) over Prometheus remote write: set `CTI_COCKPIT_PUSH_URL` to the push URL of your Cockpit metrics data source (console: Cockpit > Data sources > metrics, e.g. `https://<data-source-id>.metrics.cockpit.fr-par.scw.cloud/api/v1/push`) and `CTI_COCKPIT_TOKEN` to a Cockpit token with the "Push metrics" permission (Helm: `config.CTI_COCKPIT_PUSH_URL` + `secrets.cockpitToken`; push every `CTI_COCKPIT_PUSH_INTERVAL_SECONDS`, default 60 s). With both unset, only `/metrics` is served. The push is best effort and never blocks the pipeline; egress to `**.cockpit.fr-par.scw.cloud` is allowlisted by the Helm chart (Cilium matchPattern). Metric reference: [docs/architecture.md](docs/architecture.md) section 12.2. A ready-to-import dashboard for the Cockpit-managed Grafana is provided at [deploy/grafana/cti-vuln-monit-business-metrics.json](deploy/grafana/cti-vuln-monit-business-metrics.json) (ingestion freshness, alerts, webhook ack p95 vs the 5 s NFR-5 budget, notification failures, AI token usage vs budget, API/push health — see [deploy/grafana/README.md](deploy/grafana/README.md) for the import steps).

## Install

Published artifacts (built by the [release workflow](.github/workflows/release.yml) on every `vX.Y.Z` tag):

- Container image on GitHub Container Registry: `ghcr.io/dotinfra/cti-vuln-monit` (tags: `X.Y.Z`, `X.Y`, `X`, `latest`)
- Helm chart repository on GitHub Pages: <https://dotinfra.github.io/cti-vuln-monit> (`index.yaml` at the root)

```bash
helm repo add cti-vuln-monit https://dotinfra.github.io/cti-vuln-monit
helm repo update
helm upgrade --install cti-vuln-monit cti-vuln-monit/cti-vuln-monit \
  --namespace cti --create-namespace \
  -f my-values.yaml
```

`my-values.yaml` sets at least the non-secret `config` (SMTP relay, email
from/to, S3 bucket, ingress host) and the secrets, either inline
(`secrets.apiToken`, `secrets.webhookSecret`, …) or via pre-existing Kubernetes
secrets referenced with `externalSecretName` / `externalApiKeysSecretName`
(injected with `envFrom`). `secrets.apiToken` and `secrets.webhookSecret` are
**required** when `externalSecretName` is empty: the chart fails the render
(`required` in `templates/secret.yaml`) rather than deploying with a default
credential, and the app refuses the old shipped default `"change-me"` at boot. See
[deploy/helm/cti-vuln-monit/values.yaml](deploy/helm/cti-vuln-monit/values.yaml)
for every available knob. Quick local parity: `podman compose up --build`
(podman-compose).

## Releases (SemVer)

Versions follow [semantic versioning](https://semver.org): the application
version lives in `src/cti/__init__.py` (`__version__`) and `Chart.yaml`
(`version` + `appVersion`); bump both with `python -m cti bump-version X.Y.Z`
(`--check` verifies they agree, e.g. in CI). Pushing a git tag `vX.Y.Z` runs
the release workflow: it validates the SemVer tag, builds the image with
podman/buildah **squashed to a single layer** (`--squash-all`) and pushed to
GHCR as a multi-arch manifest (`X.Y.Z`, `vX.Y.Z`, `X.Y`, `X`, `latest`, short
sha) with an **SPDX SBOM attached as an OCI attestation**, packages the Helm
chart with `version`/`appVersion` set from the tag, attaches the `.tgz` to a
GitHub release, and publishes the chart to the `gh-pages` branch (Helm
repository served by GitHub Pages — enable Pages on the `gh-pages` branch in
the repository settings).

## Deployment

- Production: all infrastructure-specific values (registry, pull secret,
  ingress host, S3 bucket, SMTP relay and addresses, real inventory, external
  secret names) belong in your own environment values file — e.g.
  `deploy/helm/cti-vuln-monit/values-prod.yaml`, kept **out of the repository**
  (it is gitignored) — while the committed `values.yaml` stays
  provider-neutral. Provision the namespace and the `cti-credentials` secret
  (S3 credentials, SMTP credentials, `CTI_API_TOKEN` / `CTI_WEBHOOK_SECRET`,
  SMS credentials) with your own IaC. The third-party API keys live in a
  **separate** Kubernetes secret, `cti-external-api-keys` (referenced by
  `externalApiKeysSecretName`), which must contain exactly:
  - `CTI_MISTRAL_API_KEY` — Mistral AI API key (analyzer)
  - `CTI_NVD_API_KEY` — optional NVD API 2.0 key (raises the rate limit)
  - `CTI_GITHUB_TOKEN` — optional GitHub PAT (read-only) for GHSA / CVE.org ingestion
  - `CTI_GITHUB_TOKEN` — optional GitHub PAT, read-only (`public_repo`), for the GHSA / CVE.org connectors

```bash
helm upgrade --install cti-vuln-monit deploy/helm/cti-vuln-monit \
  --namespace cti --create-namespace \
  -f deploy/helm/cti-vuln-monit/values-prod.yaml   # your private values file
```

No secret is passed on the command line: everything is injected via `envFrom`
from `cti-credentials` and `cti-external-api-keys`. Retrieve the API token with:
`kubectl get secret cti-credentials -n cti -o jsonpath='{.data.CTI_API_TOKEN}' | base64 -d`

## CI

GitHub Actions runs ruff, Markdown lint, pytest, a Docker image build,
helm lint + template and MCP smoke tests on every push and PR (see [.github/workflows/ci.yml](.github/workflows/ci.yml));
on SemVer tags (`vX.Y.Z`), [.github/workflows/release.yml](.github/workflows/release.yml)
publishes the image to GHCR and the Helm chart to GitHub Pages (see *Releases* above).
On every push/PR touching `docs/` or `mkdocs.yml`, [.github/workflows/docs.yaml](.github/workflows/docs.yaml)
rebuilds the MkDocs site and publishes it to the root of the `gh-pages` branch — the GitHub
Pages home page, alongside the Helm chart repository files (`index.yaml`, `*.tgz`).

### GitLab mirror

The release workflow then pushes `main` and the SemVer tag to the
[GitLab mirror](https://gitlab.com/dotinfra/cti-vuln-monit). The push runs after the
GitHub release and Helm chart publication succeed. It uses fast-forward updates only.

Before the next release, add a GitLab personal access token with the `write_repository`
scope as the GitHub Actions secret `GITLAB_TOKEN`. The default target is
`dotinfra/cti-vuln-monit` on GitLab.com. Set the GitHub Actions variable
`GITLAB_REPOSITORY_URL` to use another project.

[.gitlab-ci.yml](.gitlab-ci.yml) builds the MkDocs site on `main` and publishes it with
GitLab Pages. A SemVer tag pipeline creates the matching GitLab release with a link to
the GitHub release.

Container images, SBOM files, and Helm charts remain on GHCR or GitHub. The GitLab
release has no asset files. The Pages job stores only the generated HTML site.

- Product requirements: [docs/prd.md](docs/prd.md)
- Architecture: [docs/architecture.md](docs/architecture.md)
- Usage guide (deploy, REST/MCP, inventory, webhooks, operations): [docs/usage.md](docs/usage.md)
- Inventory and rules (Tier A — committed) live in the chart values under `tierA`
  ([values.yaml](deploy/helm/cti-vuln-monit/values.yaml)) and are deployed as a
  ConfigMap mounted at `/app` — changing them is a `helm upgrade`, no image rebuild.

## License

[AGPL-3.0](LICENSE) — Copyright (C) 2026 dotinfra. If you run a modified
version as a network service, you must offer its source code to your users.

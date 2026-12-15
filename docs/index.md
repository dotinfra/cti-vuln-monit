# cti-vuln-monit

Self-hosted cyber threat intelligence and vulnerability monitoring. Aggregates
public vulnerability sources (NVD, CISA KEV, FIRST EPSS, OSV.dev, CERT-FR, GitHub Advisory Database, CVE.org, Ubuntu CVE tracker) and SBOM ingestion (CycloneDX / SPDX),
correlates them with a declarative technology inventory, and delivers
prioritized notifications — SMS for P0 emergencies, email for P1/P2 findings.
An AI analyzer (Mistral) enriches findings with relevance checks and summaries.
Results are exposed via REST API and MCP, and incoming webhooks are accepted
with a 5-second acknowledgment budget.

## Published artifacts

- Container image on GitHub Container Registry: `ghcr.io/dotinfra/cti-vuln-monit`
  (tags: `X.Y.Z`, `X.Y`, `X`, `latest`, plus per-arch `X.Y.Z-amd64` / `X.Y.Z-arm64`).
- Helm chart repository on GitHub Pages, served from the root of this same site:
  `https://dotinfra.github.io/cti-vuln-monit` (`index.yaml` at the root).

## Next steps

- [Usage guide](usage.md) — deploy, REST/MCP API, inventory, webhooks, operations
- [Architecture](architecture.md) — design decisions and changelog
- [PRD](prd.md) — product requirements document

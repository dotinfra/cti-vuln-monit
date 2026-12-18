# Security Policy

## Supported Versions

| Version | Security Support |
| --- | --- |
| Latest SemVer release on [GitHub Releases](https://github.com/dotinfra/cti-vuln-monit/releases) | Yes |
| Earlier versions | No |
| `main` branch | Fixes for the next release |

We publish security fixes in a new SemVer release. Deploy the GHCR image and Helm chart for that release together.

## Report a Vulnerability

Use [GitHub private vulnerability reporting](https://github.com/dotinfra/cti-vuln-monit/security/advisories/new). Do not open a public issue for a vulnerability with no fix.

Include this information in the report:

- the affected application, Helm chart, and image versions;
- the deployment method and useful non-sensitive configuration;
- a description of the problem and its impact;
- the minimum steps to reproduce the problem;
- the required logs and evidence, without secrets or personal data.

Test only your own instance or a local environment. Do not access other users' data. Do not degrade a service.

## Scope

Reports can cover:

- the Python application and its REST, GraphQL, and MCP APIs;
- token authentication and HMAC validation for webhooks;
- connectors, SBOM ingestion, and outbound calls;
- secret exposure, injection attacks, and SSRF attacks;
- the Dockerfile, Helm chart, and GitHub Actions workflows;
- the build and release supply chain.

CVE records come from NVD, CISA KEV, OSV.dev, CERT-FR, and other sources. These records apply to the monitored products. They are not vulnerabilities in `cti-vuln-monit`. A false positive or priority error without security impact is not a vulnerability report.

For a third-party dependency, show its impact on this project. Otherwise, report the problem to the upstream project. Dependabot already tracks Python, Docker, GitHub Actions, and Helm dependencies.

## Response and Disclosure

We aim to:

- acknowledge receipt within 7 business days;
- give an initial response within 30 business days;
- assess reproducibility, impact, and affected versions;
- share the planned fix or the reason for closure;
- publish a GitHub security advisory after the fix.

These targets are not a contractual SLA. Do not disclose the report until we publish the fix. We will credit you in the advisory unless you request anonymity.

"""Prompts for the Mistral AI analyzer (FR-11)."""

RELEVANCE_PROMPT = """You are a vulnerability triage assistant for an infrastructure team.
Given a vulnerability and one asset matched by the correlation engine, assess the match.

Respond strictly as a JSON object with these keys:
- "relevant": boolean, whether the asset is genuinely affected by this vulnerability
- "http_exploitable": boolean, exploitable through an HTTP request without prior authentication
- "confidence": number between 0 and 1
- "summary": one-sentence justification in English

### Vulnerability
CVE: {cve_id}
Title: {title}
CVSS: {cvss_score}
KEV: {kev}
CERT-FR alert: {certfr_alert}
EPSS: {epss_score}
Description: {description}

### Asset
Name: {asset_name}
Kind: {asset_kind}
Exposure: {exposure}
Matched identifiers: {matched_identifiers}
"""

DIGEST_PROMPT = """Summarize the following vulnerability alerts into a short daily digest.
Keep one line per alert, most severe first. Output plain text only.

Alerts:
{alerts}
"""

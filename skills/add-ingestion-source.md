# Skill: add an ingestion source

Checklist to add a new vulnerability feed (NVD/KEV/OSV/CERT-FR/GHSA/CVE.org pattern).

1. Connector in `src/cti/connectors/<name>.py`: subclass `Connector`, implement `fetch(cves=None)` returning `list[RawRecord] | None` (`None` on HTTP 304). Use `_conditional_headers()` / `_store_validators()` for stable URLs; use `self.cursor` for event-stream sources (persisted as `<source>_cursor`, see cveorg). Cap pages/records per cycle to stay inside the upstream rate limit.
2. Register the source name in `INGESTION_SOURCES` (`src/cti/metrics.py`).
3. Normalize handler in `src/cti/pipeline/normalize.py`, registered in the `upsert_vulnerability()` handler map (merge policy: max CVSS, latest EPSS, OR flags, `is_http_exploitable`).
4. Wire the scheduler in `src/cti/scheduler.py` (`connectors` dict + poll loop) and `default_connectors()` in `connectors/__init__.py`; add the `--sources` choice in `src/cti/__main__.py`.
5. If the source needs credentials: add a `CTI_*` setting in `src/cti/config.py`, document it in README + `docs/usage.md`, and mention the key in Helm `templates/NOTES.txt`.
6. Add the egress host to `networkPolicy.hosts` in `deploy/helm/cti-vuln-monit/values.yaml`.
7. Tests: connector unit tests (200/304/focus/caps) + handler test; `tests/test_release_rules.py` enforces the wiring automatically.
8. Docs: README, `docs/index.md`, `docs/architecture.md` (connectors table + section 8), `pyproject.toml` description, `mkdocs.yml`.

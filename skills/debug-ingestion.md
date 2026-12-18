# Skill: debug an ingestion source

1. Reproduce locally: `python -m cti run --sources <name>` (choices: nvd, kev, osv, certfr, epss, ghsa, cveorg) and watch the logs (`WARNING ... fetch failed`).
2. Check the metrics: `GET /metrics` with the bearer token — `cti_ingestion_records_total{source}`, `cti_ingestion_failures_total{source}`, `cti_ingestion_not_modified_total{source}`, `cti_source_last_success_timestamp_seconds{source}`, `cti_ingestion_fetch_duration_seconds{source}`.
3. Inspect the persisted state in SQLite `connector_state`: `<source>_http_state` (ETag/Last-Modified), `<source>_cursor` (stream cursor), `nvd_last_mod_start`, `<source>_last_run_ok` / `<source>_last_run_failed` (timestamps of the last successful run and the last failed run).
4. Common causes: wrong endpoint/response shape (compare with the upstream REST docs), rate limit (add the optional token, e.g. `CTI_GITHUB_TOKEN`), pagination window too small (check the cursor), egress blocked (is the host in `networkPolicy.hosts`?).
5. Verify the fix end-to-end: unit tests + one mocked pipeline run (`tests/test_cveorg_pipeline.py` pattern with respx).

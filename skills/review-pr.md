# Skill: review a PR

1. Read the PR body, then the full diff (`gh pr diff <n>`), then check out the head branch.
2. Run `ruff check .`, `pymarkdown --strict-config --config .pymarkdownlnt.json scan --recurse --respect-gitignore .`, and `pytest tests/` on the branch.
3. Check the wiring against `AGENTS.md`: version bumped + changelog entry, source lists in sync, egress allowlist, secrets only via `CTI_*` env / K8s secrets, no secrets in code or logs.
4. Verify the upstream API contracts actually used (endpoint exists, response shape, pagination, rate limit) — mocks must match the real API, not the other way around.
5. Check idempotence/retry semantics for ingestion (cursor only advances over processed events, dedup on (source, external_id)).
6. Check doc + surface alignment: `pytest tests/test_release_rules.py` passes (every CLI subcommand / REST route / MCP tool documented in `docs/usage.md` + `docs/architecture.md` section 9, and `CROSS_SURFACE_FEATURES` aligned across REST/MCP/CLI). A new route, tool or subcommand without its doc entry fails CI.
7. Report: positives, blockers (bugs, lint failures), minor remarks, verdict.

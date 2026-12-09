# Skill: review a PR

1. Read the PR body, then the full diff (`gh pr diff <n>`), then check out the head branch.
2. Run `ruff check .` and `pytest tests/` on the branch.
3. Check the wiring against `AGENTS.md`: version bumped + changelog entry, source lists in sync, egress allowlist, secrets only via `CTI_*` env / K8s secrets, no secrets in code or logs.
4. Verify the upstream API contracts actually used (endpoint exists, response shape, pagination, rate limit) — mocks must match the real API, not the other way around.
5. Check idempotence/retry semantics for ingestion (cursor only advances over processed events, dedup on (source, external_id)).
6. Report: positives, blockers (bugs, lint failures), minor remarks, verdict.

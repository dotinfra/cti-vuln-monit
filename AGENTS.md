# AGENTS.md — working rules for cti-vuln-monit

## Every change

- `ruff check .`, `pymarkdown --strict-config --config .pymarkdownlnt.json scan --recurse --respect-gitignore .`, and `pytest tests/` must pass. CI runs all three on Python 3.15. Install the dev extras with `pip install -e ".[dev]"`. Add `.[dev,mcp]` to run the MCP tests locally like CI.
- Run the Markdown linter before every commit. Fix all reported issues.
- Write all documentation, comments, and docstrings in Simplified Technical English (STE). Use short sentences and consistent terms. Keep exact code strings, identifiers, and external UI labels unchanged.
- Keep the docs up to date. `tests/test_release_rules.py` enforces this rule. Document every CLI subcommand (`src/cti/__main__.py`), REST route (`src/cti/api/routes.py`, `src/cti/api/webhooks.py`), and MCP tool (`src/cti/api/mcp.py`) in `docs/usage.md`. Also document the API and MCP surfaces in `docs/architecture.md` section 9. Each feature exposed through REST, MCP, or CLI must exist and be documented on every relevant surface. The `CROSS_SURFACE_FEATURES` table in `tests/test_release_rules.py` lists known cross-surface features. Add each new multi-surface feature to this table.
- Work on a feature branch and open a PR against `main`. Never push to `main` or `gh-pages` directly — `gh-pages` is published only by the release workflow.

## Release checklist (mandatory on every version bump)

1. `python -m cti bump-version X.Y.Z` (updates `src/cti/__init__.py` and `deploy/helm/cti-vuln-monit/Chart.yaml`); `python -m cti bump-version --check` must report aligned.
2. Add a `### X.Y.Z` entry at the top of the Changelog in `docs/architecture.md` — enforced by `tests/test_release_rules.py`.
3. Update every place that lists the ingestion sources: `README.md`, `docs/index.md`, `docs/prd.md`, `docs/architecture.md` (connectors table), `pyproject.toml` description, `mkdocs.yml` site_description, Helm `templates/NOTES.txt`.
4. Add the new egress hosts of any new connector to `networkPolicy.hosts` in `deploy/helm/cti-vuln-monit/values.yaml`.
5. Push the `vX.Y.Z` tag on `main` only after the PR is merged; the release workflow then builds and publishes the image and the Helm chart.

## Adding an ingestion source

A new source name must be wired in all of these places (enforced by `tests/test_release_rules.py`):
`INGESTION_SOURCES` (`src/cti/metrics.py`), a connector in `src/cti/connectors/`, a normalize handler registered in `upsert_vulnerability()` (`src/cti/pipeline/normalize.py`), the scheduler (`src/cti/scheduler.py`), and the `cti run --sources` choices (`src/cti/__main__.py`).

## Secrets

Application secrets come only from `CTI_*` environment variables / Kubernetes secrets. CI tokens stay in the CI provider secret store, such as the GitHub Actions `GITLAB_TOKEN` secret. Never hardcode, log, or commit a secret.

## Skills

Reusable procedures live in `skills/`: `release.md` (tag + publish), `add-ingestion-source.md` (new feed wiring), `review-pr.md` (PR review checklist), `debug-ingestion.md` (source debugging).

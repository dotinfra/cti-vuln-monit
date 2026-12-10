# AGENTS.md — working rules for cti-vuln-monit

## Every change
- `ruff check .` and `pytest tests/` must pass (CI runs both, Python 3.15; dev extras: `pip install -e ".[dev]"`, add `.[dev,mcp]` to run the MCP tests locally like CI).
- Doc à jour, imposé par `tests/test_release_rules.py` : toute sous-commande CLI (`src/cti/__main__.py`), toute route REST (`src/cti/api/routes.py`, `src/cti/api/webhooks.py`) et tout outil MCP (`src/cti/api/mcp.py`) doit être documenté dans `docs/usage.md` (et la surface API/MCP aussi dans `docs/architecture.md` section 9). Alignement des surfaces : une feature exposée en REST/MCP/CLI doit exister et être documentée sur chaque surface concernée — la table `CROSS_SURFACE_FEATURES` dans `tests/test_release_rules.py` liste les features transversales connues, y ajouter toute nouvelle feature exposée sur plusieurs surfaces.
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
Secrets come only from `CTI_*` environment variables / Kubernetes secrets — never hardcoded, logged, or committed.

## Skills
Reusable procedures live in `skills/`: `release.md` (tag + publish), `add-ingestion-source.md` (new feed wiring), `review-pr.md` (PR review checklist), `debug-ingestion.md` (source debugging).

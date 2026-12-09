"""Release rules enforced in CI.

- Every released version must have a changelog entry (a bump without a
  `### X.Y.Z` entry in docs/architecture.md fails the test suite).
- Every ingestion source must be wired end-to-end: metrics label values,
  a normalize handler, and the `cti run --sources` CLI choices.
"""

from __future__ import annotations

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_current_version_has_changelog_entry():
    import cti

    changelog = (REPO_ROOT / "docs/architecture.md").read_text()
    assert f"### {cti.__version__}\n" in changelog, (
        f"docs/architecture.md changelog has no entry for current version {cti.__version__}"
    )


def test_ingestion_sources_have_normalize_handlers():
    from cti.metrics import INGESTION_SOURCES

    normalize_src = (REPO_ROOT / "src/cti/pipeline/normalize.py").read_text()
    for source in INGESTION_SOURCES:
        assert f'"{source}":' in normalize_src, f"no normalize handler registered for {source!r}"


def test_ingestion_sources_accepted_by_cli_run():
    from cti.metrics import INGESTION_SOURCES

    main_src = (REPO_ROOT / "src/cti/__main__.py").read_text()
    for source in INGESTION_SOURCES:
        assert f'"{source}"' in main_src, f"'cti run --sources' does not accept {source!r}"

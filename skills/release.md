# Skill: release (tag + publish)

Procedure to cut a release of cti-vuln-monit.

1. Make sure `main` is green (CI: ruff, Markdown lint, pytest, helm, mcp).
2. Bump the version: `python -m cti bump-version X.Y.Z` (feature = minor, fix = patch), then `python -m cti bump-version --check` must report aligned.
3. Add the `### X.Y.Z` entry at the top of the Changelog in `docs/architecture.md` (enforced by `tests/test_release_rules.py`).
4. Sync every place listing the ingestion sources if sources changed: `README.md`, `docs/index.md`, `docs/prd.md`, `docs/architecture.md`, `pyproject.toml`, `mkdocs.yml`, Helm `templates/NOTES.txt`.
5. `ruff check .`, `pymarkdown --strict-config --config .pymarkdownlnt.json scan --recurse --respect-gitignore .`, and `pytest tests/` must pass. Commit, push, merge the PR.
6. Tag on the merge commit: `git tag -a vX.Y.Z <merge-sha> -m "vX.Y.Z: <summary>" && git push origin vX.Y.Z`.
7. Watch the `Release` workflow on the tag (image build amd64/arm64, multi-arch manifest + SBOM attestation — the `manifest` job needs `artifact-metadata: write` — then GitHub release + chart on `gh-pages`). The `gitlab-sync` job then pushes `main` and the tag to GitLab with the `GITLAB_TOKEN` Actions secret. GitLab CI publishes Pages on `main` and creates the GitLab release on the tag. Artifacts stay on GitHub and GHCR. A tag-push runs the workflow file of the tagged commit: after fixing `.github/workflows/release.yml`, re-tag on the new main.

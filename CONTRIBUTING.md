# Contributing to cti-vuln-monit

## Workflow

Read [AGENTS.md](AGENTS.md) before you start. It contains the project rules.
Work on a feature branch. Open a pull request against `main`.
Never push directly to `main` or `gh-pages`.

## Setup

Use Python 3.15 or later. Use `uv` 0.14.0 or later.
Install all dependencies with:

```bash
uv sync --frozen --all-extras
```

## Checks

Run all checks before each commit:

```bash
uv run --frozen ruff check .
uv run --frozen pymarkdown --strict-config --config .pymarkdownlnt.json scan --recurse --respect-gitignore .
uv run --frozen pytest tests/
```

The Markdown command checks files outside `.gitignore`. Fix every reported issue.
Include the check results in the pull request.

## Documentation

- Write documentation, comments, and docstrings in Simplified Technical English (STE).
- Use short sentences. Use one term for each concept.
- Keep exact code strings, identifiers, and external UI labels unchanged.
- Update the docs for every CLI, REST, or MCP change.
- Update `docs/usage.md` and `docs/architecture.md` when the API surface changes.
- Run the Markdown linter after each documentation change.

## Pull requests

Keep each change focused. Add or update tests when needed.
Use a clear commit message. Describe the change and its verification in the pull request.
Link the related issue when one exists.

## Security

Do not report vulnerabilities in a public issue or pull request.
Use the private reporting process in [SECURITY.md](SECURITY.md).

"""Single-shot version bumping (dev tooling, `cti bump-version`).

The version is configured in exactly two files, one per ecosystem:

- src/cti/__init__.py `__version__` — app code version (single source of
  truth; pyproject.toml reads it as a hatch dynamic version, and
  GET /v1/version / MCP get_version report it)
- deploy/helm/cti-vuln-monit/Chart.yaml — chart `version` and `appVersion`
  (image tag pushed to the registry, injected as CTI_IMAGE_TAG)

The architecture doc records releases in its changelog, not in a version field.
"""

from __future__ import annotations

import re
from pathlib import Path

from packaging.version import InvalidVersion, Version

REPO_ROOT = Path(__file__).resolve().parents[2]

INIT = "src/cti/__init__.py"
CHART = "deploy/helm/cti-vuln-monit/Chart.yaml"


def current_versions(root: Path = REPO_ROOT) -> dict:
    """Read the version from both locations."""
    init = (Path(root) / INIT).read_text()
    chart = (Path(root) / CHART).read_text()
    return {
        "app": re.search(r'^__version__ = "([^"]+)"', init, re.M).group(1),
        "chart": re.search(r"^version: (\S+)", chart, re.M).group(1),
        "image": re.search(r'^appVersion: "([^"]+)"', chart, re.M).group(1),
    }


def check_versions(root: Path = REPO_ROOT) -> tuple[bool, dict]:
    """True when the app version and the chart/image version agree."""
    v = current_versions(root)
    checks = {
        "app == chart": v["app"] == v["chart"],
        "chart == image tag": v["chart"] == v["image"].lstrip("v"),
    }
    return all(checks.values()), {**v, **checks, "aligned": all(checks.values())}


def bump_version(new_version: str, root: Path = REPO_ROOT) -> dict:
    """Set the version in both files. Returns the applied version and the files touched."""
    try:
        version = Version(new_version)
    except InvalidVersion as exc:
        raise ValueError(f"invalid version {new_version!r}: {exc}") from exc
    new = str(version)
    root = Path(root)

    def sub(rel: str, pattern: str, repl: str) -> None:
        path = root / rel
        text = path.read_text()
        updated, count = re.subn(pattern, repl, text, count=1, flags=re.M)
        if count == 0:
            raise ValueError(f"version pattern not found in {rel}")
        path.write_text(updated)

    sub(INIT, r'^__version__ = "[^"]+"', f'__version__ = "{new}"')
    sub(CHART, r"^version: \S+", f"version: {new}")
    sub(CHART, r'^appVersion: "[^"]+"', f'appVersion: "v{new}"')
    return {"version": new, "files": [INIT, CHART]}

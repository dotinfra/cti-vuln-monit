"""Tests for `cti bump-version` (src/cti/versioning.py).

The version is configured in exactly two files: src/cti/__init__.py (app)
and deploy/helm/cti-vuln-monit/Chart.yaml (chart version + appVersion image tag).
"""

import pytest

from cti.versioning import bump_version, check_versions

FILES = {
    "src/cti/__init__.py": '__version__ = "0.20.0"\n',
    "deploy/helm/cti-vuln-monit/Chart.yaml": (
        'apiVersion: v2\nname: cti-vuln-monit\nversion: 0.20.0\nappVersion: "v0.20.0"\n'
    ),
}


def make_root(tmp_path):
    for rel, content in FILES.items():
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
    return tmp_path


def test_bump_version_updates_both_files(tmp_path):
    root = make_root(tmp_path)
    out = bump_version("0.21.0", root=root)
    assert out["version"] == "0.21.0"
    assert out["files"] == ["src/cti/__init__.py", "deploy/helm/cti-vuln-monit/Chart.yaml"]
    assert '__version__ = "0.21.0"' in (root / "src/cti/__init__.py").read_text()
    chart = (root / "deploy/helm/cti-vuln-monit/Chart.yaml").read_text()
    assert "version: 0.21.0" in chart
    assert 'appVersion: "v0.21.0"' in chart
    ok, report = check_versions(root)
    assert ok, report


def test_check_versions_detects_misalignment(tmp_path):
    root = make_root(tmp_path)
    (root / "src/cti/__init__.py").write_text('__version__ = "0.19.0"\n')
    ok, report = check_versions(root)
    assert not ok
    assert report["app == chart"] is False


def test_bump_version_rejects_invalid(tmp_path):
    root = make_root(tmp_path)
    with pytest.raises(ValueError):
        bump_version("not-a-version", root=root)


def test_real_repo_versions_are_aligned():
    ok, report = check_versions()
    assert ok, report


def test_cli_bump_version_check(monkeypatch):
    from cti.__main__ import main

    monkeypatch.setattr("sys.argv", ["cti", "bump-version", "--check"])
    with pytest.raises(SystemExit) as exc:
        main()
    assert exc.value.code == 0

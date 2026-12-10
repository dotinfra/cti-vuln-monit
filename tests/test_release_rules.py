"""Release rules enforced in CI.

- Every released version must have a changelog entry (a bump without a
  `### X.Y.Z` entry in docs/architecture.md fails the test suite).
- Every ingestion source must be wired end-to-end: metrics label values,
  a normalize handler, and the `cti run --sources` CLI choices.
- Docs stay in sync with the code: every CLI subcommand, REST route and MCP
  tool must be documented in docs/usage.md (and the API/MCP surface in
  docs/architecture.md section 9) — see test_*_documented below.
- Surface alignment: a feature exposed on one surface (REST / MCP / CLI) must
  stay aligned on the others — see CROSS_SURFACE_FEATURES below.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

USAGE = REPO_ROOT / "docs/usage.md"
ARCH = REPO_ROOT / "docs/architecture.md"

# Features that must exist (and be documented) on every surface at once.
# cli: subcommand in src/cti/__main__.py; rest: route in src/cti/api/routes.py;
# mcp: tool in src/cti/api/mcp.py.
CROSS_SURFACE_FEATURES = [
    {
        "name": "acknowledge an alert",
        "cli": "ack",
        "rest": "/v1/alerts/{alert_id}/ack",
        "mcp": "acknowledge_alert",
    },
    {
        "name": "reload the Tier A inventory",
        "cli": "reload-inventory",
        "rest": "/v1/inventory/reload",
        "mcp": "reload_inventory",
    },
    {
        "name": "list inventory assets",
        "cli": "assets",
        "rest": "/v1/assets",
        "mcp": "list_assets",
    },
    {
        "name": "list active alerts",
        "cli": "alerts",
        "rest": "/v1/alerts",
        "mcp": "list_alerts",
    },
    {
        "name": "get alert detail",
        "cli": "alert",
        "rest": "/v1/alerts/{alert_id}",
        "mcp": "get_alert",
    },
]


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


# ---------------------------------------------------------- doc sync rules


def _usage_text() -> str:
    return USAGE.read_text()


def _arch_text() -> str:
    return ARCH.read_text()


def _route_pattern(path: str) -> str:
    """Regex matching a documented route path: {param} matches any segment."""
    placeholder = path
    for param in re.findall(r"\{[^}]+\}", path):
        placeholder = placeholder.replace(param, "\x00")
    return re.escape(placeholder).replace("\x00", r"[^/\"]+")


def test_cli_subcommands_documented():
    """Every `cti <subcommand>` must be documented in docs/usage.md."""
    main_src = (REPO_ROOT / "src/cti/__main__.py").read_text()
    commands = re.findall(r'add_parser\(\s*"([a-z0-9-]+)"', main_src)
    assert commands, "no CLI subcommand found in __main__.py"
    usage = _usage_text()
    for cmd in commands:
        assert f"cti {cmd}" in usage, (
            f"CLI subcommand 'cti {cmd}' is not documented in docs/usage.md"
        )


def test_rest_routes_documented():
    """Every @router.<method>("/v1/...") route (routes.py + webhooks.py) must
    be documented in docs/usage.md or docs/architecture.md."""
    routes_src = (REPO_ROOT / "src/cti/api/routes.py").read_text() + (
        REPO_ROOT / "src/cti/api/webhooks.py"
    ).read_text()
    routes = re.findall(r'@router\.(?:get|post|put|delete)\(\s*"([^"]+)"', routes_src)
    assert routes, "no REST route found"
    docs = _usage_text() + "\n" + _arch_text()
    for route in routes:
        assert re.search(_route_pattern(route), docs), (
            f"REST route {route} is not documented in docs/usage.md or docs/architecture.md"
        )


def test_mcp_tools_documented():
    """Every @mcp.tool() must be documented in docs/usage.md AND in the MCP
    list of docs/architecture.md (section 9)."""
    mcp_src = (REPO_ROOT / "src/cti/api/mcp.py").read_text()
    tools = re.findall(r"@mcp\.tool\(\)\s*\n\s*def (\w+)\(", mcp_src)
    assert tools, "no MCP tool found in mcp.py"
    usage, arch = _usage_text(), _arch_text()
    for tool in tools:
        assert tool in usage, f"MCP tool {tool}() is not documented in docs/usage.md"
        assert tool in arch, (
            f"MCP tool {tool}() is not in the MCP list of docs/architecture.md"
        )


def test_cross_surface_features_aligned():
    """Features in CROSS_SURFACE_FEATURES must exist in the code of every
    surface (CLI / REST / MCP) and be documented in docs/usage.md."""
    main_src = (REPO_ROOT / "src/cti/__main__.py").read_text()
    routes_src = (REPO_ROOT / "src/cti/api/routes.py").read_text()
    mcp_src = (REPO_ROOT / "src/cti/api/mcp.py").read_text()
    usage = _usage_text()
    for feature in CROSS_SURFACE_FEATURES:
        name = feature["name"]
        cli_token = f'"{feature["cli"]}"'
        assert cli_token in main_src, (
            f"{name}: CLI subcommand {feature['cli']!r} missing in __main__.py"
        )
        assert feature["rest"] in routes_src, (
            f"{name}: REST route {feature['rest']} missing in routes.py"
        )
        assert f"def {feature['mcp']}(" in mcp_src, (
            f"{name}: MCP tool {feature['mcp']}() missing in mcp.py"
        )
        assert f"cti {feature['cli']}" in usage, f"{name}: CLI form not documented in usage.md"
        assert feature["rest"].split("{")[0] in usage, (
            f"{name}: REST form not documented in usage.md"
        )
        assert feature["mcp"] in usage, f"{name}: MCP form not documented in usage.md"

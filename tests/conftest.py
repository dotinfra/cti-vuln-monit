"""Shared test configuration: isolated CTI_ environment before any cti import."""

import os
import tempfile

_TEST_DB = os.path.join(tempfile.gettempdir(), "cti-vuln-monit-tests.db")

_FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")

os.environ.setdefault("CTI_SQLITE_PATH", _TEST_DB)
os.environ.setdefault("CTI_API_TOKEN", "test-token")
os.environ.setdefault("CTI_WEBHOOK_SECRET", "test-secret")
os.environ.setdefault("CTI_SCHEDULER_ENABLED", "false")
os.environ.setdefault("CTI_SMTP_HOST", "")
os.environ.setdefault("CTI_MISTRAL_API_KEY", "")
# Tier A config for tests: fixtures mirror the chart values (tierA block)
os.environ.setdefault("CTI_INVENTORY_PATH", os.path.join(_FIXTURES, "inventory.yaml"))
os.environ.setdefault("CTI_RULES_PATH", os.path.join(_FIXTURES, "rules"))

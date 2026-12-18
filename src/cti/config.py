"""Environment-based configuration (pydantic-settings). CTI_ prefix, per PRD NFR-3."""

from functools import lru_cache

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="CTI_", env_file=".env", extra="ignore")

    # Core
    sqlite_path: str = "/data/cti.db"
    # Empty default: an unset CTI_API_TOKEN fails closed (every request gets
    # 401, see api/auth.py). The formerly shipped default "change-me" is refused
    # by the validator below — a publicly known secret must never boot.
    api_token: str = ""
    scheduler_enabled: bool = True
    # Tier A configuration. In the pod, inventory.yaml and rules/ are mounted at
    # /app by the Helm ConfigMap and these paths are set via CTI_INVENTORY_PATH /
    # CTI_RULES_PATH. Locally (repo root), the defaults below are used; extract
    # the Tier A files from the chart values with yq (see README).
    inventory_path: str = "inventory.yaml"
    rules_path: str = "rules"

    # NVD API 2.0 (FR-1): raises the rate limit from 5 to 50 requests/hour
    nvd_api_key: str | None = None

    # GitHub API (GHSA search, cvelistV5 commits): raises the rate limit from
    # 60 requests/hour anonymous to 5000 with a token
    github_token: str | None = None

    # Fallback Ubuntu release codename for the OVAL connector when no inventory
    # asset declares os: {family: ubuntu, release: <codename>}. The releases
    # actually fetched are the union of the inventory declarations.
    ubuntu_release: str = "resolute"

    # Webhooks (FR-9). Empty default fails closed (verify_signature_any rejects
    # everything when every secret is empty); "change-me" is refused below.
    webhook_secret: str = ""
    webhook_secret_previous: str | None = None
    webhook_timestamp_window: int = 300

    # AI analyzer (FR-11) — Mistral Pro subscription
    mistral_api_key: str | None = None
    # 1M context is enough for the analyzer prompts (description truncated to 2000 chars)
    mistral_model: str = "mistral-5-nano"
    mistral_reasoning_effort: str | None = "high"
    ai_daily_token_budget: int = 400_000

    @field_validator("api_token", "webhook_secret")
    @classmethod
    def _refuse_shipped_default(cls, value: str) -> str:
        # Security (Sunfire review): the value "change-me" used to be the
        # shipped default for both secrets; a deployment that kept it ran with
        # a publicly known credential. Refuse it whatever the source (env,
        # .env file, code).
        if value == "change-me":
            raise ValueError(
                "CTI_API_TOKEN / CTI_WEBHOOK_SECRET must not be the shipped default "
                "'change-me' — set a strong secret"
            )
        return value

    @field_validator("mistral_reasoning_effort", mode="before")
    @classmethod
    def _normalize_reasoning_effort(cls, value):
        if value is None or value == "":
            return None
        value = str(value).strip().lower()
        if value not in ("none", "low", "high", "max"):
            raise ValueError("mistral_reasoning_effort must be 'none', 'low', 'high' or 'max'")
        return value

    # Object Storage (Tier C) — Scaleway S3-compatible, Paris region
    s3_endpoint: str = "https://s3.fr-par.scw.cloud"
    s3_bucket: str = "cti-vuln-monit"
    s3_access_key: str | None = None
    s3_secret_key: str | None = None
    archive_prefix: str = "archive"
    snapshot_enabled: bool = True
    snapshot_schedule: str = "30 3 * * *"
    snapshot_prefix: str = "snapshots"
    snapshot_retention: int = 30

    # Notifications (FR-6) — email via the Scaleway Transactional Email (TEM) relay:
    # host smtp.tem.scaleway.com, port 587 (STARTTLS mandatory), smtp_user = Scaleway
    # Project ID owning the TEM domain, smtp_password = secret key of an IAM API key
    # allowed to send. email_from must be an address on the TEM-validated domain.
    smtp_host: str | None = None
    smtp_port: int = 587
    # false (default): STARTTLS upgrade on port 587. true: implicit TLS via
    # SMTP_SSL, typically port 2465 (no starttls call).
    smtp_secure: bool = False
    smtp_user: str | None = None
    smtp_password: str | None = None
    email_from: str = "cti-vuln-monit@localhost"
    email_to: list[str] = []

    # Notifications (FR-6) — SMS. Default provider: Free Mobile "Notifications par SMS"
    # (delivers to the subscriber's own line; user = account login, password = API key).
    sms_provider: str = "free"  # free | generic
    sms_user: str | None = None
    sms_password: str | None = None
    sms_free_endpoint: str = "https://smsapi.free-mobile.fr/sendmsg"
    sms_base_url: str | None = None  # generic provider only
    sms_from: str | None = None  # generic provider only
    sms_to: str | None = None  # generic provider only

    # MCP server (FR-8) — allowed Host header values for the streamable HTTP
    # endpoint (DNS-rebinding protection). Empty disables the check (testing).
    mcp_allowed_hosts: list[str] = []

    # Observability (NFR-4) — push of business metrics to Scaleway Cockpit
    # (Prometheus remote write, see src/cti/metrics.py). CTI_COCKPIT_PUSH_URL is
    # the push URL of the Cockpit metrics data source (Scaleway console: Cockpit >
    # Data sources > metrics), e.g.
    # https://<data-source-id>.metrics.cockpit.fr-par.scw.cloud/api/v1/push
    # Auth is by IAM API key (the Cockpit token resource is deprecated in favor
    # of IAM authentication): each push request sends CTI_COCKPIT_SECRET_KEY in
    # the X-Auth-Token header, the only scheme the Cockpit push endpoint accepts
    # (see CockpitPusher in src/cti/metrics.py); access key and project id are
    # accepted for reference but not sent. All empty (default): push disabled,
    # GET /metrics stays available for scraping.
    cockpit_push_url: str | None = None
    cockpit_access_key: str | None = None
    cockpit_secret_key: str | None = None
    cockpit_project_id: str | None = None
    cockpit_push_interval_seconds: int = 60

    # Poll cadences (NFR-1)
    poll_certfr_minutes: int = 15
    poll_nvd_minutes: int = 30
    poll_osv_minutes: int = 120

    # Version reporting (GET /v1/version, MCP get_version): the Helm chart injects
    # CTI_IMAGE_TAG (= .Chart.AppVersion, the pushed image tag) and CTI_CHART_VERSION
    # (= .Chart.Version). The app code version is cti.__version__ (pyproject).
    image_tag: str = ""
    chart_version: str = ""

    # SBOM URL fetch (POST /v1/sbom with {"url": "..."}): allowlist of full URLs
    # (exact string match) the server is allowed to fetch SBOMs from (SSRF
    # protection: only the configured string is ever fetched). Empty (default)
    # disables URL-based ingestion; direct JSON uploads are unaffected.
    # Fetched hosts must still resolve to public IPs (see api/ssrf.py).
    sbom_url_allowlist: list[str] = []

    # Inventory hot-reload scope (POST /v1/inventory/reload): only vulnerabilities
    # with an existing match, updated within this window, or KEV/CERT-FR flagged
    # are re-correlated synchronously. 0 = full re-correlation (slow on large DBs).
    # Older untouched CVEs are re-evaluated anyway by each pipeline run as the
    # sources re-report them.
    rematch_window_days: int = 30


@lru_cache
def get_settings() -> Settings:
    return Settings()

"""Runtime configuration, read from environment variables only.

Optionally loads apps/api/.env.local (gitignored) for local secrets.
Real environment variables always take precedence over .env.local values.
Secrets (LLM keys, NVD key) are server-side only and never exposed via the API.
"""
import ipaddress
import os
from pathlib import Path
from urllib.parse import urlparse


def _load_dotenv_local():
    """Load KEY=VALUE lines from apps/api/.env.local into os.environ (no override)."""
    try:
        path = Path(__file__).resolve().parent.parent / ".env.local"
        if not path.exists():
            return
        for raw in path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, val = line.partition("=")
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = val
    except Exception:
        # A malformed local env file must never crash startup; env vars still work.
        pass


_load_dotenv_local()

# Runtime overrides set from the dashboard (persisted in the app_settings DB
# table by adminops). They win over env vars for the keys listed, so an
# operator can reconfigure proxy/LLM/auth policy without restarting or
# editing files. Settings are re-read on every get_settings() call.
_RUNTIME_OVERRIDES: dict = {}

# env var name -> Settings attribute
OVERRIDABLE = {
    "TRACE_PROXY_URL": "trace_proxy_url",
    "TRACE_TOR_SOCKS_URL": "trace_tor_socks_url",
    "TRACE_USE_DOH": "trace_use_doh",
    "LLM_PROVIDER": "llm_provider",
    "LLM_BASE_URL": "llm_base_url",
    "LLM_API_KEY": "llm_api_key",
    "LLM_MODEL": "llm_model",
    "LLM_MODEL_FAST": "llm_model_fast",
    "LLM_MODEL_SMART": "llm_model_smart",
    "NVD_API_KEY": "nvd_api_key",
    "CORS_ORIGINS": "cors_origins",
    "SESSION_TTL_HOURS": "session_ttl_hours",
    "LOGIN_MAX_FAILED": "login_max_failed",
    "LOGIN_WINDOW_MINUTES": "login_window_minutes",
    "WORKER_INTERVAL_MINUTES": "worker_interval_minutes",
    "TOR_AUTOSTART": "tor_autostart",
    "TRACE_HOST_PROBE": "host_probe_enabled",
    "HIBP_API_KEY": "hibp_api_key",
    "VT_API_KEY": "vt_api_key",
    "RATE_LIMIT_PER_MIN": "rate_limit_per_min",
    "RETENTION_DAYS": "retention_days",
    "BACKUP_ENABLED": "backup_enabled",
    "SMTP_HOST": "smtp_host",
    "SMTP_PORT": "smtp_port",
    "SMTP_USERNAME": "smtp_username",
    "SMTP_PASSWORD": "smtp_password",
    "SMTP_FROM": "smtp_from",
    "SMTP_TLS": "smtp_tls",
    "LLM_FALLBACK_PROVIDER": "llm_fallback_provider",
    "SCIM_TOKEN": "scim_token",
    "SCIM_DEFAULT_WORKSPACE_ID": "scim_default_workspace_id",
    "OIDC_ISSUER": "oidc_issuer",
    "OIDC_CLIENT_ID": "oidc_client_id",
    "OIDC_CLIENT_SECRET": "oidc_client_secret",
    "FRONTEND_ORIGIN": "frontend_origin",
    "OUTBOUND_PER_HOST_PER_MIN": "outbound_per_host_per_min",
    "OUTBOUND_BURST": "outbound_burst",
    "TRACE_ACTIVE_SCOPE": "active_scope",
}


def set_runtime_overrides(values: dict):
    _RUNTIME_OVERRIDES.clear()
    for k, v in (values or {}).items():
        if k in OVERRIDABLE and v not in (None, ""):
            _RUNTIME_OVERRIDES[k] = v


def get_runtime_overrides() -> dict:
    return dict(_RUNTIME_OVERRIDES)


def _ov(key, env_val):
    return _RUNTIME_OVERRIDES.get(key, env_val)


def _int_env(name, default):
    try:
        return int(os.getenv(name, "") or default)
    except (TypeError, ValueError):
        return default


class Settings:
    def __init__(self):
        self.database_url = os.getenv("DATABASE_URL", "sqlite:///./trace.db")
        self.cors_origins = [
            o.strip()
            for o in os.getenv(
                "CORS_ORIGINS",
                "http://localhost:3000,http://127.0.0.1:3000,"
                "http://localhost:3100,http://127.0.0.1:3100,"
            "http://localhost:3101,http://127.0.0.1:3101,"
            "http://localhost:3001,http://127.0.0.1:3001",
            ).split(",")
            if o.strip()
        ]
        # LLM gateway (OpenAI-compatible chat completions)
        self.llm_provider = os.getenv("LLM_PROVIDER", "").strip().lower()
        self.llm_base_url = os.getenv("LLM_BASE_URL", "").strip().rstrip("/")
        self.llm_api_key = os.getenv("LLM_API_KEY", "").strip()
        self.llm_model = os.getenv("LLM_MODEL", "").strip()
        self.llm_model_fast = os.getenv("LLM_MODEL_FAST", "").strip()
        self.llm_model_smart = os.getenv("LLM_MODEL_SMART", "").strip()
        self.nvd_api_key = os.getenv("NVD_API_KEY", "").strip()
        # Optional operator keys for BYO-key adapters (hibp_breach,
        # virustotal). Core platform works fully without them; sources
        # report "unavailable: not configured" instead of failing.
        self.hibp_api_key = os.getenv("HIBP_API_KEY", "").strip()
        self.vt_api_key = os.getenv("VT_API_KEY", "").strip()
        # IP concealment: clearnet collectors route via this proxy when set
        # (http://, https:// or socks5://host:port). Empty = direct connection
        # (operator IP visible to targets — /api/v1/egress reports this honestly).
        self.trace_proxy_url = os.getenv("TRACE_PROXY_URL", "").strip()
        # Tor SOCKS endpoint used exclusively for .onion (dark web) collection.
        self.trace_tor_socks_url = os.getenv(
            "TRACE_TOR_SOCKS_URL", "socks5h://127.0.0.1:9050").strip()
        # DNS-over-HTTPS (Cloudflare) via the proxy-aware HTTP client. Enabled
        # automatically whenever a proxy is configured (direct DNS would leak
        # lookups to the local resolver/ISP despite proxied HTTP).
        self.trace_use_doh = os.getenv("TRACE_USE_DOH", "").strip().lower() in (
            "1", "true", "yes")
        # Auth hardening
        self.session_ttl_hours = _int_env("SESSION_TTL_HOURS", 168)
        self.login_max_failed = _int_env("LOGIN_MAX_FAILED", 10)
        self.login_window_minutes = _int_env("LOGIN_WINDOW_MINUTES", 15)
        # Default ON (60 min): scheduled monitoring + job queue run out of the
        # box; set WORKER_INTERVAL_MINUTES=0 to disable the scheduler.
        self.worker_interval_minutes = _int_env("WORKER_INTERVAL_MINUTES", 60)
        self.tor_autostart = os.getenv("TOR_AUTOSTART", "").strip().lower() in ("1", "true", "yes")
        # Active TCP host probing (bounded common ports, public IPs only).
        # Default ON; TRACE_HOST_PROBE=0 (or the dashboard toggle) disables
        # it. While a concealment proxy is configured, probes tunnel
        # through it (SOCKS5/HTTP CONNECT) — never direct (fail-closed).
        self.host_probe_enabled = os.getenv(
            "TRACE_HOST_PROBE", "1").strip().lower() not in ("0", "false", "no", "off")
        self.rate_limit_per_min = _int_env("RATE_LIMIT_PER_MIN", 600)
        self.retention_days = _int_env("RETENTION_DAYS", 0)
        self.backup_enabled = os.getenv("BACKUP_ENABLED", "").strip().lower() in ("1", "true", "yes")
        self.smtp_host = os.getenv("SMTP_HOST", "").strip()
        self.smtp_port = _int_env("SMTP_PORT", 587)
        self.smtp_username = os.getenv("SMTP_USERNAME", "").strip()
        self.smtp_password = os.getenv("SMTP_PASSWORD", "").strip()
        self.smtp_from = os.getenv("SMTP_FROM", "").strip()
        self.smtp_tls = os.getenv("SMTP_TLS", "1").strip().lower() in ("1", "true", "yes")
        self.llm_fallback_provider = os.getenv("LLM_FALLBACK_PROVIDER", "").strip().lower()
        self.scim_token = os.getenv("SCIM_TOKEN", "").strip()
        self.scim_default_workspace_id = os.getenv("SCIM_DEFAULT_WORKSPACE_ID", "").strip()
        self.oidc_issuer = os.getenv("OIDC_ISSUER", "").strip().rstrip("/")
        self.oidc_client_id = os.getenv("OIDC_CLIENT_ID", "").strip()
        self.oidc_client_secret = os.getenv("OIDC_CLIENT_SECRET", "").strip()
        self.frontend_origin = os.getenv(
            "FRONTEND_ORIGIN", "http://localhost:3000").strip().rstrip("/")
        # Outbound politeness: per-host token bucket (0 disables the bucket)
        # and burst allowance; per-host Crawl-delay is learned from robots.txt.
        self.outbound_per_host_per_min = _int_env("OUTBOUND_PER_HOST_PER_MIN", 30)
        self.outbound_burst = _int_env("OUTBOUND_BURST", 5)
        # Active-probing authorization allowlist: comma-separated domains
        # (example.com authorizes apex + subdomains), wildcard subdomains
        # (*.example.com), CIDRs (203.0.113.0/24), or "*" for all public
        # targets. Empty/unset denies active sources by default.
        self.active_scope = os.getenv("TRACE_ACTIVE_SCOPE", "").strip()
        # Dashboard runtime overrides (DB-backed) win over env/file values.
        for _key, _attr in OVERRIDABLE.items():
            if _key not in _RUNTIME_OVERRIDES:
                continue
            _val = _RUNTIME_OVERRIDES[_key]
            if _attr in ("trace_use_doh", "backup_enabled", "smtp_tls", "tor_autostart", "host_probe_enabled"):
                _val = str(_val).strip().lower() in ("1", "true", "yes")
            elif _attr in ("session_ttl_hours", "login_max_failed",
                           "login_window_minutes", "worker_interval_minutes",
                           "rate_limit_per_min", "retention_days", "smtp_port",
                           "outbound_per_host_per_min", "outbound_burst"):
                try:
                    _val = int(_val)
                except (TypeError, ValueError):
                    continue
            elif _attr == "cors_origins":
                _val = [o.strip() for o in str(_val).split(",") if o.strip()]
            elif _attr in ("llm_base_url", "oidc_issuer", "frontend_origin"):
                _val = str(_val).strip().rstrip("/")
            elif _attr == "llm_provider":
                _val = str(_val).strip().lower()
            else:
                _val = str(_val).strip()
            setattr(self, _attr, _val)


# Provider defaults: base_url for OpenAI-compatible chat completions endpoints.
PROVIDER_DEFAULTS = {
    "openai": {"base_url": "https://api.openai.com/v1", "model": "gpt-4o-mini"},
    "anthropic": {
        "base_url": "https://api.anthropic.com/v1",
        "model": "claude-3-5-sonnet-20241022",
    },
    "openrouter": {
        "base_url": "https://openrouter.ai/api/v1",
        "model": "openai/gpt-4o-mini",
    },
    "ollama": {"base_url": "http://localhost:11434/v1", "model": "llama3.1"},
    "opencode-go": {
        "base_url": "https://opencode.ai/zen/go/v1",
        "model": "muse-ember-1.1-free",
    },
}


def get_settings() -> Settings:
    return Settings()


# ----------------------- Active probing scope allowlist -----------------------
# TRACE_ACTIVE_SCOPE entries (comma-separated, case-insensitive):
#   example.com      -> authorizes example.com and *.example.com
#   *.example.com    -> authorizes subdomains only (not the apex)
#   203.0.113.0/24   -> authorizes IPs in the CIDR (IPv4 or IPv6)
#   203.0.113.7      -> authorizes that single IP
#   *                -> authorizes every public target
# Empty/unset denies active sources (secure default).

def _norm_scope_host(value) -> str:
    return str(value or "").strip().lower().rstrip(".")


def _scope_entries(scope=None):
    if scope is None:
        try:
            scope = get_settings().active_scope
        except Exception:
            scope = os.getenv("TRACE_ACTIVE_SCOPE", "")
    return [e.strip().lower() for e in str(scope or "").split(",") if e.strip()]


def active_scope_configured(scope=None) -> bool:
    return bool(_scope_entries(scope))


def scope_allows_domain(domain, scope=None) -> bool:
    target = _norm_scope_host(domain)
    if not target or target.startswith("["):
        return False
    for entry in _scope_entries(scope):
        if entry == "*":
            return True
        if "/" in entry:
            continue
        if entry.startswith("*."):
            base = entry[2:].rstrip(".")
            if base and target != base and target.endswith("." + base):
                return True
        else:
            base = entry.rstrip(".")
            if base and (target == base or target.endswith("." + base)):
                return True
    return False


def scope_allows_ip(ip_str, scope=None) -> bool:
    raw = _norm_scope_host(ip_str)
    if raw.startswith("[") and raw.endswith("]"):
        raw = raw[1:-1]
    if not raw:
        return False
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError:
        return False
    for entry in _scope_entries(scope):
        if entry == "*":
            return True
        try:
            if "/" in entry:
                net = ipaddress.ip_network(entry, strict=False)
                if ip.version == net.version and ip in net:
                    return True
            else:
                if ipaddress.ip_address(entry) == ip:
                    return True
        except ValueError:
            continue
    return False


def active_scope_allows(target, scope=None) -> bool:
    """True if `target` (domain or IP literal, optionally a URL/host:port)
    is authorized by the configured active-probing scope."""
    raw = str(target or "").strip()
    if not raw:
        return False
    if "://" in raw:
        try:
            raw = urlparse(raw).hostname or ""
        except Exception:
            return False
    raw = raw.strip()
    if raw.startswith("[") and "]" in raw:
        raw = raw[1:raw.index("]")]
    elif raw.count(":") == 1 and raw.rsplit(":", 1)[1].isdigit():
        raw = raw.rsplit(":", 1)[0]
    raw = _norm_scope_host(raw)
    if not raw:
        return False
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError:
        return scope_allows_domain(raw, scope=scope)
    return scope_allows_ip(str(ip), scope=scope)

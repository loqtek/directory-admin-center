"""Runtime configuration, read from environment variables (see .env.example)."""
import os


def _bool(name: str, default: bool) -> bool:
    v = os.environ.get(name)
    if v is None or v == "":
        return default
    return v.strip().lower() in ("1", "true", "yes", "on")


DATA_DIR = os.environ.get("DATA_DIR", "/data")
STATIC_DIR = os.environ.get("STATIC_DIR", "/app/static")

# Session handling
SESSION_IDLE_MINUTES = int(os.environ.get("SESSION_IDLE_MINUTES", "30"))
SESSION_MAX_HOURS = int(os.environ.get("SESSION_MAX_HOURS", "10"))

# Optional bootstrap of the first domain controller(s) from the environment.
# AD_DOMAIN=corp.example.com
# AD_DCS=dc1.corp.example.com,dc2.corp.example.com
AD_DOMAIN = os.environ.get("AD_DOMAIN", "").strip()
AD_DCS = [h.strip() for h in os.environ.get("AD_DCS", "").split(",") if h.strip()]
AD_DC_TYPE = os.environ.get("AD_DC_TYPE", "samba").strip().lower()  # samba | windows
AD_LDAP_PORT = int(os.environ.get("AD_LDAP_PORT", "636"))
AD_USE_SSL = _bool("AD_USE_SSL", True)
AD_START_TLS = _bool("AD_START_TLS", False)
AD_VERIFY_TLS = _bool("AD_VERIFY_TLS", False)

# Extra AD groups (by name or DN) whose members may sign in, in addition to
# Domain Admins / Enterprise Admins / BUILTIN\Administrators.
EXTRA_ADMIN_GROUPS = [g.strip() for g in os.environ.get("EXTRA_ADMIN_GROUPS", "").split(";") if g.strip()]

LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO")

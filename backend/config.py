"""Application configuration for Cyber Black LogX Flask backend."""

import os
from pathlib import Path
from dotenv import load_dotenv

# Load environment variables from the project root .env file
ROOT_DIR = Path(__file__).resolve().parent.parent
ENV_PATH = ROOT_DIR / ".env"
load_dotenv(dotenv_path=ENV_PATH)


class BaseConfig:
    """Shared base configuration."""

    PROJECT_NAME = "Cyber Black LogX"
    PROJECT_TITLE = (
        "Intelligent Security Log Analysis and Incident Recommendation System "
        "Using Decision Tree and Random Forest"
    )
    PROJECT_DESCRIPTION = (
        "Machine-learning-based security log analysis and incident recommendation "
        "platform designed to assist SOC analysts in identifying suspicious "
        "activities, assessing security risks, investigating incidents, and "
        "receiving actionable security recommendations."
    )
    PHASE = "Phase 01 - Project Foundation & Architecture"

    FRONTEND_URL = os.getenv("FRONTEND_URL", "http://localhost:5173")
    BACKEND_URL = os.getenv("BACKEND_URL", "http://localhost:5000")

    SUPABASE_URL = os.getenv("SUPABASE_URL", "").strip()
    SUPABASE_SECRET_KEY = os.getenv("SUPABASE_SECRET_KEY", "").strip()
    SUPABASE_SERVICE_ROLE_KEY = os.getenv("SUPABASE_SERVICE_ROLE_KEY", "").strip()
    SUPABASE_KEY = SUPABASE_SECRET_KEY or SUPABASE_SERVICE_ROLE_KEY

    VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
    ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "").strip()
    THREAT_INTEL_CACHE_TTL_HOURS = int(os.getenv("THREAT_INTEL_CACHE_TTL_HOURS", "24"))
    THREAT_INTEL_AUTO_ENRICH_LIMIT = int(os.getenv("THREAT_INTEL_AUTO_ENRICH_LIMIT", "15"))
    THREAT_INTEL_REQUEST_TIMEOUT = int(os.getenv("THREAT_INTEL_REQUEST_TIMEOUT", "10"))

    # SEC-02: Enforce 105 MB request-body cap at Flask/Werkzeug level
    MAX_CONTENT_LENGTH = int(os.getenv("MAX_CONTENT_LENGTH", str(105 * 1024 * 1024)))

    # SEC-04: Configurable persistent storage roots for logs and avatars
    UPLOAD_ROOT = os.getenv("UPLOAD_ROOT", "").strip()
    AVATAR_UPLOAD_ROOT = os.getenv("AVATAR_UPLOAD_ROOT", "").strip()

    DEBUG = False
    TESTING = False


class DevelopmentConfig(BaseConfig):
    """Development environment configuration."""

    DEBUG = os.getenv("FLASK_DEBUG", "true").lower() == "true"


class ProductionConfig(BaseConfig):
    """Production environment configuration."""

    DEBUG = False


class TestingConfig(BaseConfig):
    """Testing environment configuration."""

    TESTING = True
    DEBUG = False


CONFIG_MAP = {
    "development": DevelopmentConfig,
    "production": ProductionConfig,
    "testing": TestingConfig,
}


def get_config(config_name: str | None = None):
    """Return the configuration class for the requested environment."""
    env = config_name or os.getenv("FLASK_ENV", "development").lower()
    return CONFIG_MAP.get(env, DevelopmentConfig)


def validate_config(config_obj) -> dict:
    """Validate required configuration without exposing secret values.

    Returns a status dictionary indicating which non-secret settings are present
    and whether Supabase credentials are configured.
    """
    def _get_val(key: str) -> str:
        if isinstance(config_obj, dict):
            return str(config_obj.get(key, "") or "")
        return str(getattr(config_obj, key, "") or "")

    missing_supabase = []
    if not _get_val("SUPABASE_URL"):
        missing_supabase.append("SUPABASE_URL")
    if not (_get_val("SUPABASE_SECRET_KEY") or _get_val("SUPABASE_SERVICE_ROLE_KEY")):
        missing_supabase.append("SUPABASE_SECRET_KEY / SUPABASE_SERVICE_ROLE_KEY")

    return {
        "frontend_url_configured": bool(_get_val("FRONTEND_URL")),
        "supabase_configured": len(missing_supabase) == 0,
        "missing_supabase_vars": missing_supabase,
    }

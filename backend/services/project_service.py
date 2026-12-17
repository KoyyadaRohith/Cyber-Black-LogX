"""Business logic services for Phase 01 foundation endpoints."""

from datetime import datetime, timezone
from flask import current_app
from config import validate_config
from database.supabase_client import get_supabase_client, is_supabase_configured


def get_health_status() -> dict:
    """Build the backend health status payload."""
    validation = validate_config(current_app.config)
    return {
        "status": "ok",
        "service": "cyber-black-logx-backend",
        "phase": current_app.config.get("PHASE"),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "supabase_configured": validation["supabase_configured"],
    }


def get_database_health_status() -> tuple[dict, int]:
    """Safely check Supabase connectivity and schema readiness without exposing secrets."""
    if not is_supabase_configured():
        return (
            {
                "status": "unavailable",
                "supabase_configured": False,
                "database_connected": False,
                "schema_ready": False,
                "detail": "Supabase credentials are not configured.",
            },
            503,
        )

    client = get_supabase_client()
    if client is None:
        return (
            {
                "status": "unavailable",
                "supabase_configured": False,
                "database_connected": False,
                "schema_ready": False,
                "detail": "Supabase client could not be initialized.",
            },
            503,
        )

    try:
        client.table("profiles").select("id").limit(1).execute()
        return (
            {
                "status": "ok",
                "supabase_configured": True,
                "database_connected": True,
                "schema_ready": True,
            },
            200,
        )
    except Exception as exc:
        msg = str(exc)
        code = getattr(exc, "code", None)
        schema_missing = code == "PGRST205" or "PGRST205" in msg or "schema cache" in msg.lower()
        permission_denied = code == "42501" or "42501" in msg or "permission denied" in msg.lower()

        if schema_missing:
            return (
                {
                    "status": "degraded",
                    "supabase_configured": True,
                    "database_connected": True,
                    "schema_ready": False,
                    "error_code": "PGRST205",
                    "detail": "Connected to Supabase, but application tables are not migrated yet.",
                },
                503,
            )

        if permission_denied:
            return (
                {
                    "status": "degraded",
                    "supabase_configured": True,
                    "database_connected": True,
                    "schema_ready": False,
                    "error_code": "42501",
                    "detail": (
                        "Connected to Supabase and table exists, but database role lacks "
                        "table privileges (execute 003_role_grants.sql and 010_role_grants_phase09.sql in Supabase SQL Editor)."
                    ),
                },
                503,
            )

        if code is not None:
            return (
                {
                    "status": "degraded",
                    "supabase_configured": True,
                    "database_connected": True,
                    "schema_ready": False,
                    "error_code": str(code),
                    "detail": "Connected to Supabase, but database query returned an API error.",
                },
                503,
            )

        return (
            {
                "status": "unavailable",
                "supabase_configured": True,
                "database_connected": False,
                "schema_ready": False,
                "detail": "Unable to reach Supabase database.",
            },
            503,
        )


def get_project_info() -> dict:
    """Build the project metadata payload."""
    return {
        "name": current_app.config.get("PROJECT_NAME"),
        "title": current_app.config.get("PROJECT_TITLE"),
        "description": current_app.config.get("PROJECT_DESCRIPTION"),
        "phase": current_app.config.get("PHASE"),
    }

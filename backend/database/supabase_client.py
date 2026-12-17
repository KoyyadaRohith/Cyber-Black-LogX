"""Supabase Python SDK client configuration for the Flask backend.

Uses SUPABASE_URL and SUPABASE_SECRET_KEY (with backward compatibility for
SUPABASE_SERVICE_ROLE_KEY) from backend environment variables.
Never expose secret/service-role keys to the frontend.
"""

import os
from typing import Optional
from supabase import Client, ClientOptions, create_client

_supabase_client: Optional[Client] = None


def _get_client_options() -> ClientOptions:
    """Build Supabase ClientOptions with an explicit PostgREST request timeout."""
    raw = os.getenv("SUPABASE_TIMEOUT_SECONDS", "15").strip()
    try:
        timeout = max(3.0, min(float(raw), 120.0))
    except ValueError:
        timeout = 15.0
    return ClientOptions(postgrest_client_timeout=timeout)


def _get_backend_supabase_key() -> str:
    """Return SUPABASE_SECRET_KEY or fall back to SUPABASE_SERVICE_ROLE_KEY."""
    return (
        os.getenv("SUPABASE_SECRET_KEY", "").strip()
        or os.getenv("SUPABASE_SERVICE_ROLE_KEY", "").strip()
    )


def _get_public_supabase_key() -> str:
    """Return publishable/anon key for user-facing Supabase Auth calls."""
    return (
        os.getenv("SUPABASE_PUBLISHABLE_KEY", "").strip()
        or os.getenv("SUPABASE_ANON_KEY", "").strip()
        or _get_backend_supabase_key()
    )


def is_supabase_configured() -> bool:
    """Return True if both Supabase URL and backend secret/service-role key are set."""
    url = os.getenv("SUPABASE_URL", "").strip()
    key = _get_backend_supabase_key()
    return bool(url and key)


def get_supabase_client() -> Optional[Client]:
    """Return a singleton Supabase client, or None if credentials are not set."""
    global _supabase_client

    if _supabase_client is not None:
        return _supabase_client

    url = os.getenv("SUPABASE_URL", "").strip()
    key = _get_backend_supabase_key()

    if not url or not key:
        return None

    _supabase_client = create_client(url, key, options=_get_client_options())
    return _supabase_client


def create_supabase_auth_client() -> Optional[Client]:
    """Return a non-cached Supabase client for isolated user auth operations."""
    url = os.getenv("SUPABASE_URL", "").strip()
    key = _get_public_supabase_key()
    if not url or not key:
        return None
    return create_client(url, key, options=_get_client_options())


def reset_supabase_client() -> None:
    """Reset the cached singleton client (primarily for testing)."""
    global _supabase_client
    _supabase_client = None

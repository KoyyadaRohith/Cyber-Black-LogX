"""Regression tests for Supabase Python SDK client initialization and ClientOptions compatibility."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest

from database import supabase_client


def test_client_options_has_sdk_required_attributes_and_timeout(monkeypatch):
    """_get_client_options() must return SDK-compatible ClientOptions with storage and timeout."""
    monkeypatch.setenv("SUPABASE_TIMEOUT_SECONDS", "20")
    opts = supabase_client._get_client_options()
    assert hasattr(opts, "storage")
    assert hasattr(opts, "postgrest_client_timeout")
    assert opts.postgrest_client_timeout == 20.0

    # Invalid timeout falls back to 15.0s
    monkeypatch.setenv("SUPABASE_TIMEOUT_SECONDS", "not-a-number")
    opts_default = supabase_client._get_client_options()
    assert opts_default.postgrest_client_timeout == 15.0


def test_get_supabase_client_initializes_real_sdk_and_reuses_singleton(monkeypatch):
    """get_supabase_client() initializes without ClientOptions.storage AttributeError and caches singleton."""
    supabase_client.reset_supabase_client()
    monkeypatch.setenv("SUPABASE_URL", "https://example.supabase.co")
    monkeypatch.setenv("SUPABASE_SECRET_KEY", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIn0.sig")
    monkeypatch.setenv("SUPABASE_TIMEOUT_SECONDS", "15")

    c1 = supabase_client.get_supabase_client()
    c2 = supabase_client.get_supabase_client()
    assert c1 is not None
    assert c1 is c2

    auth_client = supabase_client.create_supabase_auth_client()
    assert auth_client is not None
    assert auth_client is not c1

    supabase_client.reset_supabase_client()


def test_get_supabase_client_returns_none_when_unconfigured(monkeypatch):
    """Unconfigured env returns None cleanly without raising."""
    supabase_client.reset_supabase_client()
    monkeypatch.delenv("SUPABASE_URL", raising=False)
    monkeypatch.delenv("SUPABASE_SECRET_KEY", raising=False)
    monkeypatch.delenv("SUPABASE_SERVICE_ROLE_KEY", raising=False)
    assert supabase_client.get_supabase_client() is None
    assert supabase_client.create_supabase_auth_client() is None

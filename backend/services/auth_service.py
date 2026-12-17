"""Authentication service supporting secure username/email login and registration."""

from __future__ import annotations

from collections import defaultdict, deque
import logging
import re
import threading
import time
from typing import Any
from urllib.parse import urlparse

from database.repositories.supabase_repository import (
    DatabaseUnavailableError,
    SupabaseRepository,
)
from database.supabase_client import create_supabase_auth_client
from services.profile_service import ProfileConflictError, ProfileService, normalize_username

logger = logging.getLogger("cyber_black_logx.auth")

EMAIL_REGEX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class TooManyRequestsError(RuntimeError):
    """Raised when an authentication endpoint exceeds its rate limit."""


class UnauthorizedError(PermissionError):
    """Raised when authentication credentials are invalid."""


class ConflictError(ValueError):
    """Raised when a unique username or email already exists."""


class SlidingWindowRateLimiter:
    """Thread-safe in-process sliding-window rate limiter with stale-key eviction.

    Note: In multi-worker WSGI deployments (e.g., Gunicorn with multiple workers),
    each worker maintains its own in-memory window; use a shared store such as Redis
    for cluster-wide enforcement.
    """

    def __init__(
        self,
        max_attempts: int = 10,
        window_seconds: int = 60,
        default_message: str = "Too many requests. Please wait a minute and try again.",
    ) -> None:
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self.default_message = default_message
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()
        self._checks = 0

    def _evict_expired(self, cutoff: float) -> None:
        stale_keys = []
        for k, dq in self._hits.items():
            while dq and dq[0] < cutoff:
                dq.popleft()
            if not dq:
                stale_keys.append(k)
        for k in stale_keys:
            del self._hits[k]

    def check(self, key: str, message: str | None = None) -> None:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            self._checks += 1
            if self._checks % 100 == 0:
                self._evict_expired(cutoff)
            bucket = self._hits[key]
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if len(bucket) >= self.max_attempts:
                raise TooManyRequestsError(message or self.default_message)
            bucket.append(now)


_auth_rate_limiter = SlidingWindowRateLimiter(
    max_attempts=12,
    window_seconds=60,
    default_message="Too many authentication attempts. Please wait a minute and try again.",
)


def validate_redirect_url(
    redirect_to: str | None,
    allowed_origins: list[str] | None = None,
) -> str | None:
    """Validate an optional redirect URL against trusted frontend origins."""
    if redirect_to is None:
        return None
    cleaned = str(redirect_to).strip()
    if not cleaned:
        return None

    parsed = urlparse(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("Invalid redirect_to URL.")

    origin = f"{parsed.scheme}://{parsed.netloc}".rstrip("/").lower()
    trusted = {
        str(o).strip().rstrip("/").lower()
        for o in (allowed_origins or [])
        if str(o).strip()
    }
    if not trusted or origin not in trusted:
        raise ValueError("Untrusted redirect_to origin.")
    return cleaned


def _map_registration_error(exc: Exception) -> Exception:
    """Map raw Supabase Auth registration exceptions to safe user-facing messages."""
    lowered = str(exc).lower()
    if "already registered" in lowered or "already exists" in lowered or "user_already_exists" in lowered:
        return ConflictError("An account with this email already exists.")
    if "rate limit" in lowered or "too many" in lowered or "429" in lowered:
        return TooManyRequestsError("Too many registration attempts. Please wait and try again.")
    if "password" in lowered and ("weak" in lowered or "short" in lowered or "character" in lowered):
        return ValueError("Password does not meet security requirements.")
    if "email" in lowered and ("invalid" in lowered or "format" in lowered):
        return ValueError("Please enter a valid email address.")
    if any(term in lowered for term in ("connect", "timeout", "timed out", "network", "ssl")):
        return DatabaseUnavailableError("Authentication service is temporarily unavailable. Please retry shortly.")
    return ValueError("Registration could not be completed. Please verify your details and try again.")


def validate_password_strength(password: str) -> None:
    """Enforce baseline password strength (>= 8 chars, letter + digit)."""
    if len(password) < 8:
        raise ValueError("Password must be at least 8 characters long.")
    if not re.search(r"[A-Za-z]", password) or not re.search(r"\d", password):
        raise ValueError("Password must include at least one letter and one number.")


class AuthService:
    """Coordinates username/email resolution, Supabase Auth, and profile sync."""

    def __init__(
        self,
        repo: SupabaseRepository | None = None,
        auth_client_factory=None,
        rate_limiter: SlidingWindowRateLimiter | None = None,
    ) -> None:
        self.repo = repo or SupabaseRepository()
        self.profile_service = ProfileService(repo=self.repo)
        self._auth_client_factory = auth_client_factory or create_supabase_auth_client
        self._rate_limiter = rate_limiter or _auth_rate_limiter

    def _find_profile_by_username(self, normalized_username: str) -> dict[str, Any] | None:
        if hasattr(self.repo, "tables"):
            for row in self.repo.tables.get("profiles", []):
                if str(row.get("username") or "").strip().lower() == normalized_username:
                    return row
            return None
        resp = self.repo._execute(
            lambda client: (
                client.table("profiles")
                .select("id, email, username")
                .ilike("username", normalized_username)
                .limit(1)
            ),
            "profiles",
            idempotent=True,
        )
        rows = getattr(resp, "data", None) or []
        return rows[0] if rows else None

    def _resolve_email_for_login(self, identifier: str) -> str:
        cleaned = (identifier or "").strip()
        if not cleaned:
            raise ValueError("Email address or username is required.")
        if "@" in cleaned:
            lowered = cleaned.lower()
            if not EMAIL_REGEX.match(lowered):
                raise ValueError("Please enter a valid email address.")
            return lowered
        try:
            normalized = normalize_username(cleaned)
        except ValueError as exc:
            raise UnauthorizedError("Invalid email/username or password.") from exc
        profile = self._find_profile_by_username(normalized)
        if not profile or not profile.get("email"):
            raise UnauthorizedError("Invalid email/username or password.")
        return str(profile["email"]).strip().lower()

    def login_with_identifier(
        self,
        identifier: str,
        password: str,
        client_ip: str = "unknown",
    ) -> dict[str, Any]:
        """Authenticate via email or username and password using Supabase Auth."""
        self._rate_limiter.check(f"login:{client_ip}")

        if not (identifier or "").strip() or not password:
            raise ValueError("Email address or username and password are required.")

        resolved_email = self._resolve_email_for_login(identifier)

        auth_client = self._auth_client_factory()
        if auth_client is None:
            raise DatabaseUnavailableError("Supabase authentication is not configured.")

        try:
            auth_resp = auth_client.auth.sign_in_with_password(
                {"email": resolved_email, "password": password}
            )
        except Exception as exc:
            logger.warning("supabase_login_failed error_type=%s", type(exc).__name__)
            msg = str(exc).lower()
            if "email not confirmed" in msg:
                raise UnauthorizedError("Please confirm your email address before signing in.")
            raise UnauthorizedError("Invalid email/username or password.")

        session = getattr(auth_resp, "session", None)
        user = getattr(auth_resp, "user", None)
        if session is None or user is None:
            raise UnauthorizedError("Invalid email/username or password.")

        meta = getattr(user, "user_metadata", None) or {}
        profile = self.profile_service.get_or_create_profile(
            user_id=user.id,
            email=getattr(user, "email", resolved_email),
            full_name=str(meta.get("full_name", "") or ""),
            username=meta.get("username"),
            profile_image=str(meta.get("avatar_url", "") or ""),
        )

        return {
            "session": {
                "access_token": session.access_token,
                "refresh_token": session.refresh_token,
                "expires_in": getattr(session, "expires_in", None),
                "expires_at": getattr(session, "expires_at", None),
                "token_type": getattr(session, "token_type", "bearer"),
            },
            "user": {
                "id": user.id,
                "email": getattr(user, "email", resolved_email),
                "role": profile.get("role", "analyst"),
            },
            "profile": profile,
        }

    def register_user(
        self,
        full_name: str,
        username: str,
        email: str,
        password: str,
        redirect_to: str | None = None,
        client_ip: str = "unknown",
    ) -> dict[str, Any]:
        """Register a new user via Supabase Auth with unique normalized username."""
        self._rate_limiter.check(f"register:{client_ip}")

        clean_name = (full_name or "").strip()
        if not clean_name:
            raise ValueError("Full name is required.")

        raw_username = (username or "").strip()
        if not raw_username:
            raise ValueError("Username is required.")
        clean_username = normalize_username(raw_username)
        clean_email = (email or "").strip().lower()
        if not EMAIL_REGEX.match(clean_email):
            raise ValueError("Please enter a valid email address.")
        validate_password_strength(password)

        if self._find_profile_by_username(clean_username):
            raise ConflictError("Username is already taken.")

        auth_client = self._auth_client_factory()
        if auth_client is None:
            raise DatabaseUnavailableError("Supabase authentication is not configured.")

        user_meta: dict[str, Any] = {"full_name": clean_name}
        if clean_username:
            user_meta["username"] = clean_username
        options: dict[str, Any] = {"data": user_meta}
        if redirect_to:
            options["email_redirect_to"] = redirect_to

        try:
            auth_resp = auth_client.auth.sign_up(
                {"email": clean_email, "password": password, "options": options}
            )
        except Exception as exc:
            logger.warning("supabase_registration_failed error_type=%s", type(exc).__name__)
            raise _map_registration_error(exc) from exc

        user = getattr(auth_resp, "user", None)
        session = getattr(auth_resp, "session", None)
        if user is None:
            raise ValueError("Registration could not be completed.")

        try:
            profile = self.profile_service.get_or_create_profile(
                user_id=user.id,
                email=clean_email,
                full_name=clean_name,
                username=clean_username,
            )
        except ProfileConflictError as exc:
            raise ConflictError(str(exc)) from exc

        return {
            "user": {
                "id": user.id,
                "email": clean_email,
                "role": profile.get("role", "analyst"),
            },
            "profile": profile,
            "requires_email_confirmation": session is None,
            "session": (
                {
                    "access_token": session.access_token,
                    "refresh_token": session.refresh_token,
                }
                if session is not None
                else None
            ),
        }

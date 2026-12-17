"""Authentication and authorization middleware for protected Flask routes.

Verifies Supabase access tokens independently on the backend using:
1. Cryptographic JWKS signature verification via PyJWT against Supabase's
   `/.well-known/jwks.json` endpoint (verifying signature, exp, iss, aud, sub), or
2. Supabase Auth API verification (`supabase.auth.get_user(token)`).

Never trusts an unverified decoded JWT payload.
"""

from functools import wraps
import os
import jwt
from jwt import PyJWKClient
from flask import g, jsonify, request
from database.supabase_client import get_supabase_client

_jwks_client: PyJWKClient | None = None
_jwks_url_cached: str | None = None


def _get_jwks_client() -> tuple[PyJWKClient | None, str]:
    """Lazily initialize the Supabase JWKS client and expected issuer."""
    global _jwks_client, _jwks_url_cached
    supabase_url = os.getenv("SUPABASE_URL", "").strip().rstrip("/")
    if not supabase_url:
        return None, ""
    issuer = f"{supabase_url}/auth/v1"
    jwks_url = f"{issuer}/.well-known/jwks.json"
    if _jwks_client is None or _jwks_url_cached != jwks_url:
        _jwks_client = PyJWKClient(jwks_url)
        _jwks_url_cached = jwks_url
    return _jwks_client, issuer


def verify_supabase_token(token: str) -> dict | None:
    """Verify a Supabase JWT access token and return user claims if valid."""
    if not token or not isinstance(token, str):
        return None

    jwks_client, expected_issuer = _get_jwks_client()
    if jwks_client is not None:
        try:
            signing_key = jwks_client.get_signing_key_from_jwt(token)
            claims = jwt.decode(
                token,
                signing_key.key,
                algorithms=["ES256", "RS256"],
                audience="authenticated",
                issuer=expected_issuer,
                options={"require": ["exp", "sub", "iss", "aud"]},
            )
            sub = claims.get("sub")
            if not sub:
                return None
            return {
                "user_id": sub,
                "email": claims.get("email"),
                "role": claims.get("role", "authenticated"),
                "claims": claims,
            }
        except jwt.ExpiredSignatureError:
            return None
        except (jwt.InvalidIssuerError, jwt.InvalidAudienceError, jwt.InvalidSignatureError, jwt.MissingRequiredClaimError):
            return None
        except jwt.PyJWTError:
            # Fall through to Supabase Auth API verification only for non-claim/key errors
            pass

    client = get_supabase_client()
    if client is None:
        return None

    try:
        user_response = client.auth.get_user(token)
        user = getattr(user_response, "user", None)
        if user is None or not getattr(user, "id", None):
            return None
        return {
            "user_id": user.id,
            "email": user.email,
            "role": getattr(user, "role", "authenticated"),
            "claims": {},
        }
    except Exception:
        return None


def require_auth(fn):
    """Decorator to protect Flask routes with verified Supabase authentication."""

    @wraps(fn)
    def wrapper(*args, **kwargs):
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            return (
                jsonify(
                    {
                        "error": "unauthorized",
                        "message": "Missing or malformed Authorization header.",
                    }
                ),
                401,
            )

        token = auth_header.removeprefix("Bearer ").strip()
        user_context = verify_supabase_token(token)
        if user_context is None or not user_context.get("user_id"):
            return (
                jsonify(
                    {
                        "error": "unauthorized",
                        "message": "Invalid or expired access token.",
                    }
                ),
                401,
            )

        g.current_user = user_context
        return fn(*args, **kwargs)

    return wrapper


def _resolve_app_role(user_context: dict | None) -> str | None:
    """Resolve the application role ('analyst' / 'admin') from context or public.profiles."""
    if not user_context:
        return None
    if user_context.get("app_role"):
        return str(user_context["app_role"]).strip().lower()

    claims = user_context.get("claims") or {}
    app_meta = claims.get("app_metadata") if isinstance(claims, dict) else None
    if isinstance(app_meta, dict) and app_meta.get("role") in ("analyst", "admin"):
        return str(app_meta["role"]).strip().lower()

    user_id = user_context.get("user_id")
    if user_id:
        try:
            from database.repositories.supabase_repository import SupabaseRepository
            profile = SupabaseRepository().get_by_id_for_user(
                "profiles", user_id, user_id, id_col="id", user_col="id"
            )
            if profile and profile.get("role"):
                return str(profile["role"]).strip().lower()
        except Exception:
            pass

    raw_role = str(user_context.get("role") or "").strip().lower()
    if raw_role in ("analyst", "admin"):
        return raw_role
    return None


def require_role(*allowed_roles: str):
    """Decorator to enforce analyst/administrator roles."""
    normalized_allowed = {str(r).strip().lower() for r in allowed_roles}

    def decorator(fn):
        @wraps(fn)
        @require_auth
        def wrapper(*args, **kwargs):
            user_role = _resolve_app_role(g.current_user)
            if user_role and isinstance(g.current_user, dict):
                g.current_user["app_role"] = user_role
            if user_role not in normalized_allowed:
                return (
                    jsonify(
                        {
                            "error": "forbidden",
                            "message": "Insufficient permissions for this resource.",
                        }
                    ),
                    403,
                )
            return fn(*args, **kwargs)

        return wrapper

    return decorator

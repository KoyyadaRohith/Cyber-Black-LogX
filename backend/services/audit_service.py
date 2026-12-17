"""Audit logging service (never logs secrets, passwords, or JWT tokens)."""

from typing import Any
from database.repositories.supabase_repository import SupabaseRepository

REDACTED_KEYS = {"password", "token", "access_token", "service_role_key", "authorization", "secret"}


def _sanitize_details(details: dict[str, Any] | None) -> dict[str, Any]:
    if not details:
        return {}
    return {
        k: ("[REDACTED]" if k.lower() in REDACTED_KEYS else v)
        for k, v in details.items()
    }


class AuditService:
    def __init__(self, repo: SupabaseRepository | None = None) -> None:
        self.repo = repo or SupabaseRepository()

    def log_action(
        self,
        user_id: str,
        action: str,
        resource_type: str,
        resource_id: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        payload = {
            "user_id": user_id,
            "action": action,
            "resource_type": resource_type,
            "resource_id": resource_id,
            "details": _sanitize_details(details),
        }
        return self.repo.insert_one("audit_logs", payload)

    def list_logs(self, user_id: str, limit: int = 50, offset: int = 0) -> list[dict[str, Any]]:
        return self.repo.list_for_user("audit_logs", user_id, limit=limit, offset=offset)

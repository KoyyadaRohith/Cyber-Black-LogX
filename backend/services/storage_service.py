"""Supabase Storage service for private user-scoped log uploads and avatars (Phase B)."""

from __future__ import annotations

import os
from pathlib import Path
import re
from typing import Any

from database.supabase_client import get_supabase_client

LOG_UPLOADS_BUCKET = "log-uploads"
AVATARS_BUCKET = "avatars"


def sanitize_storage_segment(value: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", str(value or "")).strip("._")
    return cleaned or "item"


def is_supabase_storage_enabled() -> bool:
    """Use Supabase Storage in production or when STORAGE_BACKEND=supabase; preserve local disk in dev/test."""
    override = os.getenv("STORAGE_BACKEND", "").strip().lower()
    if override == "supabase":
        return True
    if override == "local":
        return False
    return os.getenv("FLASK_ENV", "development").strip().lower() == "production"


class StorageService:
    """Manages private, user-scoped objects in Supabase Storage with path-ownership checks."""

    def __init__(self, client_factory=None) -> None:
        self._client_factory = client_factory or get_supabase_client

    @property
    def client(self):
        return self._client_factory()

    @staticmethod
    def build_user_object_path(user_id: str, stored_filename: str) -> str:
        safe_uid = sanitize_storage_segment(user_id)
        safe_file = Path(str(stored_filename or "")).name
        if not safe_file or safe_file in (".", ".."):
            raise ValueError("Invalid stored filename.")
        return f"{safe_uid}/{safe_file}"

    @staticmethod
    def verify_user_object_path(user_id: str, object_path: str) -> str:
        raw = str(object_path or "").strip().lstrip("/")
        if not raw or ".." in raw.split("/") or "\\" in raw:
            raise ValueError("Invalid storage object path.")
        safe_uid = sanitize_storage_segment(user_id)
        if not raw.startswith(f"{safe_uid}/"):
            raise PermissionError("Storage object path does not belong to the authenticated user.")
        if len(raw.split("/")) != 2 or not raw.split("/")[1]:
            raise ValueError("Invalid storage object path format.")
        return raw

    def ensure_private_bucket(self, bucket: str) -> None:
        client = self.client
        if client is None:
            return
        try:
            buckets = client.storage.list_buckets() or []
            existing = {getattr(b, "name", None) or (b.get("name") if isinstance(b, dict) else None) for b in buckets}
            if bucket not in existing:
                client.storage.create_bucket(bucket, options={"public": False})
        except Exception:
            # Bucket may already exist or creation may be managed by Supabase Dashboard/SQL
            pass

    def upload_bytes(
        self,
        bucket: str,
        object_path: str,
        raw_bytes: bytes,
        content_type: str = "application/octet-stream",
    ) -> str:
        client = self.client
        if client is None:
            raise RuntimeError("Supabase Storage client is not configured.")
        self.ensure_private_bucket(bucket)
        client.storage.from_(bucket).upload(
            path=object_path,
            file=raw_bytes,
            file_options={"content-type": content_type, "upsert": "true"},
        )
        return object_path

    def download_bytes(self, bucket: str, object_path: str) -> bytes | None:
        client = self.client
        if client is None:
            return None
        try:
            data = client.storage.from_(bucket).download(object_path)
            return bytes(data) if data is not None else None
        except Exception:
            return None

    def delete_object(self, bucket: str, object_path: str) -> None:
        client = self.client
        if client is None or not object_path:
            return
        try:
            client.storage.from_(bucket).remove([object_path])
        except Exception:
            pass

    def create_signed_upload_url(self, bucket: str, object_path: str) -> dict[str, Any]:
        client = self.client
        if client is None:
            raise RuntimeError("Supabase Storage client is not configured.")
        self.ensure_private_bucket(bucket)
        res = client.storage.from_(bucket).create_signed_upload_url(object_path)
        if not isinstance(res, dict):
            res = dict(res or {})
        signed_url = res.get("signed_url") or res.get("signedUrl") or res.get("url")
        token = res.get("token")
        if not signed_url:
            raise RuntimeError("Failed to generate Supabase signed upload URL.")
        return {
            "bucket": bucket,
            "object_path": object_path,
            "signed_url": signed_url,
            "token": token,
        }

    def create_signed_download_url(
        self,
        bucket: str,
        object_path: str,
        expires_in: int = 300,
    ) -> str | None:
        client = self.client
        if client is None:
            return None
        try:
            res = client.storage.from_(bucket).create_signed_url(object_path, expires_in)
            if isinstance(res, dict):
                return res.get("signedURL") or res.get("signed_url") or res.get("signedUrl")
        except Exception:
            return None
        return None

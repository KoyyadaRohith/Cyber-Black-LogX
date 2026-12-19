"""User profile, preferences, account info, and avatar service (Phase 09.8)."""

from __future__ import annotations

import os
from pathlib import Path
import re
from typing import Any
import uuid

from database.repositories.supabase_repository import SupabaseRepository
from services.storage_service import AVATARS_BUCKET, StorageService, is_supabase_storage_enabled


class ProfileConflictError(ValueError):
    """Raised when a unique profile field such as username is already claimed."""

ALLOWED_PROFILE_UPDATE_FIELDS = {
    "full_name",
    "display_name",
    "username",
    "profile_image",
    "phone_number",
    "location",
    "professional_title",
    "bio",
}
SYSTEM_CONTROLLED_FIELDS = {"role", "id", "email", "created_at", "account_status"}
USERNAME_REGEX = re.compile(r"^[a-z0-9_]{3,30}$")
PHONE_REGEX = re.compile(r"^[0-9+\-()\s]{0,30}$")

ALLOWED_AVATAR_EXTENSIONS = {".png", ".jpg", ".jpeg", ".webp"}
ALLOWED_AVATAR_MIME_TYPES = {"image/png", "image/jpeg", "image/webp"}
MAX_AVATAR_BYTES = 5 * 1024 * 1024  # 5 MB

DEFAULT_PREFERENCES = {
    "preferred_display_name": "",
    "dashboard_density": "comfortable",
    "email_alerts": True,
    "theme": "lavender",
}
VALID_DENSITIES = ("comfortable", "compact")
VALID_THEMES = ("lavender", "light")


def normalize_username(raw_username: str) -> str:
    """Normalize and validate a username (3-30 chars, lowercase letters/digits/underscores)."""
    cleaned = (raw_username or "").strip().lower()
    if not USERNAME_REGEX.match(cleaned):
        raise ValueError(
            "Username must be 3-30 characters and contain only letters, numbers, and underscores."
        )
    return cleaned


def _attach_virtual_fields(profile: dict[str, Any] | None) -> dict[str, Any] | None:
    """Expose organization from preferences JSONB without requiring schema changes."""
    if profile is None:
        return None
    prefs = profile.get("preferences")
    org = prefs.get("organization", "") if isinstance(prefs, dict) else ""
    result = dict(profile)
    result["organization"] = str(org or "")
    return result


def _compute_completion(profile: dict[str, Any]) -> int:
    fields = ("full_name", "display_name", "professional_title", "location", "bio", "profile_image")
    filled = sum(1 for f in fields if str(profile.get(f) or "").strip())
    return round((filled / len(fields)) * 100)


def _is_valid_image_magic(raw_bytes: bytes, ext: str) -> bool:
    if ext == ".png":
        return raw_bytes.startswith(b"\x89PNG\r\n\x1a\n")
    if ext in (".jpg", ".jpeg"):
        return raw_bytes.startswith(b"\xff\xd8\xff")
    if ext == ".webp":
        return len(raw_bytes) >= 12 and raw_bytes[:4] == b"RIFF" and raw_bytes[8:12] == b"WEBP"
    return False


class ProfileService:
    def __init__(
        self,
        repo: SupabaseRepository | None = None,
        avatar_root: Path | None = None,
        storage_service: StorageService | None = None,
        use_supabase_storage: bool | None = None,
    ) -> None:
        self.repo = repo or SupabaseRepository()
        self.storage_service = storage_service or StorageService()
        self.use_supabase_storage = (
            is_supabase_storage_enabled()
            if use_supabase_storage is None
            else bool(use_supabase_storage)
        )
        project_root = Path(__file__).resolve().parents[2]
        configured_avatar_root = os.getenv("AVATAR_UPLOAD_ROOT", "").strip()
        if not configured_avatar_root:
            configured_upload_root = os.getenv("UPLOAD_ROOT", "").strip()
            if configured_upload_root:
                configured_avatar_root = str(Path(configured_upload_root) / "avatars")
        default_avatar_root = (
            Path(configured_avatar_root)
            if configured_avatar_root
            else (project_root / "backend" / "uploads" / "avatars")
        )
        self.avatar_root = avatar_root or default_avatar_root

    def get_or_create_profile(
        self,
        user_id: str,
        email: str | None,
        full_name: str = "",
        username: str | None = None,
        profile_image: str = "",
    ) -> dict[str, Any]:
        existing = self.repo.get_by_id_for_user(
            "profiles", user_id, user_id, id_col="id", user_col="id"
        )
        if existing is not None:
            return existing

        payload: dict[str, Any] = {
            "id": user_id,
            "email": email or f"{user_id}@unknown.local",
            "full_name": (full_name or "").strip(),
            "role": "analyst",
        }
        if username:
            payload["username"] = normalize_username(username)
        if profile_image:
            payload["profile_image"] = str(profile_image).strip()

        try:
            return self.repo.insert_one("profiles", payload)
        except Exception as exc:
            err_str = str(exc).lower()
            if "42703" in err_str or "does not exist" in err_str:
                payload.pop("username", None)
                payload.pop("profile_image", None)
                try:
                    return self.repo.insert_one("profiles", payload)
                except Exception as retry_exc:
                    if "23505" in str(retry_exc) or "duplicate" in str(retry_exc).lower():
                        existing = self.repo.get_by_id_for_user(
                            "profiles", user_id, user_id, id_col="id", user_col="id"
                        )
                        if existing is not None:
                            return existing
                    raise
            if "23505" in err_str or "duplicate" in err_str:
                existing = self.repo.get_by_id_for_user(
                    "profiles", user_id, user_id, id_col="id", user_col="id"
                )
                if existing is not None:
                    return existing
                if "username" in err_str:
                    raise ProfileConflictError("Username is already taken.") from exc
            raise

    def get_profile_details(self, user_id: str, email: str | None = None) -> dict[str, Any]:
        profile = _attach_virtual_fields(self.get_or_create_profile(user_id=user_id, email=email))
        return {
            "profile": profile,
            "completion_pct": _compute_completion(profile),
        }

    def _is_username_taken_by_other(self, user_id: str, normalized_username: str) -> bool:
        if hasattr(self.repo, "tables"):
            return any(
                str(row.get("id")) != str(user_id)
                and str(row.get("username") or "").strip().lower() == normalized_username
                for row in self.repo.tables.get("profiles", [])
            )
        resp = self.repo._execute(
            lambda client: (
                client.table("profiles")
                .select("id")
                .ilike("username", normalized_username)
                .neq("id", user_id)
                .limit(1)
            ),
            "profiles",
            idempotent=True,
        )
        return bool(getattr(resp, "data", None))

    def update_profile(self, user_id: str, payload: dict[str, Any]) -> dict[str, Any] | None:
        for forbidden in SYSTEM_CONTROLLED_FIELDS:
            if forbidden in payload:
                raise PermissionError(f"Users cannot modify system-controlled field '{forbidden}'.")

        updates: dict[str, Any] = {}
        organization_val: str | None = None
        if "organization" in payload and payload["organization"] is not None:
            org_text = str(payload["organization"]).strip()
            if len(org_text) > 120:
                raise ValueError("organization cannot exceed 120 characters.")
            organization_val = org_text

        for key, val in payload.items():
            if key not in ALLOWED_PROFILE_UPDATE_FIELDS or val is None:
                continue
            text = str(val).strip()
            if key == "username":
                normalized = normalize_username(text)
                if self._is_username_taken_by_other(user_id, normalized):
                    raise ProfileConflictError("This username is already taken. Please choose another.")
                updates["username"] = normalized
            elif key == "phone_number":
                if not PHONE_REGEX.match(text):
                    raise ValueError("Phone number contains invalid characters or exceeds 30 characters.")
                updates["phone_number"] = text
            elif key == "bio":
                if len(text) > 500:
                    raise ValueError("Bio cannot exceed 500 characters.")
                updates["bio"] = text
            elif key in ("full_name", "display_name", "location", "professional_title"):
                if len(text) > 120:
                    raise ValueError(f"{key} cannot exceed 120 characters.")
                updates[key] = text
            else:
                updates[key] = text

        if organization_val is not None:
            current_prof = self.get_or_create_profile(user_id=user_id, email=None)
            current_prefs = current_prof.get("preferences")
            next_prefs = dict(current_prefs) if isinstance(current_prefs, dict) else {}
            next_prefs["organization"] = organization_val
            updates["preferences"] = next_prefs

        if not updates:
            raise ValueError(
                "No valid updatable profile fields provided."
            )
        try:
            updated = self.repo.update_for_user(
                "profiles", user_id, user_id, updates, id_col="id", user_col="id"
            )
        except Exception as exc:
            err_str = str(exc).lower()
            if "23505" in err_str or "idx_profiles_username_lower" in err_str or "duplicate" in err_str:
                raise ProfileConflictError("This username is already taken. Please choose another.") from exc
            raise
        return _attach_virtual_fields(updated)

    def get_account_information(
        self,
        user_id: str,
        email: str | None = None,
        claims: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        profile = self.get_or_create_profile(user_id=user_id, email=email)
        claims = claims or {}

        last_sign_in_at = None
        email_confirmed = bool(claims.get("email_confirmed_at") or claims.get("confirmed_at"))
        created_at = profile.get("created_at")
        account_status = "Active"

        try:
            auth_resp = self.repo.client.auth.admin.get_user_by_id(user_id)
            auth_user = getattr(auth_resp, "user", None)
            if auth_user is not None:
                created_at = getattr(auth_user, "created_at", None) or created_at
                last_sign_in_at = getattr(auth_user, "last_sign_in_at", None)
                email_confirmed = bool(getattr(auth_user, "email_confirmed_at", None))
                if getattr(auth_user, "banned_until", None):
                    account_status = "Suspended"
        except Exception:
            pass

        return {
            "account": {
                "user_id": user_id,
                "email": profile.get("email") or email,
                "role": profile.get("role", "analyst"),
                "created_at": str(created_at) if created_at else None,
                "last_sign_in_at": str(last_sign_in_at) if last_sign_in_at else None,
                "email_verified": email_confirmed,
                "account_status": account_status,
            }
        }

    def get_preferences(self, user_id: str, email: str | None = None) -> dict[str, Any]:
        profile = self.get_or_create_profile(user_id=user_id, email=email)
        prefs = dict(DEFAULT_PREFERENCES)
        stored = profile.get("preferences")
        if isinstance(stored, dict):
            prefs.update({k: v for k, v in stored.items() if k in DEFAULT_PREFERENCES})
        return {"preferences": prefs}

    def update_preferences(
        self,
        user_id: str,
        preferences: dict[str, Any],
    ) -> dict[str, Any] | None:
        if not isinstance(preferences, dict):
            raise ValueError("Preferences must be a JSON object.")

        profile = self.get_or_create_profile(user_id=user_id, email=None)
        existing_all = profile.get("preferences")
        merged_all = dict(existing_all) if isinstance(existing_all, dict) else {}

        current = dict(DEFAULT_PREFERENCES)
        current.update({k: v for k, v in merged_all.items() if k in DEFAULT_PREFERENCES})
        updated_prefs = dict(current)

        if "preferred_display_name" in preferences:
            name = str(preferences["preferred_display_name"] or "").strip()
            if len(name) > 80:
                raise ValueError("preferred_display_name cannot exceed 80 characters.")
            updated_prefs["preferred_display_name"] = name

        if "dashboard_density" in preferences:
            density = str(preferences["dashboard_density"] or "").strip().lower()
            if density not in VALID_DENSITIES:
                raise ValueError(f"dashboard_density must be one of {VALID_DENSITIES}.")
            updated_prefs["dashboard_density"] = density

        if "theme" in preferences:
            theme = str(preferences["theme"] or "").strip().lower()
            if theme not in VALID_THEMES:
                raise ValueError(f"theme must be one of {VALID_THEMES}.")
            updated_prefs["theme"] = theme

        if "email_alerts" in preferences:
            val = preferences["email_alerts"]
            if not isinstance(val, bool):
                raise ValueError("email_alerts must be a boolean.")
            updated_prefs["email_alerts"] = val

        merged_all.update(updated_prefs)
        updated = self.repo.update_for_user(
            "profiles",
            user_id,
            user_id,
            {"preferences": merged_all},
            id_col="id",
            user_col="id",
        )
        if updated is None:
            return None
        return {"preferences": updated_prefs}

    def upload_avatar(
        self,
        user_id: str,
        filename: str,
        raw_bytes: bytes,
        mime_type: str | None = None,
    ) -> dict[str, Any]:
        base_name = Path(str(filename or "")).name
        ext = Path(base_name).suffix.lower()
        if ext not in ALLOWED_AVATAR_EXTENSIONS:
            raise ValueError("Unsupported image format. Allowed formats: PNG, JPG, WEBP.")

        clean_mime = (mime_type or "").strip().lower().split(";")[0]
        if clean_mime and clean_mime not in ALLOWED_AVATAR_MIME_TYPES:
            raise ValueError(f"Unsupported image MIME type '{clean_mime}'.")

        if not raw_bytes or len(raw_bytes) == 0:
            raise ValueError("Uploaded image file is empty.")

        if len(raw_bytes) > MAX_AVATAR_BYTES:
            raise ValueError("Profile image exceeds the 5 MB maximum size limit.")

        if not _is_valid_image_magic(raw_bytes, ext):
            raise ValueError("Invalid or corrupted image content.")

        existing = self.repo.get_by_id_for_user("profiles", user_id, user_id, id_col="id", user_col="id")
        old_avatar_ref = str(existing["avatar_path"]) if existing and existing.get("avatar_path") else ""
        old_avatar_path: Path | None = None

        stored_name = f"{uuid.uuid4().hex}{ext}"
        avatar_url = f"/api/v1/profile/avatar/image?v={stored_name}"

        if self.use_supabase_storage:
            object_path = StorageService.build_user_object_path(user_id, stored_name)
            content_type = clean_mime or ("image/png" if ext == ".png" else ("image/webp" if ext == ".webp" else "image/jpeg"))
            self.storage_service.upload_bytes(AVATARS_BUCKET, object_path, raw_bytes, content_type=content_type)
            try:
                updated = self.repo.update_for_user(
                    "profiles",
                    user_id,
                    user_id,
                    {"profile_image": avatar_url, "avatar_path": object_path},
                    id_col="id",
                    user_col="id",
                )
                if updated is None:
                    raise RuntimeError("Profile not found while updating avatar.")
            except Exception:
                self.storage_service.delete_object(AVATARS_BUCKET, object_path)
                raise

            if old_avatar_ref and old_avatar_ref != object_path and "/" in old_avatar_ref:
                self.storage_service.delete_object(AVATARS_BUCKET, old_avatar_ref)
            return {"profile": updated, "avatar_url": avatar_url}

        safe_uid = re.sub(r"[^A-Za-z0-9_-]", "_", user_id)
        user_dir = (self.avatar_root / safe_uid).resolve()
        root_resolved = self.avatar_root.resolve()
        if root_resolved not in user_dir.parents and user_dir != root_resolved:
            raise ValueError("Invalid avatar storage path.")
        user_dir.mkdir(parents=True, exist_ok=True)

        if old_avatar_ref and "/" not in old_avatar_ref:
            candidate_old = (user_dir / Path(old_avatar_ref).name).resolve()
            if user_dir in candidate_old.parents and candidate_old.exists():
                old_avatar_path = candidate_old

        target = (user_dir / stored_name).resolve()
        if user_dir not in target.parents:
            raise ValueError("Path traversal detected.")
        target.write_bytes(raw_bytes)

        try:
            updated = self.repo.update_for_user(
                "profiles",
                user_id,
                user_id,
                {"profile_image": avatar_url, "avatar_path": stored_name},
                id_col="id",
                user_col="id",
            )
            if updated is None:
                raise RuntimeError("Profile not found while updating avatar.")
        except Exception:
            target.unlink(missing_ok=True)
            raise

        if old_avatar_path is not None and old_avatar_path != target:
            old_avatar_path.unlink(missing_ok=True)

        return {"profile": updated, "avatar_url": avatar_url}

    def get_avatar_content(self, user_id: str) -> tuple[bytes | Path, str] | None:
        profile = self.repo.get_by_id_for_user("profiles", user_id, user_id, id_col="id", user_col="id")
        if not profile or not profile.get("avatar_path"):
            return None
        avatar_ref = str(profile["avatar_path"])
        ext = Path(avatar_ref).suffix.lower()
        mime = "image/png" if ext == ".png" else ("image/webp" if ext == ".webp" else "image/jpeg")
        if "/" in avatar_ref:
            verified = StorageService.verify_user_object_path(user_id, avatar_ref)
            raw = self.storage_service.download_bytes(AVATARS_BUCKET, verified)
            if raw is None:
                return None
            return raw, mime
        safe_uid = re.sub(r"[^A-Za-z0-9_-]", "_", user_id)
        user_dir = (self.avatar_root / safe_uid).resolve()
        target = (user_dir / Path(avatar_ref).name).resolve()
        if user_dir not in target.parents or not target.exists():
            return None
        return target, mime

    def get_avatar_file(self, user_id: str) -> tuple[Path, str] | None:
        found = self.get_avatar_content(user_id)
        if found is None or isinstance(found[0], bytes):
            return None
        return found[0], found[1]

    def remove_avatar(self, user_id: str) -> dict[str, Any] | None:
        profile = self.repo.get_by_id_for_user("profiles", user_id, user_id, id_col="id", user_col="id")
        if profile is None:
            return None
        if profile.get("avatar_path"):
            avatar_ref = str(profile["avatar_path"])
            if "/" in avatar_ref:
                try:
                    verified = StorageService.verify_user_object_path(user_id, avatar_ref)
                    self.storage_service.delete_object(AVATARS_BUCKET, verified)
                except Exception:
                    pass
            else:
                safe_uid = re.sub(r"[^A-Za-z0-9_-]", "_", user_id)
                user_dir = (self.avatar_root / safe_uid).resolve()
                target = (user_dir / Path(avatar_ref).name).resolve()
                if user_dir in target.parents and target.exists():
                    target.unlink(missing_ok=True)
        updated = self.repo.update_for_user(
            "profiles",
            user_id,
            user_id,
            {"profile_image": "", "avatar_path": ""},
            id_col="id",
            user_col="id",
        )
        return {"profile": updated}

    def delete_account(self, user_id: str) -> dict[str, Any]:
        """Delete the authenticated user's Supabase Auth user, profile row, and local avatar."""
        profile = self.repo.get_by_id_for_user("profiles", user_id, user_id, id_col="id", user_col="id")
        try:
            self.repo.client.auth.admin.delete_user(user_id)
        except Exception as exc:
            raise RuntimeError("Unable to delete authentication account.") from exc

        self.repo.delete_for_user("profiles", user_id, user_id, id_col="id", user_col="id")
        if profile and profile.get("avatar_path"):
            safe_uid = re.sub(r"[^A-Za-z0-9_-]", "_", user_id)
            user_dir = (self.avatar_root / safe_uid).resolve()
            target = (user_dir / Path(str(profile["avatar_path"])).name).resolve()
            if user_dir in target.parents and target.exists():
                target.unlink(missing_ok=True)
        return {"deleted": True, "user_id": user_id}

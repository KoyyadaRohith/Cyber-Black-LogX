"""Log Set-Based SOC Investigation service (parent container & set-level aggregation)."""

from __future__ import annotations

from datetime import datetime, timezone
import os
from pathlib import Path
import re
from typing import Any

from database.repositories.supabase_repository import SupabaseRepository
from services.profile_service import ProfileService
from services.storage_service import LOG_UPLOADS_BUCKET, StorageService

RISK_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
VALID_LOG_SET_STATUSES = {"ACTIVE", "PROCESSING", "COMPLETED", "ARCHIVED"}


class LogSetService:
    """Manages parent Log Sets, child job/finding aggregation, and user-scoped isolation."""

    def __init__(
        self,
        repo: SupabaseRepository | None = None,
        profile_service: ProfileService | None = None,
        storage_service: StorageService | None = None,
        upload_root: Path | None = None,
    ) -> None:
        self.repo = repo or SupabaseRepository()
        self.profile_service = profile_service or ProfileService(repo=self.repo)
        self.storage_service = storage_service or StorageService()
        project_root = Path(__file__).resolve().parents[2]
        configured_root = os.getenv("UPLOAD_ROOT", "").strip()
        default_upload_root = Path(configured_root) if configured_root else (project_root / "backend" / "uploads")
        self.upload_root = upload_root or default_upload_root

    def create_log_set(
        self,
        user_id: str,
        name: str,
        description: str = "",
        source_summary: str = "",
        status: str = "ACTIVE",
        email: str | None = None,
    ) -> dict[str, Any]:
        clean_name = str(name or "").strip()
        if not clean_name:
            clean_name = f"Log Set {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}"
        clean_status = str(status or "ACTIVE").strip().upper()
        if clean_status not in VALID_LOG_SET_STATUSES:
            clean_status = "ACTIVE"

        self.profile_service.get_or_create_profile(user_id=user_id, email=email)
        return self.repo.insert_one(
            "log_sets",
            {
                "user_id": user_id,
                "name": clean_name[:160],
                "description": str(description or "").strip()[:1000],
                "source_summary": str(source_summary or "").strip()[:255],
                "status": clean_status,
                "total_files": 0,
                "total_records": 0,
                "failed_records": 0,
                "suspicious_count": 0,
                "normal_count": 0,
                "highest_risk_level": "LOW",
                "set_risk_score": 0.0,
                "set_risk_summary": {
                    "risk_counts": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0},
                    "suspicious_rate": 0.0,
                },
            },
        )

    def get_log_set(self, log_set_id: str, user_id: str) -> dict[str, Any] | None:
        if not log_set_id:
            return None
        return self.repo.get_by_id_for_user("log_sets", log_set_id, user_id)

    def list_log_sets(self, user_id: str, limit: int = 50, offset: int = 0) -> list[dict[str, Any]]:
        return self.repo.list_for_user(
            "log_sets",
            user_id,
            order_by="created_at",
            desc=True,
            limit=limit,
            offset=offset,
        )

    def update_log_set(
        self,
        log_set_id: str,
        user_id: str,
        payload: dict[str, Any],
    ) -> dict[str, Any] | None:
        existing = self.get_log_set(log_set_id, user_id)
        if not existing:
            return None

        updates: dict[str, Any] = {}
        if "name" in payload and str(payload.get("name") or "").strip():
            updates["name"] = str(payload["name"]).strip()[:160]
        if "description" in payload:
            updates["description"] = str(payload.get("description") or "").strip()[:1000]
        if "status" in payload:
            st = str(payload.get("status") or "").strip().upper()
            if st not in VALID_LOG_SET_STATUSES:
                raise ValueError(f"Invalid log set status. Must be one of {sorted(VALID_LOG_SET_STATUSES)}.")
            updates["status"] = st

        if not updates:
            return existing
        return self.repo.update_for_user("log_sets", log_set_id, user_id, updates)

    def delete_log_set(self, log_set_id: str, user_id: str) -> bool:
        existing = self.get_log_set(log_set_id, user_id)
        if not existing:
            return False

        jobs = self.repo.list_for_user(
            "log_analysis_jobs",
            user_id,
            filters={"log_set_id": log_set_id},
            limit=500,
        )
        safe_uid = re.sub(r"[^A-Za-z0-9._-]", "_", str(user_id or "")).strip("._") or "user"
        user_dir = (self.upload_root / safe_uid).resolve()
        failed_paths: list[str] = []

        for job in jobs:
            stored = job.get("stored_filename")
            if not stored:
                continue
            stored_str = str(stored)
            if "/" in stored_str:
                try:
                    verified = StorageService.verify_user_object_path(user_id, stored_str)
                    client = self.storage_service.client
                    if client is not None:
                        client.storage.from_(LOG_UPLOADS_BUCKET).remove([verified])
                except Exception:
                    failed_paths.append(stored_str)
            else:
                target = (user_dir / stored_str).resolve()
                try:
                    if user_dir in target.parents and target.is_file():
                        target.unlink(missing_ok=True)
                except OSError:
                    failed_paths.append(stored_str)

        if failed_paths:
            raise RuntimeError(
                f"Failed to delete {len(failed_paths)} stored file(s) for Log Set; database record preserved for safe retry."
            )

        return bool(self.repo.delete_for_user("log_sets", log_set_id, user_id))

    def refresh_log_set_summary(
        self,
        log_set_id: str,
        user_id: str,
        status: str | None = None,
    ) -> dict[str, Any] | None:
        existing = self.get_log_set(log_set_id, user_id)
        if not existing:
            return None

        jobs = self.repo.list_for_user(
            "log_analysis_jobs",
            user_id,
            filters={"log_set_id": log_set_id},
            order_by="created_at",
            desc=True,
            limit=500,
        )
        alerts = self.repo.list_for_user(
            "detection_alerts",
            user_id,
            filters={"log_set_id": log_set_id},
            limit=5000,
        )

        total_files = len(jobs)
        total_records = sum(int(j.get("total_records") or j.get("records_processed") or 0) for j in jobs)
        failed_records = sum(int(j.get("failed_records") or 0) for j in jobs)

        risk_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        suspicious_count = 0
        highest_risk = "LOW"
        max_suspicion = 0.0

        for alert in alerts:
            level = str(alert.get("risk_level") or "LOW").upper()
            if level in risk_counts:
                risk_counts[level] += 1
            if RISK_RANK.get(level, 0) > RISK_RANK.get(highest_risk, 0):
                highest_risk = level
            if str(alert.get("detection_status") or "").upper() == "SUSPICIOUS":
                suspicious_count += 1
            try:
                score = float(alert.get("random_forest_suspicion_score") or 0.0)
                if score > max_suspicion:
                    max_suspicion = score
            except (TypeError, ValueError):
                pass

        normal_count = max(0, total_records - suspicious_count - failed_records)
        suspicious_rate = round((suspicious_count / total_records) * 100.0, 2) if total_records > 0 else 0.0

        # Deterministic set-level risk score (0-100) derived strictly from observed alert scores & counts
        high_or_crit = risk_counts["CRITICAL"] + risk_counts["HIGH"]
        if suspicious_count == 0 and high_or_crit == 0:
            set_risk_score = 0.0
        else:
            base_score = min(100.0, round(max_suspicion * 100.0, 2))
            if base_score == 0.0 and high_or_crit > 0:
                base_score = 75.0 if risk_counts["CRITICAL"] == 0 else 90.0
            set_risk_score = base_score

        sources = sorted({str(j.get("source_label") or "").strip() for j in jobs if j.get("source_label")})
        source_summary = ", ".join(sources[:5]) if sources else existing.get("source_summary", "")

        computed_status = status
        if not computed_status:
            if any(str(j.get("analysis_status") or "").upper() == "RUNNING" for j in jobs):
                computed_status = "PROCESSING"
            elif total_files > 0:
                computed_status = "COMPLETED"
            else:
                computed_status = existing.get("status", "ACTIVE")

        updates = {
            "source_summary": source_summary[:255],
            "status": computed_status,
            "total_files": total_files,
            "total_records": total_records,
            "failed_records": failed_records,
            "suspicious_count": suspicious_count,
            "normal_count": normal_count,
            "highest_risk_level": highest_risk,
            "set_risk_score": set_risk_score,
            "set_risk_summary": {
                "risk_counts": risk_counts,
                "suspicious_rate": suspicious_rate,
                "total_alerts": len(alerts),
                "high_and_critical_alerts": high_or_crit,
            },
        }
        return self.repo.update_for_user("log_sets", log_set_id, user_id, updates)

    def get_log_set_details(self, log_set_id: str, user_id: str) -> dict[str, Any] | None:
        log_set = self.get_log_set(log_set_id, user_id)
        if not log_set:
            return None

        files = self.repo.list_for_user(
            "log_analysis_jobs",
            user_id,
            filters={"log_set_id": log_set_id},
            order_by="created_at",
            desc=True,
            limit=200,
        )
        alerts = self.repo.list_for_user(
            "detection_alerts",
            user_id,
            filters={"log_set_id": log_set_id},
            order_by="created_at",
            desc=True,
            limit=200,
        )
        incidents = self.repo.list_for_user(
            "incidents",
            user_id,
            filters={"log_set_id": log_set_id},
            order_by="created_at",
            desc=True,
            limit=100,
        )
        recommendations = self.repo.list_for_user(
            "security_recommendations",
            user_id,
            filters={"log_set_id": log_set_id},
            order_by="created_at",
            desc=True,
            limit=200,
        )
        ti_lookups = self.repo.list_for_user(
            "threat_intelligence_lookups",
            user_id,
            filters={"log_set_id": log_set_id},
            order_by="updated_at",
            desc=True,
            limit=200,
        )

        return {
            "log_set": log_set,
            "files": files,
            "counts": {
                "files": len(files),
                "alerts": len(alerts),
                "incidents": len(incidents),
                "recommendations": len(recommendations),
                "threat_intel_lookups": len(ti_lookups),
            },
        }

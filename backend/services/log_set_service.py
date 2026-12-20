"""Log Set-Based SOC Investigation service (parent container & set-level aggregation)."""

from __future__ import annotations

from datetime import datetime, timezone
import os
from pathlib import Path
import re
from typing import Any
import uuid

from database.repositories.supabase_repository import SupabaseRepository, fetch_all_user_rows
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

    def list_log_sets_overview(
        self,
        user_id: str,
        search: str = "",
        status: str = "ALL",
        sort: str = "newest",
        limit: int = 25,
        offset: int = 0,
    ) -> dict[str, Any]:
        """Return one aggregated summary row per Log Set for SOC module listings."""
        log_sets = fetch_all_user_rows(
            self.repo,
            "log_sets",
            user_id,
            order_by="created_at",
            desc=(sort != "oldest"),
        )
        alerts = fetch_all_user_rows(
            self.repo,
            "detection_alerts",
            user_id,
            columns="id,log_set_id,risk_level,detection_status,random_forest_suspicion_score",
        )
        recs = fetch_all_user_rows(
            self.repo,
            "security_recommendations",
            user_id,
            columns="id,log_set_id,risk_level,recommendation_priority,workflow_status",
        )
        ti_lookups = fetch_all_user_rows(
            self.repo,
            "threat_intelligence_lookups",
            user_id,
            columns="id,log_set_id,verdict,queried_at,updated_at,virustotal_result,abuseipdb_result",
            order_by="queried_at",
            desc=True,
        )

        alerts_by_set: dict[str, list[dict[str, Any]]] = {}
        for a in alerts:
            sid = str(a.get("log_set_id") or "")
            if sid:
                alerts_by_set.setdefault(sid, []).append(a)

        recs_by_set: dict[str, list[dict[str, Any]]] = {}
        for r in recs:
            sid = str(r.get("log_set_id") or "")
            if sid:
                recs_by_set.setdefault(sid, []).append(r)

        ti_by_set: dict[str, list[dict[str, Any]]] = {}
        for t in ti_lookups:
            sid = str(t.get("log_set_id") or "")
            if sid:
                ti_by_set.setdefault(sid, []).append(t)

        q = (search or "").strip().lower()
        status_norm = (status or "ALL").strip().upper()
        rows: list[dict[str, Any]] = []

        for ls in log_sets:
            sid = str(ls.get("id") or "")
            name = str(ls.get("name") or "")
            if q and q not in name.lower() and q not in str(ls.get("source_summary") or "").lower():
                continue

            ls_alerts = alerts_by_set.get(sid, [])
            ls_recs = recs_by_set.get(sid, [])
            ls_ti = ti_by_set.get(sid, [])

            # Threat Detection & Risk Assessment counts from actual detection_alerts
            sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
            threat_count = 0
            highest_risk = "LOW"
            max_rf = 0.0
            for a in ls_alerts:
                lvl = str(a.get("risk_level") or "LOW").upper()
                if lvl in sev_counts:
                    sev_counts[lvl] += 1
                if RISK_RANK.get(lvl, 0) > RISK_RANK.get(highest_risk, 0):
                    highest_risk = lvl
                if str(a.get("detection_status") or "").upper() == "SUSPICIOUS":
                    threat_count += 1
                try:
                    if a.get("composite_risk_score") is not None:
                        ev_score = float(a["composite_risk_score"])
                    else:
                        ev_score = round(float(a.get("random_forest_suspicion_score") or 0.0) * 100.0, 1)
                    if ev_score > max_rf:
                        max_rf = ev_score
                except (TypeError, ValueError):
                    pass

            risk_score = float(ls.get("set_risk_score") or 0.0)
            if risk_score == 0.0 and ls_alerts:
                risk_score = round(min(100.0, max_rf), 1)

            td_status = "Threats Detected" if threat_count > 0 else ("Clean" if ls_alerts else "Pending")

            # Threat Intelligence counts from actual threat_intelligence_lookups
            malicious = 0
            ti_suspicious = 0
            clean = 0
            sources_set: set[str] = set()
            last_checked = None
            for t in ls_ti:
                verdict = str(t.get("verdict") or "").upper()
                if verdict == "HIGHLY SUSPICIOUS":
                    malicious += 1
                elif verdict == "SUSPICIOUS":
                    ti_suspicious += 1
                elif verdict in ("NO KNOWN MALICIOUS INDICATORS", "LOW RISK INDICATORS"):
                    clean += 1
                vt = t.get("virustotal_result") or {}
                ab = t.get("abuseipdb_result") or {}
                if isinstance(vt, dict) and str(vt.get("status") or "").upper() in ("COMPLETED", "OK"):
                    sources_set.add("VirusTotal")
                if isinstance(ab, dict) and str(ab.get("status") or "").upper() in ("COMPLETED", "OK"):
                    sources_set.add("AbuseIPDB")
                q_at = t.get("queried_at") or t.get("updated_at")
                if q_at and (last_checked is None or str(q_at) > str(last_checked)):
                    last_checked = q_at

            # Recommendations counts from actual security_recommendations
            rec_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
            rec_pending = 0
            for r in ls_recs:
                prio = str(r.get("risk_level") or r.get("recommendation_priority") or "LOW").upper()
                if prio in rec_counts:
                    rec_counts[prio] += 1
                if str(r.get("workflow_status") or r.get("analyst_status") or "PENDING").upper() in ("PENDING", "PENDING_REVIEW", "IN_PROGRESS"):
                    rec_pending += 1

            ls_status = str(ls.get("status") or "COMPLETED").upper()
            if status_norm not in ("ALL", ""):
                if status_norm not in (ls_status, highest_risk, td_status.upper()):
                    continue

            rows.append(
                {
                    "id": sid,
                    "name": name,
                    "description": ls.get("description") or "",
                    "source_summary": ls.get("source_summary") or "",
                    "status": ls_status,
                    "total_files": int(ls.get("total_files") or 0),
                    "total_records": int(ls.get("total_records") or 0),
                    "created_at": ls.get("created_at"),
                    "updated_at": ls.get("updated_at"),
                    "threat_detection": {
                        "total_records": len(ls_alerts),
                        "threat_count": threat_count,
                        "critical": sev_counts["CRITICAL"],
                        "high": sev_counts["HIGH"],
                        "medium": sev_counts["MEDIUM"],
                        "low": sev_counts["LOW"],
                        "status": td_status,
                    },
                    "threat_intelligence": {
                        "total_indicators": len(ls_ti),
                        "malicious": malicious,
                        "suspicious": ti_suspicious,
                        "clean": clean,
                        "sources": ", ".join(sorted(sources_set)) if sources_set else "—",
                        "last_checked": last_checked,
                    },
                    "risk_assessment": {
                        "total_records": len(ls_alerts),
                        "risk_score": round(risk_score, 1),
                        "risk_level": highest_risk if ls_alerts else str(ls.get("highest_risk_level") or "LOW").upper(),
                        "critical": sev_counts["CRITICAL"],
                        "high": sev_counts["HIGH"],
                        "medium": sev_counts["MEDIUM"],
                        "low": sev_counts["LOW"],
                    },
                    "recommendations": {
                        "total_recommendations": len(ls_recs),
                        "critical": rec_counts["CRITICAL"],
                        "high": rec_counts["HIGH"],
                        "medium": rec_counts["MEDIUM"],
                        "low": rec_counts["LOW"],
                        "pending": rec_pending,
                    },
                }
            )

        total = len(rows)
        page = rows[offset : offset + limit]
        return {
            "log_sets": page,
            "total": total,
            "limit": limit,
            "offset": offset,
        }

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
        max_event_risk = 0.0
        sum_event_risk = 0.0

        for alert in alerts:
            level = str(alert.get("risk_level") or "LOW").upper()
            if level in risk_counts:
                risk_counts[level] += 1
            if RISK_RANK.get(level, 0) > RISK_RANK.get(highest_risk, 0):
                highest_risk = level
            if str(alert.get("detection_status") or "").upper() == "SUSPICIOUS":
                suspicious_count += 1
            try:
                if alert.get("composite_risk_score") is not None:
                    score = float(alert["composite_risk_score"])
                else:
                    score = round(float(alert.get("random_forest_suspicion_score") or 0.0) * 100.0, 1)
                sum_event_risk += score
                if score > max_event_risk:
                    max_event_risk = score
            except (TypeError, ValueError):
                pass

        normal_count = max(0, total_records - suspicious_count - failed_records)
        suspicious_rate = round((suspicious_count / total_records) * 100.0, 2) if total_records > 0 else 0.0

        # Deterministic Log Set peak composite risk score (0-100), without arbitrary 75/90 fallbacks
        high_or_crit = risk_counts["CRITICAL"] + risk_counts["HIGH"]
        set_risk_score = min(100.0, round(max_event_risk, 1)) if alerts else 0.0
        avg_risk_score = round(sum_event_risk / len(alerts), 1) if alerts else 0.0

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
                "avg_event_risk_score": avg_risk_score,
                "risk_methodology_version": "v2.0.0",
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

    def update_investigation(
        self,
        log_set_id: str,
        user_id: str,
        *,
        status: str | None = None,
        assigned_to: str | None = None,
        note: str | None = None,
    ) -> dict[str, Any] | None:
        """Update Log Set investigation status, assignment, and notes without creating per-event action records."""
        existing = self.get_log_set(log_set_id, user_id)
        if existing is None:
            return None

        valid_statuses = ("ACTIVE", "PROCESSING", "IN_PROGRESS", "CONTAINED", "RESOLVED", "CLOSED", "COMPLETED")
        summary = dict(existing.get("set_risk_summary") or {})
        inv = dict(summary.get("investigation") or {})
        notes = list(inv.get("notes") or [])

        updates: dict[str, Any] = {}
        if status is not None and str(status).strip():
            norm_status = str(status).strip().upper()
            if norm_status not in valid_statuses:
                raise ValueError(f"Log Set investigation status must be one of {valid_statuses}.")
            updates["status"] = norm_status
            inv["status"] = norm_status

        if assigned_to is not None:
            inv["assigned_to"] = str(assigned_to).strip() or None

        if note is not None and str(note).strip():
            prof = self.repo.get_by_id_for_user("profiles", user_id, user_id, id_col="id", user_col="id")
            author = (prof or {}).get("full_name") or (prof or {}).get("email") or "SOC Analyst"
            notes.insert(
                0,
                {
                    "id": str(uuid.uuid4()),
                    "author": author,
                    "note": str(note).strip(),
                    "created_at": datetime.now(timezone.utc).isoformat(),
                },
            )
            inv["notes"] = notes[:100]

        summary["investigation"] = inv
        updates["set_risk_summary"] = summary
        return self.repo.update_for_user("log_sets", log_set_id, user_id, updates)

    def get_investigation_activity(self, log_set_id: str, user_id: str) -> dict[str, Any] | None:
        """Return Log Set-level investigation status, notes, assignment, and audit history."""
        existing = self.get_log_set(log_set_id, user_id)
        if existing is None:
            return None
        summary = dict(existing.get("set_risk_summary") or {})
        inv = dict(summary.get("investigation") or {})
        try:
            all_audits = fetch_all_user_rows(self.repo, "audit_logs", user_id, order_by="created_at", desc=True)
            ls_activity = [
                a
                for a in all_audits
                if a.get("resource_type") == "log_sets" and str(a.get("resource_id") or "") == str(log_set_id)
            ]
        except Exception:
            ls_activity = []
        return {
            "log_set_id": log_set_id,
            "status": existing.get("status") or "ACTIVE",
            "assigned_to": inv.get("assigned_to"),
            "notes": inv.get("notes") or [],
            "activity": ls_activity[:50],
        }

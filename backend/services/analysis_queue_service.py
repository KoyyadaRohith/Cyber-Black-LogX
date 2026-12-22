"""Durable DB-backed asynchronous log analysis task queue and worker service (Phase 6)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import logging
import time
from typing import Any
import uuid

from database.repositories.supabase_repository import SupabaseRepository
from services.auth_service import ConflictError
from services.log_analysis_service import (
    LogAnalysisService,
    _infer_source_label,
    _to_ml_record,
    format_job_status,
)
from services.log_set_service import LogSetService
from services.storage_service import LOG_UPLOADS_BUCKET, StorageService
from services.threat_detection import build_alert_records
from services.threat_detection.risk_assessor import infer_domain_applicability

logger = logging.getLogger("cyber_black_logx.queue")

STALE_LOCK_MINUTES = 10


class AnalysisQueueService:
    """Durable DB-backed queue for asynchronous, recoverable log analysis."""

    QUEUE_TABLE = "analysis_task_queue"
    JOB_TABLE = "log_analysis_jobs"

    def __init__(
        self,
        repo: SupabaseRepository | None = None,
        log_service: LogAnalysisService | None = None,
    ) -> None:
        self.repo = repo or SupabaseRepository()
        self.log_service = log_service or LogAnalysisService(repo=self.repo)

    def _update_stage(
        self,
        task_id: str,
        job_id: str,
        user_id: str,
        stage: str,
        *,
        status: str | None = None,
        extra_job: dict[str, Any] | None = None,
        extra_task: dict[str, Any] | None = None,
    ) -> None:
        now_iso = datetime.now(timezone.utc).isoformat()
        job_updates: dict[str, Any] = {"processing_stage": stage, "updated_at": now_iso}
        task_updates: dict[str, Any] = {"stage": stage, "updated_at": now_iso}
        if status is not None:
            job_updates["analysis_status"] = status
            task_updates["status"] = status
        if extra_job:
            job_updates.update(extra_job)
        if extra_task:
            task_updates.update(extra_task)
        for _attempt in range(3):
            try:
                self.repo.update_for_user(self.JOB_TABLE, job_id, user_id, job_updates)
                break
            except Exception as exc:
                err_str = str(exc)
                handled = False
                if "PGRST204" in err_str or "42703" in err_str or "processing_stage" in err_str or "processing_warnings" in err_str:
                    job_updates.pop("processing_stage", None)
                    job_updates.pop("processing_warnings", None)
                    job_updates.pop("updated_at", None)
                    handled = True
                if (
                    "23514" in err_str
                    or "log_analysis_jobs_analysis_status_check" in err_str
                    or "check constraint" in err_str.lower()
                ) and "analysis_status" in job_updates:
                    st = str(job_updates["analysis_status"]).upper()
                    if st in ("COMPLETED_WITH_WARNINGS", "PARTIALLY_FAILED"):
                        job_updates["analysis_status"] = "COMPLETED"
                        handled = True
                    elif st == "QUEUED":
                        job_updates["analysis_status"] = "PENDING"
                        handled = True
                    elif st == "CANCELLED":
                        job_updates["analysis_status"] = "FAILED"
                        handled = True
                if not handled:
                    logger.exception("queue_job_stage_update_failed job_id=%s stage=%s", job_id, stage)
                    break
        try:
            self.repo.update_for_user(self.QUEUE_TABLE, task_id, user_id, task_updates)
        except Exception:
            logger.exception("queue_task_stage_update_failed task_id=%s stage=%s", task_id, stage)

    def enqueue_upload(
        self,
        *,
        user_id: str,
        filename: str,
        raw_bytes: bytes | None = None,
        storage_path: str | None = None,
        mime_type: str | None = None,
        email: str | None = None,
        log_set_id: str | None = None,
        log_set_name: str | None = None,
        allow_duplicate: bool = False,
    ) -> dict[str, Any]:
        """Validate upload, persist file + QUEUED job + durable queue task, and return immediately."""
        if raw_bytes is not None:
            clean_name, ext = self.log_service.validate_upload(filename, raw_bytes, mime_type)
            file_sha256 = hashlib.sha256(raw_bytes).hexdigest()
            sample_text = self.log_service._decode_text(raw_bytes[:4096])
            file_size = len(raw_bytes)
        elif storage_path:
            verified = StorageService.verify_user_object_path(user_id, storage_path)
            clean_name, ext = self.log_service.validate_upload_metadata(filename, None, mime_type)
            downloaded = self.log_service.storage_service.download_bytes(LOG_UPLOADS_BUCKET, verified)
            if downloaded is None:
                raise LookupError("Uploaded log file not found in Supabase Storage.")
            raw_bytes = downloaded
            file_sha256 = hashlib.sha256(raw_bytes).hexdigest()
            sample_text = self.log_service._decode_text(raw_bytes[:4096])
            file_size = len(raw_bytes)
        else:
            raise ValueError("Either raw_bytes or storage_path is required.")

        if not allow_duplicate:
            existing_jobs = self.repo.list_for_user(
                self.JOB_TABLE,
                user_id,
                filters={"file_sha256": file_sha256},
                limit=5,
                offset=0,
            )
            active_dup = next(
                (j for j in existing_jobs if str(j.get("analysis_status") or "").upper() not in ("FAILED", "CANCELLED")),
                None,
            )
            if active_dup is not None:
                raise ConflictError(
                    f"Duplicate log file detected: '{clean_name}' matches existing analysis job '{active_dup.get('id')}'. "
                    "Pass allow_duplicate=true to intentionally re-analyze."
                )

        if storage_path:
            stored_ref = StorageService.verify_user_object_path(user_id, storage_path)
        else:
            stored_ref, _ = self.log_service._store_uploaded_file(user_id, clean_name, raw_bytes, mime_type=mime_type)

        self.log_service.profile_service.get_or_create_profile(user_id=user_id, email=email)
        source_label = _infer_source_label(clean_name, sample_text)

        log_set_svc = LogSetService(repo=self.repo, profile_service=self.log_service.profile_service)
        effective_log_set_id: str | None = None
        if log_set_id:
            existing_set = log_set_svc.get_log_set(log_set_id, user_id)
            if not existing_set:
                raise LookupError("Log Set not found.")
            effective_log_set_id = existing_set["id"]
        else:
            created_set = log_set_svc.create_log_set(
                user_id=user_id,
                name=(log_set_name or clean_name),
                source_summary=source_label,
                status="PROCESSING",
                email=email,
            )
            effective_log_set_id = created_set.get("id")

        now_iso = datetime.now(timezone.utc).isoformat()
        job_payload: dict[str, Any] = {
            "user_id": user_id,
            "dataset_source": "CUSTOM_AUTH",
            "dataset_name": clean_name,
            "analysis_status": "QUEUED",
            "processing_stage": "Upload received",
            "records_processed": 0,
            "records_flagged": 0,
            "total_records": 0,
            "failed_records": 0,
            "skipped_records": 0,
            "processing_warnings": [],
            "started_at": now_iso,
            "stored_filename": stored_ref,
            "file_extension": ext,
            "file_size_bytes": file_size,
            "mime_type": (mime_type or "text/plain").split(";")[0],
            "source_label": source_label,
            "file_sha256": file_sha256,
        }
        if effective_log_set_id:
            job_payload["log_set_id"] = effective_log_set_id
        job = self.repo.insert_one(self.JOB_TABLE, job_payload)

        task = self.repo.insert_one(
            self.QUEUE_TABLE,
            {
                "user_id": user_id,
                "log_set_id": effective_log_set_id,
                "analysis_job_id": job["id"],
                "status": "QUEUED",
                "stage": "Validation completed",
                "attempts": 0,
                "max_attempts": 3,
                "payload": {
                    "stored_filename": stored_ref,
                    "filename": clean_name,
                    "file_extension": ext,
                    "source_label": source_label,
                },
            },
        )
        return {
            "job": self.log_service._serialize_job(job),
            "task": task,
            "log_set_id": effective_log_set_id,
        }

    def process_task(self, task_id: str, user_id: str, worker_id: str = "inline-worker") -> dict[str, Any]:
        """Idempotently claim and execute a queued or stale-running analysis task."""
        task = self.repo.get_by_id_for_user(self.QUEUE_TABLE, task_id, user_id)
        if task is None:
            raise LookupError(f"Analysis task '{task_id}' not found.")

        job_id = str(task["analysis_job_id"])
        job = self.repo.get_by_id_for_user(self.JOB_TABLE, job_id, user_id)
        if job is None:
            raise LookupError(f"Analysis job '{job_id}' not found.")

        current_status = str(task.get("status") or "").upper()
        if current_status in ("COMPLETED", "COMPLETED_WITH_WARNINGS"):
            return {"job": self.log_service._serialize_job(job), "task": task, "already_completed": True}

        if current_status == "RUNNING" and task.get("locked_at"):
            try:
                locked_dt = datetime.fromisoformat(str(task["locked_at"]).replace("Z", "+00:00"))
                if locked_dt.tzinfo is None:
                    locked_dt = locked_dt.replace(tzinfo=timezone.utc)
                if datetime.now(timezone.utc) - locked_dt < timedelta(minutes=STALE_LOCK_MINUTES):
                    return {"job": self.log_service._serialize_job(job), "task": task, "in_progress": True}
            except ValueError:
                pass

        attempts = int(task.get("attempts") or 0) + 1
        max_attempts = int(task.get("max_attempts") or 3)
        now_iso = datetime.now(timezone.utc).isoformat()
        self._update_stage(
            task_id,
            job_id,
            user_id,
            "Parsing",
            status="RUNNING",
            extra_task={"attempts": attempts, "worker_id": worker_id, "locked_at": now_iso},
        )

        try:
            content_res = self.log_service.get_downloadable_content(job_id, user_id)
            if content_res is None:
                raise LookupError("Stored log file could not be retrieved for processing.")
            raw_or_path, _ = content_res
            raw_bytes = raw_or_path if isinstance(raw_or_path, bytes) else raw_or_path.read_bytes()
            text = self.log_service._decode_text(raw_bytes)
            ext = str(job.get("file_extension") or ".csv").lower()

            parsed_rows = self.log_service._parse_csv(text) if ext == ".csv" else self.log_service._parse_text_lines(text)
            valid_rows = [r for r in parsed_rows if r["parse_status"] == "PARSED"]
            failed_rows = [r for r in parsed_rows if r["parse_status"] != "PARSED"]
            if not valid_rows:
                raise ValueError("No valid log records could be parsed from the uploaded file.")

            self._update_stage(task_id, job_id, user_id, "Feature extraction")
            default_epoch = int(datetime.now(timezone.utc).timestamp())
            ml_records = [_to_ml_record(r, default_epoch + idx) for idx, r in enumerate(valid_rows)]

            self._update_stage(task_id, job_id, user_id, "Threat detection")
            detector, assessor, recommender = self.log_service.alert_service._engines()
            source_label = str(job.get("source_label") or "Authentication")
            domain_app = infer_domain_applicability(source_label)
            detections = detector.detect(ml_records)

            self._update_stage(task_id, job_id, user_id, "Risk assessment")
            assessments = assessor.assess_batch(detections, domain_applicability=domain_app)
            alerts = build_alert_records(detections, assessments, include_low=True)

            self._update_stage(task_id, job_id, user_id, "Recommendation generation")
            recs = recommender.recommend_batch(alerts) if alerts else []

            effective_log_set_id = job.get("log_set_id")
            det_by_record = {d["record_id"]: d for d in detections}
            risk_by_record = {a["record_id"]: a["risk_level"] for a in alerts}
            assess_by_record = {r["record_id"]: r for r in assessments}
            flagged_count = sum(1 for a in alerts if a["risk_level"] != "LOW")

            alert_payloads = [
                {
                    "external_alert_id": alert["alert_id"],
                    "user_id": user_id,
                    "analysis_job_id": job_id,
                    **({"log_set_id": effective_log_set_id} if effective_log_set_id else {}),
                    "record_id": alert["record_id"],
                    "event_timestamp": alert["event_timestamp"],
                    "source_computer": alert.get("source_computer"),
                    "destination_computer": alert.get("dest_computer"),
                    "source_user_domain": alert.get("source_user_domain"),
                    "detection_status": det["detection_status"],
                    "detection_categories": alert["all_detected_patterns"],
                    "risk_level": alert["risk_level"],
                    "composite_risk_score": assess_by_record[alert["record_id"]]["composite_risk_score"],
                    "risk_methodology_version": assess_by_record[alert["record_id"]]["risk_methodology_version"],
                    "domain_applicability": domain_app,
                    "evidence_strength": alert["evidence_strength"],
                    "random_forest_suspicion_score": alert["suspicion_score"],
                    "isolation_forest_anomaly_score": alert["anomaly_score"],
                    "frequency_baseline_score": risk["model_results"]["frequency_baseline_score"],
                    "model_disagreement": risk["model_results"]["model_disagreement"],
                    "evidence": alert["supporting_evidence"],
                    "model_name": alert["model_name"],
                    "model_version": alert["model_version"],
                    "analyst_status": "PENDING_REVIEW",
                }
                for det, risk, alert in zip(detections, assessments, alerts)
            ]
            inserted_alerts = self.repo.insert_many("detection_alerts", alert_payloads)
            alert_id_by_external = {
                row["external_alert_id"]: row["id"]
                for row in inserted_alerts
                if row.get("external_alert_id") and row.get("id")
            }

            rec_payloads = [
                {
                    "external_recommendation_id": rec["recommendation_id"],
                    "alert_id": alert_id_by_external.get(alert["alert_id"]) or inserted_alerts[idx]["id"],
                    "user_id": user_id,
                    **({"log_set_id": effective_log_set_id} if effective_log_set_id else {}),
                    "risk_level": rec["risk_level"],
                    "recommendation_priority": rec["recommendation_priority"],
                    "recommendation_title": rec["recommendation_title"],
                    "reason": rec["reason"],
                    "matched_rule_ids": rec["matched_rule_ids"],
                    "supporting_evidence": rec["supporting_evidence"],
                    "investigation_steps": rec["investigation_steps"],
                    "recommended_actions": rec["recommended_actions"],
                    "prevention_guidance": rec["prevention_guidance"],
                    "limitations": rec["limitations"],
                    "analyst_status": rec["analyst_status"],
                }
                for idx, (alert, rec) in enumerate(zip(alerts, recs))
            ]
            self.repo.insert_many("security_recommendations", rec_payloads)

            parsed_payloads = [
                {
                    "user_id": user_id,
                    "analysis_job_id": job_id,
                    **({"log_set_id": effective_log_set_id} if effective_log_set_id else {}),
                    "row_number": row["row_number"],
                    "record_id": row["record_id"],
                    "event_timestamp": row.get("event_timestamp"),
                    "event_time_epoch": row.get("event_time_epoch"),
                    "source_ip": row.get("source_ip"),
                    "destination_ip": row.get("destination_ip"),
                    "source_computer": row.get("source_computer"),
                    "destination_computer": row.get("destination_computer"),
                    "username": row.get("username"),
                    "event_type": row.get("event_type"),
                    "protocol": row.get("protocol"),
                    "source_port": row.get("source_port"),
                    "destination_port": row.get("destination_port"),
                    "action": row.get("action"),
                    "status": row.get("status"),
                    "message": row.get("message"),
                    "raw_content": row.get("raw_content", ""),
                    "parse_status": row["parse_status"],
                    "parse_error": row.get("parse_error"),
                    "detection_status": (det_by_record.get(row["record_id"]) or {}).get("detection_status", "SKIPPED"),
                    "risk_level": risk_by_record.get(row["record_id"]),
                }
                for row in parsed_rows
            ]
            self.repo.insert_many("parsed_log_records", parsed_payloads)

            processing_warnings: list[str] = []
            if failed_rows:
                processing_warnings.append(
                    f"{len(failed_rows)} of {len(parsed_rows)} log record(s) failed parsing and were preserved with parse_status='FAILED'."
                )

            self._update_stage(task_id, job_id, user_id, "Threat intelligence enrichment")
            suspicious_rows = [
                row
                for row in valid_rows
                if (det_by_record.get(row["record_id"]) or {}).get("detection_status") == "SUSPICIOUS"
            ]
            if suspicious_rows:
                try:
                    ti_svc = self.log_service.threat_intel_service
                    if ti_svc is None:
                        from services.threat_intelligence import ThreatIntelligenceService
                        ti_svc = ThreatIntelligenceService(repo=self.repo)
                    if hasattr(ti_svc, "extract_log_set_indicators"):
                        ti_summary = ti_svc.extract_log_set_indicators(
                            user_id=user_id,
                            log_set_id=effective_log_set_id,
                            suspicious_rows=suspicious_rows,
                        )
                    else:
                        ti_summary = ti_svc.enrich_suspicious_ips_for_job(
                            user_id=user_id,
                            analysis_job_id=job_id,
                            suspicious_rows=suspicious_rows,
                            log_set_id=effective_log_set_id,
                        )
                    quota_def = sum(
                        1 for r in (ti_summary.get("results") or []) if r.get("lookup_status") == "SKIPPED_QUOTA"
                    )
                    if quota_def > 0:
                        processing_warnings.append(
                            f"{quota_def} public IP indicator(s) were deferred due to Threat Intelligence quota limits."
                        )
                except Exception:
                    logger.exception("queue_ti_enrichment_failed job_id=%s", job_id)
                    processing_warnings.append("Optional Threat Intelligence enrichment failed; core ML detection completed.")

            self._update_stage(task_id, job_id, user_id, "Finalizing")
            final_status = "COMPLETED_WITH_WARNINGS" if processing_warnings else "COMPLETED"
            final_stage = "Completed with warnings" if processing_warnings else "Completed"
            completed_at = datetime.now(timezone.utc).isoformat()
            self._update_stage(
                task_id,
                job_id,
                user_id,
                final_stage,
                status=final_status,
                extra_job={
                    "records_processed": len(valid_rows),
                    "records_flagged": flagged_count,
                    "total_records": len(parsed_rows),
                    "failed_records": len(failed_rows),
                    "processing_warnings": processing_warnings,
                    "completed_at": completed_at,
                },
            )
            if effective_log_set_id:
                try:
                    LogSetService(repo=self.repo, profile_service=self.log_service.profile_service).refresh_log_set_summary(
                        effective_log_set_id, user_id
                    )
                except Exception:
                    logger.exception("queue_log_set_refresh_failed log_set_id=%s", effective_log_set_id)

            final_job = self.repo.get_by_id_for_user(self.JOB_TABLE, job_id, user_id) or job
            final_task = self.repo.get_by_id_for_user(self.QUEUE_TABLE, task_id, user_id) or task
            return {"job": self.log_service._serialize_job(final_job), "task": final_task}
        except Exception as exc:
            logger.exception("queue_task_processing_failed task_id=%s job_id=%s", task_id, job_id)
            next_status = "QUEUED" if attempts < max_attempts else "FAILED"
            self._update_stage(
                task_id,
                job_id,
                user_id,
                "Queued for retry" if next_status == "QUEUED" else "Failed",
                status=next_status,
                extra_job={"failure_reason": str(exc)[:500], "error_message": str(exc)[:500]},
                extra_task={"error_message": str(exc)[:500], "locked_at": None},
            )
            raise

    def get_job_status(self, job_id: str, user_id: str) -> dict[str, Any] | None:
        job = self.repo.get_by_id_for_user(self.JOB_TABLE, job_id, user_id)
        if job is None:
            return None
        tasks = self.repo.list_for_user(self.QUEUE_TABLE, user_id, filters={"analysis_job_id": job_id}, limit=1)
        task = tasks[0] if tasks else None
        return {
            "job_id": job["id"],
            "analysis_status": job.get("analysis_status"),
            "status_label": format_job_status(job.get("analysis_status")),
            "processing_stage": job.get("processing_stage") or format_job_status(job.get("analysis_status")),
            "total_records": int(job.get("total_records") or 0),
            "records_processed": int(job.get("records_processed") or 0),
            "failed_records": int(job.get("failed_records") or 0),
            "skipped_records": int(job.get("skipped_records") or 0),
            "processing_warnings": job.get("processing_warnings") or [],
            "failure_reason": job.get("failure_reason") or job.get("error_message"),
            "task": task,
            "updated_at": job.get("updated_at"),
        }


def run_worker_loop(poll_interval: float = 2.0) -> None:
    """Dedicated background worker entrypoint (`python -m services.analysis_queue_service`)."""
    from database.supabase_client import get_supabase_client

    worker_id = f"worker-{uuid.uuid4().hex[:8]}"
    svc = AnalysisQueueService()
    client = get_supabase_client()
    if client is None:
        raise RuntimeError("Supabase client is not configured for background worker.")
    logger.info("analysis_worker_started worker_id=%s", worker_id)
    while True:
        try:
            resp = (
                client.table(AnalysisQueueService.QUEUE_TABLE)
                .select("id,user_id")
                .eq("status", "QUEUED")
                .order("created_at", desc=False)
                .limit(1)
                .execute()
            )
            rows = getattr(resp, "data", None) or []
            if rows:
                row = rows[0]
                try:
                    svc.process_task(str(row["id"]), str(row["user_id"]), worker_id=worker_id)
                except Exception:
                    logger.exception("worker_task_failed task_id=%s", row["id"])
                continue
        except Exception:
            logger.exception("worker_poll_error")
        time.sleep(poll_interval)


if __name__ == "__main__":
    run_worker_loop()

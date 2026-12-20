"""Phase 09.3 Threat Detection orchestration, filtering, ML analysis, and details service."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any

from database.repositories.supabase_repository import SupabaseRepository, fetch_all_user_rows
from services.alert_service import AlertService
from services.log_analysis_service import _to_ml_record
from services.threat_detection import build_alert_records


def _format_event_time(alert: dict[str, Any], parsed_rec: dict[str, Any] | None) -> str | None:
    if parsed_rec and parsed_rec.get("event_timestamp"):
        return str(parsed_rec["event_timestamp"])
    epoch = alert.get("event_timestamp")
    if isinstance(epoch, (int, float)) and epoch > 0:
        try:
            # Handle both Unix epoch seconds and relative LANL epochs cleanly
            if epoch > 1_000_000_000:
                return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat()
            return f"T+{int(epoch)}s (LANL epoch)"
        except (OverflowError, OSError, ValueError):
            pass
    return alert.get("created_at")


_GENERIC_ACTIVITY_LABELS = {
    "unusual authentication frequency",
    "anomalous authentication behavior",
    "unusual destination diversity",
    "unusual source-to-destination activity",
    "ntlm-related suspicious authentication",
}


def _humanize_token(value: str) -> str:
    cleaned = value.strip()
    if not cleaned:
        return ""
    if "_" in cleaned or cleaned.islower() or cleaned.isupper():
        return cleaned.replace("_", " ").title()
    return cleaned


def _derive_activity(alert: dict[str, Any], parsed_rec: dict[str, Any] | None) -> str:
    parsed = parsed_rec or {}
    action = _humanize_token(str(parsed.get("action") or ""))
    rec_status = _humanize_token(str(parsed.get("status") or ""))
    event_type = _humanize_token(str(parsed.get("event_type") or ""))
    protocol = str(parsed.get("protocol") or "").strip()
    username = str(parsed.get("username") or alert.get("username") or "").strip()
    src_ip = str(parsed.get("source_ip") or alert.get("source_ip") or "").strip()
    dst = str(
        parsed.get("destination_ip")
        or parsed.get("destination_computer")
        or alert.get("destination_ip")
        or ""
    ).strip()
    port = parsed.get("destination_port")

    base = action or event_type
    if base and rec_status and rec_status.lower() not in base.lower():
        base = f"{base} ({rec_status})"

    if base:
        parts = [base]
        if protocol and protocol.lower() not in base.lower():
            parts.append(f"[{protocol}]")
        if username:
            parts.append(f"for {username}")
        if src_ip and dst:
            target = f"{dst}:{port}" if port else dst
            parts.append(f"from {src_ip} to {target}")
        elif src_ip:
            parts.append(f"from {src_ip}")
        elif dst:
            target = f"{dst}:{port}" if port else dst
            parts.append(f"to {target}")
        return " ".join(parts)

    evidence = alert.get("evidence") or []
    if isinstance(evidence, list):
        for ev in evidence:
            ev_str = str(ev or "").strip()
            if ev_str and ev_str.lower() not in _GENERIC_ACTIVITY_LABELS:
                return ev_str[:110]

    patterns = alert.get("detection_categories") or []
    if isinstance(patterns, list) and patterns:
        first_pat = str(patterns[0] or "").strip()
        if first_pat and first_pat.lower() not in _GENERIC_ACTIVITY_LABELS:
            return first_pat

    det_status = str(alert.get("detection_status") or "BASELINE").upper()
    return "Suspicious Security Activity" if det_status == "SUSPICIOUS" else "Normal Security Event"


def _derive_detection_method(alert: dict[str, Any]) -> str:
    evidence = alert.get("evidence") or []
    model_name = alert.get("model_name") or "PU-Bagging Random Forest"
    if isinstance(evidence, list) and len(evidence) > 0:
        return f"ML + Rules ({model_name})"
    return f"ML ({model_name})"


def _format_status_label(detection_status: str | None) -> str:
    norm = str(detection_status or "BASELINE").upper()
    return "Suspicious" if norm == "SUSPICIOUS" else "Normal"


class ThreatDetectionService:
    """Provides Threat Detection summary, results, details, ML analysis, and Run Detection."""

    def __init__(
        self,
        repo: SupabaseRepository | None = None,
        alert_service: AlertService | None = None,
        production_dir: Path | None = None,
    ) -> None:
        self.repo = repo or SupabaseRepository()
        self.alert_service = alert_service or AlertService(repo=self.repo)
        project_root = Path(__file__).resolve().parents[2]
        self.production_dir = production_dir or (project_root / "ml" / "saved_models" / "production")

    def _load_user_context(
        self,
        user_id: str,
        log_set_id: str | None = None,
    ) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]], dict[tuple[str, str], dict[str, Any]]]:
        flt = {"log_set_id": log_set_id} if log_set_id else None
        alerts = fetch_all_user_rows(self.repo, "detection_alerts", user_id, filters=flt)
        jobs = fetch_all_user_rows(self.repo, "log_analysis_jobs", user_id, filters=flt)
        parsed_rows = fetch_all_user_rows(self.repo, "parsed_log_records", user_id, filters=flt)

        jobs_by_id = {str(j["id"]): j for j in jobs if j.get("id")}
        parsed_by_key: dict[tuple[str, str], dict[str, Any]] = {}
        for row in parsed_rows:
            jid = str(row.get("analysis_job_id") or "")
            rid = str(row.get("record_id") or "")
            if jid and rid:
                parsed_by_key[(jid, rid)] = row
        return alerts, jobs_by_id, parsed_by_key

    def _serialize_detection(
        self,
        alert: dict[str, Any],
        jobs_by_id: dict[str, dict[str, Any]],
        parsed_by_key: dict[tuple[str, str], dict[str, Any]],
        ti_by_ip: dict[str, dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        jid = str(alert.get("analysis_job_id") or "")
        rid = str(alert.get("record_id") or "")
        job = jobs_by_id.get(jid)
        parsed_rec = parsed_by_key.get((jid, rid))

        score = float(alert.get("random_forest_suspicion_score") or 0.0)
        anomaly_score = float(alert.get("isolation_forest_anomaly_score") or 0.0)
        freq_score = alert.get("frequency_baseline_score")
        detection_status = str(alert.get("detection_status") or "BASELINE").upper()
        src_ip = (parsed_rec or {}).get("source_ip") or alert.get("source_computer") or "—"
        dst_ip = (parsed_rec or {}).get("destination_ip") or alert.get("destination_computer") or None
        ti_match = None
        if ti_by_ip:
            ti_match = ti_by_ip.get(str(src_ip)) or (ti_by_ip.get(str(dst_ip)) if dst_ip else None)

        return {
            "id": alert.get("id"),
            "detection_id": alert.get("external_alert_id") or alert.get("id"),
            "analysis_job_id": jid or None,
            "record_id": rid,
            "timestamp": _format_event_time(alert, parsed_rec),
            "raw_epoch": alert.get("event_timestamp"),
            "created_at": alert.get("created_at"),
            "detected_at": alert.get("detected_at") or alert.get("created_at"),
            "source_ip": src_ip,
            "destination_ip": dst_ip,
            "protocol": (parsed_rec or {}).get("protocol") or None,
            "username": (parsed_rec or {}).get("username") or alert.get("source_user_domain") or None,
            "source_log_file": (job or {}).get("dataset_name") or None,
            "activity": _derive_activity(alert, parsed_rec),
            "detection_categories": alert.get("detection_categories") or [],
            "detection_method": _derive_detection_method(alert),
            "model_name": alert.get("model_name") or "PU-Bagging Random Forest",
            "model_version": alert.get("model_version") or "1.0.0",
            "suspicion_score": round(score, 4),
            "anomaly_score": round(anomaly_score, 4),
            "frequency_baseline_score": round(float(freq_score), 4) if freq_score is not None else None,
            "model_disagreement": bool(alert.get("model_disagreement", False)),
            "confidence_pct": round(score * 100, 1),
            "severity": str(alert.get("risk_level") or "LOW").upper(),
            "detection_status": detection_status,
            "status_label": _format_status_label(detection_status),
            "analyst_status": alert.get("analyst_status") or "PENDING_REVIEW",
            "evidence_strength": alert.get("evidence_strength") or "BASELINE",
            "evidence": alert.get("evidence") or [],
            "original_record": parsed_rec,
            "threat_intelligence": ti_match,
        }

    def get_summary(self, user_id: str, log_set_id: str | None = None) -> dict[str, Any]:
        flt = {"log_set_id": log_set_id} if log_set_id else None
        alerts = fetch_all_user_rows(self.repo, "detection_alerts", user_id, filters=flt)
        jobs = fetch_all_user_rows(self.repo, "log_analysis_jobs", user_id, filters=flt)
        completed_jobs = [
            j
            for j in jobs
            if str(j.get("analysis_status", "")).upper() in ("COMPLETED", "COMPLETED_WITH_WARNINGS")
        ]

        suspicious = sum(1 for a in alerts if str(a.get("detection_status", "")).upper() == "SUSPICIOUS")
        normal = sum(1 for a in alerts if str(a.get("detection_status", "")).upper() == "BASELINE")

        return {
            "total_events": len(alerts),
            "suspicious_count": suspicious,
            "normal_count": normal,
            "has_processed_logs": len(completed_jobs) > 0,
            "eligible_jobs_count": len(completed_jobs),
        }

    def _load_ti_by_ip(self, user_id: str, parsed_by_key: dict[tuple[str, str], dict[str, Any]], alerts: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
        ips: list[str] = []
        for a in alerts:
            if a.get("source_computer"):
                ips.append(str(a["source_computer"]))
            if a.get("destination_computer"):
                ips.append(str(a["destination_computer"]))
        for rec in parsed_by_key.values():
            if rec.get("source_ip"):
                ips.append(str(rec["source_ip"]))
            if rec.get("destination_ip"):
                ips.append(str(rec["destination_ip"]))
        if not ips:
            return {}
        try:
            from services.threat_intelligence import ThreatIntelligenceService
            return ThreatIntelligenceService(repo=self.repo).get_latest_for_ips(user_id, ips)
        except Exception:
            return {}

    def list_results(
        self,
        user_id: str,
        search: str = "",
        status: str = "ALL",
        severity: str = "ALL",
        method: str = "ALL",
        sort_by: str = "time",
        sort_dir: str = "desc",
        limit: int = 20,
        offset: int = 0,
        log_set_id: str | None = None,
    ) -> dict[str, Any]:
        alerts, jobs_by_id, parsed_by_key = self._load_user_context(user_id, log_set_id=log_set_id)
        ti_by_ip = self._load_ti_by_ip(user_id, parsed_by_key, alerts)
        items = [self._serialize_detection(a, jobs_by_id, parsed_by_key, ti_by_ip=ti_by_ip) for a in alerts]

        q = (search or "").strip().lower()
        status_norm = (status or "ALL").strip().upper()
        severity_norm = (severity or "ALL").strip().upper()
        method_norm = (method or "ALL").strip().upper()

        filtered = []
        for item in items:
            if status_norm != "ALL":
                if status_norm in ("NORMAL", "BASELINE") and item["detection_status"] != "BASELINE":
                    continue
                if status_norm == "SUSPICIOUS" and item["detection_status"] != "SUSPICIOUS":
                    continue
            if severity_norm != "ALL" and item["severity"] != severity_norm:
                continue
            if method_norm != "ALL":
                if method_norm == "ML_RULES" and not item["detection_method"].startswith("ML + Rules"):
                    continue
                if method_norm == "ML_ONLY" and not item["detection_method"].startswith("ML ("):
                    continue
            if q:
                haystack = " ".join(
                    str(item.get(k) or "")
                    for k in (
                        "detection_id",
                        "source_ip",
                        "destination_ip",
                        "username",
                        "activity",
                        "source_log_file",
                        "detection_method",
                    )
                ).lower()
                if q not in haystack:
                    continue
            filtered.append(item)

        reverse = (sort_dir or "desc").lower() != "asc"
        if sort_by == "score":
            filtered.sort(key=lambda x: float(x.get("suspicion_score") or 0.0), reverse=reverse)
        else:
            filtered.sort(key=lambda x: str(x.get("timestamp") or ""), reverse=reverse)

        total = len(filtered)
        return {
            "results": filtered[offset : offset + limit],
            "total": total,
            "limit": limit,
            "offset": offset,
        }

    def get_result_details(self, detection_id: str, user_id: str) -> dict[str, Any] | None:
        alert = self.repo.get_by_id_for_user("detection_alerts", detection_id, user_id)
        if alert is None:
            # Also allow lookup by external_alert_id within user scope
            candidates = self.repo.list_for_user(
                "detection_alerts",
                user_id,
                filters={"external_alert_id": detection_id},
                limit=1,
            )
            alert = candidates[0] if candidates else None
        if alert is None:
            return None

        _, jobs_by_id, parsed_by_key = self._load_user_context(user_id)
        ti_by_ip = self._load_ti_by_ip(user_id, parsed_by_key, [alert])
        return {"detection": self._serialize_detection(alert, jobs_by_id, parsed_by_key, ti_by_ip=ti_by_ip)}

    def run_detection(
        self,
        user_id: str,
        log_set_id: str | None = None,
        analysis_job_id: str | None = None,
        include_threat_intelligence: bool = False,
    ) -> dict[str, Any]:
        """Run existing ML & rule-based detection on eligible processed logs without duplicates."""
        job_filters: dict[str, Any] = {}
        if log_set_id:
            job_filters["log_set_id"] = log_set_id
        jobs = self.repo.list_for_user(
            "log_analysis_jobs",
            user_id,
            filters=job_filters or None,
            limit=500,
            offset=0,
        )
        if analysis_job_id:
            jobs = [j for j in jobs if str(j.get("id") or "") == str(analysis_job_id)]
        completed_jobs = [
            j
            for j in jobs
            if str(j.get("analysis_status", "")).upper() in ("COMPLETED", "COMPLETED_WITH_WARNINGS")
        ]
        if not completed_jobs:
            return {
                "status": "NO_PROCESSED_LOGS",
                "message": "No processed logs available. Upload and process logs in Log Analysis first.",
                "processed_jobs": 0,
                "new_detections": 0,
                "skipped_duplicates": 0,
                "suspicious_found": 0,
                "normal_found": 0,
            }

        alert_filters = {"log_set_id": log_set_id} if log_set_id else None
        if hasattr(self.repo, "list_all_for_user"):
            existing_alerts = self.repo.list_all_for_user(
                "detection_alerts",
                user_id,
                filters=alert_filters,
                columns="analysis_job_id,record_id",
            )
        else:
            existing_alerts = self.repo.list_for_user(
                "detection_alerts",
                user_id,
                filters=alert_filters,
                limit=2000,
                offset=0,
            )
        existing_keys = {
            (str(a.get("analysis_job_id") or ""), str(a.get("record_id") or ""))
            for a in existing_alerts
        }

        detector, assessor, recommender = self.alert_service._engines()
        default_epoch = int(datetime.now(timezone.utc).timestamp())

        new_detections = 0
        skipped_duplicates = 0
        suspicious_found = 0
        normal_found = 0
        jobs_touched = 0

        for job in completed_jobs:
            job_id = str(job["id"])
            parsed_rows = self.repo.list_for_user(
                "parsed_log_records",
                user_id,
                filters={"analysis_job_id": job_id},
                order_by="row_number",
                desc=False,
                limit=1000,
                offset=0,
            )
            valid_rows = [r for r in parsed_rows if str(r.get("parse_status", "")).upper() == "PARSED"]
            if not valid_rows:
                continue

            pending_rows = []
            for row in valid_rows:
                key = (job_id, str(row.get("record_id") or ""))
                if key in existing_keys:
                    skipped_duplicates += 1
                else:
                    pending_rows.append(row)

            if not pending_rows:
                continue

            jobs_touched += 1
            ml_records = [_to_ml_record(r, default_epoch + idx) for idx, r in enumerate(pending_rows)]
            detections = detector.detect(ml_records)
            assessments = assessor.assess_batch(detections)
            alerts = build_alert_records(detections, assessments, include_low=True)
            recs = recommender.recommend_batch(alerts) if alerts else []

            det_by_record = {d["record_id"]: d for d in detections}
            risk_by_record = {a["record_id"]: a["risk_level"] for a in alerts}
            risk_res_by_record = {r["record_id"]: r for r in assessments}
            newly_flagged = 0

            job_log_set_id = job.get("log_set_id")
            alert_payloads = []
            for alert in alerts:
                det = det_by_record[alert["record_id"]]
                risk = risk_res_by_record[alert["record_id"]]
                alert_payloads.append(
                    {
                        "external_alert_id": alert["alert_id"],
                        "user_id": user_id,
                        "analysis_job_id": job_id,
                        **({"log_set_id": job_log_set_id} if job_log_set_id else {}),
                        "record_id": alert["record_id"],
                        "event_timestamp": alert["event_timestamp"],
                        "source_computer": alert.get("source_computer"),
                        "destination_computer": alert.get("dest_computer"),
                        "source_user_domain": alert.get("source_user_domain"),
                        "detection_status": det["detection_status"],
                        "detection_categories": alert["all_detected_patterns"],
                        "risk_level": alert["risk_level"],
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
                )
                existing_keys.add((job_id, alert["record_id"]))
                new_detections += 1
                if det["detection_status"] == "SUSPICIOUS":
                    suspicious_found += 1
                else:
                    normal_found += 1
                if alert["risk_level"] != "LOW":
                    newly_flagged += 1

            inserted_alerts = self.repo.insert_many("detection_alerts", alert_payloads)
            alert_id_by_external = {
                row["external_alert_id"]: row["id"]
                for row in inserted_alerts
                if row.get("external_alert_id") and row.get("id")
            }

            rec_payloads = [
                {
                    "external_recommendation_id": rec["recommendation_id"],
                    "alert_id": alert_id_by_external.get(alert["alert_id"])
                    or inserted_alerts[idx]["id"],
                    "user_id": user_id,
                    **({"log_set_id": job_log_set_id} if job_log_set_id else {}),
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

            grouped_updates: dict[tuple[str, str | None], list[str]] = {}
            for row in pending_rows:
                rid = str(row.get("record_id") or "")
                det_row = det_by_record.get(rid)
                if row.get("id") and det_row:
                    key = (det_row["detection_status"], risk_by_record.get(rid))
                    grouped_updates.setdefault(key, []).append(row["id"])

            if hasattr(self.repo, "bulk_update_for_user"):
                for (det_status, r_level), row_ids in grouped_updates.items():
                    self.repo.bulk_update_for_user(
                        "parsed_log_records",
                        row_ids,
                        user_id,
                        {"detection_status": det_status, "risk_level": r_level},
                    )
            else:
                for (det_status, r_level), row_ids in grouped_updates.items():
                    for row_id in row_ids:
                        self.repo.update_for_user(
                            "parsed_log_records",
                            row_id,
                            user_id,
                            {"detection_status": det_status, "risk_level": r_level},
                        )

            if newly_flagged > 0:
                prev_flagged = int(job.get("records_flagged") or 0)
                self.repo.update_for_user(
                    "log_analysis_jobs",
                    job_id,
                    user_id,
                    {"records_flagged": prev_flagged + newly_flagged},
                )

        ti_summary: dict[str, Any] | None = None
        if include_threat_intelligence:
            from services.threat_intelligence import ThreatIntelligenceService

            ti_svc = ThreatIntelligenceService(repo=self.repo)
            total_ti_ips = 0
            total_ti_enriched = 0
            ti_results: list[dict[str, Any]] = []
            for job in completed_jobs:
                j_id = str(job["id"])
                j_ls_id = job.get("log_set_id")
                j_rows = self.repo.list_for_user(
                    "parsed_log_records",
                    user_id,
                    filters={"analysis_job_id": j_id},
                    order_by="row_number",
                    desc=False,
                    limit=1000,
                    offset=0,
                )
                valid_j_rows = [r for r in j_rows if str(r.get("parse_status", "")).upper() == "PARSED"]
                if not valid_j_rows:
                    continue
                try:
                    j_ti = ti_svc.enrich_suspicious_ips_for_job(
                        user_id=user_id,
                        analysis_job_id=j_id,
                        suspicious_rows=valid_j_rows,
                        log_set_id=str(j_ls_id) if j_ls_id else None,
                    )
                    total_ti_ips += int(j_ti.get("total_unique_ips") or 0)
                    total_ti_enriched += int(j_ti.get("enriched_count") or 0)
                    ti_results.extend(j_ti.get("results") or [])
                except Exception:
                    continue
            ti_summary = {
                "total_unique_ips": total_ti_ips,
                "enriched_count": total_ti_enriched,
                "results": ti_results,
            }

        return {
            "status": "COMPLETED",
            "message": (
                f"Detection completed: {new_detections} new event(s) analyzed"
                if new_detections > 0
                else "All processed log records have already been analyzed."
            ),
            "processed_jobs": jobs_touched,
            "new_detections": new_detections,
            "skipped_duplicates": skipped_duplicates,
            "suspicious_found": suspicious_found,
            "normal_found": normal_found,
            **({"threat_intelligence": ti_summary} if ti_summary is not None else {}),
        }

    def get_ml_analysis(self, user_id: str, log_set_id: str | None = None) -> dict[str, Any]:
        flt = {"log_set_id": log_set_id} if log_set_id else None
        alerts = self.repo.list_for_user("detection_alerts", user_id, filters=flt, limit=1000, offset=0)
        suspicious = sum(1 for a in alerts if str(a.get("detection_status", "")).upper() == "SUSPICIOUS")
        normal = sum(1 for a in alerts if str(a.get("detection_status", "")).upper() == "BASELINE")

        buckets = [
            {"range": "0.0 - 0.2", "min": 0.0, "max": 0.2, "count": 0},
            {"range": "0.2 - 0.4", "min": 0.2, "max": 0.4, "count": 0},
            {"range": "0.4 - 0.6", "min": 0.4, "max": 0.6, "count": 0},
            {"range": "0.6 - 0.8", "min": 0.6, "max": 0.8, "count": 0},
            {"range": "0.8 - 1.0", "min": 0.8, "max": 1.01, "count": 0},
        ]
        for a in alerts:
            score = float(a.get("random_forest_suspicion_score") or 0.0)
            for b in buckets:
                if b["min"] <= score < b["max"]:
                    b["count"] += 1
                    break

        rf_meta: dict[str, Any] = {}
        meta_path = self.production_dir / "pu_bagging_random_forest_v1.0.0_metadata.json"
        if meta_path.exists():
            try:
                rf_meta = json.loads(meta_path.read_text(encoding="utf-8"))
            except Exception:
                rf_meta = {}

        feature_importances: list[dict[str, Any]] = []
        try:
            detector, _, _ = self.alert_service._engines()
            rf_model = getattr(getattr(detector, "rf_predictor", None), "model", None)
            feature_names = rf_meta.get("feature_names") or []
            estimators = getattr(rf_model, "estimators_", None)
            if estimators and feature_names:
                import numpy as np

                imp_arrays = [
                    est.feature_importances_
                    for est in estimators
                    if hasattr(est, "feature_importances_")
                ]
                if imp_arrays:
                    mean_imp = np.mean(imp_arrays, axis=0)
                    pairs = sorted(
                        zip(feature_names, mean_imp),
                        key=lambda x: float(x[1]),
                        reverse=True,
                    )[:8]
                    feature_importances = [
                        {"feature": name, "importance": round(float(val), 4)}
                        for name, val in pairs
                    ]
        except Exception:
            feature_importances = []

        eval_summary = rf_meta.get("evaluation_summary") or {}
        return {
            "model_info": {
                "model_name": rf_meta.get("model_name", "PU-Bagging Random Forest"),
                "model_version": rf_meta.get("model_version", "1.0.0"),
                "algorithm": rf_meta.get("algorithm", "PU-Bagging + RandomForestClassifier"),
                "companion_models": ["Isolation Forest (v1.0.0)", "Frequency Baseline (v1.0.0)"],
                "score_meaning": "PU suspicion ranking score (not a calibrated attack probability).",
                "known_limitations": rf_meta.get("known_limitations", []),
            },
            "counts": {
                "total_analyzed": len(alerts),
                "suspicious_count": suspicious,
                "normal_count": normal,
            },
            "score_distribution": [{"range": b["range"], "count": b["count"]} for b in buckets],
            "evaluation_metrics": {
                "val_recall_5pct": eval_summary.get("val_recall_5pct"),
                "test_recall_5pct": eval_summary.get("test_recall_5pct"),
                "test_pu_ap_retrieval": eval_summary.get("test_pu_ap_retrieval"),
                "accuracy": "Not available",
                "precision": "Not available",
                "f1_score": "Not available",
            },
            "feature_importance": feature_importances,
        }

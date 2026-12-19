"""Dashboard aggregation service backed by real user-scoped database queries."""

from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any
from database.repositories.supabase_repository import SupabaseRepository


def _parse_iso_utc(value: Any) -> datetime | None:
    if not value or not isinstance(value, str):
        return None
    try:
        cleaned = value.replace("Z", "+00:00")
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


class DashboardService:
    def __init__(self, repo: SupabaseRepository | None = None) -> None:
        self.repo = repo or SupabaseRepository()

    def get_summary(self, user_id: str, log_set_id: str | None = None) -> dict[str, Any]:
        flt = {"log_set_id": log_set_id} if log_set_id else None
        alerts = self.repo.list_for_user("detection_alerts", user_id, filters=flt, limit=1000)
        incidents = self.repo.list_for_user("incidents", user_id, filters=flt, limit=1000)
        jobs = self.repo.list_for_user("log_analysis_jobs", user_id, filters=flt, limit=500)
        recs = self.repo.list_for_user("security_recommendations", user_id, filters=flt, limit=1000)

        risk_counts = Counter(a.get("risk_level") for a in alerts)
        open_incidents = sum(
            1 for i in incidents if i.get("status") in ("OPEN", "INVESTIGATING", "CONTAINED")
        )
        pending_alerts = sum(1 for a in alerts if a.get("analyst_status") == "PENDING_REVIEW")
        pending_recommendations = sum(
            1 for r in recs if r.get("workflow_status") in ("PENDING", "IN_PROGRESS")
        )
        logs_processed = sum(int(j.get("records_processed") or 0) for j in jobs)
        threats_detected = sum(
            1
            for a in alerts
            if str(a.get("detection_status") or "").upper() == "SUSPICIOUS"
        )

        return {
            "total_analysis_jobs": len(jobs),
            "logs_processed": logs_processed,
            "total_alerts": len(alerts),
            "threats_detected": threats_detected,
            "pending_review_alerts": pending_alerts,
            "high_or_critical_alerts": risk_counts.get("HIGH", 0) + risk_counts.get("CRITICAL", 0),
            "total_incidents": len(incidents),
            "open_incidents": open_incidents,
            "pending_recommendations": pending_recommendations,
        }

    def get_recent_alerts(self, user_id: str, limit: int = 10, log_set_id: str | None = None) -> list[dict[str, Any]]:
        flt = {"log_set_id": log_set_id} if log_set_id else None
        alerts = self.repo.list_for_user("detection_alerts", user_id, filters=flt, limit=limit)
        parsed_rows = self.repo.list_for_user("parsed_log_records", user_id, filters=flt, limit=500)
        parsed_by_key = {
            (str(r.get("analysis_job_id") or ""), str(r.get("record_id") or "")): r
            for r in parsed_rows
            if r.get("analysis_job_id") and r.get("record_id")
        }
        enriched: list[dict[str, Any]] = []
        for alert in alerts:
            item = dict(alert)
            parsed = parsed_by_key.get(
                (str(alert.get("analysis_job_id") or ""), str(alert.get("record_id") or ""))
            )
            cats = alert.get("detection_categories") or []
            if not item.get("title"):
                if isinstance(cats, list) and cats:
                    item["title"] = str(cats[0])
                elif parsed and parsed.get("event_type"):
                    item["title"] = str(parsed["event_type"])
                else:
                    status = str(alert.get("detection_status") or "BASELINE").upper()
                    item["title"] = (
                        "Suspicious Authentication Activity"
                        if status == "SUSPICIOUS"
                        else "Normal Authentication Event"
                    )
            if not item.get("source_ip") and parsed and parsed.get("source_ip"):
                item["source_ip"] = parsed["source_ip"]
            if not item.get("destination_ip") and parsed and parsed.get("destination_ip"):
                item["destination_ip"] = parsed["destination_ip"]
            enriched.append(item)
        return enriched

    def get_risk_distribution(self, user_id: str, log_set_id: str | None = None) -> dict[str, int]:
        flt = {"log_set_id": log_set_id} if log_set_id else None
        alerts = self.repo.list_for_user("detection_alerts", user_id, filters=flt, limit=1000)
        counts = Counter(a.get("risk_level") for a in alerts)
        return {lvl: counts.get(lvl, 0) for lvl in ("LOW", "MEDIUM", "HIGH", "CRITICAL")}

    def get_recent_incidents(self, user_id: str, limit: int = 10, log_set_id: str | None = None) -> list[dict[str, Any]]:
        flt = {"log_set_id": log_set_id} if log_set_id else None
        return self.repo.list_for_user("incidents", user_id, filters=flt, limit=limit)

    def get_activity_timeline(self, user_id: str, range_key: str = "24h", log_set_id: str | None = None) -> dict[str, Any]:
        """Aggregate real job & alert timestamps into hourly (24h) or daily (7d/30d) buckets."""
        if range_key not in ("24h", "7d", "30d"):
            raise ValueError("range must be one of ('24h', '7d', '30d').")

        flt = {"log_set_id": log_set_id} if log_set_id else None
        jobs = self.repo.list_for_user("log_analysis_jobs", user_id, filters=flt, limit=200)
        alerts = self.repo.list_for_user("detection_alerts", user_id, filters=flt, limit=500)

        now = datetime.now(timezone.utc)
        buckets: list[dict[str, Any]] = []
        bucket_index: dict[str, int] = {}

        if range_key == "24h":
            # 8 three-hour buckets covering last 24 hours
            anchor = now.replace(minute=0, second=0, microsecond=0)
            start = anchor - timedelta(hours=21)
            for i in range(8):
                slot = start + timedelta(hours=i * 3)
                key = slot.strftime("%Y-%m-%d %H:00")
                bucket_index[key] = i
                buckets.append({"label": slot.strftime("%H:00"), "events": 0, "threats": 0})

            def _bucket_key(dt: datetime) -> str | None:
                if dt < start or dt > now + timedelta(hours=3):
                    return None
                hours_diff = int((dt - start).total_seconds() // 3600)
                idx = max(0, min(7, hours_diff // 3))
                return (start + timedelta(hours=idx * 3)).strftime("%Y-%m-%d %H:00")
        else:
            days = 7 if range_key == "7d" else 30
            start_day = (now - timedelta(days=days - 1)).date()
            for i in range(days):
                d = start_day + timedelta(days=i)
                key = d.isoformat()
                bucket_index[key] = i
                buckets.append({"label": d.strftime("%d %b"), "events": 0, "threats": 0})

            def _bucket_key(dt: datetime) -> str | None:
                key = dt.date().isoformat()
                return key if key in bucket_index else None

        has_activity = False
        for job in jobs:
            dt = _parse_iso_utc(job.get("completed_at") or job.get("created_at"))
            if dt is None:
                continue
            k = _bucket_key(dt)
            if k and k in bucket_index:
                idx = bucket_index[k]
                buckets[idx]["events"] += int(job.get("records_processed") or 0)
                has_activity = True

        for alert in alerts:
            dt = _parse_iso_utc(alert.get("created_at"))
            if dt is None:
                continue
            k = _bucket_key(dt)
            if k and k in bucket_index:
                idx = bucket_index[k]
                if alert.get("detection_status") == "SUSPICIOUS" or alert.get("risk_level") != "LOW":
                    buckets[idx]["threats"] += 1
                if buckets[idx]["events"] == 0:
                    buckets[idx]["events"] += 1
                has_activity = True

        return {
            "range": range_key,
            "has_activity": has_activity,
            "timeline": buckets,
        }

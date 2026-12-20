"""Versioned /api/v1/ REST API blueprint for Cyber Black LogX."""

from __future__ import annotations

from functools import wraps
from typing import Any, Callable

from flask import Blueprint, current_app, g, jsonify, request, send_file
from werkzeug.exceptions import HTTPException

from database.repositories.supabase_repository import DatabaseUnavailableError
from middleware.auth_middleware import require_auth
from services.alert_service import AlertService
from services.analysis_queue_service import AnalysisQueueService
from services.audit_service import AuditService
from services.auth_service import (
    AuthService,
    ConflictError,
    SlidingWindowRateLimiter,
    TooManyRequestsError,
    UnauthorizedError,
    validate_redirect_url,
)
from services.dashboard_service import DashboardService
from services.feedback_service import FeedbackService
from services.incident_management_service import IncidentManagementService
from services.incident_service import IncidentService
from services.log_analysis_service import LogAnalysisService
from services.log_set_service import LogSetService
from services.profile_service import ProfileConflictError, ProfileService
from services.recommendation_service import RecommendationService
from services.report_service import ReportService
from services.risk_assessment_service import RiskAssessmentService
from services.settings_service import SettingsService
from services.threat_detection_service import ThreatDetectionService

v1_bp = Blueprint("v1", __name__, url_prefix="/api/v1")


_cached_services: dict[str, Any] | None = None
_upload_rate_limiter = SlidingWindowRateLimiter(
    max_attempts=20,
    window_seconds=60,
    default_message="Too many log upload requests. Please wait a minute and retry.",
)
_detection_rate_limiter = SlidingWindowRateLimiter(
    max_attempts=15,
    window_seconds=60,
    default_message="Too many threat detection runs. Please wait a minute and retry.",
)


def _get_services() -> dict[str, Any]:
    """Retrieve cached stateless service instances."""
    global _cached_services
    if _cached_services is None:
        _cached_services = {
            "auth": AuthService(),
            "audit": AuditService(),
            "profile": ProfileService(),
            "alert": AlertService(),
            "incident": IncidentService(),
            "incident_management": IncidentManagementService(),
            "feedback": FeedbackService(),
            "dashboard": DashboardService(),
            "log_analysis": LogAnalysisService(),
            "analysis_queue": AnalysisQueueService(),
            "log_set": LogSetService(),
            "threat_detection": ThreatDetectionService(),
            "risk_assessment": RiskAssessmentService(),
            "recommendation": RecommendationService(),
            "report": ReportService(),
            "settings": SettingsService(),
        }
    return _cached_services


def _parse_pagination(default_limit: int = 20, max_limit: int = 100) -> tuple[int, int]:
    """Parse and clamp limit and offset query parameters."""
    raw_limit = request.args.get("limit", default_limit)
    raw_offset = request.args.get("offset", 0)
    try:
        limit = int(raw_limit)
        offset = int(raw_offset)
    except (TypeError, ValueError) as exc:
        raise ValueError("limit and offset must be valid integers") from exc

    if limit < 1 or limit > max_limit:
        raise ValueError(f"limit must be between 1 and {max_limit}")
    if offset < 0:
        raise ValueError("offset must be >= 0")
    return limit, offset


def _handle_service_errors(fn: Callable[..., Any]) -> Callable[..., Any]:
    """Map domain/repository exceptions to safe, consistent JSON responses."""

    @wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        try:
            return fn(*args, **kwargs)
        except UnauthorizedError as exc:
            return jsonify({"error": "Unauthorized", "detail": str(exc), "message": str(exc), "status_code": 401}), 401
        except TooManyRequestsError as exc:
            return jsonify({"error": "Too Many Requests", "detail": str(exc), "message": str(exc), "status_code": 429}), 429
        except (ConflictError, ProfileConflictError) as exc:
            return jsonify({"error": "Conflict", "detail": str(exc), "message": str(exc), "status_code": 409}), 409
        except PermissionError as exc:
            return jsonify({"error": "Forbidden", "detail": str(exc), "message": str(exc), "status_code": 403}), 403
        except LookupError as exc:
            return jsonify({"error": "Not Found", "detail": str(exc), "message": str(exc), "status_code": 404}), 404
        except ValueError as exc:
            return jsonify({"error": "Bad Request", "detail": str(exc), "message": str(exc), "status_code": 400}), 400
        except DatabaseUnavailableError as exc:
            return jsonify({"error": "Service Unavailable", "detail": str(exc), "message": str(exc), "status_code": 503}), 503
        except HTTPException:
            raise
        except Exception as exc:
            err_str = str(exc)
            if "42501" in err_str or "PGRST205" in err_str or "permission denied" in err_str.lower():
                current_app.logger.warning("Database schema or role grant missing in API v1 route")
                msg = "Database schema or role permissions are not fully initialized."
                return jsonify({
                    "error": "Service Unavailable",
                    "detail": msg,
                    "message": msg,
                    "status_code": 503,
                }), 503
            current_app.logger.exception("Unhandled error in API v1 route")
            msg = "An unexpected error occurred."
            return jsonify({"error": "Internal Server Error", "detail": msg, "message": msg, "status_code": 500}), 500

    return wrapper


def _safe_audit(
    audit_service: AuditService,
    user_id: str,
    action: str,
    resource_type: str,
    resource_id: str | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    """Record an audit log entry without failing the primary request if unavailable."""
    try:
        audit_service.log_action(
            user_id=user_id,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            details=details,
        )
    except DatabaseUnavailableError:
        pass


# ---------------------------------------------------------------------------
# Auth & Profile
# ---------------------------------------------------------------------------


@v1_bp.route("/auth/login", methods=["POST"])
@_handle_service_errors
def login_with_identifier():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        raise ValueError("Request body must be a JSON object")

    identifier = str(payload.get("identifier") or payload.get("email") or "").strip()
    password = str(payload.get("password") or "")
    client_ip = request.remote_addr or "unknown"

    services = _get_services()
    result = services["auth"].login_with_identifier(
        identifier=identifier,
        password=password,
        client_ip=client_ip,
    )
    user_id = result["user"]["id"]
    _safe_audit(
        services["audit"],
        user_id=user_id,
        action="USER_LOGIN",
        resource_type="profiles",
        resource_id=user_id,
        details={"method": "email" if "@" in identifier else "username"},
    )
    return jsonify(result), 200


@v1_bp.route("/auth/register", methods=["POST"])
@_handle_service_errors
def register_account():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        raise ValueError("Request body must be a JSON object")

    client_ip = request.remote_addr or "unknown"
    allowed_origins = list(current_app.config.get("CORS_ALLOWED_ORIGINS") or [])
    validated_redirect = validate_redirect_url(payload.get("redirect_to"), allowed_origins)
    services = _get_services()
    result = services["auth"].register_user(
        full_name=str(payload.get("full_name") or ""),
        username=str(payload.get("username") or ""),
        email=str(payload.get("email") or ""),
        password=str(payload.get("password") or ""),
        redirect_to=validated_redirect,
        client_ip=client_ip,
    )
    user_id = result["user"]["id"]
    _safe_audit(
        services["audit"],
        user_id=user_id,
        action="USER_REGISTER",
        resource_type="profiles",
        resource_id=user_id,
        details={"has_username": bool(result["profile"].get("username"))},
    )
    return jsonify(result), 201


@v1_bp.route("/auth/me", methods=["GET"])
@require_auth
@_handle_service_errors
def get_auth_me():
    user = g.current_user
    claims = user.get("claims") or {}
    meta = claims.get("user_metadata") or {}
    services = _get_services()
    profile = services["profile"].get_or_create_profile(
        user_id=user["user_id"],
        email=user.get("email"),
        full_name=str(meta.get("full_name") or meta.get("name") or ""),
        username=meta.get("username"),
        profile_image=str(meta.get("avatar_url") or meta.get("picture") or ""),
    )
    return jsonify(
        {
            "user": {
                "user_id": user["user_id"],
                "email": user.get("email"),
                "role": profile.get("role", user.get("role", "analyst")),
            },
            "profile": profile,
        }
    ), 200


@v1_bp.route("/profile", methods=["GET"])
@require_auth
@_handle_service_errors
def get_profile():
    user = g.current_user
    services = _get_services()
    details = services["profile"].get_profile_details(
        user_id=user["user_id"],
        email=user.get("email"),
    )
    return jsonify(details), 200


@v1_bp.route("/profile", methods=["PUT", "PATCH"])
@require_auth
@_handle_service_errors
def update_profile():
    user = g.current_user
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        raise ValueError("Request body must be a JSON object")

    services = _get_services()
    updated = services["profile"].update_profile(user["user_id"], payload)
    _safe_audit(
        services["audit"],
        user_id=user["user_id"],
        action="UPDATE_PROFILE",
        resource_type="profiles",
        resource_id=user["user_id"],
        details={"updated_fields": sorted(payload.keys())},
    )
    return jsonify({"profile": updated}), 200


@v1_bp.route("/profile/account", methods=["GET"])
@require_auth
@_handle_service_errors
def get_profile_account():
    user = g.current_user
    services = _get_services()
    info = services["profile"].get_account_information(
        user_id=user["user_id"],
        email=user.get("email"),
        claims=user.get("claims"),
    )
    return jsonify(info), 200


@v1_bp.route("/profile/account", methods=["DELETE"])
@require_auth
@_handle_service_errors
def delete_profile_account():
    user = g.current_user
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or str(payload.get("confirmation") or "").strip() != "DELETE":
        raise ValueError("Account deletion requires confirmation='DELETE' in JSON body.")

    services = _get_services()
    _safe_audit(
        services["audit"],
        user_id=user["user_id"],
        action="DELETE_ACCOUNT",
        resource_type="profiles",
        resource_id=user["user_id"],
    )
    result = services["profile"].delete_account(user_id=user["user_id"])
    return jsonify(result), 200


@v1_bp.route("/profile/preferences", methods=["GET"])
@require_auth
@_handle_service_errors
def get_profile_preferences():
    user = g.current_user
    services = _get_services()
    return jsonify(
        services["profile"].get_preferences(user_id=user["user_id"], email=user.get("email"))
    ), 200


@v1_bp.route("/profile/preferences", methods=["PATCH"])
@require_auth
@_handle_service_errors
def update_profile_preferences():
    user = g.current_user
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        raise ValueError("Request body must be a JSON object")

    services = _get_services()
    updated = services["profile"].update_preferences(user["user_id"], payload)
    if updated is None:
        raise LookupError("Profile not found")
    _safe_audit(
        services["audit"],
        user_id=user["user_id"],
        action="UPDATE_PROFILE_PREFERENCES",
        resource_type="profiles",
        resource_id=user["user_id"],
        details={"updated_keys": sorted(payload.keys())},
    )
    return jsonify(updated), 200


@v1_bp.route("/profile/avatar", methods=["POST"])
@require_auth
@_handle_service_errors
def upload_profile_avatar():
    user = g.current_user
    if "file" not in request.files:
        raise ValueError("No image provided in multipart field 'file'.")
    file_obj = request.files["file"]
    raw_bytes = file_obj.read()
    services = _get_services()
    res = services["profile"].upload_avatar(
        user_id=user["user_id"],
        filename=file_obj.filename or "",
        raw_bytes=raw_bytes,
        mime_type=file_obj.mimetype,
    )
    _safe_audit(
        services["audit"],
        user_id=user["user_id"],
        action="UPLOAD_PROFILE_AVATAR",
        resource_type="profiles",
        resource_id=user["user_id"],
    )
    return jsonify(res), 200


@v1_bp.route("/profile/avatar", methods=["DELETE"])
@require_auth
@_handle_service_errors
def remove_profile_avatar():
    user = g.current_user
    services = _get_services()
    res = services["profile"].remove_avatar(user["user_id"])
    if res is None:
        raise LookupError("Profile not found")
    return jsonify(res), 200


@v1_bp.route("/profile/avatar/image", methods=["GET"])
@require_auth
@_handle_service_errors
def get_profile_avatar_image():
    import io

    user = g.current_user
    services = _get_services()
    found = services["profile"].get_avatar_content(user["user_id"])
    if found is None:
        raise LookupError("Avatar image not found")
    content, mime = found
    raw_bytes = content if isinstance(content, bytes) else content.read_bytes()
    return send_file(io.BytesIO(raw_bytes), mimetype=mime)


@v1_bp.route("/profile/activity", methods=["GET"])
@require_auth
@_handle_service_errors
def get_profile_activity():
    user_id = g.current_user["user_id"]
    limit, offset = _parse_pagination(default_limit=20, max_limit=100)
    services = _get_services()
    logs = services["audit"].list_logs(user_id, limit=limit, offset=offset)
    return jsonify({"activity": logs, "count": len(logs)}), 200


# ---------------------------------------------------------------------------
# Dashboard
# ---------------------------------------------------------------------------


@v1_bp.route("/dashboard/summary", methods=["GET"])
@require_auth
@_handle_service_errors
def get_dashboard_summary():
    user_id = g.current_user["user_id"]
    log_set_id = request.args.get("log_set_id") or None
    services = _get_services()
    summary = services["dashboard"].get_summary(user_id, log_set_id=log_set_id)
    return jsonify(summary), 200


@v1_bp.route("/dashboard/recent-alerts", methods=["GET"])
@require_auth
@_handle_service_errors
def get_dashboard_recent_alerts():
    user_id = g.current_user["user_id"]
    limit, _ = _parse_pagination(default_limit=10, max_limit=50)
    log_set_id = request.args.get("log_set_id") or None
    services = _get_services()
    alerts = services["dashboard"].get_recent_alerts(user_id, limit=limit, log_set_id=log_set_id)
    return jsonify({"alerts": alerts, "count": len(alerts)}), 200


@v1_bp.route("/dashboard/risk-distribution", methods=["GET"])
@require_auth
@_handle_service_errors
def get_dashboard_risk_distribution():
    user_id = g.current_user["user_id"]
    log_set_id = request.args.get("log_set_id") or None
    services = _get_services()
    distribution = services["dashboard"].get_risk_distribution(user_id, log_set_id=log_set_id)
    return jsonify(distribution), 200


@v1_bp.route("/dashboard/recent-incidents", methods=["GET"])
@require_auth
@_handle_service_errors
def get_dashboard_recent_incidents():
    user_id = g.current_user["user_id"]
    limit, _ = _parse_pagination(default_limit=10, max_limit=50)
    log_set_id = request.args.get("log_set_id") or None
    services = _get_services()
    incidents = services["dashboard"].get_recent_incidents(user_id, limit=limit, log_set_id=log_set_id)
    return jsonify({"incidents": incidents, "count": len(incidents)}), 200


@v1_bp.route("/dashboard/activity-timeline", methods=["GET"])
@require_auth
@_handle_service_errors
def get_dashboard_activity_timeline():
    user_id = g.current_user["user_id"]
    range_key = request.args.get("range", "24h")
    log_set_id = request.args.get("log_set_id") or None
    services = _get_services()
    data = services["dashboard"].get_activity_timeline(user_id, range_key=range_key, log_set_id=log_set_id)
    return jsonify(data), 200


# ---------------------------------------------------------------------------
# Log Sets (Parent Investigation Containers)
# ---------------------------------------------------------------------------


@v1_bp.route("/log-sets", methods=["GET"])
@require_auth
@_handle_service_errors
def list_log_sets_route():
    user_id = g.current_user["user_id"]
    limit, offset = _parse_pagination(default_limit=50, max_limit=100)
    services = _get_services()
    items = services["log_set"].list_log_sets(user_id=user_id, limit=limit, offset=offset)
    return jsonify({"log_sets": items, "count": len(items)}), 200


@v1_bp.route("/log-sets/overview", methods=["GET"])
@require_auth
@_handle_service_errors
def list_log_sets_overview_route():
    user_id = g.current_user["user_id"]
    limit, offset = _parse_pagination(default_limit=25, max_limit=100)
    search = request.args.get("search", "")
    status = request.args.get("status", "ALL")
    sort = request.args.get("sort", "newest")
    services = _get_services()
    result = services["log_set"].list_log_sets_overview(
        user_id=user_id,
        search=search,
        status=status,
        sort=sort,
        limit=limit,
        offset=offset,
    )
    return jsonify(result), 200


@v1_bp.route("/log-sets", methods=["POST"])
@require_auth
@_handle_service_errors
def create_log_set_route():
    user_id = g.current_user["user_id"]
    payload = request.get_json(silent=True) or {}
    if not isinstance(payload, dict):
        raise ValueError("Request body must be a JSON object.")
    services = _get_services()
    created = services["log_set"].create_log_set(
        user_id=user_id,
        name=str(payload.get("name") or ""),
        description=str(payload.get("description") or ""),
        source_summary=str(payload.get("source_summary") or ""),
        status=str(payload.get("status") or "ACTIVE"),
        email=g.current_user.get("email"),
    )
    return jsonify({"log_set": created}), 201


@v1_bp.route("/log-sets/<log_set_id>", methods=["GET"])
@require_auth
@_handle_service_errors
def get_log_set_route(log_set_id: str):
    user_id = g.current_user["user_id"]
    services = _get_services()
    details = services["log_set"].get_log_set_details(log_set_id, user_id)
    if details is None:
        raise LookupError("Log Set not found.")
    return jsonify(details), 200


@v1_bp.route("/log-sets/<log_set_id>", methods=["PATCH"])
@require_auth
@_handle_service_errors
def update_log_set_route(log_set_id: str):
    user_id = g.current_user["user_id"]
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        raise ValueError("Request body must be a JSON object.")
    services = _get_services()
    updated = services["log_set"].update_log_set(log_set_id, user_id, payload)
    if updated is None:
        raise LookupError("Log Set not found.")
    return jsonify({"log_set": updated}), 200


@v1_bp.route("/log-sets/<log_set_id>", methods=["DELETE"])
@require_auth
@_handle_service_errors
def delete_log_set_route(log_set_id: str):
    user_id = g.current_user["user_id"]
    services = _get_services()
    deleted = services["log_set"].delete_log_set(log_set_id, user_id)
    if not deleted:
        raise LookupError("Log Set not found.")
    return jsonify({"deleted": True, "id": log_set_id}), 200


@v1_bp.route("/log-sets/<log_set_id>/finalize", methods=["POST"])
@require_auth
@_handle_service_errors
def finalize_log_set_route(log_set_id: str):
    user_id = g.current_user["user_id"]
    services = _get_services()
    updated = services["log_set"].refresh_log_set_summary(log_set_id, user_id)
    if updated is None:
        raise LookupError("Log Set not found.")
    return jsonify({"log_set": updated}), 200


@v1_bp.route("/log-sets/<log_set_id>/investigation", methods=["PATCH"])
@require_auth
@_handle_service_errors
def update_log_set_investigation_route(log_set_id: str):
    user_id = g.current_user["user_id"]
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        raise ValueError("Request body must be a JSON object.")
    services = _get_services()
    updated = services["log_set"].update_investigation(
        log_set_id,
        user_id,
        status=payload.get("status"),
        assigned_to=payload.get("assigned_to"),
        note=payload.get("note"),
    )
    if updated is None:
        raise LookupError("Log Set not found.")
    _safe_audit(
        services["audit"],
        user_id=user_id,
        action="LOG_SET_INVESTIGATION_UPDATED",
        resource_type="log_sets",
        resource_id=log_set_id,
        details={
            "status": updated.get("status"),
            "has_note": bool(payload.get("note")),
            "assigned_to": payload.get("assigned_to"),
        },
    )
    return jsonify({"log_set": updated}), 200


@v1_bp.route("/log-sets/<log_set_id>/activity", methods=["GET"])
@require_auth
@_handle_service_errors
def get_log_set_activity_route(log_set_id: str):
    user_id = g.current_user["user_id"]
    services = _get_services()
    res = services["log_set"].get_investigation_activity(log_set_id, user_id)
    if res is None:
        raise LookupError("Log Set not found.")
    return jsonify(res), 200


# ---------------------------------------------------------------------------
# Log Analysis & Threat Detection
# ---------------------------------------------------------------------------


@v1_bp.route("/analysis", methods=["POST"])
@v1_bp.route("/detection/analyze", methods=["POST"])
@require_auth
@_handle_service_errors
def analyze_detection():
    user_id = g.current_user["user_id"]
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        raise ValueError("Request body must be a JSON object")

    records = payload.get("records")
    if not isinstance(records, list) or not records:
        raise ValueError("'records' must be a non-empty list of authentication log records")

    dataset_source = str(payload.get("dataset_source", "CUSTOM_AUTH"))
    dataset_name = str(payload.get("dataset_name", "api_batch"))
    include_low_alerts = bool(payload.get("include_low_alerts", True))

    services = _get_services()
    result = services["alert"].run_analysis_and_persist(
        user_id=user_id,
        records=records,
        dataset_source=dataset_source,
        dataset_name=dataset_name,
        include_low_alerts=include_low_alerts,
        email=g.current_user.get("email"),
    )
    job = result.get("analysis_job", {})
    _safe_audit(
        services["audit"],
        user_id=user_id,
        action="RUN_DETECTION_ANALYSIS",
        resource_type="log_analysis_jobs",
        resource_id=job.get("id"),
        details={
            "dataset_source": dataset_source,
            "dataset_name": dataset_name,
            "total_records": len(records),
            "alerts_generated": len(result.get("alerts", [])),
        },
    )
    return jsonify(result), 201


@v1_bp.route("/analysis", methods=["GET"])
@v1_bp.route("/analysis/jobs", methods=["GET"])
@require_auth
@_handle_service_errors
def list_analysis_jobs():
    user_id = g.current_user["user_id"]
    limit, offset = _parse_pagination()
    services = _get_services()
    jobs = services["alert"].list_jobs(user_id, limit=limit, offset=offset)
    return jsonify({"jobs": jobs, "limit": limit, "offset": offset, "count": len(jobs)}), 200


@v1_bp.route("/analysis/<job_id>", methods=["GET"])
@v1_bp.route("/analysis/jobs/<job_id>", methods=["GET"])
@require_auth
@_handle_service_errors
def get_analysis_job(job_id: str):
    user_id = g.current_user["user_id"]
    services = _get_services()
    job = services["alert"].get_job(job_id, user_id)
    if job is None:
        raise LookupError(f"Analysis job '{job_id}' not found")
    return jsonify({"job": job}), 200


@v1_bp.route("/logs/upload/init", methods=["POST"])
@require_auth
@_handle_service_errors
def init_log_upload():
    user_id = g.current_user["user_id"]
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or not payload.get("filename"):
        raise ValueError("'filename' is required in JSON body.")
    raw_size = payload.get("file_size_bytes")
    file_size = int(raw_size) if raw_size is not None else None
    services = _get_services()
    res = services["log_analysis"].init_signed_upload(
        user_id=user_id,
        filename=str(payload["filename"]),
        file_size_bytes=file_size,
        mime_type=payload.get("mime_type"),
    )
    return jsonify(res), 200


@v1_bp.route("/logs/upload", methods=["POST"])
@require_auth
@_handle_service_errors
def upload_log_file():
    from pathlib import Path as _Path

    user_id = g.current_user["user_id"]
    _upload_rate_limiter.check(f"upload:{user_id}")
    services = _get_services()
    async_flag = str(request.args.get("async") or request.form.get("async_mode") or "").strip().lower() in (
        "1",
        "true",
        "yes",
    )
    if "file" in request.files:
        uploaded_file = request.files["file"]
        filename = uploaded_file.filename or ""
        raw_bytes = uploaded_file.read()
        mime_type = uploaded_file.mimetype
        allow_dup = str(request.form.get("allow_duplicate") or "").strip().lower() in ("1", "true", "yes")
        if async_flag:
            result = services["analysis_queue"].enqueue_upload(
                user_id=user_id,
                filename=filename,
                raw_bytes=raw_bytes,
                mime_type=mime_type,
                email=g.current_user.get("email"),
                log_set_id=request.form.get("log_set_id") or None,
                log_set_name=request.form.get("log_set_name") or None,
                allow_duplicate=allow_dup,
            )
            return jsonify(result), 202
        result = services["log_analysis"].upload_and_process(
            user_id=user_id,
            filename=filename,
            raw_bytes=raw_bytes,
            mime_type=mime_type,
            email=g.current_user.get("email"),
            log_set_id=request.form.get("log_set_id") or None,
            log_set_name=request.form.get("log_set_name") or None,
            allow_duplicate=allow_dup,
        )
    else:
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict) or not payload.get("storage_path"):
            raise ValueError("No file provided in multipart field 'file' or JSON 'storage_path'.")
        allow_dup = bool(payload.get("allow_duplicate", False))
        if async_flag or bool(payload.get("async_mode", False)):
            result = services["analysis_queue"].enqueue_upload(
                user_id=user_id,
                filename=str(payload.get("filename") or _Path(str(payload["storage_path"])).name),
                storage_path=str(payload["storage_path"]),
                mime_type=payload.get("mime_type"),
                email=g.current_user.get("email"),
                log_set_id=payload.get("log_set_id") or None,
                log_set_name=payload.get("log_set_name") or None,
                allow_duplicate=allow_dup,
            )
            return jsonify(result), 202
        result = services["log_analysis"].process_from_storage(
            user_id=user_id,
            storage_path=str(payload["storage_path"]),
            filename=str(payload.get("filename") or _Path(str(payload["storage_path"])).name),
            mime_type=payload.get("mime_type"),
            email=g.current_user.get("email"),
            log_set_id=payload.get("log_set_id") or None,
            log_set_name=payload.get("log_set_name") or None,
            allow_duplicate=allow_dup,
        )
    job = result["job"]
    _safe_audit(
        services["audit"],
        user_id=user_id,
        action="UPLOAD_LOG_FILE",
        resource_type="log_analysis_jobs",
        resource_id=job.get("id"),
        details={
            "dataset_name": job.get("dataset_name"),
            "file_size_bytes": job.get("file_size_bytes"),
            "records_processed": job.get("records_processed"),
            "records_flagged": job.get("records_flagged"),
        },
    )
    return jsonify(result), 201


@v1_bp.route("/logs/sample", methods=["GET"])
@require_auth
@_handle_service_errors
def get_sample_logs():
    services = _get_services()
    sample = services["log_analysis"].build_sample_csv(max_rows=50)
    return jsonify(sample), 200


@v1_bp.route("/logs/jobs", methods=["GET"])
@require_auth
@_handle_service_errors
def list_log_jobs():
    user_id = g.current_user["user_id"]
    limit, offset = _parse_pagination(default_limit=10, max_limit=100)
    search = request.args.get("search", "")
    status = request.args.get("status", "")
    sort = request.args.get("sort", "newest")
    log_set_id = request.args.get("log_set_id") or None
    services = _get_services()
    result = services["log_analysis"].list_jobs(
        user_id=user_id,
        search=search,
        status=status,
        sort=sort,
        limit=limit,
        offset=offset,
        log_set_id=log_set_id,
    )
    return jsonify(result), 200


@v1_bp.route("/logs/jobs/<job_id>", methods=["GET"])
@require_auth
@_handle_service_errors
def get_log_job_details(job_id: str):
    user_id = g.current_user["user_id"]
    limit, offset = _parse_pagination(default_limit=50, max_limit=200)
    search = request.args.get("q", "")
    parse_status = request.args.get("parse_status", "")
    services = _get_services()
    details = services["log_analysis"].get_job_details(
        job_id=job_id,
        user_id=user_id,
        search=search,
        parse_status=parse_status,
        limit=limit,
        offset=offset,
    )
    if details is None:
        raise LookupError(f"Log analysis job '{job_id}' not found")
    return jsonify(details), 200


@v1_bp.route("/logs/jobs/<job_id>", methods=["DELETE"])
@require_auth
@_handle_service_errors
def delete_log_job(job_id: str):
    user_id = g.current_user["user_id"]
    services = _get_services()
    deleted = services["log_analysis"].delete_job(job_id=job_id, user_id=user_id)
    if not deleted:
        raise LookupError(f"Log analysis job '{job_id}' not found")
    return jsonify({"deleted": True, "id": job_id}), 200


@v1_bp.route("/logs/jobs/<job_id>/download", methods=["GET"])
@require_auth
@_handle_service_errors
def download_log_job_file(job_id: str):
    import io

    user_id = g.current_user["user_id"]
    services = _get_services()
    found = services["log_analysis"].get_downloadable_content(job_id=job_id, user_id=user_id)
    if found is None:
        raise LookupError(f"Uploaded file for job '{job_id}' not found")
    content, original_name = found
    if isinstance(content, bytes):
        return send_file(io.BytesIO(content), as_attachment=True, download_name=original_name)
    return send_file(content, as_attachment=True, download_name=original_name)


@v1_bp.route("/logs/jobs/<job_id>/status", methods=["GET"])
@require_auth
@_handle_service_errors
def get_log_job_status(job_id: str):
    user_id = g.current_user["user_id"]
    services = _get_services()
    status_res = services["analysis_queue"].get_job_status(job_id=job_id, user_id=user_id)
    if status_res is None:
        raise LookupError(f"Log analysis job '{job_id}' not found")
    return jsonify(status_res), 200


@v1_bp.route("/logs/jobs/<job_id>/process", methods=["POST"])
@require_auth
@_handle_service_errors
def process_queued_log_job(job_id: str):
    user_id = g.current_user["user_id"]
    services = _get_services()
    status_res = services["analysis_queue"].get_job_status(job_id=job_id, user_id=user_id)
    if status_res is None:
        raise LookupError(f"Log analysis job '{job_id}' not found")
    task = status_res.get("task")
    if not task:
        raise LookupError(f"No queue task found for job '{job_id}'")
    result = services["analysis_queue"].process_task(str(task["id"]), user_id=user_id, worker_id="http-trigger")
    return jsonify(result), 200


@v1_bp.route("/threat-detection/summary", methods=["GET"])
@require_auth
@_handle_service_errors
def get_threat_detection_summary():
    user_id = g.current_user["user_id"]
    log_set_id = request.args.get("log_set_id") or None
    services = _get_services()
    return jsonify(services["threat_detection"].get_summary(user_id, log_set_id=log_set_id)), 200


@v1_bp.route("/threat-detection/results", methods=["GET"])
@require_auth
@_handle_service_errors
def list_threat_detection_results():
    user_id = g.current_user["user_id"]
    limit, offset = _parse_pagination(default_limit=20, max_limit=100)
    search = request.args.get("search", "")
    status = request.args.get("status", "ALL")
    severity = request.args.get("severity", "ALL")
    method = request.args.get("method", "ALL")
    sort_by = request.args.get("sort_by", "time")
    sort_dir = request.args.get("sort_dir", "desc")
    log_set_id = request.args.get("log_set_id") or None
    if sort_by not in ("time", "score"):
        raise ValueError("sort_by must be 'time' or 'score'")
    if sort_dir not in ("asc", "desc"):
        raise ValueError("sort_dir must be 'asc' or 'desc'")
    services = _get_services()
    return jsonify(
        services["threat_detection"].list_results(
            user_id=user_id,
            search=search,
            status=status,
            severity=severity,
            method=method,
            sort_by=sort_by,
            sort_dir=sort_dir,
            limit=limit,
            offset=offset,
            log_set_id=log_set_id,
        )
    ), 200


@v1_bp.route("/threat-detection/results/<detection_id>", methods=["GET"])
@require_auth
@_handle_service_errors
def get_threat_detection_result_details(detection_id: str):
    user_id = g.current_user["user_id"]
    services = _get_services()
    details = services["threat_detection"].get_result_details(detection_id, user_id)
    if details is None:
        raise LookupError(f"Detection result '{detection_id}' not found")
    return jsonify(details), 200


@v1_bp.route("/threat-detection/run", methods=["POST"])
@require_auth
@_handle_service_errors
def run_threat_detection():
    user_id = g.current_user["user_id"]
    payload = request.get_json(silent=True) or {}
    log_set_id = str(payload.get("log_set_id") or "").strip() or None
    analysis_job_id = str(payload.get("analysis_job_id") or "").strip() or None
    include_ti = bool(payload.get("include_threat_intelligence", False))
    _detection_rate_limiter.check(f"detect:{user_id}")
    services = _get_services()
    result = services["threat_detection"].run_detection(
        user_id,
        log_set_id=log_set_id,
        analysis_job_id=analysis_job_id,
        include_threat_intelligence=include_ti,
    )
    _safe_audit(
        services["audit"],
        user_id=user_id,
        action="RUN_THREAT_DETECTION",
        resource_type="detection_alerts",
        details={
            "log_set_id": log_set_id,
            "analysis_job_id": analysis_job_id,
            "status": result.get("status"),
            "new_detections": result.get("new_detections", 0),
            "skipped_duplicates": result.get("skipped_duplicates", 0),
        },
    )
    return jsonify(result), 200


@v1_bp.route("/threat-detection/analysis", methods=["GET"])
@require_auth
@_handle_service_errors
def get_threat_detection_ml_analysis():
    user_id = g.current_user["user_id"]
    log_set_id = request.args.get("log_set_id") or None
    services = _get_services()
    return jsonify(services["threat_detection"].get_ml_analysis(user_id, log_set_id=log_set_id)), 200


# ---------------------------------------------------------------------------
# Risk Assessment (Phase 09.4)
# ---------------------------------------------------------------------------


@v1_bp.route("/risk-assessment/summary", methods=["GET"])
@require_auth
@_handle_service_errors
def get_risk_assessment_summary():
    user_id = g.current_user["user_id"]
    log_set_id = request.args.get("log_set_id") or None
    services = _get_services()
    return jsonify(services["risk_assessment"].get_summary(user_id, log_set_id=log_set_id)), 200


@v1_bp.route("/risk-assessment/distribution", methods=["GET"])
@require_auth
@_handle_service_errors
def get_risk_assessment_distribution():
    user_id = g.current_user["user_id"]
    log_set_id = request.args.get("log_set_id") or None
    services = _get_services()
    return jsonify(services["risk_assessment"].get_distribution(user_id, log_set_id=log_set_id)), 200


@v1_bp.route("/risk-assessment/results", methods=["GET"])
@require_auth
@_handle_service_errors
def list_risk_assessment_results():
    user_id = g.current_user["user_id"]
    limit, offset = _parse_pagination(default_limit=20, max_limit=100)
    search = request.args.get("search", "")
    risk_level = request.args.get("risk_level", "ALL")
    method = request.args.get("method", "ALL")
    sort_by = request.args.get("sort_by", "risk_score")
    sort_dir = request.args.get("sort_dir", "desc")
    log_set_id = request.args.get("log_set_id") or None
    if sort_by not in ("risk_score", "assessed_at"):
        raise ValueError("sort_by must be 'risk_score' or 'assessed_at'")
    if sort_dir not in ("asc", "desc"):
        raise ValueError("sort_dir must be 'asc' or 'desc'")
    services = _get_services()
    return jsonify(
        services["risk_assessment"].list_results(
            user_id=user_id,
            search=search,
            risk_level=risk_level,
            method=method,
            sort_by=sort_by,
            sort_dir=sort_dir,
            limit=limit,
            offset=offset,
            log_set_id=log_set_id,
        )
    ), 200


@v1_bp.route("/risk-assessment/results/<assessment_id>", methods=["GET"])
@require_auth
@_handle_service_errors
def get_risk_assessment_details(assessment_id: str):
    user_id = g.current_user["user_id"]
    services = _get_services()
    details = services["risk_assessment"].get_result_details(assessment_id, user_id)
    if details is None:
        raise LookupError(f"Risk assessment '{assessment_id}' not found")
    return jsonify(details), 200


# ---------------------------------------------------------------------------
# Alerts
# ---------------------------------------------------------------------------


@v1_bp.route("/alerts", methods=["GET"])
@require_auth
@_handle_service_errors
def list_alerts():
    user_id = g.current_user["user_id"]
    limit, offset = _parse_pagination()
    risk_level = request.args.get("risk_level")
    analyst_status = request.args.get("analyst_status")
    analysis_job_id = request.args.get("analysis_job_id")

    services = _get_services()
    alerts = services["alert"].list_alerts(
        user_id=user_id,
        risk_level=risk_level,
        analyst_status=analyst_status,
        analysis_job_id=analysis_job_id,
        limit=limit,
        offset=offset,
    )
    return jsonify({"alerts": alerts, "limit": limit, "offset": offset, "count": len(alerts)}), 200


@v1_bp.route("/alerts/<alert_id>", methods=["GET"])
@require_auth
@_handle_service_errors
def get_alert(alert_id: str):
    user_id = g.current_user["user_id"]
    services = _get_services()
    alert = services["alert"].get_alert(alert_id, user_id)
    if alert is None:
        raise LookupError(f"Alert '{alert_id}' not found")
    recommendations = services["alert"].get_recommendations_for_alert(alert_id, user_id)
    feedback = services["feedback"].list_feedback(alert_id, user_id)
    return jsonify(
        {
            "alert": alert,
            "recommendations": recommendations,
            "feedback": feedback,
        }
    ), 200


@v1_bp.route("/alerts/<alert_id>/status", methods=["PATCH"])
@require_auth
@_handle_service_errors
def update_alert_status(alert_id: str):
    user_id = g.current_user["user_id"]
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or not payload.get("analyst_status"):
        raise ValueError("'analyst_status' is required")

    services = _get_services()
    updated = services["alert"].update_alert_status(
        alert_id=alert_id,
        user_id=user_id,
        analyst_status=str(payload["analyst_status"]),
    )
    if updated is None:
        raise LookupError(f"Alert '{alert_id}' not found")
    if updated is None:
        raise LookupError(f"Alert '{alert_id}' not found")
    _safe_audit(
        services["audit"],
        user_id=user_id,
        action="UPDATE_ALERT_STATUS",
        resource_type="detection_alerts",
        resource_id=alert_id,
        details={"analyst_status": updated.get("analyst_status")},
    )
    return jsonify({"alert": updated}), 200


@v1_bp.route("/alerts/bulk-action", methods=["POST"])
@require_auth
@_handle_service_errors
def bulk_alert_action():
    user_id = g.current_user["user_id"]
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or not payload.get("action"):
        raise ValueError("'action' is required in JSON body")

    services = _get_services()
    result = services["alert"].bulk_action(
        user_id=user_id,
        action=str(payload["action"]),
        alert_ids=payload.get("alert_ids"),
        record_ids=payload.get("record_ids"),
        analysis_job_id=payload.get("analysis_job_id"),
        target_status=payload.get("target_status"),
        assigned_to=payload.get("assigned_to"),
        reason=payload.get("reason"),
        incident_service=services["incident_management"],
    )
    _safe_audit(
        services["audit"],
        user_id=user_id,
        action=f"BULK_{result['action']}",
        resource_type="detection_alerts",
        resource_id=result["succeeded_ids"][0] if result["succeeded_ids"] else None,
        details={
            "action": result["action"],
            "succeeded_count": result["succeeded_count"],
            "failed_count": result["failed_count"],
            "succeeded_ids": result["succeeded_ids"][:50],
            "reason": str(payload.get("reason") or "")[:200] or None,
        },
    )
    return jsonify(result), 200


# ---------------------------------------------------------------------------
# Recommendations
# ---------------------------------------------------------------------------


@v1_bp.route("/alerts/<alert_id>/recommendations", methods=["GET"])
@require_auth
@_handle_service_errors
def list_alert_recommendations(alert_id: str):
    user_id = g.current_user["user_id"]
    services = _get_services()
    recommendations = services["alert"].get_recommendations_for_alert(alert_id, user_id)
    return jsonify({"recommendations": recommendations, "count": len(recommendations)}), 200


@v1_bp.route("/alerts/<alert_id>/recommendations", methods=["POST"])
@require_auth
@_handle_service_errors
def generate_alert_recommendation(alert_id: str):
    user_id = g.current_user["user_id"]
    services = _get_services()
    rec = services["alert"].generate_recommendation_for_alert(alert_id, user_id)
    if rec is None:
        raise LookupError(f"Alert '{alert_id}' not found")
    if rec is None:
        raise LookupError(f"Alert '{alert_id}' not found")
    _safe_audit(
        services["audit"],
        user_id=user_id,
        action="GENERATE_RECOMMENDATION",
        resource_type="security_recommendations",
        resource_id=rec.get("id"),
        details={"alert_id": alert_id},
    )
    return jsonify({"recommendation": rec}), 201


@v1_bp.route("/recommendations/summary", methods=["GET"])
@require_auth
@_handle_service_errors
def get_recommendations_summary():
    user_id = g.current_user["user_id"]
    log_set_id = request.args.get("log_set_id") or None
    services = _get_services()
    return jsonify(services["recommendation"].get_summary(user_id, log_set_id=log_set_id)), 200


@v1_bp.route("/recommendations/distribution", methods=["GET"])
@require_auth
@_handle_service_errors
def get_recommendations_distribution():
    user_id = g.current_user["user_id"]
    log_set_id = request.args.get("log_set_id") or None
    services = _get_services()
    return jsonify(services["recommendation"].get_priority_distribution(user_id, log_set_id=log_set_id)), 200


@v1_bp.route("/recommendations", methods=["GET"])
@require_auth
@_handle_service_errors
def list_recommendations():
    user_id = g.current_user["user_id"]
    limit, offset = _parse_pagination(default_limit=20, max_limit=100)
    search = request.args.get("search", "")
    priority = request.args.get("priority", "ALL")
    status = request.args.get("status", "ALL")
    category = request.args.get("category", "ALL")
    sort_by = request.args.get("sort_by", "priority")
    sort_dir = request.args.get("sort_dir", "desc")
    log_set_id = request.args.get("log_set_id") or None
    if sort_by not in ("priority", "created_at"):
        raise ValueError("sort_by must be 'priority' or 'created_at'")
    if sort_dir not in ("asc", "desc"):
        raise ValueError("sort_dir must be 'asc' or 'desc'")
    services = _get_services()
    return jsonify(
        services["recommendation"].list_recommendations(
            user_id=user_id,
            search=search,
            priority=priority,
            status=status,
            category=category,
            sort_by=sort_by,
            sort_dir=sort_dir,
            limit=limit,
            offset=offset,
            log_set_id=log_set_id,
        )
    ), 200


@v1_bp.route("/recommendations/generate", methods=["POST"])
@require_auth
@_handle_service_errors
def generate_recommendations_batch():
    user_id = g.current_user["user_id"]
    payload = request.get_json(silent=True) or {}
    if not isinstance(payload, dict):
        raise ValueError("Request body must be a JSON object")
    alert_id = payload.get("alert_id")
    services = _get_services()
    result = services["recommendation"].generate_recommendations(
        user_id=user_id,
        alert_id=str(alert_id) if alert_id else None,
    )
    _safe_audit(
        services["audit"],
        user_id=user_id,
        action="GENERATE_RECOMMENDATIONS",
        resource_type="security_recommendations",
        details={
            "status": result.get("status"),
            "generated_count": result.get("generated_count", 0),
        },
    )
    return jsonify(result), 200


@v1_bp.route("/recommendations/bulk-action", methods=["POST"])
@require_auth
@_handle_service_errors
def bulk_recommendation_action():
    user_id = g.current_user["user_id"]
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or not payload.get("status"):
        raise ValueError("'status' is required in JSON body")

    services = _get_services()
    result = services["recommendation"].bulk_update_status(
        user_id=user_id,
        recommendation_ids=payload.get("recommendation_ids"),
        status=str(payload["status"]),
        analyst_notes=payload.get("analyst_notes"),
    )
    _safe_audit(
        services["audit"],
        user_id=user_id,
        action=f"BULK_RECOMMENDATION_{result['status']}",
        resource_type="security_recommendations",
        resource_id=result["succeeded_ids"][0] if result["succeeded_ids"] else None,
        details={
            "status": result["status"],
            "succeeded_count": result["succeeded_count"],
            "failed_count": result["failed_count"],
        },
    )
    return jsonify(result), 200


@v1_bp.route("/recommendations/log-sets/<log_set_id>/grouped", methods=["GET"])
@require_auth
@_handle_service_errors
def list_grouped_recommendations(log_set_id: str):
    user_id = g.current_user["user_id"]
    search = request.args.get("q", "")
    priority = request.args.get("priority", "ALL")
    status = request.args.get("status", "ALL")
    services = _get_services()
    return (
        jsonify(
            services["recommendation"].list_grouped_for_log_set(
                user_id=user_id,
                log_set_id=log_set_id,
                search=search,
                priority=priority,
                status=status,
            )
        ),
        200,
    )


@v1_bp.route("/recommendations/log-sets/<log_set_id>/group-status", methods=["PATCH"])
@require_auth
@_handle_service_errors
def update_grouped_recommendation_status(log_set_id: str):
    user_id = g.current_user["user_id"]
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or not payload.get("status"):
        raise ValueError("'status' is required in JSON body")
    services = _get_services()
    result = services["recommendation"].update_grouped_status(
        user_id=user_id,
        log_set_id=log_set_id,
        recommendation_ids=payload.get("recommendation_ids") or [],
        status=str(payload["status"]),
        analyst_notes=payload.get("analyst_notes"),
    )
    _safe_audit(
        services["audit"],
        user_id=user_id,
        action=f"LOG_SET_RECOMMENDATION_{result['status']}",
        resource_type="log_sets",
        resource_id=log_set_id,
        details={"succeeded_count": result["succeeded_count"], "status": result["status"]},
    )
    return jsonify(result), 200


@v1_bp.route("/recommendations/<rec_id>", methods=["GET"])
@require_auth
@_handle_service_errors
def get_recommendation(rec_id: str):
    user_id = g.current_user["user_id"]
    services = _get_services()
    rec_svc = services.get("recommendation")
    if rec_svc is not None:
        details = rec_svc.get_recommendation_details(rec_id, user_id)
        if details is None:
            raise LookupError(f"Recommendation '{rec_id}' not found")
        return jsonify(details), 200
    rec = services["alert"].get_recommendation(rec_id, user_id)
    if rec is None:
        raise LookupError(f"Recommendation '{rec_id}' not found")
    return jsonify({"recommendation": rec}), 200


@v1_bp.route("/recommendations/<rec_id>/status", methods=["PATCH"])
@require_auth
@_handle_service_errors
def update_recommendation_status(rec_id: str):
    user_id = g.current_user["user_id"]
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or not payload.get("status"):
        raise ValueError("'status' is required in JSON body")

    services = _get_services()
    updated = services["recommendation"].update_recommendation_status(
        recommendation_id=rec_id,
        user_id=user_id,
        status=str(payload["status"]),
        analyst_notes=payload.get("analyst_notes"),
    )
    if updated is None:
        raise LookupError(f"Recommendation '{rec_id}' not found")

    _safe_audit(
        services["audit"],
        user_id=user_id,
        action="UPDATE_RECOMMENDATION_STATUS",
        resource_type="security_recommendations",
        resource_id=rec_id,
        details={"status": updated["recommendation"]["status"]},
    )
    return jsonify(updated), 200


# ---------------------------------------------------------------------------
# Incidents
# ---------------------------------------------------------------------------


@v1_bp.route("/incidents/summary", methods=["GET"])
@require_auth
@_handle_service_errors
def get_incidents_summary():
    user_id = g.current_user["user_id"]
    log_set_id = request.args.get("log_set_id") or None
    services = _get_services()
    return jsonify(services["incident_management"].get_summary(user_id, log_set_id=log_set_id)), 200


@v1_bp.route("/incidents/distribution", methods=["GET"])
@require_auth
@_handle_service_errors
def get_incidents_distribution():
    user_id = g.current_user["user_id"]
    log_set_id = request.args.get("log_set_id") or None
    services = _get_services()
    return jsonify(services["incident_management"].get_severity_distribution(user_id, log_set_id=log_set_id)), 200


@v1_bp.route("/incidents", methods=["POST"])
@require_auth
@_handle_service_errors
def create_incident():
    user_id = g.current_user["user_id"]
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        raise ValueError("Request body must be a JSON object")

    services = _get_services()
    im_svc = services.get("incident_management")
    incident = (
        im_svc.create_incident(user_id, payload)
        if im_svc is not None
        else services["incident"].create_incident(user_id, payload)
    )
    _safe_audit(
        services["audit"],
        user_id=user_id,
        action="CREATE_INCIDENT",
        resource_type="incidents",
        resource_id=incident.get("id"),
        details={"severity": incident.get("severity"), "status": incident.get("status")},
    )
    return jsonify({"incident": incident}), 201


@v1_bp.route("/incidents", methods=["GET"])
@require_auth
@_handle_service_errors
def list_incidents():
    user_id = g.current_user["user_id"]
    limit, offset = _parse_pagination()
    services = _get_services()
    im_svc = services.get("incident_management")
    if im_svc is not None:
        search = request.args.get("search", "")
        severity = request.args.get("severity", "ALL")
        status = request.args.get("status", "ALL")
        category = request.args.get("category", "ALL")
        assigned_to = request.args.get("assigned_to", "ALL")
        sort_by = request.args.get("sort_by", "created_at")
        sort_dir = request.args.get("sort_dir", "desc")
        log_set_id = request.args.get("log_set_id") or None
        if sort_by not in ("created_at", "severity"):
            raise ValueError("sort_by must be 'created_at' or 'severity'")
        if sort_dir not in ("asc", "desc"):
            raise ValueError("sort_dir must be 'asc' or 'desc'")
        return jsonify(
            im_svc.list_incidents(
                user_id=user_id,
                search=search,
                severity=severity,
                status=status,
                category=category,
                assigned_to=assigned_to,
                sort_by=sort_by,
                sort_dir=sort_dir,
                limit=limit,
                offset=offset,
                log_set_id=log_set_id,
            )
        ), 200

    status = request.args.get("status")
    severity = request.args.get("severity")
    incidents = services["incident"].list_incidents(
        user_id=user_id,
        status=status,
        severity=severity,
        limit=limit,
        offset=offset,
    )
    return jsonify(
        {"incidents": incidents, "limit": limit, "offset": offset, "count": len(incidents)}
    ), 200


@v1_bp.route("/incidents/<incident_id>", methods=["GET"])
@require_auth
@_handle_service_errors
def get_incident(incident_id: str):
    user_id = g.current_user["user_id"]
    services = _get_services()
    im_svc = services.get("incident_management")
    if im_svc is not None:
        details = im_svc.get_incident_details(incident_id, user_id)
        if details is None:
            raise LookupError(f"Incident '{incident_id}' not found")
        return jsonify(details), 200

    incident = services["incident"].get_incident(incident_id, user_id)
    if incident is None:
        raise LookupError(f"Incident '{incident_id}' not found")
    return jsonify({"incident": incident}), 200


@v1_bp.route("/incidents/<incident_id>/status", methods=["PATCH"])
@require_auth
@_handle_service_errors
def update_incident_status_route(incident_id: str):
    user_id = g.current_user["user_id"]
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or not payload.get("status"):
        raise ValueError("'status' is required in JSON body")

    services = _get_services()
    details = services["incident_management"].update_incident_status(
        incident_id=incident_id,
        user_id=user_id,
        new_status=str(payload["status"]),
        resolution_summary=payload.get("resolution_summary"),
    )
    if details is None:
        raise LookupError(f"Incident '{incident_id}' not found")
    _safe_audit(
        services["audit"],
        user_id=user_id,
        action="UPDATE_INCIDENT_STATUS",
        resource_type="incidents",
        resource_id=incident_id,
        details={"status": details["incident"]["status"]},
    )
    return jsonify(details), 200


@v1_bp.route("/incidents/<incident_id>/notes", methods=["POST"])
@require_auth
@_handle_service_errors
def add_incident_note_route(incident_id: str):
    user_id = g.current_user["user_id"]
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        raise ValueError("Request body must be a JSON object")

    services = _get_services()
    note = services["incident_management"].add_investigation_note(
        incident_id=incident_id,
        user_id=user_id,
        note_content=str(payload.get("note_content") or ""),
    )
    if note is None:
        raise LookupError(f"Incident '{incident_id}' not found")
    return jsonify({"note": note}), 201


@v1_bp.route("/incidents/<incident_id>/notes", methods=["GET"])
@require_auth
@_handle_service_errors
def list_incident_notes_route(incident_id: str):
    user_id = g.current_user["user_id"]
    services = _get_services()
    notes = services["incident_management"].list_notes(incident_id, user_id)
    if notes is None:
        raise LookupError(f"Incident '{incident_id}' not found")
    return jsonify({"notes": notes, "count": len(notes)}), 200


@v1_bp.route("/incidents/<incident_id>/activity", methods=["GET"])
@require_auth
@_handle_service_errors
def list_incident_activity_route(incident_id: str):
    user_id = g.current_user["user_id"]
    services = _get_services()
    activity = services["incident_management"].list_activity(incident_id, user_id)
    if activity is None:
        raise LookupError(f"Incident '{incident_id}' not found")
    return jsonify({"activity_history": activity, "count": len(activity)}), 200


@v1_bp.route("/incidents/<incident_id>/assignment", methods=["PATCH"])
@require_auth
@_handle_service_errors
def assign_incident_route(incident_id: str):
    user_id = g.current_user["user_id"]
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        raise ValueError("Request body must be a JSON object")

    services = _get_services()
    details = services["incident_management"].assign_incident(
        incident_id=incident_id,
        user_id=user_id,
        analyst_id=payload.get("assigned_to"),
    )
    if details is None:
        raise LookupError(f"Incident '{incident_id}' not found")
    return jsonify(details), 200


@v1_bp.route("/incidents/<incident_id>", methods=["PUT", "PATCH"])
@require_auth
@_handle_service_errors
def update_incident(incident_id: str):
    user_id = g.current_user["user_id"]
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        raise ValueError("Request body must be a JSON object")

    services = _get_services()
    im_svc = services.get("incident_management")
    if im_svc is not None:
        details = im_svc.update_incident(incident_id, user_id, payload)
        updated = details["incident"] if details else None
    elif set(payload.keys()).issubset({"status", "resolution_summary"}) and "status" in payload:
        updated = services["incident"].update_status(
            incident_id=incident_id,
            user_id=user_id,
            status=str(payload["status"]),
            resolution_summary=payload.get("resolution_summary"),
        )
    else:
        updated = services["incident"].update_incident(incident_id, user_id, payload)

    if updated is None:
        raise LookupError(f"Incident '{incident_id}' not found")

    _safe_audit(
        services["audit"],
        user_id=user_id,
        action="UPDATE_INCIDENT",
        resource_type="incidents",
        resource_id=incident_id,
        details={"status": updated.get("status"), "updated_fields": sorted(payload.keys())},
    )
    return jsonify({"incident": updated}), 200


# ---------------------------------------------------------------------------
# Analyst Feedback
# ---------------------------------------------------------------------------


@v1_bp.route("/alerts/<alert_id>/feedback", methods=["POST"])
@require_auth
@_handle_service_errors
def submit_alert_feedback(alert_id: str):
    user_id = g.current_user["user_id"]
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        raise ValueError("Request body must be a JSON object")

    services = _get_services()
    feedback = services["feedback"].submit_feedback(alert_id, user_id, payload)
    _safe_audit(
        services["audit"],
        user_id=user_id,
        action="SUBMIT_FEEDBACK",
        resource_type="analyst_feedback",
        resource_id=feedback.get("id"),
        details={"alert_id": alert_id, "feedback_status": feedback.get("feedback_status")},
    )
    return jsonify({"feedback": feedback}), 201


@v1_bp.route("/alerts/<alert_id>/feedback", methods=["GET"])
@require_auth
@_handle_service_errors
def list_alert_feedback(alert_id: str):
    user_id = g.current_user["user_id"]
    services = _get_services()
    feedback = services["feedback"].list_feedback(alert_id, user_id)
    return jsonify({"feedback": feedback, "count": len(feedback)}), 200


# ---------------------------------------------------------------------------
# Audit Logs
# ---------------------------------------------------------------------------


@v1_bp.route("/audit-logs", methods=["GET"])
@require_auth
@_handle_service_errors
def list_audit_logs():
    user_id = g.current_user["user_id"]
    limit, offset = _parse_pagination(default_limit=50, max_limit=200)
    services = _get_services()
    logs = services["audit"].list_logs(user_id, limit=limit, offset=offset)
    return jsonify({"audit_logs": logs, "limit": limit, "offset": offset, "count": len(logs)}), 200


# ---------------------------------------------------------------------------
# Reports (Phase 09.7)
# ---------------------------------------------------------------------------


@v1_bp.route("/reports/summary", methods=["GET"])
@require_auth
@_handle_service_errors
def get_reports_summary():
    user_id = g.current_user["user_id"]
    log_set_id = request.args.get("log_set_id") or None
    services = _get_services()
    return jsonify(services["report"].get_report_summary(user_id, log_set_id=log_set_id)), 200


@v1_bp.route("/reports/generate", methods=["POST"])
@require_auth
@_handle_service_errors
def generate_report_route():
    user_id = g.current_user["user_id"]
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or not payload.get("report_type"):
        raise ValueError("'report_type' is required in JSON body")

    services = _get_services()
    result = services["report"].generate_report(
        user_id=user_id,
        report_type=str(payload["report_type"]),
        filters=payload,
    )
    rpt = result["report"]
    _safe_audit(
        services["audit"],
        user_id=user_id,
        action="GENERATE_REPORT",
        resource_type="security_reports",
        resource_id=rpt.get("id"),
        details={"report_type": rpt.get("report_type"), "export_format": rpt.get("export_format")},
    )
    return jsonify(result), 201


@v1_bp.route("/reports", methods=["GET"])
@require_auth
@_handle_service_errors
def list_reports_route():
    user_id = g.current_user["user_id"]
    limit, offset = _parse_pagination()
    report_type = request.args.get("report_type", "ALL")
    services = _get_services()
    return jsonify(
        services["report"].list_reports(
            user_id=user_id,
            report_type=report_type,
            limit=limit,
            offset=offset,
        )
    ), 200


@v1_bp.route("/reports/<report_id>", methods=["GET"])
@require_auth
@_handle_service_errors
def get_report_details_route(report_id: str):
    user_id = g.current_user["user_id"]
    services = _get_services()
    details = services["report"].get_report_details(report_id, user_id)
    if details is None:
        raise LookupError(f"Report '{report_id}' not found")
    return jsonify(details), 200


@v1_bp.route("/reports/<report_id>/preview", methods=["GET"])
@require_auth
@_handle_service_errors
def get_report_preview_route(report_id: str):
    user_id = g.current_user["user_id"]
    services = _get_services()
    preview = services["report"].get_report_preview(report_id, user_id)
    if preview is None:
        raise LookupError(f"Report '{report_id}' not found")
    return jsonify(preview), 200


@v1_bp.route("/reports/<report_id>/export/pdf", methods=["GET"])
@require_auth
@_handle_service_errors
def export_report_pdf_route(report_id: str):
    import io

    user_id = g.current_user["user_id"]
    services = _get_services()
    exported = services["report"].export_report_pdf(report_id, user_id)
    if exported is None:
        raise LookupError(f"Report '{report_id}' not found")
    pdf_bytes, filename = exported
    return send_file(
        io.BytesIO(pdf_bytes),
        mimetype="application/pdf",
        as_attachment=True,
        download_name=filename,
    )


@v1_bp.route("/reports/<report_id>/export/csv", methods=["GET"])
@require_auth
@_handle_service_errors
def export_report_csv_route(report_id: str):
    import io

    user_id = g.current_user["user_id"]
    services = _get_services()
    exported = services["report"].export_report_csv(report_id, user_id)
    if exported is None:
        raise LookupError(f"Report '{report_id}' not found")
    csv_bytes, filename = exported
    return send_file(
        io.BytesIO(csv_bytes),
        mimetype="text/csv; charset=utf-8",
        as_attachment=True,
        download_name=filename,
    )


@v1_bp.route("/reports/<report_id>", methods=["DELETE"])
@require_auth
@_handle_service_errors
def delete_report_route(report_id: str):
    user_id = g.current_user["user_id"]
    services = _get_services()
    deleted = services["report"].delete_report(report_id, user_id)
    if not deleted:
        raise LookupError(f"Report '{report_id}' not found")
    return jsonify({"deleted": True, "id": report_id}), 200


# ---------------------------------------------------------------------------
# Settings (Phase 09.9)
# ---------------------------------------------------------------------------


@v1_bp.route("/settings", methods=["GET"])
@require_auth
@_handle_service_errors
def get_settings_route():
    user = g.current_user
    services = _get_services()
    return jsonify(
        services["settings"].get_settings(user_id=user["user_id"], email=user.get("email"))
    ), 200


@v1_bp.route("/settings/general", methods=["PATCH"])
@require_auth
@_handle_service_errors
def update_general_settings_route():
    user_id = g.current_user["user_id"]
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        raise ValueError("Request body must be a JSON object")
    services = _get_services()
    return jsonify(services["settings"].update_general_settings(user_id, payload)), 200


@v1_bp.route("/settings/appearance", methods=["PATCH"])
@require_auth
@_handle_service_errors
def update_appearance_settings_route():
    user_id = g.current_user["user_id"]
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        raise ValueError("Request body must be a JSON object")
    services = _get_services()
    return jsonify(services["settings"].update_appearance_settings(user_id, payload)), 200


@v1_bp.route("/settings/notifications", methods=["PATCH"])
@require_auth
@_handle_service_errors
def update_notification_settings_route():
    user_id = g.current_user["user_id"]
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        raise ValueError("Request body must be a JSON object")
    services = _get_services()
    return jsonify(services["settings"].update_notification_settings(user_id, payload)), 200


@v1_bp.route("/settings/application", methods=["PATCH"])
@require_auth
@_handle_service_errors
def update_application_settings_route():
    user_id = g.current_user["user_id"]
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        raise ValueError("Request body must be a JSON object")
    services = _get_services()
    return jsonify(services["settings"].update_application_preferences(user_id, payload)), 200


@v1_bp.route("/settings/reset", methods=["POST"])
@require_auth
@_handle_service_errors
def reset_settings_route():
    user_id = g.current_user["user_id"]
    payload = request.get_json(silent=True) or {}
    if not isinstance(payload, dict):
        raise ValueError("Request body must be a JSON object")
    services = _get_services()
    return jsonify(
        services["settings"].reset_settings(user_id, section=payload.get("section"))
    ), 200

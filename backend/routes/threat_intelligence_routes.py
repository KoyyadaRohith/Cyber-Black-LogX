"""Threat Intelligence REST API blueprint (/api/v1/threat-intelligence/*)."""

from __future__ import annotations

import io
import logging
import threading
from functools import wraps
from typing import Any, Callable

from flask import Blueprint, g, jsonify, request, send_file
from werkzeug.exceptions import HTTPException

from database.repositories.supabase_repository import DatabaseUnavailableError
from middleware.auth_middleware import require_auth
from services.audit_service import AuditService
from services.auth_service import SlidingWindowRateLimiter, TooManyRequestsError
from services.threat_intelligence import ThreatIntelligenceService

logger = logging.getLogger("cyber_black_logx.threat_intel")

ti_bp = Blueprint("threat_intelligence", __name__, url_prefix="/api/v1/threat-intelligence")

_ti_service_lock = threading.Lock()
_ti_service_instance: ThreatIntelligenceService | None = None
_ti_rate_limiter = SlidingWindowRateLimiter(
    max_attempts=30,
    window_seconds=60,
    default_message="Too many threat intelligence lookup requests. Please wait a minute and retry.",
)


def _error_json(error: str, message: str, status_code: int):
    return (
        jsonify(
            {
                "error": error,
                "message": message,
                "detail": message,
                "status_code": status_code,
            }
        ),
        status_code,
    )


def _handle_ti_errors(fn: Callable[..., Any]) -> Callable[..., Any]:
    @wraps(fn)
    def wrapper(*args: Any, **kwargs: Any):
        try:
            return fn(*args, **kwargs)
        except TooManyRequestsError as exc:
            return _error_json("Too Many Requests", str(exc), 429)
        except ValueError as exc:
            return _error_json("Bad Request", str(exc), 400)
        except DatabaseUnavailableError as exc:
            return _error_json("Service Unavailable", str(exc), 503)
        except HTTPException:
            raise
        except Exception as exc:
            err_msg = str(exc)
            if "PGRST205" in err_msg or "threat_intelligence_lookups" in err_msg:
                logger.warning("threat_intelligence_schema_pending")
                return _error_json(
                    "Service Unavailable",
                    "Threat Intelligence table is not initialized yet. Execute migration 009_threat_intelligence_phase.sql in Supabase SQL Editor.",
                    503,
                )
            logger.exception("threat_intelligence_route_error")
            return _error_json("Internal Server Error", "An unexpected error occurred.", 500)

    return wrapper


def _get_ti_service() -> ThreatIntelligenceService:
    global _ti_service_instance
    if _ti_service_instance is None:
        with _ti_service_lock:
            if _ti_service_instance is None:
                _ti_service_instance = ThreatIntelligenceService()
    return _ti_service_instance


def reset_ti_service() -> None:
    """Reset the shared ThreatIntelligenceService instance (primarily for tests)."""
    global _ti_service_instance
    with _ti_service_lock:
        _ti_service_instance = None


@ti_bp.route("/summary", methods=["GET"])
@require_auth
@_handle_ti_errors
def ti_summary():
    svc = _get_ti_service()
    log_set_id = request.args.get("log_set_id") or None
    return jsonify(svc.get_summary(g.current_user["user_id"], log_set_id=log_set_id)), 200


@ti_bp.route("/history", methods=["GET"])
@require_auth
@_handle_ti_errors
def ti_history():
    svc = _get_ti_service()
    search = request.args.get("search", "")
    verdict = request.args.get("verdict", "ALL")
    status = request.args.get("status", "ALL")
    log_set_id = request.args.get("log_set_id") or None
    try:
        limit = max(1, min(int(request.args.get("limit", "20")), 100))
        offset = max(0, int(request.args.get("offset", "0")))
    except ValueError as exc:
        raise ValueError("limit and offset must be valid integers.") from exc
    return jsonify(
        svc.list_history(
            g.current_user["user_id"],
            search=search,
            verdict=verdict,
            status=status,
            limit=limit,
            offset=offset,
            log_set_id=log_set_id,
        )
    ), 200


@ti_bp.route("/log-sets", methods=["GET"])
@require_auth
@_handle_ti_errors
def ti_log_sets():
    svc = _get_ti_service()
    search = request.args.get("search", "")
    status = request.args.get("status", "ALL")
    sort = request.args.get("sort", "newest")
    try:
        limit = max(1, min(int(request.args.get("limit", "25")), 100))
        offset = max(0, int(request.args.get("offset", "0")))
    except ValueError as exc:
        raise ValueError("limit and offset must be valid integers.") from exc
    return jsonify(
        svc.list_log_sets_summary(
            g.current_user["user_id"],
            search=search,
            status=status,
            sort=sort,
            limit=limit,
            offset=offset,
        )
    ), 200


@ti_bp.route("/log-sets/<log_set_id>/indicators", methods=["GET"])
@require_auth
@_handle_ti_errors
def ti_log_set_indicators(log_set_id: str):
    svc = _get_ti_service()
    return jsonify(svc.extract_log_set_indicators(g.current_user["user_id"], log_set_id=log_set_id)), 200


@ti_bp.route("/log-sets/<log_set_id>/logs", methods=["GET"])
@require_auth
@_handle_ti_errors
def ti_log_set_logs(log_set_id: str):
    svc = _get_ti_service()
    return jsonify(svc.get_log_set_logs(g.current_user["user_id"], log_set_id=log_set_id)), 200


@ti_bp.route("/<lookup_id>", methods=["GET"])
@require_auth
@_handle_ti_errors
def ti_detail(lookup_id: str):
    svc = _get_ti_service()
    item = svc.get_lookup_details(lookup_id, g.current_user["user_id"])
    if item is None:
        return _error_json("Not Found", "Threat intelligence lookup not found.", 404)
    return jsonify({"lookup": item}), 200


def _safe_ti_audit(user_id: str, action: str, resource_id: str | None, details: dict[str, Any]) -> None:
    try:
        AuditService().log_action(
            user_id=user_id,
            action=action,
            resource_type="threat_intelligence_lookups",
            resource_id=resource_id,
            details=details,
        )
    except Exception:
        pass


@ti_bp.route("/lookup", methods=["POST"])
@require_auth
@_handle_ti_errors
def ti_lookup():
    _ti_rate_limiter.check(f"ti_lookup:{g.current_user['user_id']}")
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        raise ValueError("Request body must be a JSON object.")
    ip_address = payload.get("ip_address") or payload.get("indicator")
    investigation_type = payload.get("investigation_type", "manual")
    log_set_id = payload.get("log_set_id") or None
    svc = _get_ti_service()
    result = svc.lookup_ip(
        g.current_user["user_id"],
        ip_address,
        investigation_type=investigation_type,
        log_set_id=log_set_id,
    )
    _safe_ti_audit(
        g.current_user["user_id"],
        "TI_MANUAL_LOOKUP",
        result.get("id"),
        {
            "ip_address": result.get("ip_address"),
            "lookup_status": result.get("lookup_status"),
            "display_verdict": result.get("display_verdict"),
            "cached": bool(result.get("cached")),
        },
    )
    return jsonify({"lookup": result}), 200


@ti_bp.route("/<lookup_id>/export/pdf", methods=["GET"])
@require_auth
@_handle_ti_errors
def ti_export_pdf(lookup_id: str):
    svc = _get_ti_service()
    exported = svc.export_lookup_pdf(lookup_id, g.current_user["user_id"])
    if exported is None:
        return _error_json("Not Found", "Threat intelligence lookup not found.", 404)
    pdf_bytes, filename = exported
    return send_file(
        io.BytesIO(pdf_bytes),
        mimetype="application/pdf",
        as_attachment=True,
        download_name=filename,
    )


@ti_bp.route("/bulk-lookup", methods=["POST"])
@require_auth
@_handle_ti_errors
def ti_bulk_lookup():
    _ti_rate_limiter.check(f"ti_bulk:{g.current_user['user_id']}")
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        raise ValueError("Request body must be a JSON object.")
    ip_addresses = payload.get("ip_addresses")
    svc = _get_ti_service()
    res = svc.bulk_lookup(g.current_user["user_id"], ip_addresses)
    _safe_ti_audit(
        g.current_user["user_id"],
        "TI_BULK_LOOKUP",
        None,
        {"count": res.get("count", 0)},
    )
    return jsonify(res), 200


@ti_bp.route("/<lookup_id>/refresh", methods=["POST"])
@require_auth
@_handle_ti_errors
def ti_refresh(lookup_id: str):
    _ti_rate_limiter.check(f"ti_refresh:{g.current_user['user_id']}")
    svc = _get_ti_service()
    result = svc.refresh_lookup(lookup_id, g.current_user["user_id"])
    if result is None:
        return _error_json("Not Found", "Threat intelligence lookup not found.", 404)
    _safe_ti_audit(
        g.current_user["user_id"],
        "TI_LOOKUP_RETRY",
        result.get("id"),
        {
            "ip_address": result.get("ip_address"),
            "lookup_status": result.get("lookup_status"),
            "display_verdict": result.get("display_verdict"),
        },
    )
    return jsonify({"lookup": result}), 200

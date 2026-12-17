"""Health check route blueprint."""

from flask import Blueprint, jsonify
from services.project_service import get_database_health_status, get_health_status

health_bp = Blueprint("health", __name__, url_prefix="/api")


@health_bp.get("/health")
def health_check():
    """Return backend service health status."""
    return jsonify(get_health_status()), 200


@health_bp.get("/health/db")
def database_health_check():
    """Return safe Supabase PostgreSQL connectivity and schema readiness status."""
    payload, status_code = get_database_health_status()
    return jsonify(payload), status_code

"""Project information route blueprint."""

from flask import Blueprint, jsonify
from services.project_service import get_project_info

info_bp = Blueprint("info", __name__, url_prefix="/api")


@info_bp.get("/info")
def project_info():
    """Return Cyber Black LogX project metadata."""
    return jsonify(get_project_info()), 200

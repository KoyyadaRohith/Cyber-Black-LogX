"""Unit tests for Phase 01 backend foundation endpoints."""

import sys
from pathlib import Path

import pytest

# Ensure backend directory is importable when pytest runs from root or backend/
BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app import create_app


@pytest.fixture()
def client():
    """Create a Flask test client using TestingConfig."""
    app = create_app("testing")
    return app.test_client()


def test_health_endpoint(client):
    """GET /api/health should return 200 and service status ok."""
    response = client.get("/api/health")
    assert response.status_code == 200

    data = response.get_json()
    assert data["status"] == "ok"
    assert data["service"] == "cyber-black-logx-backend"
    assert "timestamp" in data
    assert "supabase_configured" in data


def test_info_endpoint(client):
    """GET /api/info should return 200 and project metadata."""
    response = client.get("/api/info")
    assert response.status_code == 200

    data = response.get_json()
    assert data["name"] == "Cyber Black LogX"
    assert "Decision Tree and Random Forest" in data["title"]
    assert "description" in data


def test_not_found_returns_json(client):
    """Unknown routes should return structured JSON 404 responses."""
    response = client.get("/api/nonexistent")
    assert response.status_code == 404

    data = response.get_json()
    assert data["error"] == "not_found"
    assert data["status_code"] == 404

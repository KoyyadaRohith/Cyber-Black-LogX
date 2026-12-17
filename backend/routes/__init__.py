"""Flask route blueprints."""

from routes.datasets import datasets_bp
from routes.health import health_bp
from routes.info import info_bp
from routes.threat_intelligence_routes import ti_bp
from routes.v1 import v1_bp


def register_routes(app) -> None:
    """Register all API blueprints on the Flask application."""
    app.register_blueprint(health_bp)
    app.register_blueprint(info_bp)
    app.register_blueprint(datasets_bp)
    app.register_blueprint(v1_bp)
    app.register_blueprint(ti_bp)

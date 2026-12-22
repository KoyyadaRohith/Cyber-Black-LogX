"""Flask application factory and entry point for Cyber Black LogX."""

import os
import time
import uuid
import warnings
from flask import Flask, g, request
from flask_cors import CORS
from werkzeug.middleware.proxy_fix import ProxyFix
from config import get_config
from routes import register_routes
from utils.error_handlers import register_error_handlers


def create_app(config_name: str | None = None) -> Flask:
    """Create and configure the Flask application instance."""
    warnings.filterwarnings(
        "ignore",
        message=r".*sklearn\.utils\.parallel\.delayed.*",
        category=UserWarning,
    )
    app = Flask(__name__)
    config_class = get_config(config_name)
    app.config.from_object(config_class)

    raw_frontend = app.config.get("FRONTEND_URL", "")
    configured_origins = [
        o.strip().rstrip("/")
        for o in str(raw_frontend).split(",")
        if o.strip()
    ]
    if app.config.get("DEBUG") or app.config.get("TESTING"):
        configured_origins.extend(["http://localhost:5173", "http://127.0.0.1:5173"])
        if not configured_origins:
            configured_origins = ["http://localhost:5173", "http://127.0.0.1:5173"]

    allowed_origins = list(dict.fromkeys(configured_origins))
    app.config["CORS_ALLOWED_ORIGINS"] = allowed_origins
    CORS(
        app,
        resources={r"/api/*": {"origins": allowed_origins}},
        supports_credentials=True,
    )

    register_routes(app)
    register_error_handlers(app)

    trusted_proxies = max(0, int(os.getenv("TRUSTED_PROXY_COUNT", "0") or 0))
    if trusted_proxies > 0:
        app.wsgi_app = ProxyFix(  # type: ignore[assignment]
            app.wsgi_app,
            x_for=trusted_proxies,
            x_proto=trusted_proxies,
            x_host=trusted_proxies,
            x_port=trusted_proxies,
        )

    @app.before_request
    def _track_request_start():
        g.request_start_time = time.perf_counter()
        incoming_id = str(request.headers.get("X-Request-ID") or "").strip()
        g.request_id = incoming_id[:64] if incoming_id else uuid.uuid4().hex

    @app.after_request
    def _apply_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data: blob: https:; connect-src 'self' https://*.supabase.co wss://*.supabase.co; "
            "frame-ancestors 'none';",
        )
        req_id = getattr(g, "request_id", None)
        if req_id:
            response.headers.setdefault("X-Request-ID", req_id)
        start = getattr(g, "request_start_time", None)
        if start is not None:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            response.headers.setdefault("X-Response-Time-Ms", f"{elapsed_ms:.1f}")
        return response

    return app


app = create_app()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=app.config.get("DEBUG", False), threaded=True)

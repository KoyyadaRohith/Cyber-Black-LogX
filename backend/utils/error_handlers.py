"""Structured JSON error handlers for the Flask application."""

from flask import jsonify
from werkzeug.exceptions import HTTPException, RequestEntityTooLarge


def register_error_handlers(app) -> None:
    """Register consistent JSON error handlers on the Flask app."""

    @app.errorhandler(413)
    @app.errorhandler(RequestEntityTooLarge)
    def handle_payload_too_large(_error):
        msg = "Request payload exceeds the maximum allowed size (105 MB)."
        return (
            jsonify(
                {
                    "error": "payload_too_large",
                    "message": msg,
                    "detail": msg,
                    "status_code": 413,
                }
            ),
            413,
        )

    @app.errorhandler(HTTPException)
    def handle_http_exception(error: HTTPException):
        return (
            jsonify(
                {
                    "error": error.name.lower().replace(" ", "_"),
                    "message": error.description,
                    "detail": error.description,
                    "status_code": error.code,
                }
            ),
            error.code,
        )

    @app.errorhandler(Exception)
    def handle_unexpected_exception(_error: Exception):
        msg = "An unexpected internal server error occurred."
        return (
            jsonify(
                {
                    "error": "internal_server_error",
                    "message": msg,
                    "detail": msg,
                    "status_code": 500,
                }
            ),
            500,
        )

"""Flask application factory for the IIoT intrusion detection dashboard."""

from datetime import timedelta

from flask import Flask, jsonify, request, session
from werkzeug.exceptions import HTTPException

from backend.config import (FRONTEND_DIR, REMEMBER_SESSION_LIFETIME, SESSION_LIFETIME,
                            Settings)
from backend.database import db
from backend.detection.live_monitor import LiveMonitor
from backend.detection.service import DetectionService
from backend.routes.api import api_bp
from backend.routes.auth import auth_bp
from backend.routes.pages import pages_bp


def create_app(settings=None, predictor=None):
    settings = settings or Settings()
    app = Flask(__name__, static_folder=None)
    app.config.update(
        SECRET_KEY=settings.secret_key,
        MAX_CONTENT_LENGTH=settings.max_upload_bytes,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        # Cookies are not marked Secure because the demo runs on http://localhost,
        # where a Secure cookie would never be sent.
        SESSION_COOKIE_SECURE=False,
        PERMANENT_SESSION_LIFETIME=SESSION_LIFETIME,
    )

    @app.before_request
    def remember_session_lifetime():
        """Apply each session's own lifetime when its cookie is refreshed.

        Sign-in sets the lifetime for the login response; this hook keeps a
        remembered session on 30 days for every later request even if another
        sign-in changed the shared default.
        """
        app.permanent_session_lifetime = (REMEMBER_SESSION_LIFETIME if session.get("remember")
                                          else SESSION_LIFETIME)

    db.init_db(settings.database_path)
    service = DetectionService(settings, predictor=predictor)
    app.extensions["iiot"] = {
        "settings": settings,
        "service": service,
        "monitor": LiveMonitor(service, settings),
    }

    app.register_blueprint(auth_bp)
    app.register_blueprint(pages_bp)
    app.register_blueprint(api_bp)

    @app.errorhandler(413)
    def too_large(_error):
        limit = settings.max_upload_bytes // (1024 * 1024)
        return jsonify({"error": f"The upload exceeds the {limit} MB limit."}), 413

    @app.errorhandler(HTTPException)
    def http_error(error):
        if request.path.startswith("/api/"):
            return jsonify({"error": error.description}), error.code
        return error

    @app.errorhandler(Exception)
    def unexpected(error):
        app.logger.exception("Unhandled error")
        message = f"Unexpected server error: {type(error).__name__}"
        if request.path.startswith("/api/"):
            return jsonify({"error": message}), 500
        return message, 500

    return app


if __name__ == "__main__":
    # `python -m backend.app` from the project root keeps the `backend` package importable.
    create_app().run(host="127.0.0.1", port=5001, debug=False)

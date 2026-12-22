"""Flask application factory for the IIoT intrusion detection dashboard."""

from flask import Flask, jsonify, request
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix

from backend.alerts import AlertNotifier
from backend.config import FRONTEND_DIR, SESSION_LIFETIME, Settings
from backend.database import db
from backend.detection.live_monitor import LiveMonitor
from backend.detection.service import DetectionService
from backend.routes.alerts import alerts_bp
from backend.routes.api import api_bp
from backend.routes.auth import auth_bp
from backend.routes.pages import pages_bp
from backend.security import (LifetimeSessionInterface, apply_security_headers,
                              content_security_policy, inline_script_hashes,
                              reject_cross_origin_writes)


def create_app(settings=None, predictor=None):
    settings = settings or Settings()
    app = Flask(__name__, static_folder=None)
    app.config.update(
        SECRET_KEY=settings.secret_key,
        MAX_CONTENT_LENGTH=settings.max_upload_bytes,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        # Secure cookies are only sent over HTTPS, so they stay off for the
        # http://localhost demonstration and are enabled with IIOT_SECURE_COOKIES.
        SESSION_COOKIE_SECURE=settings.secure_cookies,
        PERMANENT_SESSION_LIFETIME=SESSION_LIFETIME,
    )
    # Each session carries its own lifetime (8 h, or 30 days when remembered).
    app.session_interface = LifetimeSessionInterface()

    if settings.trusted_proxies:
        # Behind a reverse proxy, trust its X-Forwarded-* headers so the client
        # address (login throttling, audit log) and HTTPS scheme are correct.
        hops = settings.trusted_proxies
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=hops, x_proto=hops, x_host=hops)

    policy = content_security_policy(inline_script_hashes(FRONTEND_DIR))
    app.before_request(reject_cross_origin_writes)

    @app.after_request
    def security_headers(response):
        return apply_security_headers(response, policy, settings.secure_cookies)

    db.init_db(settings.database_path)
    service = DetectionService(settings, predictor=predictor)
    monitor = LiveMonitor(service, settings)
    # Emails suspected attacks of live monitoring in a background thread (backend/alerts.py).
    alerts = AlertNotifier(settings, monitor)
    app.extensions["iiot"] = {
        "settings": settings,
        "service": service,
        "monitor": monitor,
        "simulator": None,
        "alerts": alerts,
    }
    alerts.start()
    if settings.simulator_enabled:
        # The loopback-only device simulator is a test environment; it is created
        # only when IIOT_SIMULATOR_ENABLED=true and started from the monitoring page.
        from simulator import SimulatedNetwork

        app.extensions["iiot"]["simulator"] = SimulatedNetwork()

    app.register_blueprint(auth_bp)
    app.register_blueprint(pages_bp)
    app.register_blueprint(api_bp)
    app.register_blueprint(alerts_bp)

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
        app.logger.exception("Unhandled error on %s %s", request.method, request.path)
        # Details stay in the server log; the client only learns that it failed.
        message = "Unexpected server error. The details were written to the server log."
        if request.path.startswith("/api/"):
            return jsonify({"error": message}), 500
        return message, 500

    return app


if __name__ == "__main__":
    # Development server only. Use `python -m backend.serve` for the production server.
    # `python -m backend.app` from the project root keeps the `backend` package importable.
    from backend.security import configure_logging

    development_settings = Settings()
    configure_logging(development_settings.log_level, development_settings.log_file)
    create_app(development_settings).run(host="127.0.0.1", port=development_settings.port,
                                         debug=False)

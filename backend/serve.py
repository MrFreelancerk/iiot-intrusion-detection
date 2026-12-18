"""Production server: the same Flask app served by Waitress.

    python -m backend.serve

Waitress is a pure-Python, multi-threaded WSGI server that runs unchanged on
Windows and Linux, so the demonstration laptop and a lab server use one command.
Flask's built-in server (`python -m backend.app`) stays available for
development only.

Settings come from environment variables (see README.md, "Settings"):
IIOT_HOST, IIOT_PORT, IIOT_THREADS, IIOT_SECURE_COOKIES, IIOT_TRUSTED_PROXIES,
IIOT_ALLOW_REGISTRATION, IIOT_LOG_LEVEL, IIOT_LOG_FILE and the existing IIOT_* options.
"""

import atexit
import ipaddress
import logging

from backend.app import create_app
from backend.config import Settings
from backend.security import configure_logging

log = logging.getLogger("iiot.serve")


def is_loopback(host):
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def startup_warnings(settings):
    """Plain-language warnings for settings that are unsafe beyond localhost."""
    warnings = []
    if is_loopback(settings.host):
        return warnings
    if settings.allow_registration:
        warnings.append("Self-registration is open on a network address. Set "
                        "IIOT_ALLOW_REGISTRATION=false and create accounts with "
                        "`python -m backend.manage create-user`.")
    if not settings.secure_cookies:
        warnings.append("Session cookies are sent without HTTPS. Put the app behind an HTTPS "
                        "reverse proxy and set IIOT_SECURE_COOKIES=true and IIOT_TRUSTED_PROXIES=1.")
    return warnings


def main():
    from waitress import serve

    settings = Settings()
    configure_logging(settings.log_level, settings.log_file)
    app = create_app(settings)
    extension = app.extensions["iiot"]

    # Load and verify the model bundle now, so the first user request is not slow
    # and a missing or corrupted bundle is reported in the log at start-up.
    status = extension["service"].status()
    if status["available"]:
        log.info("Model bundle verified: %s features, %s classes, detection threshold %.4f",
                 status["features"], len(status["classes"]), status["threshold"])
    else:
        log.error("Model bundle unavailable; uploads and monitoring will return 503. %s",
                  status["message"])

    for warning in startup_warnings(settings):
        log.warning(warning)

    # Stop packet capture cleanly when the server exits.
    atexit.register(extension["monitor"].stop)

    log.info("Serving on http://%s:%d with %d threads", settings.host, settings.port,
             settings.threads)
    # X-Forwarded-* headers are interpreted by ProxyFix inside the app (see
    # create_app) only when IIOT_TRUSTED_PROXIES is set. Without a proxy, Waitress
    # strips them so a client cannot spoof its address or scheme.
    serve(app, host=settings.host, port=settings.port, threads=settings.threads,
          ident="", clear_untrusted_proxy_headers=not settings.trusted_proxies)


if __name__ == "__main__":
    main()

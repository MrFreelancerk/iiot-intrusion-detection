"""Production safeguards shared by every request: sessions, headers, CSRF and logging.

Everything here uses Flask, Werkzeug and itsdangerous only, so no dependency is
added. Each safeguard is small enough to explain on its own:

* `LifetimeSessionInterface` gives every signed session cookie its own lifetime
  (8 hours, or 30 days with "Keep me signed in") and enforces it on the server,
  without mutating shared application state between threads.
* `apply_security_headers` adds a Content-Security-Policy and the usual
  browser hardening headers to every response.
* `reject_cross_origin_writes` refuses state-changing API requests sent from
  another site (defence in depth on top of SameSite=Lax cookies).
* `configure_logging` sends application and audit messages to the console and,
  optionally, to a rotating log file.
"""

import base64
import hashlib
import logging
import re
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path
from urllib.parse import urlsplit

from flask import jsonify, request
from flask.sessions import SecureCookieSessionInterface
from itsdangerous import BadSignature

from backend.config import REMEMBER_SESSION_LIFETIME, SESSION_LIFETIME

audit_log = logging.getLogger("iiot.audit")

UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
INLINE_SCRIPT = re.compile(r"<script>(.*?)</script>", re.DOTALL)


# --------------------------------------------------------------------- sessions
def session_lifetime(data):
    """Return the lifetime a session is allowed: longer only when remembered."""
    return REMEMBER_SESSION_LIFETIME if data.get("remember") else SESSION_LIFETIME


class LifetimeSessionInterface(SecureCookieSessionInterface):
    """Signed-cookie sessions whose lifetime is decided per session.

    Flask's default reads one application-wide lifetime. Changing that value per
    request is unsafe once a threaded server handles several users at once, so
    the lifetime is derived from the session itself, both for the cookie expiry
    sent to the browser and for the signature age accepted by the server.
    """

    def open_session(self, app, request):
        serializer = self.get_signing_serializer(app)
        if serializer is None:
            return None
        value = request.cookies.get(self.get_cookie_name(app))
        if not value:
            return self.session_class()
        try:
            data, signed_at = serializer.loads(
                value,
                max_age=int(REMEMBER_SESSION_LIFETIME.total_seconds()),
                return_timestamp=True,
            )
        except BadSignature:
            return self.session_class()
        if datetime.now(timezone.utc) - signed_at > session_lifetime(data):
            # A normal session older than 8 hours is refused even though the
            # signature is still valid for the 30-day maximum.
            return self.session_class()
        return self.session_class(data)

    def get_expiration_time(self, app, session):
        if session.permanent:
            return datetime.now(timezone.utc) + session_lifetime(session)
        return None


# ---------------------------------------------------------------------- headers
def inline_script_hashes(frontend_directory):
    """CSP hashes for the small inline theme script at the top of each page.

    Computed from the delivered HTML at start-up, so editing that script never
    leaves a stale hash behind.
    """
    hashes = set()
    for page in sorted(Path(frontend_directory).glob("*.html")):
        for script in INLINE_SCRIPT.findall(page.read_text(encoding="utf-8")):
            digest = hashlib.sha256(script.encode("utf-8")).digest()
            hashes.add(f"'sha256-{base64.b64encode(digest).decode('ascii')}'")
    return sorted(hashes)


def content_security_policy(script_hashes):
    # Inline styles stay allowed: the pages and Chart.js set element styles.
    return "; ".join([
        "default-src 'self'",
        "script-src 'self' " + " ".join(script_hashes),
        "style-src 'self' 'unsafe-inline'",
        "img-src 'self' data: blob:",
        "font-src 'self' data:",
        "connect-src 'self'",
        "object-src 'none'",
        "base-uri 'self'",
        "form-action 'self'",
        "frame-ancestors 'none'",
    ]).strip()


def apply_security_headers(response, policy, secure_transport):
    headers = response.headers
    headers.setdefault("Content-Security-Policy", policy)
    headers.setdefault("X-Content-Type-Options", "nosniff")
    headers.setdefault("X-Frame-Options", "DENY")
    headers.setdefault("Referrer-Policy", "same-origin")
    headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    if request.path.startswith("/api/"):
        # Detection records and session state must never be cached by a browser or proxy.
        headers["Cache-Control"] = "no-store"
    if secure_transport:
        headers.setdefault("Strict-Transport-Security", "max-age=31536000")
    return response


# ------------------------------------------------------------------------- CSRF
def _origin_of(url):
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}".lower() if parts.scheme and parts.netloc else None


def reject_cross_origin_writes():
    """Refuse API writes whose Origin (or Referer) names another site.

    Browsers always send Origin on cross-site POST requests, so a forged form or
    script on another site is rejected. Command-line clients send neither header
    and are unaffected; they still need a valid session for protected routes.
    """
    if request.method not in UNSAFE_METHODS or not request.path.startswith("/api/"):
        return None
    expected = _origin_of(request.host_url)
    origin = request.headers.get("Origin")
    if origin is not None:
        allowed = origin.lower() == expected
    else:
        referer = request.headers.get("Referer")
        allowed = referer is None or _origin_of(referer) == expected
    if allowed:
        return None
    audit_log.warning("Rejected cross-origin %s %s from origin=%r referer=%r ip=%s",
                      request.method, request.path, origin, request.headers.get("Referer"),
                      request.remote_addr)
    return jsonify({"error": "Cross-origin request refused."}), 403


# ---------------------------------------------------------------------- logging
def configure_logging(level="INFO", log_file=None):
    """Console logging plus an optional rotating file (5 x 5 MB)."""
    root = logging.getLogger()
    if getattr(root, "_iiot_configured", False):
        return
    formatter = logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    console = logging.StreamHandler()
    console.setFormatter(formatter)
    root.addHandler(console)
    if log_file:
        Path(log_file).parent.mkdir(parents=True, exist_ok=True)
        file_handler = RotatingFileHandler(log_file, maxBytes=5 * 1024 * 1024, backupCount=5,
                                           encoding="utf-8")
        file_handler.setFormatter(formatter)
        root.addHandler(file_handler)
    root.setLevel(level.upper())
    # TensorFlow and Werkzeug are noisy at INFO; keep their warnings only.
    for noisy in ("tensorflow", "absl", "werkzeug", "h5py"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
    root._iiot_configured = True

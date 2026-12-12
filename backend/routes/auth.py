"""Registration, login and logout using hashed passwords and Flask sessions."""

import logging
import re
import threading
import time
from functools import wraps

from flask import Blueprint, current_app, jsonify, redirect, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from backend.database import db

audit_log = logging.getLogger("iiot.audit")

auth_bp = Blueprint("auth", __name__)
USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_]{3,32}$")
MINIMUM_PASSWORD = 8

# Failed sign-ins are counted in memory per username and client address. The
# counter is deliberately not kept in the session, which the client controls.
_FAILURES = {}
_FAILURES_LOCK = threading.Lock()
MAX_TRACKED_KEYS = 2000


def reset_login_throttle():
    """Clear the failure counters; used by tests and after a restart."""
    with _FAILURES_LOCK:
        _FAILURES.clear()


def _prune(now, lockout_seconds):
    """Drop idle counters so varied usernames cannot grow memory forever.

    A counter is idle once its lockout has ended and its last failure is older
    than the lockout window. If an attacker still fills the table, the oldest
    counters are dropped first.
    """
    for key in [key for key, entry in _FAILURES.items()
                if entry["locked_until"] <= now and now - entry["last_failure"] > lockout_seconds]:
        del _FAILURES[key]
    overflow = len(_FAILURES) - MAX_TRACKED_KEYS + 1  # leave room for the new key
    if overflow > 0:
        oldest = sorted(_FAILURES, key=lambda key: _FAILURES[key]["last_failure"])[:overflow]
        for key in oldest:
            del _FAILURES[key]


def _check_throttle(key):
    """Return the remaining lockout in seconds, or 0 when the key may try again."""
    now = time.monotonic()
    with _FAILURES_LOCK:
        entry = _FAILURES.get(key)
        if entry is None:
            return 0
        if entry["locked_until"] > now:
            return max(1, round(entry["locked_until"] - now))
        return 0


def _record_failure(key, limit, lockout_seconds):
    """Count a failure; return True when this failure starts a lockout."""
    now = time.monotonic()
    with _FAILURES_LOCK:
        if len(_FAILURES) >= MAX_TRACKED_KEYS:
            _prune(now, lockout_seconds)
        entry = _FAILURES.setdefault(key, {"count": 0, "locked_until": 0.0, "last_failure": now})
        if now - entry["last_failure"] > lockout_seconds:
            # Old failures expire, so occasional typos never add up to a lockout.
            entry["count"] = 0
        entry["count"] += 1
        entry["last_failure"] = now
        if entry["count"] >= limit:
            entry["count"] = 0
            entry["locked_until"] = now + lockout_seconds
            return True
        return False


def _clear_failures(key):
    with _FAILURES_LOCK:
        _FAILURES.pop(key, None)


def current_user():
    return session.get("username")


def login_required(view):
    """API guard: return JSON 401 instead of an HTML login page."""

    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("user_id"):
            return jsonify({"error": "Authentication required."}), 401
        return view(*args, **kwargs)

    return wrapped


def page_login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("user_id"):
            return redirect(url_for("pages.login"))
        return view(*args, **kwargs)

    return wrapped


def _validate(username, password):
    if not USERNAME_PATTERN.fullmatch(username or ""):
        raise ValueError("Username must be 3-32 letters, numbers or underscores.")
    if len(password or "") < MINIMUM_PASSWORD:
        raise ValueError(f"Password must contain at least {MINIMUM_PASSWORD} characters.")


def _sign_in(user, remember=False):
    session.clear()
    session.permanent = True
    session["user_id"] = user["id"]
    session["username"] = user["username"]
    # The session interface (backend/security.py) reads this flag to choose the
    # cookie lifetime: 30 days when remembered, 8 hours otherwise.
    if remember:
        session["remember"] = True


@auth_bp.post("/api/auth/register")
def register():
    settings = current_app.extensions["iiot"]["settings"]
    if not settings.allow_registration:
        return jsonify({"error": "Self-registration is disabled. Ask an administrator "
                                 "to create your account."}), 403
    payload = request.get_json(silent=True) or request.form
    username = (payload.get("username") or "").strip()
    password = payload.get("password") or ""
    try:
        _validate(username, password)
        user_id = db.create_user(settings.database_path, username,
                                 generate_password_hash(password))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400
    audit_log.info("Registered user %r from %s", username, request.remote_addr)
    _sign_in({"id": user_id, "username": username})
    return jsonify({"ok": True, "username": username}), 201


@auth_bp.post("/api/auth/login")
def login():
    payload = request.get_json(silent=True) or request.form
    username = (payload.get("username") or "").strip()
    password = payload.get("password") or ""
    settings = current_app.extensions["iiot"]["settings"]
    identity = f"{username.casefold()}|{request.remote_addr}"
    remaining = _check_throttle(identity)
    if remaining:
        return jsonify({"error": f"Too many failed attempts. Try again in {remaining} s."}), 429, {
            "Retry-After": str(remaining)
        }
    user = db.find_user(settings.database_path, username)
    if user is None or not check_password_hash(user["password_hash"], password):
        # One generic message: do not reveal whether the username exists.
        locked = _record_failure(identity, settings.login_max_attempts,
                                 settings.login_lockout_seconds)
        audit_log.warning("Failed sign-in for %r from %s%s", username[:64], request.remote_addr,
                          " (locked out)" if locked else "")
        return jsonify({"error": "Invalid username or password."}), 401
    _clear_failures(identity)
    _sign_in(user, remember=bool(payload.get("remember")))
    audit_log.info("Signed in %r from %s", user["username"], request.remote_addr)
    return jsonify({"ok": True, "username": user["username"]})


@auth_bp.post("/api/auth/logout")
def logout():
    if session.get("username"):
        audit_log.info("Signed out %r from %s", session["username"], request.remote_addr)
    session.clear()
    return jsonify({"ok": True})


@auth_bp.get("/api/auth/session")
def session_info():
    if not session.get("user_id"):
        return jsonify({"authenticated": False}), 401
    return jsonify({"authenticated": True, "username": session.get("username")})

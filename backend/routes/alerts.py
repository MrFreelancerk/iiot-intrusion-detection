"""Email alert settings, test email and history of one account (`backend/alerts.py`)."""

import logging

from flask import Blueprint, current_app, jsonify, request, session

from backend.routes.auth import login_required

alerts_bp = Blueprint("alerts", __name__, url_prefix="/api/alerts")
audit_log = logging.getLogger("iiot.audit")


def _notifier():
    return current_app.extensions["iiot"]["alerts"]


@alerts_bp.get("")
@login_required
def alert_settings():
    """The account's settings (never its password), the grouping rules and recent emails."""
    return jsonify(_notifier().describe(session["user_id"]))


@alerts_bp.put("")
@login_required
def save_alert_settings():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "Send the settings as a JSON object."}), 400
    try:
        described = _notifier().save(session["user_id"], payload)
    except ValueError as error:
        return jsonify({"error": str(error)}), 400
    settings = described["settings"]
    if settings["delivery"] == "brevo":
        service = "Brevo API"
    else:
        service = f"SMTP {settings['smtp_host'] or '-'}:{settings['smtp_port']}"
    audit_log.info("Email alert settings saved by %r: %s, %d recipient(s), through %s",
                   session.get("username"), "on" if settings["enabled"] else "off",
                   len([item for item in settings["recipients"].split(",") if item.strip()]),
                   service)
    return jsonify(described)


@alerts_bp.post("/test")
@login_required
def send_test_email():
    """Send a test message now with the saved settings and say how it went."""
    notifier = _notifier()
    try:
        notifier.send_test(session["user_id"], session.get("username", ""))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400
    except RuntimeError as error:
        audit_log.warning("Test email of %r failed: %s", session.get("username"), error)
        return jsonify({"error": str(error), **notifier.describe(session["user_id"])}), 502
    audit_log.info("Test email sent by %r", session.get("username"))
    return jsonify(notifier.describe(session["user_id"]))

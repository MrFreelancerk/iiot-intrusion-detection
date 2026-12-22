"""Serve the delivered HTML pages from `frontend/`.

Pages are plain files; navigation and data loading happen in the page scripts.
"""

from flask import Blueprint, redirect, send_from_directory, session, url_for

from backend.config import FRONTEND_DIR
from backend.routes.auth import page_login_required

pages_bp = Blueprint("pages", __name__)

PAGES = {
    "dashboard": "dashboard.html",
    "upload": "upload.html",
    "evaluation": "evaluation.html",
    "monitoring": "monitoring.html",
    "detection": "detection.html",
    "about": "about.html",
    "alerts": "alerts.html",
}


def _page(filename):
    return send_from_directory(FRONTEND_DIR, filename)


@pages_bp.get("/")
def root():
    return redirect(url_for("pages.dashboard") if session.get("user_id") else url_for("pages.login"))


@pages_bp.get("/login")
def login():
    if session.get("user_id"):
        return redirect(url_for("pages.dashboard"))
    return _page("index.html")


@pages_bp.get("/register")
def register():
    if session.get("user_id"):
        return redirect(url_for("pages.dashboard"))
    return _page("register.html")


@pages_bp.get("/assets/<path:filename>")
def assets(filename):
    return send_from_directory(FRONTEND_DIR / "assets", filename)


def _protected(filename):
    @page_login_required
    def view():
        return _page(filename)

    return view


for endpoint, filename in PAGES.items():
    pages_bp.add_url_rule(f"/{endpoint}", endpoint, _protected(filename))


@pages_bp.get("/history")
def history():
    """Attack History was merged into the detection page; keep old links working."""
    return redirect(url_for("pages.detection"))

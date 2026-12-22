"""Application settings for the Flask IIoT intrusion detection system.

Values come from environment variables so no secret or machine-specific path is
committed. Everything else is derived from the repository layout.
"""

import os
import secrets
from datetime import timedelta, timezone
from pathlib import Path

# Session lifetimes: 8 hours by default, 30 days when the user checks
# "Keep me signed in" on the login page.
SESSION_LIFETIME = timedelta(hours=8)
REMEMBER_SESSION_LIFETIME = timedelta(days=30)

# Every page, chart and export shows India Standard Time (UTC+05:30). Timestamps
# are still stored in UTC; only display, export and hourly grouping use IST.
# IST has no daylight saving, so a fixed offset is exact and needs no tz database
# (Windows Python ships without one). Keep in step with DISPLAY_TIME_ZONE in
# frontend/assets/js/common.js.
DISPLAY_TIMEZONE = timezone(timedelta(hours=5, minutes=30), "IST")

BACKEND_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BACKEND_DIR.parent
FRONTEND_DIR = PROJECT_ROOT / "frontend"
RESULTS_DIR = PROJECT_ROOT / "results"
GRAPH_DIR = RESULTS_DIR / "graphs"
DATASET_GRAPH_DIR = RESULTS_DIR / "dataset"
METRICS_DIR = RESULTS_DIR / "metrics"
DEFAULT_MODEL_DIR = BACKEND_DIR / "models"
DEFAULT_DATABASE = BACKEND_DIR / "database" / "iiot.sqlite3"
SECRET_FILE = BACKEND_DIR / "database" / ".flask_secret"


def _flag(name, default=False):
    """Read a boolean environment flag. Unset uses `default`; other text is false."""
    value = os.environ.get(name, "").strip().lower()
    if not value:
        return default
    return value in {"1", "true", "yes", "on"}


def _integer(name, default, minimum=0):
    """Read an integer setting and fail at start-up with a clear message."""
    raw = os.environ.get(name, "").strip() or str(default)
    try:
        value = int(raw)
    except ValueError:
        raise ValueError(f"{name} must be an integer, got {raw!r}.") from None
    if value < minimum:
        raise ValueError(f"{name} must be at least {minimum}, got {value}.")
    return value


def _number(name, default, minimum=0.0):
    raw = os.environ.get(name, "").strip() or str(default)
    try:
        value = float(raw)
    except ValueError:
        raise ValueError(f"{name} must be a number, got {raw!r}.") from None
    if value < minimum:
        raise ValueError(f"{name} must be at least {minimum}, got {value}.")
    return value


def _secret_key():
    """Use the environment when provided, otherwise keep a local random key.

    The generated key lives on disk with owner-only permissions so sessions
    survive a restart. It is ignored by Git.
    """
    from_environment = os.environ.get("IIOT_SECRET_KEY", "").strip()
    if from_environment:
        return from_environment
    SECRET_FILE.parent.mkdir(parents=True, exist_ok=True)
    if not SECRET_FILE.exists():
        SECRET_FILE.write_text(secrets.token_hex(32), encoding="utf-8")
        SECRET_FILE.chmod(0o600)
    return SECRET_FILE.read_text(encoding="utf-8").strip()


class Settings:
    """Plain settings object, easy to replace in tests."""

    def __init__(self):
        self.database_path = Path(os.environ.get("IIOT_DATABASE_PATH", DEFAULT_DATABASE))
        self.model_directory = Path(os.environ.get("IIOT_MODEL_DIR", DEFAULT_MODEL_DIR))
        self.results_directory = Path(os.environ.get("IIOT_RESULTS_DIR", RESULTS_DIR))
        self.secret_key = _secret_key()
        self.max_upload_bytes = _integer("IIOT_MAX_UPLOAD_MB", 64, minimum=1) * 1024 * 1024
        self.max_upload_rows = _integer("IIOT_MAX_UPLOAD_ROWS", 200000, minimum=1)
        self.max_detections_per_batch = _integer("IIOT_MAX_BATCH_ROWS", 50000, minimum=1)
        # Rows per model call and per database transaction. Rows are scored
        # independently, so this changes speed only, never a prediction.
        self.inference_batch_size = _integer("IIOT_INFERENCE_BATCH", 2048, minimum=1)

        # A short lockout after repeated failed sign-ins. Counters live in the
        # process, so a restart clears them.
        self.login_max_attempts = _integer("IIOT_LOGIN_MAX_ATTEMPTS", 5, minimum=1)
        self.login_lockout_seconds = _integer("IIOT_LOGIN_LOCKOUT_SECONDS", 60, minimum=1)

        # Self-service registration. Keep it on for the local demonstration; turn it
        # off on any shared deployment and create accounts with `backend.manage`.
        self.allow_registration = _flag("IIOT_ALLOW_REGISTRATION", default=True)

        # Live capture is opt-in twice: an interface must be named and the
        # operator must confirm the environment is authorized for capture.
        self.capture_interface = os.environ.get("IIOT_CAPTURE_INTERFACE", "").strip()
        self.capture_authorized = _flag("IIOT_CAPTURE_AUTHORIZED")
        self.capture_window = _integer("IIOT_CAPTURE_WINDOW", 10, minimum=1)
        self.capture_window_seconds = _number("IIOT_CAPTURE_WINDOW_SECONDS", 5, minimum=0.1)
        # "conversation" sorts packets by the two addresses exchanging them before
        # windows are formed, so each window belongs to one device. "interface"
        # windows consecutive packets as the official extractor does on one file.
        self.capture_grouping = (os.environ.get("IIOT_CAPTURE_GROUPING", "").strip().lower()
                                 or "conversation")
        if self.capture_grouping not in ("conversation", "interface"):
            raise ValueError("IIOT_CAPTURE_GROUPING must be 'conversation' or 'interface'.")

        # The device simulator (`simulator/`) generates test traffic between
        # loopback addresses on this computer only. It is off unless enabled, and
        # the monitoring page then shows its controls.
        self.simulator_enabled = _flag("IIOT_SIMULATOR_ENABLED")

        # Production server (`python -m backend.serve`).
        self.host = os.environ.get("IIOT_HOST", "127.0.0.1").strip()
        self.port = _integer("IIOT_PORT", 5001, minimum=1)
        self.threads = _integer("IIOT_THREADS", 8, minimum=1)
        # Mark cookies Secure and send HSTS only when users reach the app over HTTPS
        # (normally through a reverse proxy). Plain http://localhost must leave it off.
        self.secure_cookies = _flag("IIOT_SECURE_COOKIES")
        # Number of reverse proxies in front of the app whose X-Forwarded-* headers
        # are trusted. 0 means the app is reached directly.
        self.trusted_proxies = _integer("IIOT_TRUSTED_PROXIES", 0, minimum=0)
        self.log_level = os.environ.get("IIOT_LOG_LEVEL", "INFO").strip() or "INFO"
        self.log_file = os.environ.get("IIOT_LOG_FILE", "").strip() or None

        # Email alerts (backend/alerts.py). The mail account and the recipients are set by
        # each account on the Email Alerts page; these only tune the grouping of alerts.
        # The address the links in alert emails point to; by default the address served here
        # ("localhost" when the server only listens on this computer).
        default_host = "localhost" if self.host in ("127.0.0.1", "0.0.0.0", "::", "") else self.host
        self.public_url = (os.environ.get("IIOT_PUBLIC_URL", "").strip()
                           or f"http://{default_host}:{self.port}").rstrip("/")
        # Seconds after the first batch of a new attack before its email is written.
        self.alert_gather_seconds = _integer("IIOT_ALERT_GATHER_SECONDS", 30, minimum=0)
        # Seconds without a suspected attack batch after which an attack counts as ended.
        self.alert_quiet_seconds = _integer("IIOT_ALERT_QUIET_SECONDS", 900, minimum=60)
        # Alert emails per account in any hour at most.
        self.alert_max_per_hour = _integer("IIOT_ALERT_MAX_PER_HOUR", 6, minimum=1)

    @property
    def graph_directory(self):
        return self.results_directory / "graphs"

    @property
    def dataset_graph_directory(self):
        return self.results_directory / "dataset"

    @property
    def metrics_directory(self):
        return self.results_directory / "metrics"

    @property
    def baseline_path(self):
        """Limits learned from local normal traffic, kept next to the database they belong to."""
        return self.database_path.with_name("live_baseline.json")

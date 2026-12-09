"""Application settings for the Flask IIoT intrusion detection system.

Values come from environment variables so no secret or machine-specific path is
committed. Everything else is derived from the repository layout.
"""

import os
import secrets
from datetime import timedelta
from pathlib import Path

# Session lifetimes: 8 hours by default, 30 days when the user checks
# "Keep me signed in" on the login page.
SESSION_LIFETIME = timedelta(hours=8)
REMEMBER_SESSION_LIFETIME = timedelta(days=30)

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


def _flag(name):
    """Read a boolean environment flag; anything else counts as false."""
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes", "on"}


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
        self.max_upload_bytes = int(os.environ.get("IIOT_MAX_UPLOAD_MB", "64")) * 1024 * 1024
        self.max_upload_rows = int(os.environ.get("IIOT_MAX_UPLOAD_ROWS", "200000"))
        self.max_detections_per_batch = int(os.environ.get("IIOT_MAX_BATCH_ROWS", "50000"))

        # A short lockout after repeated failed sign-ins. Counters live in the
        # process, so a restart clears them.
        self.login_max_attempts = int(os.environ.get("IIOT_LOGIN_MAX_ATTEMPTS", "5"))
        self.login_lockout_seconds = int(os.environ.get("IIOT_LOGIN_LOCKOUT_SECONDS", "60"))

        # Live capture is opt-in twice: an interface must be named and the
        # operator must confirm the environment is authorized for capture.
        self.capture_interface = os.environ.get("IIOT_CAPTURE_INTERFACE", "").strip()
        self.capture_authorized = _flag("IIOT_CAPTURE_AUTHORIZED")
        self.capture_window = int(os.environ.get("IIOT_CAPTURE_WINDOW", "10"))
        self.capture_window_seconds = float(os.environ.get("IIOT_CAPTURE_WINDOW_SECONDS", "5"))

    @property
    def graph_directory(self):
        return self.results_directory / "graphs"

    @property
    def dataset_graph_directory(self):
        return self.results_directory / "dataset"

    @property
    def metrics_directory(self):
        return self.results_directory / "metrics"

"""Email alerts for suspected attacks found by live monitoring.

Every account can have suspected attacks of its own captures emailed to up to five
addresses. The emails leave through one of two services the account sets on the Email
Alerts page:

* **Brevo** (brevo.com), an email API with a free plan of 300 emails a day: a free account,
  an API key and a sender address confirmed by email are enough; no mail server and no
  domain are needed. Without an own domain Brevo replaces a free sender address (Gmail and
  the like) with one of its own, and early messages may be filed as spam.
* **SMTP**, any mail server, for example smtp.gmail.com with an app password.

Every email is HTML with KPI cards (what, how many, since when) and a plain-text version.

An attack produces hundreds of confirmed batches a minute. One email per batch, or per
minute, would bury the recipient and make the mailbox useless during the very attack it
is meant to report. Batches are therefore grouped into **incidents**, and the incidents,
not the batches, are emailed:

* An incident is one device and the suspected attack traffic it sends (or, when many
  senders flood one local device, the traffic that device receives). Its batches belong
  to it as long as no more than QUIET_SECONDS pass between two of them.
* One email when an incident starts. It is sent GATHER_SECONDS after the first batch, so
  the first counts are known and incidents that start together share one email.
* No email while it continues. If it is still going on after the account's reminder
  interval (one hour by default, or never), one reminder, then one per interval.
* One email when it ends: QUIET_SECONDS without a suspected attack batch, or the account's
  capture was stopped (then the email says that the end is not known).
* At most MAX_EMAILS_PER_HOUR emails per account in any hour, and at least
  MIN_GAP_SECONDS between two. Whatever has to wait goes into the next email, which says
  that it was delayed. One email lists at most MAX_INCIDENTS_LISTED incidents.
* Isolated anomalies, batches judged while normal traffic was learned and CSV uploads are
  never emailed. The test environment (simulated devices) only when the account asks for
  it, and such emails are marked as tests.
* A message that cannot be delivered is tried again after 1, 5 and 15 minutes, then it is
  marked as failed and shown on the page. Waiting messages never pile up: they hold
  incidents, and an incident is reported once.

The work runs in one background thread that reads new detections from the database
every POLL_SECONDS. The capture never waits for a mail server. Incidents, sent messages
and the position in the detections table are stored, so a restart neither repeats old
emails nor loses an incident that was being reported.

Grouping and repetition follow the practice of alert routers such as Prometheus
Alertmanager (group_wait, repeat_interval, resolved notifications).
"""

import base64
import ctypes
import html
import json
import logging
import os
import re
import smtplib
import socket
import ssl
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from email.utils import formataddr, formatdate, make_msgid

from backend.config import DISPLAY_TIMEZONE
from backend.database import db

log = logging.getLogger("iiot.alerts")
audit_log = logging.getLogger("iiot.audit")

POLL_SECONDS = 5
GATHER_SECONDS = 30            # wait after the first batch of a new incident
QUIET_SECONDS = 15 * 60        # an incident ends after this long without a batch
STOPPED_GRACE_SECONDS = 60     # after a capture stopped, batches still being analysed
MAX_EMAILS_PER_HOUR = 6
MIN_GAP_SECONDS = 120
MAX_INCIDENTS_LISTED = 10
MAX_PEERS_KEPT = 200           # counterpart addresses remembered per incident
RETRY_SECONDS = (60, 300, 900)
REMINDER_CHOICES = (0, 30, 60, 240)   # minutes; 0 sends no reminder
# A reminder says "still going on" only about an attack seen this recently; one that fell
# quiet waits for its end email instead (or for its next batch).
REMINDER_RECENT_SECONDS = 120
DEFAULT_REMINDER_MINUTES = 60
MAX_RECIPIENTS = 5
TEST_EMAIL_GAP_SECONDS = 30
SMTP_TIMEOUT_SECONDS = 20
# Ports of mail submission and relays. Other ports are refused, so the page cannot be used
# to make the server connect to arbitrary services.
ALLOWED_PORTS = (25, 465, 587, 1025, 2525)
SECURITY_CHOICES = ("starttls", "ssl", "none")
DELIVERY_CHOICES = ("brevo", "smtp")
BREVO_URL = "https://api.brevo.com/v3/smtp/email"
BREVO_KEY_PREFIX = "xkeysib-"
DEFAULT_SENDER_NAME = "IIoT Intrusion Detection"
SCAN_LIMIT = 20000             # detections read per pass at most
CURSOR_KEY = "alerts.detection_cursor"
ISOLATED_STATUS = "Isolated anomaly"

SCHEMA = """
CREATE TABLE IF NOT EXISTS alert_settings (
    user_id INTEGER PRIMARY KEY,
    enabled INTEGER NOT NULL DEFAULT 0,
    recipients TEXT NOT NULL DEFAULT '',
    smtp_host TEXT NOT NULL DEFAULT '',
    smtp_port INTEGER NOT NULL DEFAULT 587,
    smtp_security TEXT NOT NULL DEFAULT 'starttls',
    smtp_username TEXT NOT NULL DEFAULT '',
    -- "dpapi:<base64>" (encrypted for the Windows account running the server) or "plain:<text>".
    smtp_password TEXT NOT NULL DEFAULT '',
    sender TEXT NOT NULL DEFAULT '',
    include_simulated INTEGER NOT NULL DEFAULT 0,
    reminder_minutes INTEGER NOT NULL DEFAULT 60,
    updated_at TEXT,
    delivery TEXT NOT NULL DEFAULT 'smtp',
    api_key TEXT NOT NULL DEFAULT '',
    sender_name TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS alert_incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    origin TEXT,
    subject TEXT NOT NULL,
    role TEXT NOT NULL,
    started_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    ended_at TEXT,
    end_reason TEXT,
    closed_at TEXT,
    batches INTEGER NOT NULL DEFAULT 0,
    categories TEXT NOT NULL DEFAULT '{}',
    peers TEXT NOT NULL DEFAULT '{}',
    start_email_id INTEGER,
    start_notified_at TEXT,
    last_reminder_at TEXT,
    end_email_id INTEGER
);
CREATE INDEX IF NOT EXISTS idx_alert_incidents_user ON alert_incidents(user_id, ended_at);
CREATE TABLE IF NOT EXISTS alert_emails (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    kind TEXT NOT NULL,
    created_at TEXT NOT NULL,
    subject TEXT NOT NULL,
    body TEXT NOT NULL,
    recipients TEXT NOT NULL,
    status TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt_at TEXT,
    sent_at TEXT,
    error TEXT,
    html TEXT
);
CREATE INDEX IF NOT EXISTS idx_alert_emails_user ON alert_emails(user_id, created_at);
CREATE TABLE IF NOT EXISTS alert_state (key TEXT PRIMARY KEY, value TEXT);
"""
# Columns added after the first version of these tables: (table, column, definition).
ADDED_COLUMNS = (
    ("alert_settings", "delivery", "TEXT NOT NULL DEFAULT 'smtp'"),
    ("alert_settings", "api_key", "TEXT NOT NULL DEFAULT ''"),
    ("alert_settings", "sender_name", "TEXT NOT NULL DEFAULT ''"),
    ("alert_emails", "html", "TEXT"),
    ("alert_emails", "provider", "TEXT"),       # 'brevo' or 'smtp': who accepted it
    ("alert_emails", "provider_id", "TEXT"),    # Brevo's messageId, to find it in Brevo's logs
)

ADDRESS_PATTERN = re.compile(r"^[A-Za-z0-9.!#$%&*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
                             r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+$")
HOST_PATTERN = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")


# --------------------------------------------------------------------------- time
def _now():
    return datetime.now(timezone.utc)


def _text(moment):
    return moment.astimezone(timezone.utc).isoformat(timespec="seconds")


def _moment(text):
    """A stored timestamp (UTC ISO text, with or without fractions) as an aware datetime."""
    moment = datetime.fromisoformat(str(text))
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def _shown(moment):
    """A time as the pages show it: 20 Dec 2026, 14:02:11 IST."""
    return _moment(moment).astimezone(DISPLAY_TIMEZONE).strftime("%d %b %Y, %H:%M:%S IST")


def _short_duration(seconds):
    """A duration for a KPI card: 30 s, 12 min, 2 h 05 min."""
    seconds = max(0, int(seconds))
    if seconds < 90:
        return f"{seconds} s"
    minutes = round(seconds / 60)
    return f"{minutes} min" if minutes < 90 else f"{minutes // 60} h {minutes % 60:02d} min"


def _duration(seconds):
    seconds = max(0, int(seconds))
    if seconds < 90:
        return f"{seconds} seconds"
    minutes = round(seconds / 60)
    if minutes < 90:
        return f"{minutes} minutes"
    return f"{minutes // 60} h {minutes % 60:02d} min"


# ---------------------------------------------------------------- stored password
class _Blob(ctypes.Structure):
    _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.POINTER(ctypes.c_char))]


_ENTROPY = b"iiot-intrusion-detection email alerts"


def _dpapi(data, protect):
    """Encrypt or decrypt with Windows DPAPI for the account that runs the server."""
    crypt32, kernel32 = ctypes.windll.crypt32, ctypes.windll.kernel32
    function = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    function.argtypes = [ctypes.POINTER(_Blob), ctypes.c_wchar_p, ctypes.POINTER(_Blob), ctypes.c_void_p,
                         ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(_Blob)]
    function.restype = ctypes.c_int
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    source = ctypes.create_string_buffer(data, len(data))
    entropy = ctypes.create_string_buffer(_ENTROPY, len(_ENTROPY))
    blob_in = _Blob(len(data), ctypes.cast(source, ctypes.POINTER(ctypes.c_char)))
    blob_entropy = _Blob(len(_ENTROPY), ctypes.cast(entropy, ctypes.POINTER(ctypes.c_char)))
    blob_out = _Blob()
    description = "IIoT intrusion detection mail account" if protect else None
    if not function(ctypes.byref(blob_in), description, ctypes.byref(blob_entropy), None, None, 0x1,
                    ctypes.byref(blob_out)):
        raise ctypes.WinError()
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        kernel32.LocalFree(ctypes.cast(blob_out.pbData, ctypes.c_void_p))


def protect_password(password):
    """The password as stored: encrypted with DPAPI on Windows, as entered elsewhere."""
    if not password:
        return ""
    if os.name == "nt":
        try:
            return "dpapi:" + base64.b64encode(_dpapi(password.encode("utf-8"), protect=True)).decode("ascii")
        except OSError as error:
            log.warning("The mail password could not be encrypted (%s); it is stored as entered.", error)
    return "plain:" + password


def reveal_password(stored):
    """The stored password, or None when it cannot be decrypted (another computer or account)."""
    if not stored:
        return ""
    kind, _, value = stored.partition(":")
    if kind == "plain":
        return value
    if kind == "dpapi" and os.name == "nt":
        try:
            return _dpapi(base64.b64decode(value), protect=False).decode("utf-8")
        except (OSError, ValueError):
            return None
    return None


# ------------------------------------------------------------------ settings
def parse_recipients(text):
    """The addresses of a recipients field (comma, semicolon, space or line separated)."""
    return [item for item in re.split(r"[\s,;]+", str(text or "").strip()) if item]


def validate(payload, stored):
    """Check the settings sent by the page; return the row to store. Raises ValueError.

    `stored` is the account's current row (or None). An empty password or API key keeps the
    stored one.
    """
    stored = stored or {}

    def text(name, limit=254):
        value = str(payload.get(name) or "").strip()
        if len(value) > limit or "\n" in value or "\r" in value:
            raise ValueError(f"The field {name.replace('_', ' ')} is too long or holds a line break.")
        return value

    # A request without a service keeps the stored one; a new account starts on Brevo.
    delivery = text("delivery", 16) or stored.get("delivery") or "brevo"
    if delivery not in DELIVERY_CHOICES:
        raise ValueError("Choose Brevo or an SMTP mail server as the sending service.")
    recipients = parse_recipients(payload.get("recipients"))
    if len(recipients) > MAX_RECIPIENTS:
        raise ValueError(f"Enter at most {MAX_RECIPIENTS} addresses.")
    for address in recipients:
        if len(address) > 254 or not ADDRESS_PATTERN.match(address):
            raise ValueError(f"{address!r} is not a valid email address.")
    host = text("smtp_host", 253)
    if host and not HOST_PATTERN.match(host):
        raise ValueError("The mail server must be a host name such as smtp.gmail.com.")
    try:
        port = int(payload.get("smtp_port") or 587)
    except (TypeError, ValueError):
        raise ValueError("The port must be a number.") from None
    if port not in ALLOWED_PORTS:
        raise ValueError("The port must be one used for sending mail: "
                         + ", ".join(str(item) for item in ALLOWED_PORTS) + ".")
    security = text("smtp_security", 16) or "starttls"
    if security not in SECURITY_CHOICES:
        raise ValueError("Choose STARTTLS, SSL/TLS or none for the connection security.")
    username = text("smtp_username")
    sender = text("sender")
    if not sender and delivery == "smtp" and ADDRESS_PATTERN.match(username or ""):
        sender = username
    if sender and not ADDRESS_PATTERN.match(sender):
        raise ValueError("The sender must be an email address.")
    sender_name = re.sub(r'[<>"]', "", text("sender_name", 80)) or DEFAULT_SENDER_NAME
    password = str(payload.get("smtp_password") or "")
    if len(password) > 256 or "\n" in password:
        raise ValueError("The password is too long or holds a line break.")
    stored_password = protect_password(password) if password else stored.get("smtp_password", "")
    if not username:
        stored_password = ""
    api_key = str(payload.get("api_key") or "").strip()
    if api_key.startswith("xsmtpsib-"):
        raise ValueError("This is a Brevo SMTP key. Create an API key instead (Brevo: SMTP & API, API keys); "
                         "it starts with xkeysib-.")
    if api_key and (not api_key.startswith(BREVO_KEY_PREFIX) or len(api_key) > 200
                    or not re.fullmatch(r"[A-Za-z0-9_-]+", api_key)):
        raise ValueError("A Brevo API key starts with xkeysib- (Brevo: SMTP & API, API keys).")
    stored_key = protect_password(api_key) if api_key else stored.get("api_key", "")
    try:
        reminder = int(payload.get("reminder_minutes", DEFAULT_REMINDER_MINUTES))
    except (TypeError, ValueError):
        reminder = -1
    if reminder not in REMINDER_CHOICES:
        raise ValueError("Choose one of the reminder intervals.")
    if delivery == "smtp" and security == "none" and username and host not in ("localhost", "127.0.0.1"):
        raise ValueError("Without STARTTLS or SSL/TLS the password would cross the network unencrypted. "
                         "Choose STARTTLS (port 587) or SSL/TLS (port 465).")
    enabled = bool(payload.get("enabled"))
    if enabled:
        needed = [("at least one recipient", recipients), ("the sender address", sender)]
        if delivery == "brevo":
            needed.append(("the Brevo API key", stored_key))
        else:
            needed.append(("the mail server", host))
            if username:
                needed.append(("the password", stored_password))
        missing = [name for name, value in needed if not value]
        if missing:
            raise ValueError("To switch email alerts on, enter " + ", ".join(missing) + ".")
    return {
        "enabled": int(enabled), "delivery": delivery, "recipients": ", ".join(recipients), "smtp_host": host,
        "smtp_port": port, "smtp_security": security, "smtp_username": username, "smtp_password": stored_password,
        "api_key": stored_key, "sender": sender, "sender_name": sender_name,
        "include_simulated": int(bool(payload.get("include_simulated"))), "reminder_minutes": reminder,
    }


# ------------------------------------------------------------------- delivery
def _plain_error(error):
    """What went wrong with a mail server, in words a person can act on."""
    if isinstance(error, smtplib.SMTPAuthenticationError):
        return ("The mail server rejected the user name or password. Gmail needs an app password, "
                "not the normal password of the account.")
    if isinstance(error, smtplib.SMTPRecipientsRefused):
        return "The mail server refused the recipient addresses."
    if isinstance(error, smtplib.SMTPSenderRefused):
        return "The mail server refused the sender address. Use the address of the mail account."
    if isinstance(error, smtplib.SMTPNotSupportedError):
        return "The mail server does not support this connection security. Try the other choice."
    if isinstance(error, ssl.SSLError):
        return "The secure connection failed. Port 587 uses STARTTLS and port 465 uses SSL/TLS."
    if isinstance(error, socket.gaierror):
        return "The mail server name could not be found. Check the server name and the internet connection."
    if isinstance(error, (TimeoutError, socket.timeout)):
        return "The mail server did not answer in time."
    if isinstance(error, ConnectionError):
        return "The connection to the mail server was refused or interrupted."
    if isinstance(error, smtplib.SMTPException):
        return f"The mail server reported an error: {str(error)[:200]}"
    if isinstance(error, OSError):
        return f"The mail server could not be reached: {str(error)[:200]}"
    return f"Sending failed: {str(error)[:200]}"


def send_email(account, recipients, subject, body, html_body=None):
    """Deliver one message through the account's service. Raises RuntimeError in plain words."""
    subject = re.sub(r"[\r\n]+", " ", subject)[:240]
    if account.get("delivery") == "brevo":
        return _send_brevo(account, recipients, subject, body, html_body)
    else:
        _send_smtp(account, recipients, subject, body, html_body)


def _send_smtp(account, recipients, subject, body, html_body):
    password = reveal_password(account.get("smtp_password", ""))
    if password is None:
        raise RuntimeError("The saved mail password cannot be read on this computer. Enter it again.")
    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = formataddr((account.get("sender_name") or DEFAULT_SENDER_NAME, account["sender"]))
    message["To"] = ", ".join(recipients)
    message["Date"] = formatdate(localtime=False)
    message["Message-ID"] = make_msgid(domain=account["sender"].rpartition("@")[2] or None)
    message["X-Mailer"] = "IIoT intrusion detection"
    message.set_content(body)
    if html_body:
        message.add_alternative(html_body, subtype="html")
    context = ssl.create_default_context()
    try:
        if account["smtp_security"] == "ssl":
            server = smtplib.SMTP_SSL(account["smtp_host"], account["smtp_port"], timeout=SMTP_TIMEOUT_SECONDS,
                                      context=context)
        else:
            server = smtplib.SMTP(account["smtp_host"], account["smtp_port"], timeout=SMTP_TIMEOUT_SECONDS)
        with server:
            server.ehlo()
            if account["smtp_security"] == "starttls":
                server.starttls(context=context)
                server.ehlo()
            if account.get("smtp_username"):
                server.login(account["smtp_username"], password)
            server.send_message(message)
    except Exception as error:  # every failure is reported in words, never raised raw
        raise RuntimeError(_plain_error(error)) from error


def _send_brevo(account, recipients, subject, body, html_body):
    """Send through Brevo's transactional email API (POST /v3/smtp/email, header api-key)."""
    key = reveal_password(account.get("api_key", ""))
    if not key:
        raise RuntimeError("The saved Brevo API key cannot be read on this computer. Enter it again."
                           if key is None else "Enter the Brevo API key.")
    # Brevo takes one body: the HTML one when there is one (it holds every fact of the text).
    content = {"htmlContent": html_body} if html_body else {"textContent": body}
    request = urllib.request.Request(BREVO_URL, method="POST", data=json.dumps({
        "sender": {"name": account.get("sender_name") or DEFAULT_SENDER_NAME, "email": account["sender"]},
        "to": [{"email": address} for address in recipients],
        "subject": subject,
        **content,
        "tags": ["iiot-alert"],
    }).encode("utf-8"), headers={"api-key": key, "accept": "application/json",
                                 "content-type": "application/json", "user-agent": "iiot-intrusion-detection"})
    try:
        with urllib.request.urlopen(request, timeout=SMTP_TIMEOUT_SECONDS,
                                    context=ssl.create_default_context()) as response:
            answer = response.read()
    except urllib.error.HTTPError as error:
        raise RuntimeError(_brevo_error(error)) from error
    except (urllib.error.URLError, OSError) as error:
        raise RuntimeError("Brevo could not be reached. Check the internet connection of this computer.") from error
    # Brevo answers {"messageId": "<...@smtp-relay.mailin.fr>"}: it accepted the email, which
    # says nothing yet about the recipient's mailbox. The id finds it in Brevo's logs.
    try:
        return str(json.loads(answer or b"{}").get("messageId") or "") or None
    except (ValueError, AttributeError):
        return None


def _brevo_error(error):
    """What Brevo's refusal means, with Brevo's own words (they name the fix, an IP address, a link)."""
    try:
        detail = str(json.loads(error.read().decode("utf-8", "replace")).get("message", ""))[:300]
    except (ValueError, AttributeError, OSError):
        detail = ""
    said = f" Brevo says: {detail.rstrip('. ')}." if detail else ""
    if error.code in (401, 403) and " ip " in f" {detail.lower()} ":
        return "Brevo blocked a request from an IP address it does not know yet." + said
    if error.code == 401:
        return "Brevo refused the API key (it starts with xkeysib-)." + said
    if error.code == 402:
        return "The Brevo account has no sending credits left (the free plan sends 300 emails a day)." + said
    if error.code == 403:
        return "Brevo does not allow this account to send yet." + said
    if error.code == 429:
        return "Brevo received too many requests; the email is tried again later." + said
    if error.code == 400:
        hint = (" Add the sender address in Brevo under Senders and confirm the email Brevo sends to it."
                if "sender" in detail.lower() else "")
        return "Brevo did not accept the email." + said + hint
    return f"Brevo is not available right now (HTTP {error.code})." + said


# -------------------------------------------------------------- the notifier
class AlertNotifier:
    """Turn confirmed live detections into incidents and email them, in one thread."""

    def __init__(self, settings, monitor=None, clock=_now, sender=send_email):
        self.settings = settings
        self.monitor = monitor
        self._clock = clock
        self._send = sender
        self.gather_seconds = getattr(settings, "alert_gather_seconds", GATHER_SECONDS)
        self.quiet_seconds = getattr(settings, "alert_quiet_seconds", QUIET_SECONDS)
        self.max_per_hour = getattr(settings, "alert_max_per_hour", MAX_EMAILS_PER_HOUR)
        self.min_gap_seconds = min(MIN_GAP_SECONDS, self.quiet_seconds)
        self._stop = threading.Event()
        self._thread = None
        self._lock = threading.Lock()      # one pass at a time (the thread, or a test)
        self._last_test = {}
        self._names = None
        with db.connection(self.path) as con:
            con.executescript(SCHEMA)
            for table, column, definition in ADDED_COLUMNS:
                present = {row["name"] for row in con.execute(f"PRAGMA table_info({table})")}
                if column not in present:
                    con.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")
                    if (table, column) == ("alert_emails", "provider"):
                        con.execute("UPDATE alert_emails SET provider = (SELECT delivery FROM alert_settings"
                                    " WHERE alert_settings.user_id = alert_emails.user_id) WHERE status = 'sent'")

    @property
    def path(self):
        return self.settings.database_path

    # ---------------------------------------------------------------- thread
    def start(self):
        if self._thread is None:
            self._thread = threading.Thread(target=self._loop, daemon=True, name="iiot-email-alerts")
            self._thread.start()

    def stop(self):
        self._stop.set()

    def _loop(self):
        while not self._stop.wait(POLL_SECONDS):
            try:
                self.run_once()
            except Exception:  # a bad pass is logged; the next one starts afresh
                log.exception("Email alert pass failed")

    def run_once(self):
        """One pass: read new detections, update incidents, write and deliver emails."""
        with self._lock:
            now = self._clock()
            accounts = self._accounts()
            self._read_detections(accounts)
            self._close_incidents(accounts, now)
            for user_id, account in accounts.items():
                if account["enabled"]:
                    self._compose(user_id, account, now)
            self._deliver(now)

    # ------------------------------------------------------------- settings
    def _accounts(self):
        with db.connection(self.path) as con:
            return {row["user_id"]: dict(row) for row in con.execute("SELECT * FROM alert_settings")}

    def account(self, user_id):
        with db.connection(self.path) as con:
            row = con.execute("SELECT * FROM alert_settings WHERE user_id = ?", (user_id,)).fetchone()
        return dict(row) if row else None

    def save(self, user_id, payload):
        """Validate and store an account's settings; return them as the page shows them."""
        stored = self.account(user_id)
        row = validate(payload, stored)
        row.update(user_id=user_id, updated_at=_text(self._clock()))
        columns = ", ".join(row)
        with db.connection(self.path) as con:
            con.execute(f"INSERT OR REPLACE INTO alert_settings ({columns}) VALUES ({', '.join('?' for _ in row)})",
                        tuple(row.values()))
        return self.describe(user_id)

    def describe(self, user_id):
        """Everything the Email Alerts page shows for one account (never the password)."""
        account = self.account(user_id) or {}
        stored_password = account.get("smtp_password", "")
        stored_key = account.get("api_key", "")
        with db.connection(self.path) as con:
            emails = [dict(row) for row in con.execute(
                "SELECT id, kind, created_at, subject, recipients, status, attempts, sent_at, error,"
                " next_attempt_at, provider, provider_id FROM alert_emails WHERE user_id = ?"
                " ORDER BY id DESC LIMIT 15", (user_id,))]
            open_incidents = [dict(row) for row in con.execute(
                "SELECT id, origin, subject, role, started_at, last_seen_at, batches, categories,"
                " start_notified_at FROM alert_incidents WHERE user_id = ? AND ended_at IS NULL"
                " ORDER BY started_at", (user_id,))]
            # Counts for the status cards of the page: the hourly limit counts every alert email
            # written in the last hour, as the throttle in _compose does.
            now = self._clock()
            counts = con.execute(
                "SELECT"
                " COALESCE(SUM(kind = 'incident' AND created_at >= ?), 0),"
                " COALESCE(SUM(kind = 'incident' AND status = 'sent' AND created_at >= ?), 0),"
                " COALESCE(SUM(status = 'failed' AND created_at >= ?), 0),"
                " COALESCE(SUM(status = 'pending'), 0),"
                " MAX(CASE WHEN kind = 'incident' THEN created_at END)"
                " FROM alert_emails WHERE user_id = ?",
                (_text(now - timedelta(hours=1)), _text(now - timedelta(days=1)),
                 _text(now - timedelta(days=1)), user_id)).fetchone()
            last_test = con.execute(
                "SELECT created_at, status, sent_at, error FROM alert_emails WHERE user_id = ?"
                " AND kind = 'test' ORDER BY id DESC LIMIT 1", (user_id,)).fetchone()
        for incident in open_incidents:
            incident["categories"] = json.loads(incident["categories"])
        return {
            "settings": {
                "enabled": bool(account.get("enabled")),
                # A new account is offered Brevo: it needs no mail server.
                "delivery": account.get("delivery", "brevo"),
                "sender_name": account.get("sender_name") or DEFAULT_SENDER_NAME,
                "has_api_key": bool(stored_key),
                "api_key_readable": reveal_password(stored_key) is not None,
                "api_key_encrypted": stored_key.startswith("dpapi:"),
                "recipients": account.get("recipients", ""),
                "smtp_host": account.get("smtp_host", ""),
                "smtp_port": account.get("smtp_port", 587),
                "smtp_security": account.get("smtp_security", "starttls"),
                "smtp_username": account.get("smtp_username", ""),
                "sender": account.get("sender", ""),
                "include_simulated": bool(account.get("include_simulated")),
                "reminder_minutes": account.get("reminder_minutes", DEFAULT_REMINDER_MINUTES),
                "has_password": bool(stored_password),
                "password_readable": reveal_password(stored_password) is not None,
                "password_encrypted": stored_password.startswith("dpapi:"),
                "updated_at": account.get("updated_at"),
            },
            "rules": {
                "gather_seconds": self.gather_seconds, "quiet_seconds": self.quiet_seconds,
                "max_per_hour": self.max_per_hour, "min_gap_seconds": self.min_gap_seconds,
                "max_incidents_listed": MAX_INCIDENTS_LISTED, "retry_seconds": list(RETRY_SECONDS),
                "reminder_choices": list(REMINDER_CHOICES), "allowed_ports": list(ALLOWED_PORTS),
                "max_recipients": MAX_RECIPIENTS, "delivery_choices": list(DELIVERY_CHOICES),
            },
            "summary": {
                "alerts_last_hour": counts[0], "alerts_sent_24h": counts[1], "failed_24h": counts[2],
                "waiting": counts[3], "last_alert_at": counts[4],
                "last_test": dict(last_test) if last_test else None,
            },
            "open_incidents": open_incidents,
            "emails": emails,
        }

    def send_test(self, user_id, username):
        """Send a test message now with the saved settings; return the stored email row."""
        account = self.account(user_id)
        ready = account and account["sender"] and account["recipients"] and (
            account["api_key"] if account["delivery"] == "brevo" else account["smtp_host"])
        if not ready:
            service = "the Brevo API key" if account and account["delivery"] == "brevo" else "the mail server"
            raise ValueError(f"Enter the recipients, {service} and the sender address first.")
        last = self._last_test.get(user_id, 0)
        if time.monotonic() - last < TEST_EMAIL_GAP_SECONDS:
            raise ValueError(f"Wait {TEST_EMAIL_GAP_SECONDS} seconds between two test emails.")
        self._last_test[user_id] = time.monotonic()
        recipients = parse_recipients(account["recipients"])
        subject = "[IIoT IDS] Test email: alerts reach this address"
        sent = _shown(_text(self._clock()))
        body = (f"This is a test email from the IIoT intrusion detection application (account "
                f"{username!r}).\n\nIf you can read it, suspected attacks found by live monitoring will be "
                f"emailed to {', '.join(recipients)}"
                + (" while email alerts are switched on." if account["enabled"] else
                   " once email alerts are switched on (they are off now).")
                + f"\n\nSent {sent}.\n")
        service = "Brevo" if account["delivery"] == "brevo" else "SMTP"
        html_body = _render_html(
            preheader=f"Alerts reach {', '.join(recipients)}",
            tone="info", badge="TEST EMAIL", title="Alerts reach this address",
            subtitle=f"Account {username} of the IIoT intrusion detection application",
            kpis=[("Recipients", str(len(recipients)), ", ".join(recipients)),
                  ("Sending service", service, account["sender"]),
                  ("Email alerts", "On" if account["enabled"] else "Off",
                   "suspected attacks are emailed" if account["enabled"] else "switch them on to receive alerts"),
                  ("Sent", sent.split(", ")[1], sent.split(", ")[0])],
            cards=[], notes=["If you can read this email, alert emails will arrive here too. If it was in the spam "
                             "folder, mark it as not spam so that the alerts reach the inbox."],
            link=None)
        email_id = self._store_email(user_id, "test", subject, body, recipients, html_body)
        try:
            accepted_id = self._send(account, recipients, subject, body, html_body)
        except RuntimeError as error:
            self._finish(email_id, error=str(error), final=True)
            raise
        self._finish(email_id, provider=account["delivery"], provider_id=accepted_id)
        return email_id

    # -------------------------------------------------------- incidents
    def _cursor(self, con):
        row = con.execute("SELECT value FROM alert_state WHERE key = ?", (CURSOR_KEY,)).fetchone()
        return int(row["value"]) if row else None

    def _read_detections(self, accounts):
        """Attach the new confirmed live detections of enabled accounts to incidents."""
        with db.connection(self.path) as con:
            cursor = self._cursor(con)
            newest = con.execute("SELECT COALESCE(MAX(id), 0) FROM detections").fetchone()[0]
            if cursor is None or cursor > newest:
                # First start (or a database that was replaced): nothing older is emailed.
                con.execute("INSERT OR REPLACE INTO alert_state (key, value) VALUES (?, ?)",
                            (CURSOR_KEY, str(newest)))
                return
            if newest == cursor:
                return
            upper = min(newest, cursor + SCAN_LIMIT)
            rows = con.execute(
                "SELECT d.id, d.detected_at, d.source_ip, d.destination_ip, d.predicted_category,"
                " json_extract(d.detail_json, '$.confirmation.basis') AS basis, b.user_id, b.origin"
                " FROM detections AS d JOIN batches AS b ON b.id = d.batch_id"
                " WHERE d.id > ? AND d.id <= ? AND b.mode = 'live' AND b.learning = 0"
                " AND d.traffic_status = 'ANOMALY' AND d.detection_status <> ?"
                " ORDER BY d.id", (cursor, upper, ISOLATED_STATUS)).fetchall()
            con.execute("UPDATE alert_state SET value = ? WHERE key = ?", (str(upper), CURSOR_KEY))
            wanted = [row for row in rows
                      if accounts.get(row["user_id"], {}).get("enabled")
                      and (row["origin"] != "simulated" or accounts[row["user_id"]]["include_simulated"])]
            if not wanted:
                return
            incidents = {}
            for row in con.execute("SELECT * FROM alert_incidents WHERE ended_at IS NULL"):
                incidents[(row["user_id"], row["origin"], row["subject"], row["role"])] = dict(row)
            changed = set()
            for row in wanted:
                incident = self._attach(incidents, row)
                changed.add((incident["user_id"], incident["origin"], incident["subject"], incident["role"]))
            for key in changed:
                incident = incidents[key]
                values = (incident["last_seen_at"], incident["batches"], json.dumps(incident["categories"]),
                          json.dumps(incident["peers"]))
                if incident.get("id"):
                    con.execute("UPDATE alert_incidents SET last_seen_at = ?, batches = ?, categories = ?,"
                                " peers = ? WHERE id = ?", (*values, incident["id"]))
                else:
                    con.execute("INSERT INTO alert_incidents (user_id, origin, subject, role, started_at,"
                                " last_seen_at, batches, categories, peers) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                                (incident["user_id"], incident["origin"], incident["subject"], incident["role"],
                                 incident["started_at"], *values))

    @staticmethod
    def _attach(incidents, row):
        """The open incident a confirmed batch belongs to, created when there is none.

        A batch of A to B joins the incident of A as sender, else that of B as target, so
        one attack is one incident whichever device confirmed its batches.
        """
        user, origin = row["user_id"], row["origin"]
        source, destination = str(row["source_ip"] or "?"), str(row["destination_ip"] or "?")
        incident = (incidents.get((user, origin, source, "source"))
                    or incidents.get((user, origin, destination, "target")))
        if incident is None:
            role = "target" if row["basis"] == "destination" else "source"
            subject = destination if role == "target" else source
            first = _text(_moment(row["detected_at"]))
            incident = {"user_id": user, "origin": origin, "subject": subject, "role": role,
                        "started_at": first, "last_seen_at": first,
                        "batches": 0, "categories": {}, "peers": {}}
            incidents[(user, origin, subject, role)] = incident
        else:
            if isinstance(incident["categories"], str):
                incident["categories"] = json.loads(incident["categories"])
                incident["peers"] = json.loads(incident["peers"])
        seen = _moment(row["detected_at"])
        if seen > _moment(incident["last_seen_at"]):
            incident["last_seen_at"] = _text(seen)
        incident["batches"] += 1
        category = row["predicted_category"] if row["predicted_category"] not in (None, "BENIGN") else "UNCLASSIFIED"
        incident["categories"][category] = incident["categories"].get(category, 0) + 1
        peer = destination if incident["role"] == "source" else source
        peers = incident["peers"]
        if peer in peers or len(peers) < MAX_PEERS_KEPT:
            peers[peer] = peers.get(peer, 0) + 1
        else:
            peers["..."] = peers.get("...", 0) + 1
        return incident

    def _capturing(self, user_id):
        """True while the account's own capture runs (unknown without a monitor: assume so)."""
        if self.monitor is None:
            return True
        try:
            view = self.monitor.view(user_id)
        except Exception:
            return True
        return bool(view.get("running") and view.get("owned"))

    def _close_incidents(self, accounts, now):
        """End incidents that fell quiet, and those whose capture was stopped."""
        with db.connection(self.path) as con:
            rows = con.execute("SELECT id, user_id, last_seen_at FROM alert_incidents WHERE ended_at IS NULL").fetchall()
            for row in rows:
                quiet = (now - _moment(row["last_seen_at"])).total_seconds()
                account = accounts.get(row["user_id"])
                reason = None
                if not account or not account["enabled"]:
                    reason = "alerts-off"
                elif quiet >= self.quiet_seconds:
                    reason = "quiet"
                elif quiet >= STOPPED_GRACE_SECONDS and not self._capturing(row["user_id"]):
                    reason = "capture-stopped"
                if reason:
                    con.execute("UPDATE alert_incidents SET ended_at = ?, end_reason = ?, closed_at = ?"
                                " WHERE id = ?", (row["last_seen_at"], reason, _text(now), row["id"]))
                    if reason == "alerts-off":
                        # Nothing is sent about incidents of an account that switched alerts off.
                        con.execute("UPDATE alert_incidents SET start_email_id = COALESCE(start_email_id, 0),"
                                    " end_email_id = 0 WHERE id = ?", (row["id"],))

    # ------------------------------------------------------------ emails
    def _compose(self, user_id, account, now):
        """Write at most one email for the account: new, still ongoing and ended incidents."""
        with db.connection(self.path) as con:
            incidents = [dict(row) for row in con.execute(
                "SELECT * FROM alert_incidents WHERE user_id = ? AND (start_email_id IS NULL"
                " OR (ended_at IS NOT NULL AND end_email_id IS NULL) OR ended_at IS NULL)", (user_id,))]
            sent_hour = con.execute(
                "SELECT COUNT(*), MAX(created_at), MIN(created_at) FROM alert_emails WHERE user_id = ?"
                " AND kind = 'incident' AND created_at >= ?", (user_id, _text(now - timedelta(hours=1)))).fetchone()
        reminder = timedelta(minutes=account["reminder_minutes"]) if account["reminder_minutes"] else None
        started, ongoing, ended = [], [], []
        due_since = None
        capturing = self._capturing(user_id)
        for incident in incidents:
            incident["categories"] = json.loads(incident["categories"])
            incident["peers"] = json.loads(incident["peers"])
            if incident["start_email_id"] is None:
                ready = _moment(incident["started_at"]) + timedelta(seconds=self.gather_seconds)
                # With the capture stopped, the incident closes within a minute: one email
                # "started and ended" instead of two.
                if incident["ended_at"] or (now >= ready and capturing):
                    started.append(incident)
                    due_since = min(filter(None, [due_since, ready]))
            elif incident["ended_at"] and incident["end_email_id"] is None:
                ended.append(incident)
                # Due when it was found to have ended, not when its last batch was seen.
                closed = _moment(incident["closed_at"] or incident["ended_at"])
                due_since = min(filter(None, [due_since, closed]))
            elif not incident["ended_at"] and reminder:
                last = _moment(incident["last_reminder_at"] or incident["start_notified_at"])
                recent = (now - _moment(incident["last_seen_at"])).total_seconds() <= REMINDER_RECENT_SECONDS
                if now - last >= reminder and recent:
                    ongoing.append(incident)
                    due_since = min(filter(None, [due_since, last + reminder]))
        if not (started or ongoing or ended):
            return
        count, latest = sent_hour[0], sent_hour[1]
        if count >= self.max_per_hour:
            return
        if latest and (now - _moment(latest)).total_seconds() < self.min_gap_seconds:
            return
        delayed = due_since is not None and (now - due_since).total_seconds() > max(2 * POLL_SECONDS, 15)
        # The last email the hourly limit allows says until when further alerts are held.
        held_until = None
        if count + 1 >= self.max_per_hour:
            held_until = _moment(sent_hour[2] or _text(now)) + timedelta(hours=1)
        subject, body, html_body = self._write(account, user_id, started, ongoing, ended, now, delayed, held_until)
        email_id = self._store_email(user_id, "incident", subject, body, parse_recipients(account["recipients"]),
                                     html_body)
        stamp = _text(now)
        with db.connection(self.path) as con:
            for incident in started:
                con.execute("UPDATE alert_incidents SET start_email_id = ?, start_notified_at = ? WHERE id = ?",
                            (email_id, stamp, incident["id"]))
                if incident["ended_at"]:
                    con.execute("UPDATE alert_incidents SET end_email_id = ? WHERE id = ?", (email_id, incident["id"]))
            for incident in ongoing:
                con.execute("UPDATE alert_incidents SET last_reminder_at = ? WHERE id = ?", (stamp, incident["id"]))
            for incident in ended:
                con.execute("UPDATE alert_incidents SET end_email_id = ? WHERE id = ?", (email_id, incident["id"]))

    def _store_email(self, user_id, kind, subject, body, recipients, html_body=None):
        with db.connection(self.path) as con:
            cursor = con.execute(
                "INSERT INTO alert_emails (user_id, kind, created_at, subject, body, recipients, status, html)"
                " VALUES (?, ?, ?, ?, ?, ?, 'pending', ?)",
                (user_id, kind, _text(self._clock()), subject, body, ", ".join(recipients), html_body))
            return cursor.lastrowid

    def _finish(self, email_id, error=None, final=False, provider=None, provider_id=None):
        """Record the outcome of one delivery attempt (and, when accepted, who accepted it)."""
        now = self._clock()
        with db.connection(self.path) as con:
            row = con.execute("SELECT attempts FROM alert_emails WHERE id = ?", (email_id,)).fetchone()
            attempts = (row["attempts"] if row else 0) + 1
            if error is None:
                con.execute("UPDATE alert_emails SET status = 'sent', attempts = ?, sent_at = ?, error = NULL,"
                            " next_attempt_at = NULL, provider = ?, provider_id = ? WHERE id = ?",
                            (attempts, _text(now), provider, provider_id if isinstance(provider_id, str) else None,
                             email_id))
            elif final or attempts > len(RETRY_SECONDS):
                con.execute("UPDATE alert_emails SET status = 'failed', attempts = ?, error = ?,"
                            " next_attempt_at = NULL WHERE id = ?", (attempts, error, email_id))
            else:
                retry = _text(now + timedelta(seconds=RETRY_SECONDS[attempts - 1]))
                con.execute("UPDATE alert_emails SET attempts = ?, error = ?, next_attempt_at = ? WHERE id = ?",
                            (attempts, error, retry, email_id))

    def _deliver(self, now):
        """Send the incident emails that are due; failures wait for their next attempt."""
        with db.connection(self.path) as con:
            due = [dict(row) for row in con.execute(
                "SELECT id, user_id, subject, body, html, recipients FROM alert_emails WHERE status = 'pending'"
                " AND kind = 'incident' AND (next_attempt_at IS NULL OR next_attempt_at <= ?) ORDER BY id",
                (_text(now),))]
        for email in due:
            account = self.account(email["user_id"])
            if not account or not account["enabled"]:
                with db.connection(self.path) as con:
                    con.execute("UPDATE alert_emails SET status = 'cancelled', error = ? WHERE id = ?",
                                ("Email alerts were switched off before it was sent.", email["id"]))
                continue
            try:
                accepted_id = self._send(account, parse_recipients(email["recipients"]), email["subject"],
                                         email["body"], email["html"])
            except RuntimeError as error:
                self._finish(email["id"], error=str(error))
                log.warning("Alert email %s to %s not delivered: %s", email["id"], email["recipients"], error)
                continue
            self._finish(email["id"], provider=account["delivery"], provider_id=accepted_id)
            audit_log.info("Alert email %s sent to %s: %s", email["id"], email["recipients"], email["subject"])

    # ------------------------------------------------------------ wording
    def _device_labels(self, addresses):
        """What each address is: a simulated device's name, the monitoring computer, the router..."""
        try:
            from backend.detection.addresses import describe_addresses, local_broadcasts
            if self._names is None:
                try:
                    from simulator.network import DEVICES
                    self._names = {device["address"]: device["name"] for device in DEVICES}
                except Exception:
                    self._names = {}
            described = describe_addresses(addresses, local_broadcasts(), self._names)
        except Exception:
            described = {}
        labels = {}
        for address in addresses:
            info = described.get(address) or {}
            label = info.get("name") or {"self": "the monitoring computer", "gateway": "the router"}.get(info.get("role"))
            labels[address] = label or {"internet": "internet host", "group": "a group address"}.get(
                info.get("kind"), "local device")
        return labels

    def _write(self, account, user_id, started, ongoing, ended, now, delayed, held_until=None):
        """Subject, plain text and HTML (KPI cards) of one alert email."""
        everything = started + ongoing + ended
        addresses = {incident["subject"] for incident in everything}
        for incident in everything:
            addresses.update(peer for peer in incident["peers"] if peer != "...")
        labels = self._device_labels(sorted(addresses))

        generic = {"the monitoring computer", "the router", "internet host", "a group address", "local device"}

        def capital(label):
            """"Local device" in a heading; a device's own name stays as it is."""
            return label[:1].upper() + label[1:] if label in generic else label

        def named(address):
            return f"{address} ({labels[address]})" if address in labels else address

        test = all(incident["origin"] == "simulated" for incident in everything)
        prefix = "[IIoT IDS] " + ("[Test environment] " if test else "")

        def batches(count):
            return f"{count:,} {'batch' if count == 1 else 'batches'}"

        def kinds(incident):
            ordered = sorted(incident["categories"].items(), key=lambda item: -item[1])
            return ", ".join(f"{name} ({batches(count)})" for name, count in ordered)

        def peers(incident, limit=3):
            ordered = sorted(((peer, count) for peer, count in incident["peers"].items() if peer != "..."),
                             key=lambda item: -item[1])
            listed = ", ".join(named(peer) for peer, _ in ordered[:limit])
            more = len(incident["peers"]) - min(limit, len(ordered)) - (1 if "..." in incident["peers"] else 0)
            if "..." in incident["peers"] or more > 0:
                listed += " and further addresses"
            return listed

        def state_of(incident, group_state):
            return "ended" if incident["ended_at"] else group_state

        def lasted(incident):
            return (_moment(incident["ended_at"]) - _moment(incident["started_at"])).total_seconds()

        def facts(incident, state):
            """(label, value) lines of one incident, shared by the text and the HTML."""
            lines = [("Attack type", kinds(incident)),
                     ("Started", _shown(incident["started_at"])
                      + ("  (test environment, simulated devices)" if incident["origin"] == "simulated" else ""))]
            if state == "ended":
                if incident["end_reason"] == "capture-stopped":
                    lines.append(("Last seen", f"{_shown(incident['ended_at'])}. Monitoring was stopped while it was "
                                               "going on, so it is not known whether it continued."))
                else:
                    lines.append(("Ended", f"{_shown(incident['ended_at'])} (no suspected attack traffic for "
                                           f"{_duration(self.quiet_seconds)} since). It lasted {_duration(lasted(incident))}."))
                lines.append(("In total", f"{batches(incident['batches'])} of suspected attack traffic"))
            elif state == "ongoing":
                lines.append(("Still going on", f"last batch {_shown(incident['last_seen_at'])}; "
                                                f"{batches(incident['batches'])} since it started"))
            else:
                lines.append(("So far", f"{batches(incident['batches'])} of suspected attack traffic"))
            return lines

        def headline(incident):
            if incident["role"] == "target":
                return f"{named(incident['subject'])} receives suspected attack traffic from {peers(incident)}"
            return f"{named(incident['subject'])} sends suspected attack traffic to {peers(incident)}"

        groups = [(title, group, state) for title, group, state in
                  (("Started", started, "started"), ("Still going on", ongoing, "ongoing"), ("Ended", ended, "ended"))
                  if group]
        sections = []
        for title, group, state in groups:
            shown = group[:MAX_INCIDENTS_LISTED]
            blocks = []
            for incident in shown:
                lines = [f"* {headline(incident)}"]
                lines += [f"  {label}: {value}" for label, value in facts(incident, state_of(incident, state))]
                blocks.append("\n".join(lines))
            text = f"{title} ({len(group)})\n" + "\n\n".join(blocks)
            if len(group) > len(shown):
                text += f"\n\n... and {len(group) - len(shown)} more. See Detection & History."
            sections.append(text)

        group, state = groups[0][1], groups[0][2]
        lead = group[0]
        totals = {}
        for incident in everything:
            for name, count in incident["categories"].items():
                totals[name] = totals.get(name, 0) + count
        main_kind = max(totals, key=totals.get) if totals else "attack"
        lead_kind = max(lead["categories"], key=lead["categories"].get) if lead["categories"] else "attack"
        words = {"started": "Suspected attack started", "ongoing": "Suspected attack still going on",
                 "ended": "Suspected attack ended"}[state]
        if state == "started" and lead["ended_at"] and len(group) == 1:
            words = "Suspected attack (started and ended)"
        subject = f"{prefix}{words}: {lead['subject']} ({lead_kind})"
        if len(everything) > 1:
            subject += f" and {len(everything) - 1} more"

        reminder = account["reminder_minutes"]
        base = getattr(self.settings, "public_url", "").rstrip("/")
        link = f"{base}/detection?status=ANOMALY" if base else None
        if state == "ended" and not started and not ongoing:
            next_step = ("No further email follows about this attack. If the device starts again, a new email "
                         f"reports it. At most {self.max_per_hour} emails per hour are sent.")
        else:
            next_step = ("What happens next: no further email while an attack goes on"
                         + (f", except a reminder every {_duration(reminder * 60)} if it is still going on"
                            if reminder else "")
                         + f". When it has stopped ({_duration(self.quiet_seconds)} without suspected attack "
                           f"traffic) you receive one more email. At most {self.max_per_hour} emails per hour are sent.")
        notes = [next_step]
        if delayed:
            notes.append(f"This email was delayed by the limit of {self.max_per_hour} emails per hour or of one "
                         f"email every {_duration(self.min_gap_seconds)}; it reports everything that happened "
                         "meanwhile.")
        if held_until:
            notes.append(f"This is the last alert email the limit of {self.max_per_hour} per hour allows. Anything "
                         f"that happens until {_shown(_text(held_until))} is reported together in the next email; "
                         "the Real-Time Monitoring page shows it at once.")
        notes.append("Single unusual batches (isolated anomalies) are not emailed. A suspected attack is a sustained "
                     "run of anomalous batches of one device; check it before acting on it.")
        notes.append("You receive this because email alerts are switched on for this account on the Email Alerts "
                     "page of the IIoT intrusion detection application.")
        text_notes = notes[:1] + notes[1:-2] + ([f"Detection & History: {link}"] if link else []) + notes[-2:]
        body = "\n\n".join([words + ("" if not test else " (test environment)"), *sections, *text_notes]) + "\n"

        # ---- HTML: the answer in four KPI cards, then one card per attack.
        started_at = min(_moment(incident["started_at"]) for incident in everything)
        if len(everything) == 1:
            others = [name for name in sorted(lead["categories"], key=lambda name: -lead["categories"][name])
                      if name != lead_kind]
            first = _shown(lead["started_at"])
            if lead["ended_at"]:
                timing = ("Lasted", _short_duration(lasted(lead)),
                          "monitoring stopped" if lead["end_reason"] == "capture-stopped"
                          else f"ended {_shown(lead['ended_at']).split(', ')[1]}")
            else:
                timing = ("Going on for", _short_duration((now - _moment(lead["started_at"])).total_seconds()),
                          f"last batch {_shown(lead['last_seen_at']).split(', ')[1]}")
            kpis = [("Attack type", lead_kind, ("also " + ", ".join(others)) if others else "in every batch"),
                    ("Attack batches", f"{lead['batches']:,}", "confirmed suspected attack traffic"),
                    ("Started", first.split(", ")[1].replace(" IST", ""), first.split(", ")[0] + " · IST"),
                    timing]
        else:
            counts = [f"{len(group_items)} {label}" for label, group_items in
                      (("started", started), ("going on", ongoing), ("ended", ended)) if group_items]
            devices = {incident["subject"] for incident in everything}
            for incident in everything:
                devices.update(peer for peer in incident["peers"] if peer != "...")
            others = [name for name in sorted(totals, key=lambda name: -totals[name]) if name != main_kind]
            kpis = [("Attacks", str(len(everything)), " · ".join(counts)),
                    ("Attack batches", f"{sum(incident['batches'] for incident in everything):,}", "in these attacks"),
                    ("Main attack type", main_kind, ("also " + ", ".join(others[:3])) if others else "in every attack"),
                    ("Devices involved", str(len(devices)), f"since {_shown(_text(started_at)).split(', ')[1]}")]
        cards = []
        for _, items, group_state in groups:
            for incident in items[:MAX_INCIDENTS_LISTED]:
                incident_state = state_of(incident, group_state)
                role = "receives suspected attack traffic from" if incident["role"] == "target" \
                    else "sends suspected attack traffic to"
                cards.append({"state": incident_state, "device": capital(labels.get(incident["subject"], "device")),
                              "address": incident["subject"], "line": f"{role} {peers(incident)}",
                              "facts": facts(incident, incident_state)})
            if len(items) > MAX_INCIDENTS_LISTED:
                cards.append({"more": len(items) - MAX_INCIDENTS_LISTED})
        badge = {"started": "ATTACK STARTED", "ongoing": "STILL GOING ON", "ended": "ATTACK ENDED"}[state]
        if words.endswith("(started and ended)"):
            badge = "STARTED AND ENDED"
        subtitle = (f"{capital(labels.get(lead['subject'], 'device'))} · {lead['subject']}" if len(everything) == 1
                    else f"{len(everything)} attacks reported together")
        html_body = _render_html(
            preheader=f"{lead['subject']} · {lead_kind} · {lead['batches']:,} suspected attack batches",
            tone="danger" if (started and not lead["ended_at"]) or ongoing else "ok",
            badge=badge + (" · TEST ENVIRONMENT" if test else ""), title=words, subtitle=subtitle,
            kpis=kpis, cards=cards, notes=notes, link=link)
        return subject, body, html_body


# ------------------------------------------------------------------ HTML email
TONES = {"danger": ("#b83232", "#fbeaea"), "warn": ("#9a6b12", "#fdf3df"),
         "ok": ("#1f7a4a", "#e6f4ec"), "info": ("#506385", "#e8ecf4")}
STATE_CHIPS = {"started": ("STARTED", "danger"), "ongoing": ("GOING ON", "warn"), "ended": ("ENDED", "ok")}
FONT = "'Segoe UI',Roboto,Helvetica,Arial,sans-serif"


def _render_html(preheader, tone, badge, title, subtitle, kpis, cards, notes, link):
    """An email of tables and inline styles, so mail apps (Gmail, Outlook, phones) show it alike.

    `kpis` are four (label, value, note) cards; `cards` describe one attack each
    ({"state", "device", "address", "line", "facts"} or {"more": count}).
    """
    escape = html.escape
    accent, soft = TONES[tone]

    def chip(text, colour, background):
        return (f'<span style="display:inline-block;padding:3px 8px;font-size:11px;font-weight:700;'
                f'letter-spacing:1px;color:{colour};background:{background};">{escape(text)}</span>')

    def kpi(label, value, note):
        return (f'<td width="50%" valign="top" style="padding:6px;">'
                f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0" '
                f'style="background:#f7f6f0;border:1px solid #e2e0d4;"><tr><td style="padding:12px 14px;">'
                f'<div style="font-size:11px;font-weight:700;letter-spacing:.8px;text-transform:uppercase;'
                f'color:#6b6a63;">{escape(label)}</div>'
                f'<div style="margin-top:6px;font-size:24px;font-weight:700;line-height:1.15;color:#101015;'
                f'word-break:break-word;">{escape(value)}</div>'
                f'<div style="margin-top:4px;font-size:12px;line-height:1.35;color:#6b6a63;">{escape(note)}</div>'
                f'</td></tr></table></td>')

    rows = "".join(f"<tr>{kpi(*kpis[index])}{kpi(*kpis[index + 1]) if index + 1 < len(kpis) else '<td></td>'}</tr>"
                   for index in range(0, len(kpis), 2))
    card_html = []
    for card in cards:
        if "more" in card:
            card_html.append(f'<tr><td style="padding:6px 24px;font-size:13px;color:#4a4a52;">... and '
                             f'{card["more"]} more attacks. See Detection &amp; History.</td></tr>')
            continue
        label, chip_tone = STATE_CHIPS[card["state"]]
        colour, background = TONES[chip_tone]
        facts = "".join(f'<tr><td valign="top" style="padding:6px 12px 0 0;font-size:12px;color:#6b6a63;'
                        f'white-space:nowrap;">{escape(name)}</td><td style="padding-top:6px;font-size:13px;'
                        f'line-height:1.4;color:#1d1d22;">{escape(value)}</td></tr>' for name, value in card["facts"])
        card_html.append(
            f'<tr><td style="padding:6px 24px;"><table role="presentation" width="100%" cellpadding="0" cellspacing="0" '
            f'style="border:1px solid #e2e0d4;border-left:4px solid {colour};"><tr><td style="padding:12px 14px;">'
            f'{chip(label, colour, background)}'
            f'<div style="margin-top:8px;font-size:15px;font-weight:700;color:#101015;">{escape(card["device"])} '
            f'<span style="font-weight:400;font-size:13px;color:#6b6a63;font-family:Consolas,monospace;">'
            f'{escape(card["address"])}</span></div>'
            f'<div style="margin-top:2px;font-size:13px;line-height:1.4;color:#4a4a52;">{escape(card["line"])}</div>'
            f'<table role="presentation" cellpadding="0" cellspacing="0" style="margin-top:4px;">{facts}</table>'
            f'</td></tr></table></td></tr>')
    button = ""
    if link:
        button = (f'<tr><td style="padding:14px 24px 4px;"><table role="presentation" cellpadding="0" cellspacing="0">'
                  f'<tr><td style="background:#506385;"><a href="{escape(link, quote=True)}" style="display:inline-block;'
                  f'padding:11px 18px;font-size:14px;font-weight:600;color:#ffffff;text-decoration:none;">'
                  f'Open Detection &amp; History</a></td></tr></table></td></tr>')
    note_html = "".join(f'<p style="margin:0 0 8px;">{escape(note)}</p>' for note in notes)
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1"><meta name="color-scheme" content="light">'
        f'<title>{escape(title)}</title></head>'
        f'<body style="margin:0;padding:0;background:#f1f0e8;font-family:{FONT};">'
        f'<div style="display:none;max-height:0;overflow:hidden;opacity:0;">{escape(preheader)}</div>'
        '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#f1f0e8;">'
        '<tr><td align="center" style="padding:24px 12px;">'
        '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" '
        f'style="max-width:600px;background:#ffffff;border:1px solid #e2e0d4;font-family:{FONT};color:#1d1d22;">'
        '<tr><td style="background:#101015;padding:20px 24px;">'
        '<div style="font-size:12px;letter-spacing:1px;text-transform:uppercase;color:#aeada4;">'
        'IIoT Intrusion Detection</div>'
        f'<div style="margin-top:12px;">{chip(badge, accent, soft)}</div>'
        f'<div style="margin-top:10px;font-size:22px;font-weight:700;line-height:1.25;color:#f1f0e1;">{escape(title)}</div>'
        f'<div style="margin-top:4px;font-size:14px;color:#cfcdc0;">{escape(subtitle)}</div>'
        '</td></tr>'
        f'<tr><td style="height:4px;line-height:4px;font-size:0;background:{accent};">&nbsp;</td></tr>'
        f'<tr><td style="padding:18px 18px 6px;"><table role="presentation" width="100%" cellpadding="0" '
        f'cellspacing="0">{rows}</table></td></tr>'
        f'{"".join(card_html)}{button}'
        f'<tr><td style="padding:16px 24px 22px;font-size:12px;line-height:1.5;color:#6b6a63;">{note_html}</td></tr>'
        '</table></td></tr></table></body></html>'
    )

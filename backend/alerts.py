"""Email alerts for suspected attacks found by live monitoring.

Every account can have suspected attacks of its own captures emailed to up to five
addresses, through a mail account it configures on the Email Alerts page (an SMTP
server such as smtp.gmail.com with an app password).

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
import json
import logging
import os
import re
import smtplib
import socket
import ssl
import threading
import time
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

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
    updated_at TEXT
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
    error TEXT
);
CREATE INDEX IF NOT EXISTS idx_alert_emails_user ON alert_emails(user_id, created_at);
CREATE TABLE IF NOT EXISTS alert_state (key TEXT PRIMARY KEY, value TEXT);
"""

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

    `stored` is the account's current row (or None). An empty password keeps the stored one.
    """
    def text(name, limit=254):
        value = str(payload.get(name) or "").strip()
        if len(value) > limit or "\n" in value or "\r" in value:
            raise ValueError(f"The field {name.replace('_', ' ')} is too long or holds a line break.")
        return value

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
    sender = text("sender") or (username if ADDRESS_PATTERN.match(username or "") else "")
    if sender and not ADDRESS_PATTERN.match(sender):
        raise ValueError("The sender must be an email address.")
    password = str(payload.get("smtp_password") or "")
    if len(password) > 256 or "\n" in password:
        raise ValueError("The password is too long or holds a line break.")
    stored_password = protect_password(password) if password else (stored or {}).get("smtp_password", "")
    if not username:
        stored_password = ""
    try:
        reminder = int(payload.get("reminder_minutes", DEFAULT_REMINDER_MINUTES))
    except (TypeError, ValueError):
        reminder = -1
    if reminder not in REMINDER_CHOICES:
        raise ValueError("Choose one of the reminder intervals.")
    if security == "none" and username and host not in ("localhost", "127.0.0.1"):
        raise ValueError("Without STARTTLS or SSL/TLS the password would cross the network unencrypted. "
                         "Choose STARTTLS (port 587) or SSL/TLS (port 465).")
    enabled = bool(payload.get("enabled"))
    if enabled:
        missing = [name for name, value in (("at least one recipient", recipients), ("the mail server", host),
                                            ("the sender address", sender)) if not value]
        if username and not stored_password:
            missing.append("the password")
        if missing:
            raise ValueError("To switch email alerts on, enter " + ", ".join(missing) + ".")
    return {
        "enabled": int(enabled), "recipients": ", ".join(recipients), "smtp_host": host, "smtp_port": port,
        "smtp_security": security, "smtp_username": username, "smtp_password": stored_password,
        "sender": sender, "include_simulated": int(bool(payload.get("include_simulated"))),
        "reminder_minutes": reminder,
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


def send_email(account, recipients, subject, body):
    """Deliver one message with the account's mail settings. Raises RuntimeError in plain words."""
    password = reveal_password(account.get("smtp_password", ""))
    if password is None:
        raise RuntimeError("The saved mail password cannot be read on this computer. Enter it again.")
    message = EmailMessage()
    message["Subject"] = re.sub(r"[\r\n]+", " ", subject)[:240]
    message["From"] = account["sender"]
    message["To"] = ", ".join(recipients)
    message["Date"] = formatdate(localtime=False)
    message["Message-ID"] = make_msgid(domain=account["sender"].rpartition("@")[2] or None)
    message["X-Mailer"] = "IIoT intrusion detection"
    message.set_content(body)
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
        with db.connection(self.path) as con:
            emails = [dict(row) for row in con.execute(
                "SELECT id, kind, created_at, subject, recipients, status, attempts, sent_at, error,"
                " next_attempt_at FROM alert_emails WHERE user_id = ? ORDER BY id DESC LIMIT 15", (user_id,))]
            open_incidents = [dict(row) for row in con.execute(
                "SELECT id, origin, subject, role, started_at, last_seen_at, batches, categories,"
                " start_notified_at FROM alert_incidents WHERE user_id = ? AND ended_at IS NULL"
                " ORDER BY started_at", (user_id,))]
        for incident in open_incidents:
            incident["categories"] = json.loads(incident["categories"])
        return {
            "settings": {
                "enabled": bool(account.get("enabled")),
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
                "max_recipients": MAX_RECIPIENTS,
            },
            "open_incidents": open_incidents,
            "emails": emails,
        }

    def send_test(self, user_id, username):
        """Send a test message now with the saved settings; return the stored email row."""
        account = self.account(user_id)
        if not account or not account["smtp_host"] or not account["sender"] or not account["recipients"]:
            raise ValueError("Enter the recipients, the mail server and the sender address first.")
        last = self._last_test.get(user_id, 0)
        if time.monotonic() - last < TEST_EMAIL_GAP_SECONDS:
            raise ValueError(f"Wait {TEST_EMAIL_GAP_SECONDS} seconds between two test emails.")
        self._last_test[user_id] = time.monotonic()
        recipients = parse_recipients(account["recipients"])
        subject = "[IIoT IDS] Test email: alerts reach this address"
        body = (f"This is a test email from the IIoT intrusion detection application (account "
                f"{username!r}).\n\nIf you can read it, suspected attacks found by live monitoring will be "
                f"emailed to {', '.join(recipients)}"
                + (" while email alerts are switched on." if account["enabled"] else
                   " once email alerts are switched on (they are off now).")
                + f"\n\nSent {_shown(_text(self._clock()))}.\n")
        email_id = self._store_email(user_id, "test", subject, body, recipients)
        try:
            self._send(account, recipients, subject, body)
        except RuntimeError as error:
            self._finish(email_id, error=str(error), final=True)
            raise
        self._finish(email_id)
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
        subject, body = self._write(account, user_id, started, ongoing, ended, now, delayed, held_until)
        email_id = self._store_email(user_id, "incident", subject, body, parse_recipients(account["recipients"]))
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

    def _store_email(self, user_id, kind, subject, body, recipients):
        with db.connection(self.path) as con:
            cursor = con.execute(
                "INSERT INTO alert_emails (user_id, kind, created_at, subject, body, recipients, status)"
                " VALUES (?, ?, ?, ?, ?, ?, 'pending')",
                (user_id, kind, _text(self._clock()), subject, body, ", ".join(recipients)))
            return cursor.lastrowid

    def _finish(self, email_id, error=None, final=False):
        """Record the outcome of one delivery attempt."""
        now = self._clock()
        with db.connection(self.path) as con:
            row = con.execute("SELECT attempts FROM alert_emails WHERE id = ?", (email_id,)).fetchone()
            attempts = (row["attempts"] if row else 0) + 1
            if error is None:
                con.execute("UPDATE alert_emails SET status = 'sent', attempts = ?, sent_at = ?, error = NULL,"
                            " next_attempt_at = NULL WHERE id = ?", (attempts, _text(now), email_id))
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
                "SELECT id, user_id, subject, body, recipients FROM alert_emails WHERE status = 'pending'"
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
                self._send(account, parse_recipients(email["recipients"]), email["subject"], email["body"])
            except RuntimeError as error:
                self._finish(email["id"], error=str(error))
                log.warning("Alert email %s to %s not delivered: %s", email["id"], email["recipients"], error)
                continue
            self._finish(email["id"])
            audit_log.info("Alert email %s sent to %s: %s", email["id"], email["recipients"], email["subject"])

    # ------------------------------------------------------------ wording
    def _device_names(self, addresses):
        """What each address is ("This computer", "Router", a simulated device's name)."""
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
        names = {}
        for address in addresses:
            info = described.get(address) or {}
            label = info.get("name") or {"self": "the monitoring computer", "gateway": "the router"}.get(info.get("role"))
            if not label:
                label = {"internet": "internet host", "group": "a group address"}.get(info.get("kind"), "local device")
            names[address] = f"{address} ({label})"
        return names

    def _write(self, account, user_id, started, ongoing, ended, now, delayed, held_until=None):
        everything = started + ongoing + ended
        addresses = {incident["subject"] for incident in everything}
        for incident in everything:
            addresses.update(peer for peer in incident["peers"] if peer != "...")
        names = self._device_names(sorted(addresses))
        test = all(incident["origin"] == "simulated" for incident in everything)
        prefix = "[IIoT IDS] " + ("[Test environment] " if test else "")

        def kinds(incident):
            ordered = sorted(incident["categories"].items(), key=lambda item: -item[1])
            return ", ".join(f"{name} ({count:,} {'batch' if count == 1 else 'batches'})" for name, count in ordered)

        def peers(incident, limit=3):
            ordered = sorted(((peer, count) for peer, count in incident["peers"].items() if peer != "..."),
                             key=lambda item: -item[1])
            listed = ", ".join(names.get(peer, peer) for peer, _ in ordered[:limit])
            more = len(incident["peers"]) - min(limit, len(ordered)) - (1 if "..." in incident["peers"] else 0)
            if "..." in incident["peers"] or more > 0:
                listed += " and further addresses"
            return listed

        def headline(incident):
            device = names.get(incident["subject"], incident["subject"])
            if incident["role"] == "target":
                return f"{device} receives suspected attack traffic from {peers(incident)}"
            return f"{device} sends suspected attack traffic to {peers(incident)}"

        def block(incident, state):
            lines = [f"* {headline(incident)}",
                     f"  Attack type: {kinds(incident)}",
                     f"  Started: {_shown(incident['started_at'])}"
                     + ("  (test environment, simulated devices)" if incident["origin"] == "simulated" else "")]
            if state == "ended":
                length = (_moment(incident["ended_at"]) - _moment(incident["started_at"])).total_seconds()
                if incident["end_reason"] == "capture-stopped":
                    lines.append(f"  Last seen: {_shown(incident['ended_at'])}. Monitoring was stopped while it "
                                 "was going on, so it is not known whether it continued.")
                else:
                    lines.append(f"  Ended: {_shown(incident['ended_at'])} (no suspected attack traffic for "
                                 f"{_duration(self.quiet_seconds)} since). It lasted {_duration(length)}.")
                lines.append(f"  Suspected attack batches in total: {incident['batches']:,}")
            elif state == "ongoing":
                lines.append(f"  Still going on: last suspected attack batch {_shown(incident['last_seen_at'])}, "
                             f"{incident['batches']:,} batches since it started.")
            else:
                lines.append(f"  Suspected attack batches so far: {incident['batches']:,}")
            return "\n".join(lines)

        sections, first = [], None
        for title, group, state in (("Started", started, "started"), ("Still going on", ongoing, "ongoing"),
                                    ("Ended", ended, "ended")):
            if not group:
                continue
            first = first or (group, state)
            shown = group[:MAX_INCIDENTS_LISTED]
            text = f"{title} ({len(group)})\n" + "\n\n".join(
                block(incident, "ended" if incident["ended_at"] and state == "started" else state)
                for incident in shown)
            if len(group) > len(shown):
                text += f"\n\n... and {len(group) - len(shown)} more. See Detection & History."
            sections.append(text)

        group, state = first
        lead = group[0]
        device = names.get(lead["subject"], lead["subject"]).split(" (")[0]
        main_kind = max(lead["categories"], key=lead["categories"].get) if lead["categories"] else "attack"
        words = {"started": "Suspected attack started", "ongoing": "Suspected attack still going on",
                 "ended": "Suspected attack ended"}[state]
        if state == "started" and lead["ended_at"] and len(group) == 1:
            words = "Suspected attack (started and ended)"
        subject = f"{prefix}{words}: {device} ({main_kind})"
        if len(everything) > 1:
            subject += f" and {len(everything) - 1} more"

        reminder = account["reminder_minutes"]
        base = getattr(self.settings, "public_url", "").rstrip("/")
        if state == "ended" and not started and not ongoing:
            next_step = ("No further email follows about this attack. If the device starts again, a new email "
                         f"reports it. At most {self.max_per_hour} emails per hour are sent.")
        else:
            next_step = ("What happens next: no further email while an attack goes on"
                         + (f", except a reminder every {_duration(reminder * 60)} if it is still going on"
                            if reminder else "")
                         + f". When it has stopped ({_duration(self.quiet_seconds)} without suspected attack "
                           f"traffic) you receive one more email. At most {self.max_per_hour} emails per hour are sent.")
        footer = [next_step]
        if delayed:
            footer.append(f"This email was delayed by the limit of {self.max_per_hour} emails per hour or of one "
                          f"email every {_duration(self.min_gap_seconds)}; it reports everything that happened "
                          "meanwhile.")
        if held_until:
            footer.append(f"This is the last alert email the limit of {self.max_per_hour} per hour allows. Anything "
                          f"that happens until {_shown(_text(held_until))} is reported together in the next email; "
                          "the Real-Time Monitoring page shows it at once.")
        if base:
            footer.append(f"Detection & History: {base}/detection?status=ANOMALY")
        footer.append("Single unusual batches (isolated anomalies) are not emailed. A suspected attack is a sustained "
                      "run of anomalous batches of one device; check it before acting on it.")
        footer.append("You receive this because email alerts are switched on for this account on the Email Alerts "
                      "page of the IIoT intrusion detection application.")
        body = "\n\n".join([words + ("" if not test else " (test environment)"), *sections, *footer]) + "\n"
        return subject, body

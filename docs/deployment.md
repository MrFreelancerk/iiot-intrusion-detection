# Deployment and operation

How to run the dashboard as a service instead of a development demo. The application,
models and data contract are the same in both modes; only the server and the security
settings change.

## 1. Two ways to start the app

| Command | Server | Use it for |
|---|---|---|
| `python -m backend.app` | Flask development server, single process | Development and debugging |
| `python -m backend.serve` | Waitress (multi-threaded WSGI, Windows and Linux) | Demonstrations, lab or shared use |

`backend.serve` loads and verifies the model bundle at start-up, logs the result, warns
about unsafe network settings, and stops packet capture cleanly on exit.

## 2. Installation

Windows (PowerShell, Python 3.11 to 3.13):

```powershell
python -m venv .venv-win
.\.venv-win\Scripts\python -m pip install -r backend\requirements.txt
.\.venv-win\Scripts\python -m backend.artifacts --bundle path\to\ciciot2023_artifacts_<run>.zip
.\.venv-win\Scripts\python -m backend.serve
```

Linux:

```bash
python3 -m venv .venv
.venv/bin/pip install -r backend/requirements.txt
.venv/bin/python -m backend.artifacts --bundle path/to/ciciot2023_artifacts_<run>.zip
.venv/bin/python -m backend.serve
```

A virtual environment only works on the operating system that created it. The `.venv`
and `.venv313` folders from a Linux machine cannot run on Windows; create `.venv-win`
there instead. All `.venv*` folders are ignored by Git.

## 3. Settings

All settings are environment variables. Defaults suit a single user on `localhost`.

| Variable | Default | Meaning |
|---|---|---|
| `IIOT_HOST` | `127.0.0.1` | Address Waitress listens on. `0.0.0.0` exposes the app to the network. |
| `IIOT_PORT` | `5001` | Port. |
| `IIOT_THREADS` | `8` | Waitress worker threads. |
| `IIOT_SECRET_KEY` | random, saved in `backend/database/.flask_secret` | Session signing key. Set it explicitly on a server and keep it secret. |
| `IIOT_ALLOW_REGISTRATION` | `true` | Self-registration on the register page. Turn it off on any shared deployment. |
| `IIOT_SECURE_COOKIES` | `false` | Mark the session cookie `Secure` and send HSTS. Enable only when users reach the app over HTTPS. |
| `IIOT_TRUSTED_PROXIES` | `0` | Number of reverse proxies whose `X-Forwarded-*` headers are trusted (usually `1` behind a proxy). |
| `IIOT_LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING`, `ERROR`. |
| `IIOT_LOG_FILE` | unset | Optional log file, rotated at 5 MB with five backups. |
| `IIOT_DATABASE_PATH`, `IIOT_MODEL_DIR`, `IIOT_RESULTS_DIR` | repository folders | Data locations. |
| `IIOT_MAX_UPLOAD_MB`, `IIOT_MAX_UPLOAD_ROWS`, `IIOT_MAX_BATCH_ROWS` | `64`, `200000`, `50000` | Upload limits. |
| `IIOT_INFERENCE_BATCH` | `2048` | Rows per model call and per database transaction. Changes speed only: on 20,000 rows, batch 256 and 2048 gave identical categories and flags. |
| `IIOT_LOGIN_MAX_ATTEMPTS`, `IIOT_LOGIN_LOCKOUT_SECONDS` | `5`, `60` | Sign-in throttling per username and client address. |
| `IIOT_CAPTURE_INTERFACE`, `IIOT_CAPTURE_AUTHORIZED` | unset, `false` | Live capture, see `docs/live-monitoring.md`. |
| `IIOT_PUBLIC_URL` | `http://localhost:<port>` (or `IIOT_HOST`) | Address used in the links of alert emails. Set it to the address users open behind a proxy. |
| `IIOT_ALERT_GATHER_SECONDS`, `IIOT_ALERT_QUIET_SECONDS`, `IIOT_ALERT_MAX_PER_HOUR` | `30`, `900`, `6` | Grouping of alert emails (`backend/alerts.py`). The mail accounts themselves are entered by each account on the Email Alerts page. |

Alert emails leave the server in one of two ways, chosen by each account on the Email Alerts
page. With **Brevo** (the default) the server calls `https://api.brevo.com/v3/smtp/email` over
HTTPS, so only outbound port 443 to `api.brevo.com` must be open; the free Brevo plan sends 300
emails a day. Brevo may block calls from an IP address it has not seen before (Brevo: Security,
Authorised IPs): the test email then reports it with Brevo's link. With **SMTP** the server
connects to the account's mail server (ports 25, 465, 587, 1025 and 2525 only, so the page cannot
be used to probe other services). On Windows the API key and the password are encrypted with DPAPI
for the Windows account that runs the server; a database copied to another computer or account
keeps the settings, and the page asks for the key or password again. On Linux they are stored as
entered: restrict read access to the database file.

Invalid numbers (for example `IIOT_PORT=eighty`) stop the server at start-up with a clear
message instead of failing later.

## 4. Shared deployment checklist

1. Set `IIOT_SECRET_KEY` to a long random value
   (`python -c "import secrets; print(secrets.token_hex(32))"`).
2. Set `IIOT_ALLOW_REGISTRATION=false` and create accounts from the command line:

   ```bash
   python -m backend.manage create-user analyst     # prompts for the password
   python -m backend.manage set-password analyst
   python -m backend.manage list-users
   ```

3. Terminate HTTPS in a reverse proxy (Caddy, nginx or IIS) that forwards to
   `127.0.0.1:5001`, then set `IIOT_SECURE_COOKIES=true` and `IIOT_TRUSTED_PROXIES=1`.
   Keep `IIOT_HOST=127.0.0.1` so only the proxy can reach Waitress. Example Caddyfile:

   ```text
   ids.example.org {
       reverse_proxy 127.0.0.1:5001
   }
   ```

4. Set `IIOT_LOG_FILE` and keep the log: it records sign-ins, failed sign-ins and lockouts,
   registrations, uploads, model reloads, capture start/stop and rejected cross-origin
   requests.
5. Back up `backend/database/iiot.sqlite3` with the server stopped, or with
   `sqlite3 iiot.sqlite3 ".backup backup.sqlite3"` while it runs. The database uses WAL
   mode, so the `-wal` and `-shm` files next to it are part of the live database.
6. Enable live capture only on a network you are authorized to monitor, and read the
   feature-parity limitation in `docs/live-monitoring.md` first.

`backend.serve` logs a warning when it listens on a network address with open registration
or without secure cookies.

## 5. Built-in safeguards

| Safeguard | Where |
|---|---|
| Salted password hashes, generic sign-in errors, per user+address lockout with a bounded table | `backend/routes/auth.py` |
| Signed session cookies: `HttpOnly`, `SameSite=Lax`, optional `Secure`; 8 h or 30 days ("Keep me signed in") enforced by the server per session | `backend/security.py` |
| Cross-site write protection: API `POST` requests whose `Origin`/`Referer` names another site are refused | `backend/security.py` |
| Content-Security-Policy (scripts only from the app plus the hashed theme snippet), `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy`, `no-store` on API responses, HSTS with secure cookies | `backend/security.py` |
| Internal error details logged on the server, never returned to the browser | `backend/app.py` |
| Upload limits, whole-file validation before anything is stored, no half-written batches, bounded memory | `backend/routes/api.py`, `backend/detection/service.py` |
| SQLite WAL mode and a 15 s busy timeout for concurrent capture, upload and dashboard polling | `backend/database/db.py` |
| Model bundle checksums verified before loading; CPU-only inference | `backend/detection/predictor.py` |

## 6. Measured performance

Windows laptop, Python 3.11, TensorFlow 2.21 CPU, `final-02` bundle, database on the project
drive (2026-12-11):

| Check | Result |
|---|---|
| Reload fixture (31 held-out rows) through `POST /api/upload` | categories identical to Kaggle; max relative reconstruction-error delta 3e-6 |
| 50,000-row CSV upload | 16-22 s, all rows stored, 45,161 detections |
| 8 clients polling dashboard, monitoring and history, idle, 100k-150k stored rows | median 13 ms, p95 32-39 ms, no errors |
| Same, during the 50,000-row upload | median 40 ms, p95 310 ms, worst 8.9 s, no errors |

Dashboard aggregates are served from covering indexes and cached until the stored data
changes. The first dashboard request after a restart can take a few seconds on a large
database while SQLite reads the indexes from disk.

## 7. Known limits

* One process. Login throttling and the live monitor live in memory, so run a single
  `backend.serve` process (with threads) rather than several processes.
* SQLite suits one site and a handful of analysts. A larger deployment would need a server
  database, which is outside the approved stack.
* Every account has its own workspace (since 2026-12-18): its dashboard, history, exports,
  alerts and learned normal traffic cover only the CSV files it uploaded and the captures it
  started. The server runs one capture at a time; while one account captures, the others see
  "In use by another account" and cannot stop or change it. There are no roles: every account
  may capture and reload models, so keep registration closed and give accounts only to operators.
* The installed model (`final-03` since 2026-12-13, `final-02` before) was evaluated on a
  row-level split without capture-session isolation (`reportable: false`). Its metrics are for
  development and must not be presented as deployment accuracy.
* The application runs the two-stage rule: a record the autoencoder calls normal is reported
  BENIGN and never reaches the classifier. On the `final-02` test rows that loses 1.1% of all
  attack rows, but 38% to 61% of the Recon, MITM, Web and Brute force rows
  (`docs/model-development.md`, "Decision rule and operating point").
* Live capture is experimental until feature parity with the training CSV generator passes
  (`docs/live-monitoring.md` §4a, `docs/live-feature-diagnosis.md`). Until then live labels
  are a demonstration of the pipeline, not detection results.

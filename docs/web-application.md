# Web Application — Implementation Notes

**Status:** implemented and unit-tested; **not yet verified against real trained models or
live capture**. Read the "Verified / unverified" section before demonstrating.

## 1. Stack

| Layer | Choice |
|---|---|
| Backend | Python 3.12/3.13 + Flask 3.1 |
| Database | SQLite (single file, `backend/database/iiot.sqlite3`) |
| Inference | `backend/detection/predictor.py` (TensorFlow/Keras, CPU only) |
| Frontend | Hand-written HTML, CSS and JavaScript; no build step |
| Charts | Chart.js 4.4.7, bundled at `frontend/assets/vendor/chart.umd.min.js` |
| Graphs | PNGs produced by the training notebooks, served read-only from `results/` |

The React/Vite stack in the original architecture was replaced at the client's request; the
change is recorded in `specs/architecture.md` §7.

## 2. Request flow

```text
Browser --> Flask routes
                |-- pages.py   -> frontend/*.html (server-side session check)
                |-- auth.py    -> users table (salted password hashes)
                |-- api.py     -> detection service
                                   |-- CSV upload  -> pandas chunks -> Predictor -> detections table
                                   |-- live monitor -> PacketCapture -> extract_features -> Predictor
                                   |-- evaluation  -> results/metrics/*.json + results/graphs/*.png
```

`DetectionService` loads exactly one model bundle, keeps it in memory, and remembers a failed
load so the UI can report it instead of retrying TensorFlow on every request.

## 3. Setup

```bash
python3 -m venv .venv
.venv/bin/pip install -r backend/requirements.txt   # use Python 3.12/3.13
.venv/bin/python -m backend.app                      # http://127.0.0.1:5001
```

Install the exported run instead of copying files by hand:

```bash
.venv/bin/python -m backend.artifacts --bundle ~/Downloads/ciciot2023_artifacts_final-01.zip
```

The tool accepts the exported `.zip`, the extracted run folder, or a bare `models/<run-id>`
folder. It verifies every manifest checksum before writing anything, flattens the nine bundle
files (`manifest.json`, `autoencoder.keras`, `ann.keras`, `scaler.joblib`, `feature_schema.json`,
`class_mapping.json`, `threshold.json`, `model_metadata.json`, `reload_fixture.json`) into
`backend/models/`, and copies `results/<run-id>/` subfolders (`metrics`, `graphs`, `dataset`,
`predictions`, `training_history`) into `results/` for the evaluation page. Audit and processed
caches are never copied.

A development run is refused, because its metrics come from a short workflow check. Pass
`--allow-development` only to check that the application works; never for the report.

The dashboard shows "model bundle missing" until all nine files verify.

### Cross-platform operation

The application code is OS-independent: pure-Python Flask + SQLite + TensorFlow CPU inference,
all file paths via `pathlib`, no Unix-only modules, no shell scripts, and the zip importer's
`/`-separated archive names are the portable zip convention rather than a platform assumption.
Every pinned dependency publishes wheels for Linux, macOS (Apple Silicon) and Windows for
Python 3.10-3.13, including `tensorflow==2.21.0` (verified against PyPI). SQLite, the model
bundle (`.keras`, `.joblib`) and the results files are portable across all three systems.

Only the environment around the code differs:

| | Linux | macOS | Windows |
|---|---|---|---|
| Venv executables | `.venv/bin/python` | `.venv/bin/python` | `.venv\Scripts\python` |
| Live capture privilege | `CAP_NET_RAW` (setcap or root) | `sudo` | Administrator prompt |
| Packet capture library | libpcap (built in) | libpcap (built in) | **Npcap** must be installed first |
| Interface names | `eth0`, `wlan0` | `en0` | Npcap names, listed by `python -c "from scapy.config import conf; print(conf.ifaces)"` |

Live capture on Windows therefore needs Npcap (the Wireshark installer offers it) and an
administrator terminal; everything else — CSV upload, evaluation, history, dashboards — runs
identically on all three systems without extra privileges. The secret file and the database
are created automatically on first run on any OS, so a fresh checkout needs no OS-specific
preparation beyond the venv.

Verified end to end on Linux (WSL2). The Windows and macOS paths rest on the dependency-wheel
check and the code audit above; they have not been executed.

### Environment variables

| Variable | Default | Purpose |
|---|---|---|
| `IIOT_SECRET_KEY` | random key persisted in `backend/database/.flask_secret` | Flask session signing |
| `IIOT_DATABASE_PATH` | `backend/database/iiot.sqlite3` | SQLite file |
| `IIOT_MODEL_DIR` | `backend/models` | exported artifact bundle |
| `IIOT_RESULTS_DIR` | `results` | metrics and graphs |
| `IIOT_MAX_UPLOAD_MB` | `64` | upload size limit |
| `IIOT_MAX_UPLOAD_ROWS` | `200000` | row limit for a CSV upload |
| `IIOT_CAPTURE_INTERFACE` | empty | interface pre-filled on the monitoring page |
| `IIOT_CAPTURE_AUTHORIZED` | `false` | must be `true` before capture can start |
| `IIOT_CAPTURE_WINDOW` | `10` | packets per window (official extractor uses 10) |
| `IIOT_CAPTURE_WINDOW_SECONDS` | `5` | flush a partial window after this long |

No secret is committed. The generated session key is written with `0600` permissions and is
ignored by Git.

## 4. Pages

| Route | File | Purpose |
|---|---|---|
| `/login` | `index.html` | sign in |
| `/register` | `register.html` | create account |
| `/dashboard` | `dashboard.html` | detection KPIs, processing-time activity, attack breakdown, recent detections and system status |
| `/upload` | `upload.html` | CSV upload, preview, download predictions |
| `/evaluation` | `evaluation.html` | held-out metrics, class-wise report, 13 training graphs, provenance |
| `/monitoring` | `monitoring.html` | start/stop capture, packet counters, live error chart |
| `/detection` | `detection.html` | per-window feed with probabilities and network metadata |
| `/history` | `history.html` | filtered, paginated archive and CSV export |
| `/about` | `about.html` | architecture, class mapping, limitations, run instructions |

## 5. API

| Method | Endpoint | Notes |
|---|---|---|
| POST | `/api/auth/register`, `/api/auth/login`, `/api/auth/logout` | JSON or form body |
| GET | `/api/auth/session` | current user |
| GET | `/api/health` | unauthenticated readiness: model bundle and capture authorization |
| GET | `/api/model/status`, POST `/api/model/reload` | bundle state |
| GET | `/api/dashboard` | summary, processing-time activity, attack categories, recent detections and system status |
| POST | `/api/upload` | multipart `file`; returns counts + first 100 results |
| GET | `/api/batches/<id>/predictions.csv` | download one batch |
| GET | `/api/detections` | filters `category`, `status`, `limit`, `offset` |
| GET | `/api/detections/export.csv` | download filtered archive |
| POST | `/api/monitoring/start`, `/stop`; GET `/status` | capture control and counters |
| GET | `/api/evaluation`, `/api/evaluation/report.csv` | saved metrics and downloadable report |
| GET | `/api/graphs/<folder>/<file>` | PNG from `results/graphs` or `results/dataset` |

All routes except health, login, register and the static pages require a session. API
authentication failures return JSON `401`, never an HTML login page.

## 6. Database schema

- `users(id, username UNIQUE COLLATE NOCASE, password_hash, created_at)`
- `batches(id, user_id, mode CHECK('csv','live'), filename, rows, duration_ms, created_at)`
- `detections(id, batch_id, traffic_status, predicted_category, detection_status,
  reconstruction_error, threshold, confidence, source_ip, destination_ip, protocol,
  inference_ms, detected_at, detail_json)`

`detail_json` keeps the full predictor payload (including class probabilities) so the detail
panel reads stored output rather than recomputing it.

Dashboard counters: total flows, normal, anomalous, and **detected attacks** — the last one
requires `traffic_status = 'ANOMALY'` *and* a non-BENIGN category, matching the inference
contract in `specs/model-development.md` §7.

## 7. Verified / unverified

**Verified in this environment (Python 3.12.13 venv, real `final-01` bundle, CPU inference):**

- 48 tests pass: `.venv/bin/python -m unittest discover -s tests` — 15 backend, 19
  model-development, 6 artifact-import, 3 operating-point and 5 feature-parity tests
- artifact import covers checksum verification, development-run refusal, zip extraction without
  the audit cache, flat bundle plus results layout, bundle without results, missing source
- login / registration / logout / session guard / page redirects
- CSV upload validation (missing columns, empty file, wrong extension), chunked reading,
  persistence, counts, batch download, history filters, CSV export
- capture authorization refusal and interface validation
- feature extraction produces finite values in schema order and reports missing schema names
- all pages and static assets return `200` from a running Flask process; `/api/health`
  reports `models_available: false` when no bundle is installed
- with the real `final-01` bundle installed: `/api/health` reports `models_available: true`,
  `python -m training.utils --models backend/models --results results` verified 31 held-out
  fixture rows on CPU, and a 300-row CICIoT2023 sample uploaded through Flask returned real
  predictions (294 anomalies, 196 ms)

- all nine pages rendered in headless Chrome at 1440x1000 against the running server:
  sidebar/topbar shell, dashboard stat cards and both charts, upload form, evaluation tables
  and 16 graphs, monitoring panels, detection feed with pagination, history with filters and
  paging, about page, login and register cards (autofocus lands on the username field)
- no console error, page error or failed request on any page once `/assets/favicon.svg` was
  added; the browser no longer requests a missing `/favicon.ico`
- the monitoring panels show captured windows only: uploaded CSV batches are excluded from
  `timeline`/`live_monitor_stats` (`test_monitoring_panels_ignore_uploaded_csv_batches`)

**Not verified:**

- Live capture on a real interface (needs root and an authorized network); every monitoring
  panel was rendered with zero captured windows
- The UI at phone and tablet widths: only 1440x1000 was rendered
- Interactive flows were exercised through the API, not by clicking the pages: upload and
  prediction were tested over HTTP, and the pages were only rendered and inspected
- TensorFlow on the target laptop; the app imports it lazily, so a missing TensorFlow only
  disables prediction
- The pinned stack is installed and exercised here: `.venv` runs Python 3.12.13 with
  TensorFlow 2.21.0 and Keras 3.13.2, matching the export environment. The system Python 3.14
  has no TensorFlow wheels, so always call the app and tests through `.venv/bin/python`.
- Windows: the code paths are written for it but nothing was executed on Windows here.

## 8. Demonstration checklist (fill in only what actually runs)

1. Start the server, register, sign in.
2. Upload a CSV of CICIoT2023 feature rows; confirm counts and download the predictions.
3. Open the dashboard; confirm the totals match the uploaded file.
4. On an authorized interface, start monitoring, replay benign traffic, then replay a labelled
   attack capture; confirm new rows appear within the polling interval.
5. Show the stored history, the alert rows, and the evaluation graphs.
6. State clearly that the live representation is experimental until the parity experiment in
   `docs/live-monitoring.md` passes.

Demo tip on a laptop without a physical test network: capture on the loopback interface
(`IIOT_CAPTURE_INTERFACE=lo`) while replaying packets you are authorized to send. We cannot
promise the model will classify those windows as expected — that is the open feature-parity
risk, not something to script around.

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
.venv/bin/pip install -r backend/requirements.txt   # Python 3.11-3.13
.venv/bin/python -m backend.serve                    # production server, http://127.0.0.1:5001
.venv/bin/python -m backend.app                      # Flask development server
```

`backend.serve` runs the same app under Waitress with the hardening described in
`docs/deployment.md` (settings, HTTPS proxy, closed registration, logging, backups). On Windows
the commands are identical with `.venv-win\Scripts\python` (verified on Python 3.11.4).

Install the exported run instead of copying files by hand:

```bash
.venv/bin/python -m backend.artifacts --bundle ~/Downloads/ciciot2023_artifacts_<run>.zip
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
| `IIOT_CAPTURE_GROUPING` | `conversation` | `conversation` groups packets per pair of addresses before windowing (one device per window); `interface` windows consecutive packets |
| `IIOT_SIMULATOR_ENABLED` | `false` | shows the loopback-only device simulator on the monitoring page (`simulator/README.md`) |

No secret is committed. The generated session key is written with `0600` permissions and is
ignored by Git.

## 4. Pages

| Route | File | Purpose |
|---|---|---|
| `/login` | `index.html` | sign in |
| `/register` | `register.html` | create account |
| `/dashboard` | `dashboard.html` | security overview with a source and period selector, six KPI cards (§14), network activity over the selected time, detection outcomes, suspicious-activity trend, attack categories, most affected devices, recent detection alerts and system status (§14) |
| `/upload` | `upload.html` | CSV upload, preview, download predictions |
| `/evaluation` | `evaluation.html` | held-out metrics, class-wise report, 13 training graphs, provenance |
| `/monitoring` | `monitoring.html` | interface picker, start/stop capture, packet counters, device filter, traffic breakdown over time, packets per second by device, protocol mix, suspected attacks per device, device cards, anomaly-score chart, simulated-device controls (when enabled) |
| `/detection` | `detection.html` | Attack Detection & History: filtered, paginated list of every stored prediction, filtered CSV export, anomaly-score evidence chart, selected-record detail with class probabilities |
| `/history` | (redirect) | merged into `/detection` on 2026-12-11; the old address redirects there |
| `/about` | `about.html` | architecture, class mapping, limitations, run instructions |

## 5. API

| Method | Endpoint | Notes |
|---|---|---|
| POST | `/api/auth/register`, `/api/auth/login`, `/api/auth/logout` | JSON or form body |
| GET | `/api/auth/session` | current user |
| GET | `/api/health` | unauthenticated readiness: model bundle and capture authorization |
| GET | `/api/model/status`, POST `/api/model/reload` | bundle state |
| GET | `/api/dashboard` | summary, scope-aware activity buckets, attack categories, recent detections, KPI figures and system status; optional `source` (`all`, `csv`, `live`, `simulated`) and `range` (`1h`, `24h`, `all`) limit the stored records it covers (§14) |
| POST | `/api/upload` | multipart `file`; returns counts + first 100 results |
| GET | `/api/batches/<id>/predictions.csv` | download one batch |
| GET | `/api/detections` | filters `category`, `status`, `limit`, `offset` |
| GET | `/api/detections/export.csv` | download filtered archive |
| POST | `/api/monitoring/start`, `/stop`; GET `/status` | capture control and counters; `/status` also returns `traffic` (per-device and per-protocol counters) and `simulator` |
| GET | `/api/monitoring/interfaces` | interfaces the server can capture on: id, name, description, address, loopback |
| POST | `/api/simulator/start`, `/stop`, `/attack`, `/attack/stop` | device simulator control; `403` unless `IIOT_SIMULATOR_ENABLED=true` |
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

- 49 tests pass: `.venv/bin/python -m unittest discover -s tests` — 16 backend, 19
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
  sidebar/topbar shell, dashboard stat cards and 24-hour activity chart, upload form, evaluation tables
  and 16 graphs, monitoring panels, detection feed with pagination, history with filters and
  paging, about page, login and register cards (autofocus lands on the username field)
- no console error, page error or failed request on any page once `/assets/favicon.svg` was
  added; the browser no longer requests a missing `/favicon.ico`
- the monitoring panels show captured windows only: uploaded CSV batches are excluded from
  `timeline`/`live_monitor_stats` (`test_monitoring_panels_ignore_uploaded_csv_batches`)
- the monitoring device picker and per-device charts (§9) were checked with a stubbed DOM
  and Chart.js against the real 60-row payload from the captured database: "All devices"
  reproduces the previous aggregate view, one selected device filters every chart, ranking
  list and the latest-batches table, and two selected devices produce one bar group per
  device per bucket in the outcomes chart (six datasets, per-device stacks) and one series
  per device in the reconstruction-error scatter
- those multi-device chart configurations also render in headless Chrome with the vendored
  Chart.js build: stacked per-device bars over the real time buckets, per-device scatter
  series plus cutoff line, and the outcome legend toggles one outcome across all selected
  devices — all with no console errors

**Not verified:**

- Live capture on a real interface (needs root and an authorized network); every monitoring
  panel was rendered with zero captured windows
- The monitoring page itself was not driven in a logged-in browser after the device-picker
  change: the picker and multi-series charts were verified through the stubbed harness and
  a standalone headless render (above), not by clicking the live page
- The UI at phone and tablet widths: only 1440x1000 was rendered
- (Historical, before 2026-12-11: the error-vs-cutoff timeline, the per-source chart and
  `/api/dashboard/sources` named here were removed, see §11.) The dashboard's outcome doughnut,
  attack-category bar chart, error-vs-cutoff timeline and
  per-source error chart were run against real `/api/dashboard` and `/api/dashboard/sources`
  payloads (from the captured database in this checkout) and an empty payload with a stubbed
  DOM and Chart.js: the expected series are built, deselecting a source drops its line and
  refetches with `source=`, and an empty selection shows the explanation instead of a blank
  canvas. None of them have been rendered in a browser since they were added
- The per-source chart has never been fed by a running capture: the stored windows it was
  checked against come from the earlier capture session in `backend/database/iiot.sqlite3`,
  and source addresses are recorded per window, not per device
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

## 9. Monitoring device selection and chart language (specified 2026-12-10)

The monitoring page plots the last 60 captured windows. Every window stores the source
address of its first packet; that address is what the UI calls a **device**. Addresses are
recorded per window, not per physical device — a chip shows whatever address sent those
packets. The device picker is derived client-side from the existing
`GET /api/monitoring/status` payload; no new endpoint is required.

### 9.1 Device selection

- The picker lists every distinct `source_ip` in the current payload with its batch count,
  plus an "All devices" chip. "All devices" is the default and reproduces the previous
  aggregate view exactly.
- A selection filters everything the payload feeds: the outcomes-over-time chart, the
  reconstruction-error scatter, the category/protocol/device rankings and the
  latest-batches table. The packets-per-second chart samples the capture's packet counter
  and is not per-device; it stays unfiltered and its note says so.
- A selection survives polling while at least one of its addresses is still present in the
  payload; when none are, the page falls back to "All devices".

### 9.2 Multi-series rendering

- Outcomes over time: with "All devices" or one device, bars stack by outcome as before
  (filtered to the selection). With two or more devices selected, the chart draws one
  bar group per device per time bucket — bars of one device stack together, colours stay
  the three outcome colours — so each selected device is its own series. The legend keeps
  the three outcome labels; the tooltip names the device and the outcome.
- Reconstruction-error scatter: with a device selection the points split into one series
  per device (colour per device, marker shape per outcome as before). With "All devices"
  it stays one mixed series with outcome colours, as before.

### 9.3 Chart language

User-facing copy on the monitoring page uses plain language and defines its terms where
they first appear. A **window** is called a "packet batch" in headings, subtitles and
badges; the definition ("up to 10 packets or up to 5 seconds of traffic") appears once on
the page.

On 2026-12-11 the project owner asked for the monitoring wording to match the dashboard's
plain-language vocabulary. The page now uses the same terms as the dashboard and the
detection page: **anomaly score** (the autoencoder's reconstruction error, defined where it
first appears), **cutoff**, **attack type**, **classifier**, and the results **Normal**,
**Needs review** and **Suspected attack**.

| Original (before 2026-12-10) | 2026-12-10 | Now (2026-12-11) |
|---|---|---|
| "Detection outcomes over time" | "Traffic checks over time" | "Traffic breakdown over time" |
| "Windows per 1 min of prediction processing time (UTC)" | "Packet batches checked per minute (UTC)" | "Packet batches checked per <interval> (IST), sorted into normal, suspected attack, or needing review." |
| "Latest windows" | "Latest packet batches" | unchanged; columns are "Processed (IST)", "Result", "Attack type" |
| "Capture rate" | "Packets per second" | unchanged |
| "Model evidence · Reconstruction error" | "How abnormal each batch looks" | "How unusual each batch looks · Anomaly score" |
| "Predicted attack categories" | "Attack types in flagged batches" | "Attack types detected" |
| "Protocols on first packets" | "Protocols in captured batches" | unchanged |
| "First source IPs in flagged windows" | "Devices in flagged batches" | unchanged |
| "Last 60 windows" (badges) | "Last 60 batches" | unchanged |
| "Unclassified anomaly" (result) | unchanged | "Needs review" |
| "Suspected intrusion" (result) | unchanged | "Suspected attack" |
| "Model cutoff", "Raw error (MSE)", "Error ÷ cutoff" | unchanged | "Cutoff", "Raw anomaly score", "Anomaly score ÷ cutoff" |
| "N predicted attacks" (counts) | unchanged | "N suspected attacks" |

Plain language must still not strengthen claims. The dashboard's summary says "Attack", but
a live batch is labelled **"Suspected attack"** (the dashboard's own wording for a single
record), because live predictions are experimental. The experimental-live-prediction warning
is unchanged. The note under the anomaly-score chart no longer says "above 1× was flagged":
under `ann_primary` a score above the cutoff only means the batch looks unusual, and the
classifier still decides the attack type.

**Later on 2026-12-11: two-stage rule and the client's field names.** The client's requirement
document names the fields every result must show, and the decision rule returned to two-stage
(`specs/architecture.md` §15). All pages therefore use **reconstruction error** (was "anomaly
score"), **detection threshold** (was "cutoff"), **prediction confidence** (was "classifier
confidence") and **unclassified anomaly** (was "needs review"). "Suspected attack" and the
packet-batch vocabulary are unchanged. The note under the reconstruction-error chart now says
what the rule does: a batch above 1× the threshold is an anomaly and is passed to the ANN
classifier, which names the attack type. The dashboard's four counters were the ones the client
lists (total records processed, normal traffic, anomalous traffic, detected attacks); the six
KPI cards of §13 replaced them the same day and keep all four totals visible. A
"Model performance" panel shows the saved held-out metrics of the two-stage system with their
run and record count. The classes formerly shown as SPOOFING and MIRAI are MITM and MALWARE.

### 9.4 Acceptance criteria

1. With "All devices" active, every chart, list and table shows the same numbers as
   before this section, from the same payload (regression-free).
2. With exactly one device selected, every chart, list and table counts only that
   device's batches.
3. With two or more devices selected, the outcomes chart draws one bar group per device
   per bucket and the error scatter draws one series per device.
4. The picker lists exactly the distinct source addresses present in the payload with
   their counts, and a selection survives polling while its addresses remain present.
5. Every heading, subtitle and badge follows §9.3; "window" appears in user-facing copy
   only together with its definition.
6. `monitoring.js` passes `node --check`, the backend test suite still passes, and the
   page renders with no console errors in a headless browser.

## 10. Display time zone: IST everywhere (decided 2026-12-11)

The project owner decided that every page shows **India Standard Time (UTC+05:30)**.

- **Storage is unchanged.** `detections.detected_at`, batch times, capture status times and
  model metadata stay in UTC ISO 8601. Only display, export and hourly grouping use IST.
- **Pages.** `frontend/assets/js/common.js` defines `DISPLAY_TIME_ZONE = 'Asia/Kolkata'` and
  the shared formatters `formatTime` ("10 Dec 2026, 22:56:38 IST"), `formatClock`
  ("22:56:38") and `displayTimeFormat`. Every page, chart axis, tooltip, table, the top-bar
  clock and the notification list use them. Table columns say "(IST)" in the header, so their
  cells omit the label. The format is day-month with a 24-hour clock, so dates such as
  "10/12/2026" can no longer be misread.
- **Chart buckets.** Time buckets start on the IST clock (`displayBucketStart`). The
  dashboard's 24-hour processing chart is grouped by IST hour on the server
  (`db.processing_activity`); each `hour` value is the UTC instant at which that IST hour
  starts.
- **CSV exports.** `/api/detections/export.csv` and `/api/batches/<id>/predictions.csv` write
  `detected_at` in IST with its offset, e.g. `2026-12-10T22:56:38+05:30` (seconds precision).
- **Backend constant.** `DISPLAY_TIMEZONE` in `backend/config.py` is a fixed UTC+05:30 offset.
  IST has no daylight saving, and a fixed offset needs no time-zone database (Windows Python
  ships without one). Keep the two constants in step.
- Not converted: server log lines (they use the computer's clock) and the raw metric files
  under `results/` (they are saved training outputs).

## 11. Detection and History merged; anomaly-score charts moved (decided 2026-12-11)

**One page for stored predictions.** `Attack Detection` and `Attack History` showed the same
table. They are now one page, `/detection` ("Attack Detection & History",
`frontend/detection.html` + `frontend/assets/js/detection.js`). `frontend/history.html` and
`frontend/assets/js/history.js` were deleted, and `/history` redirects to `/detection`.

The merged page keeps every feature of both:

- Result and attack-type filters (applied as soon as they change), record count, 25 rows per
  page, refresh every 6 seconds with the selection kept.
- "Download CSV" follows the active filters.
- Ten columns: ID, Time (IST), Traffic status, Predicted category, Reconstruction error,
  Threshold, Confidence, Source, Destination, Protocol. These are the per-flow fields of the
  client's requirement document. *Traffic status* is Normal or Anomaly (the autoencoder's
  result); an anomaly the classifier calls BENIGN is marked "unclassified" next to its
  category. (Until the two-stage rule returned on 2026-12-11 the table had nine columns, with
  "Result" as Normal, Attack or Needs review and no threshold column.)
- The table scrolls inside its card with a fixed header, so the evidence chart and the
  selected record stay close to the list. Rows can be selected with the mouse or with
  Enter/Space.

**Reconstruction-error charts.** They were moved off the overview while the `ann_primary` rule
was in force (the classifier decided every record and the autoencoder score was supporting
evidence). Under the two-stage rule the error decides normal or anomaly again; the charts stay
where they are, next to the records they explain:

| Before (dashboard) | Now |
|---|---|
| "How unusual each record looks" (latest 60 records, any source) | `/detection`, "How unusual each listed record looks": the same chart for the records in the list (same filters and page), next to the selected record. Clicking a point selects that record. The chart is created once and updated in place. |
| "How unusual each device's traffic looks" (one line per captured source) | Removed from the dashboard. The per-device view is the evidence chart on `/monitoring` ("How abnormal each batch looks"), which already draws one series per selected device. |

Held-out reconstruction-error graphs (`reconstruction_errors.png`, `threshold.png`,
`normal_anomaly.png`) were already on `/evaluation` and are unchanged.

**Unused server responses removed (2026-12-11).** With those two charts gone, nothing used
the `timeline` field of `/api/dashboard` or the `/api/dashboard/sources` endpoint. Both were
removed, together with the queries behind them (`db.timeline`, `db.observed_sources`,
`db.source_series`) and the endpoint's test. The monitoring page's own data
(`db.live_timeline` in `/api/monitoring/status`) is unchanged.

## 12. Device charts, interface picker and simulated devices (2026-12-11)

**Interface picker.** The monitoring page lists the server's capture interfaces by their
friendly name, address and a "test environment" mark for loopback
(`GET /api/monitoring/interfaces`). Typing a name is no longer needed. Nothing is preselected
unless `IIOT_CAPTURE_INTERFACE` is set, so starting a capture stays a deliberate choice.

**Four device views**, all fed by `traffic` in `GET /api/monitoring/status` (server-side
counters of the current or last capture, `docs/live-monitoring.md` §6.2):

| View | Type | Shows |
|---|---|---|
| Packets per second by device | multi-series line, last 5 minutes, one point per 2 s | the five busiest devices, the rest as "Other devices" |
| Protocol mix over time | stacked area, last 5 minutes | packets per second by TCP, UDP, ICMP, ARP, Other |
| Suspected attacks per device | stacked horizontal bars, this capture | batches the classifier gave an attack type, per sending device, split by attack type (top 8) |
| Devices in this capture | one card per local device | active dot, one-minute trend line, packets sent, batches checked, suspected attacks, needs review, times targeted, last result, last packet time |

The three charts are created once and updated in place (`chart.update('none')`), and a device
keeps its colour on every chart while the page is open.

**Removed because the device views replace them:** the browser-sampled "Packets per second"
chart (lost on reload, not per device) and the "Protocols in captured batches" and "Devices in
flagged batches" lists (first packet of the last 60 batches only). "Capture rate" in the header
now comes from the server counters. The device filter chips still filter the batch chart, the
latest-batches table, the attack-type list and the anomaly-score chart; §9.1 and §9.2 otherwise
stand, minus the two removed lists.

**Simulated devices.** With `IIOT_SIMULATOR_ENABLED=true` the page shows
"Simulated devices · test environment": start and stop the simulated devices, choose an
attacker and a target, and start a port scan, UDP flood or connection flood. A loopback capture
shows the badge "Simulated devices · test environment" and is stored with
`batches.origin = 'simulated'`; the dashboard lists such records as "Simulated devices (test)".
See `simulator/README.md`.

**Known limits.** With "All sources" selected, dashboard totals count simulated batches
together with CSV and live ones; the source selector of §13 separates them.
The device counters are in memory and are cleared by a restart or a new capture. Live labels
remain experimental: normal simulated traffic is still never labelled BENIGN, for the reasons
measured in `docs/live-feature-diagnosis.md`.

## 13. Dashboard overview: source and period selector, six KPI cards (2026-12-11)

Superseded later the same day by §14, which reshaped the cards, charts and status panel
described here. The selector, the scope handling and the `kpis`/`scope` API fields are
unchanged by §14; this section remains the record of the approval that introduced them.

The project owner specified six KPI cards for the top of the dashboard and approved the
corrections in the "Shows" column. They replace the four counters that stood there.

| Card | Shows | Source |
|---|---|---|
| Devices seen | Local-network addresses (private, loopback or link-local) that sent or received a stored record, and how many of them sent a record classified as an attack. There is no device registry, so this is not "registered devices". Internet hosts, multicast and broadcast addresses are not counted. Records without addresses (most CSV rows) show "—" | `db.device_addresses`, filtered with `is_local_address` |
| Records analyzed | Stored records and the time of the latest one. A record is one CSV row or one captured batch of up to ten packets, so the card does not say "packets" | `summary.total`, `summary.last_detection` |
| Normal traffic | Records the autoencoder kept as normal, with their share of the records | `summary.normal` |
| Malicious traffic | Anomalies the classifier named as an attack, with their share. The line below gives the anomalous total and the anomalies left unclassified | `summary.attacks`, `summary.anomalous`, `summary.unclassified` |
| Attacks detected | Attack events and the most frequent attack type | `db.attack_events` |
| Detection accuracy | Accuracy of the two-stage system over all eight classes on the held-out test records, with the tag "Test data" | `hybrid_metrics.json` through `/api/evaluation`: the same figure as the "Model performance" panel. It adds "Development result" while the run's split is `reportable: false` |

**Attack event.** Many records can belong to one attack, so "Attacks detected" groups them:
attack records of one attack type from one source address that follow each other within
60 seconds (`db.ATTACK_EVENT_GAP_SECONDS`) are one event. Records without a source address
are grouped per upload, so one CSV file gives at most one event per attack type. The card's
tooltip states the rule.

**Selector.** Source: All sources, CSV upload, Live capture, Simulated. Period: Last hour,
Last 24 hours, All time. The page requests `GET /api/dashboard?source=…&range=…`; without
parameters the answer covers every source and all time, and an unknown value is answered
with `400`. The answer names the applied scope in `scope` and carries the device, source and
event figures in `kpis`.

- Follows the selector: five KPI cards, traffic breakdown, attack types and recent attack
  alerts. The buttons of the source selector show each source's record count for the period.
- Follows the source only: the 24-hour activity chart (24 hours up to the latest record of
  that source).
- Does not follow it: the accuracy card and the "Model performance" panel (saved benchmark
  results), system status, and the alert bell.

A period starts on a whole minute, so "last hour" covers 60 to 61 minutes. The selection is
not remembered between page loads.

**The client's four totals** (requirement document, section 5): total records is "Records
analyzed", normal is "Normal traffic", anomalous is the bold figure on the "Malicious traffic"
card and the two parts in the traffic breakdown, detected attacks is "Malicious traffic"
(records) and "Attacks detected" (events).

**Storage.** The scoped queries read one covering index, `idx_detections_scope`; a database
created earlier gains it at the next start. No table or column changed. Measured on a copy of
the project database (32,637 records) on the development laptop: the recent-alerts query fell
from 1.1 s to under 10 ms; a full answer for all sources and all time takes about 1 to 1.4 s
when the stored data has changed and 15 to 45 ms otherwise.

**Checked.** `tests/test_dashboard_overview.py` (scope by source and by period, event
grouping, device counting, rejected parameters, index added to older databases). Rendered in
headless Edge against a copy of the project database: light and dark theme; widths 1920
(six cards in a row), 1536 and 1366 (three), 820 (two) and 390 (one); every source and period.
The three sources add up to the total (155 + 32,043 + 439 = 32,637).

**Known limits.** The cards count what is stored. With the installed models nearly every live
record is classified as an attack (`docs/live-feature-diagnosis.md`), so the present figures
say nothing about the monitored network. "Devices seen" counts addresses, not physical
devices. Numbers follow the browser's locale (an Indian locale shows 8,35,884).

## 14. Dashboard refined into a security overview (2026-12-11)

The project owner supplied a dashboard improvement specification the same day. It keeps the
page a summary — Real-Time Monitoring observes, Model Evaluation validates — and removes the
benchmark figures that duplicated the evaluation page.

### KPI cards (six)

| Card | Shows | Source |
|---|---|---|
| Devices observed | Distinct local-network addresses in the scoped records, and how many sent traffic classified as an attack. No device registry exists, so this is not "registered devices" | `kpis.devices`, `kpis.attack_source_devices` |
| Records analyzed | Stored records in scope and the time of the latest one. A record is one CSV row or one captured batch of up to ten packets | `summary.total`, `summary.last_detection` |
| Detected attack events | Attack records grouped into events (same rule as §13: one device, one attack type, at most 60 seconds between records; CSV records group per upload) | `kpis.attack_events` |
| Unclassified anomalies | Anomaly records the classifier left as BENIGN. The unit is named: records | `summary.unclassified` |
| Affected devices | Distinct local-network addresses that appear in flagged records (classified attacks and unclassified anomalies, as source or destination). Association means appearance, never a confirmed role or compromise; records without addresses show "—" | new `kpis.affected_device_count` |
| Anomaly rate | `(classified attack records + unclassified anomaly records) / analyzed records × 100`, shown as N/A when no records were analyzed. Events are never divided by records | `summary.anomaly_rate` (equals `summary.anomalous / summary.total`; the two anomaly outcomes are mutually exclusive) |

The normal-traffic and malicious-traffic cards (with their meter bars) and the
"Detection accuracy" card were removed: the first two repeated the Detection outcomes chart,
the third was a saved benchmark, not an operational metric. The "Model performance" panel is
gone with them; Model Evaluation keeps showing the same figures, and the Dashboard no longer
requests `/api/evaluation` at all.

### Charts (five)

1. **Network activity over time** — a line chart of records analyzed per time bucket, visible
   without expanding anything. The bucket width follows the selected period: 5 minutes for
   the last hour, 1 hour for the last 24 hours, and for all time the smallest width that
   keeps the chart at most 60 buckets (5 minutes → hour → day → week). Every bucket is a
   processing time: for a CSV upload that is when the file was analyzed, not when the
   traffic was originally observed, and the chart note says so.
2. **Detection outcomes** — horizontal bars on a linear axis with one compact
   row per outcome beside them (name, one-line meaning, count · share) and the total
   in the tooltip. The doughnut it replaced hid the minority outcomes: with live
   traffic attacks are ~99.9% of records, so Normal and Unclassified became
   sub-pixel slivers in the ring. `minBarLength: 3` keeps each small outcome a
   visible anchor while the dominant bar keeps its true length, and every bar
   carries its exact count and share, so no value is misrepresented.
3. **Suspicious activity trend** — new stacked bars of classified attack records and
   unclassified anomaly records per bucket, on the same buckets as chart 1. Normal records
   are excluded so small suspicious counts stay readable.
4. **Detected attack categories** — the horizontal bars of §13, with the denominator named
   (share of classified attack records) and an empty state that says unclassified anomalies
   are not attack classes.
5. **Most affected devices** — new horizontal bars of the top ten local addresses by flagged
   records they appear in. Deferred, not fabricated: with no addresses in scope the panel
   says the records carry none.

### API change

`GET /api/dashboard?source=…&range=…` returns the same fields as before except:

- `activity` is now `{"bucket_seconds": width, "buckets": [{"start", "normal",
  "unclassified", "attacks"}, …]}` and covers the selected period (previously a fixed list
  of 24 IST hours ending at the latest record, source-scoped only).
- `kpis` adds `affected_device_count` and `affected_devices` (the top ten addresses with
  their flagged-record counts).

The buckets are IST-aligned in `backend/database/db.py` (`processing_activity`); the
per-address flagged counts come from the new `db.flagged_records_by_address`, filtered with
`is_local_address` like the device count. No endpoint was added or removed.

### Engineering

- Charts are Chart.js instances reused across polls: ordinary updates replace labels and
  datasets in place and call `chart.update('none')`; only a theme switch rebuilds them (the
  colors live in the datasets). Verified in the browser: the traffic chart keeps its instance
  id across 5-second polls and changes it after a theme switch.
- The legacy `/api/detections?status=ANOMALY&limit=10` fallback (a backend started before
  the scoped feed existed) is now guarded by the scope version, so a stale fallback cannot
  overwrite newer scoped results, and it is labelled as covering every source and period.
- Freshness is tracked separately: "last processed record" (latest `detected_at` in scope)
  and "dashboard refresh" (the last successful poll) in System status, and the activity
  card's badge shows the refresh time or `last update … · refresh failed` while keeping the
  last valid data on screen.
- System status keeps model availability, capture state (with capture errors), the two
  timestamps and the monitoring/upload links; the detection threshold and input feature count
  moved off the Dashboard (they remain on the monitoring and evaluation pages).
- Recent alerts were renamed "Recent detection alerts" (they include unclassified
  anomalies); each group now shows the observed addresses with their roles, a time span when
  the records span more than one second, and a "What to check" that never suggests blocking
  or restarting industrial equipment automatically.

### Checked

`tests/test_dashboard_overview.py` (scope by source and period, event grouping, device
counting, rejected parameters, older databases) plus new tests: activity bucket widths per
range (5-minute buckets for 1h, hourly for 24h, adaptive for all time) and affected-device
counting (unclassified anomalies count, internet hosts excluded, one record naming the same
address twice counts once, ten-address chart cap, CSV records associate no device);
`tests/test_backend.py` activity shape test rewritten for the new contract. All 118 tests
pass. Rendered in headless Chrome against a throwaway seeded database: all six KPI values
matched the seeded figures exactly (125 records, 7 devices, 7 events, 6 unclassified,
5 affected devices, 17.60% anomaly rate), every source and period combination, chart
instance reuse across polls, theme switch, recent-alert evidence, no console errors, and
zero horizontal overflow at widths 1920, 1366, 820 and 390.

### Known limits

- No device registry or stable event identifiers exist: devices are addresses, and alert
  groups are display summaries, not incident records.
- With the installed models nearly every live record is classified as an attack
  (`docs/live-feature-diagnosis.md`), so the counts describe model output, not network
  health.
- Attack-event grouping is a rule, not human confirmation, and CSV uploads give at most one
  event per attack type.

# Web Application — Implementation Notes

**Status:** implemented and in use with the installed `final-03` model on Windows, with CSV
uploads, the simulated test environment and a real Wi-Fi network. Read the "Verified /
unverified" section (§7) before demonstrating. Sections 9 onwards are dated change records;
a later section supersedes an earlier one.

## 1. Stack

| Layer | Choice |
|---|---|
| Backend | Python 3.11–3.13 + Flask 3.1 |
| Database | SQLite (single file, `backend/database/iiot.sqlite3`) |
| Inference | `backend/detection/predictor.py` (TensorFlow/Keras, CPU only) |
| Frontend | Hand-written HTML, CSS and JavaScript; no build step |
| Charts | Chart.js 4.4.7, bundled at `frontend/assets/vendor/chart.umd.min.js` |
| Graphs | PNGs produced by the training notebook, served read-only from `results/` |

The React/Vite stack in the original architecture was replaced at the client's request.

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

The start scripts `run.ps1` (Windows) and `run.sh` (Linux) do all of the following, including
the installation of the model zip; see the README. The manual steps are:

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

Live capture on Windows therefore needs Npcap (the Wireshark installer offers it), installed
with loopback support for the test environment. An administrator terminal is needed only when
Npcap was installed with "Restrict Npcap driver's access to Administrators only"; `run.ps1`
reads these Npcap settings at start and prints a note only when one of them stands in the way
(corrected 2026-12-18; it used to warn about every non-administrator start); everything else — CSV upload, evaluation, history, dashboards — runs
identically on all three systems without extra privileges. The secret file and the database
are created automatically on first run on any OS, so a fresh checkout needs no OS-specific
preparation beyond the venv.

Verified end to end on Windows (the project laptop) and, in an earlier version, on Linux
(WSL2). macOS rests on the dependency-wheel check and the code audit above; it has not been
executed.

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
| `IIOT_SIMULATOR_ENABLED` | `false` | shows the loopback-only device simulator on the monitoring page (§12) |

No secret is committed. The generated session key is written with `0600` permissions and is
ignored by Git.

## 4. Pages

| Route | File | Purpose |
|---|---|---|
| `/login` | `index.html` | sign in |
| `/register` | `register.html` | create account |
| `/dashboard` | `dashboard.html` | security overview with a source and period selector, six KPI cards (§14), traffic and flagged records over the selected time, traffic outcomes with the attack types, records by verdict and protocol, how unusual the traffic was, busiest connections, devices on the network, recent detection alerts and system status (§14, §23) |
| `/upload` | `upload.html` | CSV upload, preview, download predictions |
| `/evaluation` | `evaluation.html` | held-out metrics, class-wise report, 13 training graphs, provenance |
| `/monitoring` | `monitoring.html` | one "Live monitoring" card that starts and stops a capture on a real network or the simulated test environment and learns normal traffic after every start (§15, §16), packet counters, device filter, traffic breakdown over time, packets per second by device, protocol mix, suspected attacks per device, device cards, anomaly-score chart |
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
| GET | `/api/dashboard` | summary, scope-aware activity buckets, attack types, records by verdict and protocol, score bands, conversations and uploaded files by outcome, recent detections, KPI figures and system status; optional `source` (`all`, `csv`, `live`, `simulated`) and `range` (`1h`, `24h`, `7d`, `30d`, `all`) limit the stored records it covers (§14, §23) |
| POST | `/api/upload` | multipart `file`; returns counts + first 100 results |
| GET | `/api/batches/<id>/predictions.csv` | download one batch |
| GET | `/api/detections` | filters `category`, `status`, `limit`, `offset` |
| GET | `/api/detections/export.csv` | download filtered archive |
| POST | `/api/monitoring/start`, `/stop`; GET `/status` | capture control and counters; `/status` also returns `traffic` (per-device and per-protocol counters), `baseline` (§15) and `simulator` |
| POST | `/api/monitoring/baseline/learn`, `/cancel`, `/forget` | learn the normal traffic of the running capture, cancel that, or delete the learned limits (§15) |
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
requires `traffic_status = 'ANOMALY'` *and* a non-BENIGN category, matching the two-stage
inference contract (`docs/model-development.md`).

## 7. Verified / unverified

State on 2026-12-19. Sections 9 onwards record each change with the checks made at the time.

**Verified:**

- The application runs on Windows with Python 3.11 and TensorFlow 2.21 (CPU inference) and the
  real `final-03` bundle; at start the server log confirms "Model bundle verified: 25 features,
  8 classes, detection threshold 0.7122".
- Registration, sign-in, sign-out and the session guard; every page renders in a browser with no
  script error (headless Edge checks in §13 to §20, light and dark theme, desktop to phone widths).
- CSV upload: validation of missing columns, empty files and wrong extensions, prediction with the
  real models, Detection & History, filters and CSV export.
- Live capture with the simulated test environment on the loopback interface (§12, §15, §16) and
  on a real Wi-Fi network (§17), including the learning period, learned limits and device profiles.
- Learning-period records left out of the dashboard (§18), one workspace per account (§19) and the
  time ranges (§20).
- The bundle installer: checksum verification, refusal of development runs and installation from
  the zip placed next to `run.ps1` (`docs/model-development.md` §3).

**Not verified:**

- Capture on IIoT hardware or an industrial network.
- High packet rates: on the project laptop the capture falls behind a flood
  (`docs/live-monitoring.md` §8).
- The accuracy of live predictions: there is no labelled live traffic, so live detections are
  shown as experimental.
- The current version on Linux: `run.sh` exists, but the checks above were made on Windows.

The automated test suite used during development is not part of the delivered package.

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
document names the fields every result must show, and the decision rule returned to two-stage.
All pages therefore use **reconstruction error** (was "anomaly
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
Since 2026-12-18 only adapters attached to a network are listed (plus loopback and the
configured interface); virtual WAN Miniport and disconnected Wi-Fi Direct adapters are hidden,
and the list reads "No connected network" when nothing is left (`docs/live-monitoring.md` §6.3).
Since 2026-12-20 the list has tick boxes and several interfaces can be captured at once (§24).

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

**After a capture stops (2026-12-12).** The two time charts used to follow the clock whether or
not a capture was running, so a stopped capture slid out of view and both charts were empty
five minutes later, while the panels below kept their last values. The server now records when
a capture ended (`traffic.ended_at`, Unix seconds; `null` while one runs or before the first)
and keeps the series on that capture's own last five minutes, ending with the last two-second
bucket it counted in full. The page then shows the status **Stopped**, the stop time next to
the interface, the badge "Stopped 15:40:20 · its last 5 minutes" on both charts, and no active
dot on the device cards. Nothing moves until the next capture starts, which clears the
counters as before. Checked on 2026-12-12 by loading the page in headless Edge against real
`DeviceStats` output, fifteen minutes after a stop: both charts still drawn, no script error
(`docs/screenshots/monitoring-stopped-capture-desktop.png`; the traffic in
that picture is generated for the check, not captured).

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
See `docs/live-monitoring.md` §6.4.

**Known limits.** With "All sources" selected, dashboard totals count simulated batches
together with CSV and live ones; the source selector of §13 separates them.
The device counters are in memory and are cleared by a restart or a new capture. Live labels
remain experimental: until the normal traffic has been learned (§15), normal simulated traffic
is never labelled BENIGN, for the reasons measured in `docs/live-feature-diagnosis.md`.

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

**Checked.** Automated tests of the development suite (scope by source and by period, event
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

Automated tests of the development suite (scope by source and period, event grouping, device
counting, rejected parameters, older databases) plus new tests: activity bucket widths per
range (5-minute buckets for 1h, hourly for 24h, adaptive for all time) and affected-device
counting (unclassified anomalies count, internet hosts excluded, one record naming the same
address twice counts once, ten-address chart cap, CSV records associate no device);
the activity shape test rewritten for the new contract. All 118 tests
passed. Rendered in headless Chrome against a throwaway seeded database: all six KPI values
matched the seeded figures exactly (125 records, 7 devices, 7 events, 6 unclassified,
5 affected devices, 17.60% anomaly rate), every source and period combination, chart
instance reuse across polls, theme switch, recent-alert evidence, no console errors, and
zero horizontal overflow at widths 1920, 1366, 820 and 390.

### Known limits

- No device registry or stable event identifiers exist: devices are addresses, and alert
  groups are display summaries, not incident records.
- Live records are judged by the models and the learned limits (§15, §17), so the counts
  describe model output, not confirmed network health.
- Attack-event grouping is a rule, not human confirmation, and CSV uploads give at most one
  event per attack type.

## 15. Limits learned from the network's normal traffic (2026-12-13)

Reason and measurements: `docs/live-feature-diagnosis.md` §8 and §9. Code:
`backend/detection/local_baseline.py`.

**What the server does.** While a capture runs, a learning period can be started. For its
duration (180 seconds, or a number from 30 to 900 sent with the request) the server records
the reconstruction error of every captured batch for its conversation: the two addresses, in
either direction. When the time is up, every conversation with at least five batches gets its
own limit:

```text
limit = max(bundle threshold, 1.5 × 99th percentile of the conversation's errors)
```

From then on a batch of such a conversation is an anomaly only when its error is strictly above
that limit. A batch of any other conversation is judged against the bundle threshold as before,
so a device that was not there during learning is still judged strictly. Nothing else of the
two-stage rule changes: the ANN names every anomaly. While a learning period runs, batches are
judged against the limits learned earlier or, without any, the bundle threshold.

**API.** All three need a session and answer with the `baseline` object described below.

| Method | Endpoint | Notes |
|---|---|---|
| POST | `/api/monitoring/baseline/learn` | optional JSON `seconds`; `202`. `400` when no capture is running, a learning period already runs, or the time is outside 30 to 900; `503` when no model bundle can be loaded |
| POST | `/api/monitoring/baseline/cancel` | ends a running learning period and keeps nothing from it; the earlier limits stay |
| POST | `/api/monitoring/baseline/forget` | deletes the learned limits and their file |

`baseline` in `GET /api/monitoring/status`:

| Field | Content |
|---|---|
| `state` | `none`, `learning`, `active` (limits in use) or `stale` (learned with another model bundle: kept, not used) |
| `message` | a sentence for the page when a learning period ended without new limits or the saved file could not be read; otherwise `null` |
| `rule` | `percentile` 99, `margin` 1.5, `minimum_batches` 5 |
| `default_seconds`, `bundle_threshold` | 180, and the threshold of the installed bundle (`null` without one) |
| `learning` | while learning: `seconds`, `seconds_left`, `batches`, `conversations` (how many pairs so far) |
| `learned` | once limits exist: `learned_at`, `seconds`, `origin`, `interface`, `run_id` and `conversations`, each with `name`, `batches`, `median`, `percentile`, `highest` and `limit` (`null` for fewer than five batches) |

**Stored with a detection.** `detections.threshold`, and `detection_threshold` in `detail_json`,
hold the limit the batch was judged against. `detail_json.threshold_source` exists only when
that was a learned limit; the record detail on the Detection page then shows a line
"Threshold from". No table or column was added.

**How long limits last.** They are written to `live_baseline.json` beside the database, so a
server restart keeps them. A new learning period replaces them when it ends, and only then.
A learning period that is cancelled, that ends when the capture stops, or in which no
conversation reached five batches leaves the earlier limits in place. Installing another model
bundle makes them `stale`, because limits are errors of one particular autoencoder.

**On the page.** The arrangement of the monitoring page's controls was being reworked in
separate work when this was written, so only what belongs to this feature is listed. Starting a
capture, on the real network or in the test environment, is followed at once by a learning
period. The status then reads "Learning normal traffic" with the seconds left, and the buttons
for simulated attacks stay locked until it ends. "Cancel learning" is beside the learning
progress.

**Wording, later on 2026-12-13.** The project owner found the two closed rows at the foot of
the page, "Learned limits" and "How unusual each batch looks · Reconstruction error", not
understandable for a normal user or a reviewer, which also broke the rule of §9.3. They are
now one closed row, **"How the model decided"**, whose line says what is inside. It holds two
blocks that each start with one plain sentence: "Score of each batch" (the chart, unchanged)
and "Normal traffic learned for this network" (the table, with a status per pair, "Learned
from N batches" or "Too little traffic · default threshold", and the button "Forget what was
learned"). While a capture runs with learned thresholds, the card at the top says in one
sentence when normal traffic was learned, for how many pairs of devices, and that other
devices use the model's default threshold and can be marked by mistake. The client's terms
"reconstruction error" and "detection threshold" are kept and explained; "limit" and "model
threshold" are no longer used on the page. Text and layout only: no endpoint, field or rule
changed. Checked in headless Edge against the running application: no script error, no
horizontal overflow
(`docs/screenshots/monitoring-how-the-model-decided-desktop.png`).

**Checked on 2026-12-13.** Automated tests of the development suite: the rule, both directions of a
conversation, too few batches, a silent network, cancelling, forgetting, another model bundle, a
restart, an unreadable file, and the three endpoints. Two runs of the application itself with
`final-03`, its simulated devices and a loopback capture
(`docs/live-feature-diagnosis.md` §9). In the first, driven through the API, 0 of 49 batches
were called normal before learning; after it 590 of 594 normal-traffic batches of the four
devices were, and all 513 batches from the attacker's address were flagged. In the second the
page was opened in headless Edge and operated through its own buttons, with no script error
and no failed request: learning was shown one second after "Start test", the attack buttons
unlocked when it ended, the last 60 batches then read 59 normal and 1 suspected attack, and a
port scan appeared as suspected attacks among normal batches while it ran. Pictures from that
run:
`docs/screenshots/monitoring-learning-desktop.png`,
`docs/screenshots/monitoring-learned-normal-desktop.png`,
`docs/screenshots/monitoring-learned-attack-desktop.png` and
`docs/screenshots/monitoring-learned-limits-desktop.png`.

**Known limits.**

- An attack that runs while normal traffic is learned is learned as normal. Because the page
  learns after every start, the first three minutes of every capture are taken to be free of
  attacks.
- A conversation whose normal traffic already scores like an attack gets a limit that hides
  attacks inside it (the simulated operator panel: 1,757). The table under "Options and
  details" shows every limit, so such a pair can be seen.
- A pair of addresses that was not seen during learning is still judged by the bundle
  threshold. On a network with a fixed set of devices that is the intended strictness; on a
  computer that keeps contacting new internet servers it means new false alarms.
- After a simulated UDP flood or connection flood the page falls behind on the project
  computer: in the second run the UDP flood was still being shown a minute after it had ended,
  the connection flood that followed was not shown, and "Stop test" took 21 seconds. The port
  scan was shown while it ran. The cause was not investigated.
- Tested on the simulator and, by the project owner, for one minute on a Wi-Fi adapter. Not
  tested on IIoT hardware.

## 16. Live monitoring: one card starts and stops everything (2026-12-13)

The project owner found the three control cards of the monitoring page confusing ("Network
capture", "Simulated devices · test environment" and "Normal traffic of this network") and
decided that learning normal traffic needs no button of its own. One card, "Live monitoring",
replaces the three. The device filter, the charts and the tables below it are unchanged, and so
is the server: the card calls the existing endpoints. It supersedes the controls described in
§12 ("Interface picker", "Simulated devices").

| Part of the card | What it does |
|---|---|
| Status | One badge: Idle, Stopped, Learning normal traffic (with the seconds left beside it), Monitoring, Monitoring · test environment, or the same with errors |
| Source switch | "Real network" or "Test environment". Shown only when the server enables the simulator. Whatever is running decides the tab, so it can be switched only while everything is stopped |
| Real network | Interface list and "Start capture" / "Stop capture". With a test environment tab, the loopback interface is no longer in this list |
| Test environment | "Start test" starts the simulated devices and then the capture on the loopback interface; "Stop test" stops both. If the capture cannot start, the devices are stopped again |
| Simulate an attack | The three attack buttons, shown while a test runs and locked while normal traffic is being learned |
| Note | One line: what is being learned, which attack is running, or which limits judge the traffic, followed by any problem |
| Options and details | Attacker and target of the simulated attack, the learned limits with "Cancel learning" and "Forget learned limits", how batches are built, and the technical message of a capture error |

**Learning starts by itself.** After every successful start, on either tab, the page sends
`POST /api/monitoring/baseline/learn` without a duration, so the server's default applies
(180 seconds at the time of writing). The learning itself, its rule and its limits are described
in §15: everything captured during the period is taken as normal, a finished period replaces
the earlier limits, and a cancelled one keeps them. On the
test tab the page cannot start an attack during that time. On a real network nothing can
guarantee it, so the note says the network must be free of attacks while learning runs. A
capture started through the API alone does not learn unless the caller sends that request.

**Removed:** the "Refresh" button (the page refreshes itself every two seconds), the separate
buttons for the simulated devices and for learning, and the origin badge (the status and the
interface line now say "test environment").

**Polling.** The page no longer asks for the status again while an earlier answer is still on
its way. Asking every two seconds regardless made each answer out of date before it arrived
whenever the server needed longer than that, and the page then stopped updating.

**Checked on 2026-12-13.**

- Every state of the card was rendered in a headless browser with the server's status answer
  replaced by prepared ones (idle on both tabs, learning, monitoring, attack running, options
  open, devices running without a capture, a real-network capture learning, a capture error,
  simulator disabled), in both themes and at a phone width, and the commands the buttons send
  were recorded: "Start test" sends simulator start, capture start on the loopback interface,
  then learn; "Stop test" sends capture stop, then simulator stop; a capture that fails to start
  is followed by simulator stop; "Start capture" sends capture start on the chosen interface,
  then learn. The prepared answers held made-up limits and counts, so none of those pictures
  is kept.
- One run against a real server on a copy of the database, with the real simulator and the
  loopback capture: after "Start test" the page showed "Learning normal traffic" within about
  a second and the server reported the capture, the simulated devices and a 180-second learning
  period; "Cancel learning" led to "Monitoring · test environment" with the attack buttons
  unlocked; a port scan started and was reported; "Stop test" stopped the capture and the
  devices. This run was made before the polling change above.
- A second real run with the final script was made while another test suite loaded the
  computer. The same states followed each other, but the page needed more than 20 seconds to
  show the cancelled learning period, and the attack step was not exercised.

**Not checked by this work:** starting a capture on a real network interface from the page,
and the page under normal load with the final script. A learning period that runs to its end
is shown in the two pictures listed in §15, which were taken with this card.

### 16.1 The card redesigned (2026-12-13)

The project owner asked for the card to be designed properly. It showed "Status unavailable"
as its badge whenever one status request failed and said what it was doing in a line of small
print. The card was laid out again the same day. It still does what §16 describes and calls
the same endpoints; only `frontend/monitoring.html`, `frontend/assets/js/monitoring.js` and
`frontend/assets/css/styles.css` changed.

| Part of the card | What it shows now |
|---|---|
| Top bar | The two sources as tabs, and the tag "Experimental live predictions". The tag was a sentence under the card; the sentence is also under "Options and details". Without a test environment "Real network" stays as a label |
| Status | A tile with an icon and a headline: Ready to start, Stopped, Learning normal traffic (with the time left, which the page counts down between two answers), Monitoring, Monitoring with errors, Capture stopped while the devices still run, Stopped with an error. One line under it names the interface, says "simulated devices" for a test and gives the time of the last result |
| Action | One large button: "Start capture" beside the interface list, "Start test", or the matching stop button. The interface list is put away while a capture runs |
| Three steps | Capture, Learn normal traffic, Monitor. Each is upcoming, active, done or skipped and says what is happening: since when the capture runs, how many batches from how many pairs of devices have been learned so far (with a progress bar), how many pairs were learned and when, and which limits judge the traffic. This replaces the one-line note of §16 |
| Notices | A strip for a running simulated attack, for a problem (devices running without a capture, a capture error) and for a command that failed |
| No answer from the server | A strip says so and the last known state stays, dimmed. The "Status unavailable" badge is gone |
| Three figures | Packets captured, capture rate and recent anomalous batches, the last with a thin bar for their share |

**"Recent anomalous batches" around learning.** The server counts the anomalies among its 60
latest batches. At two moments that count misled on the card, so the page now treats them
separately. The server's count, the charts and the stored detections are unchanged.

- *While normal traffic is learned* the count has no red or green verdict colour and reads
  "the limits being learned are not in use yet". In the real run below all 35 batches of the
  first 15 seconds were anomalies by the model threshold, as §15 expects before limits exist.
- *Right after learning* the 60 latest batches still include those judged before the new
  limits existed. Six seconds after learning ended in that run the server's count was 46 of
  60, although the traffic had not changed. Until newer batches have replaced them, the card
  counts only the batches checked since learning ended (for a pair of devices with a learned
  limit: only those judged against that limit) and reads "since learning ended". After that
  it shows the server's count again.

**Also changed.** The arrow of every drop-down list in the application now has a fixed size
of 16 pixels; without one it grew with the height of the list. The card uses flat fills only,
like the rest of the interface.

**Checked on 2026-12-13.**

- The card was rendered in a headless browser from prepared status answers: every state
  named here in the dark theme (ready on both tabs, learning, monitoring, attack running, no
  answer from the server, stopped, stopped with an error, options open on both tabs, no test
  environment), the learning and monitoring states in the light theme, and three more at 820
  and 390 pixels of width. No script error, and nothing wider than the page at those widths.
  The prepared answers held made-up numbers, so none of those pictures is kept.
- One real run in the test environment through the page's own buttons, on a spare port with
  an empty database, the installed model, the real simulator and the loopback capture:
  "Learning normal traffic" appeared 0.6 seconds after "Start test"; 15 seconds in, the card
  showed "2:45 left" (and "2:40 left" four seconds later), 35 batches from 6 pairs of devices
  and locked attack buttons; learning ended on the page 182 seconds after the start, with 5
  pairs of devices learned and the attack buttons unlocked; 45 seconds later the card showed
  0 of 60 anomalous batches; a port scan was named in the strip while it ran and the count
  rose to 16 of 60, then 27 of 60; "Stop test" led to "Stopped" with the start button back.
  The page reported no script error and no failed request. Pictures of this run:
  `docs/screenshots/monitoring-card-ready-desktop.png`,
  `docs/screenshots/monitoring-card-learning-desktop.png`,
  `docs/screenshots/monitoring-card-monitoring-desktop.png`,
  `docs/screenshots/monitoring-card-attack-desktop.png` and
  `docs/screenshots/monitoring-card-stopped-desktop.png`.
- The count right after learning was added after that run. It was checked by giving the page
  the 825 batches the run had recorded, as the server would have answered at 17 moments from
  one minute before the end of learning to 94 seconds after it, and comparing the card with a
  count made separately from the same records. They agreed every time: no verdict colour
  while learning, no batch yet at half a second, 0 of 2 up to 0 of 37 "since learning ended"
  during the first 15 seconds (the server's count fell from 58 to 23 of 60 meanwhile), and
  the server's count from 20 seconds on (2 of 60 at that moment).

**Not checked:** a real run made after the last change to the count; the redesigned card on a
real network interface; the headlines "Monitoring with errors" and "Capture stopped while the
devices still run", which share the look of "Stopped with an error"; and a browser other than
Edge. The pictures listed in §15 and in `docs/live-feature-diagnosis.md` §9 were taken before
this redesign and show the earlier layout of the card. With that earlier layout the project
owner's own server log of 2026-12-13 shows a capture on "Wi-Fi" started from the page at
09:52:41 and the 180-second learning period started 30 milliseconds later, which §16 had
left unchecked.

### 16.2 Nothing captured yet: one panel instead of empty charts (2026-12-13)

The project owner pointed out that the chart area was a row of empty boxes. That is the state
of a server that has not captured anything since it started: packets per device, the protocol
mix, suspected attacks per device and the device cards are counted in memory while a capture
runs (§12), so a restart clears them, while the batch results above them come from the
database and stay. A capture that was stopped keeps its charts, as before.

In that state the page now shows one panel, "No capture to chart yet", in place of those four
blocks, and "Attack types detected" takes the full width. The blocks return with the first
start. A chart that has no data while a capture runs, or after it has stopped, keeps its box
with the message in the middle of it. Only `frontend/monitoring.html`,
`frontend/assets/js/monitoring.js` and `frontend/assets/css/styles.css` changed.

**Checked on 2026-12-13** in a headless browser with prepared status answers: nothing captured
(panel shown, the four blocks hidden), a stopped capture (charts drawn at full size after
having been hidden), a running capture without packets, and back to nothing captured; no
script error. The prepared answers held made-up numbers, so no picture is kept. **Not
checked:** against the running server.

The three figures of the card described in §16.1 were regrouped afterwards into "Network
activity" and "Detection activity" by a separate change, which this section does not describe.

## 17. Monitoring that works on a real network (2026-12-18)

Asked for by the project owner after a Wi-Fi capture with nothing attacking showed suspected
attacks, a broadcast address as a device and an empty attack chart. Measurements:
`docs/live-feature-diagnosis.md` §10.

**What "normal" is based on.** Learned limits now come in two kinds. A *conversation* (two
addresses that talked while learning) has its own limit as before. A *device profile* pools all
of one local device's conversations with internet hosts, and all of its broadcast or multicast
traffic. A batch is judged by its conversation's limit, else by its local device's profile when
the other side is an internet host or a broadcast/multicast address, else by the model's strict
default threshold. A laptop that opens a connection to a new website is therefore judged like
its other web traffic, while a new device, or two local devices that never talked during
learning, are still judged strictly. A limit above 100 times the default threshold is shown as
**loose**: attacks inside that traffic that look less unusual than it are missed.

**Learning once, not at every start.** Starting a capture learns normal traffic only when nothing
usable was learned on that interface with the installed model. A row under the status says when
and on which interface the limits were learned, how many conversations and devices they cover and
how many are loose; it holds the learning time (3, 5, 10 or 15 minutes, remembered by the browser)
and **Learn again**.

**While learning.** Batches checked during a learning period are compared with the strict default
threshold only, so they carry no verdict. They are stored with `judged_while_learning`, shown in
grey as "While learning" in the traffic breakdown, the verdict donut, the score chart and the
batch table, left out of the KPIs and the device counters, and raise no alert.

**Charts that speak for normal traffic.**

| Panel | Before | Now |
|---|---|---|
| Top right donut | "Attack types detected", empty unless an attack was predicted | **Traffic verdicts**: normal, unclassified, each suspected attack type and "while learning", with the normal share in the centre; a quiet network shows a full green ring |
| Bottom left bars | "Suspected attacks per device", empty without attacks | **Verdicts per device**: normal, unclassified and suspected-attack segments per sending device; devices with suspected attacks first |
| Latest packet batches | "BENIGN" as the attack type of normal and unclassified batches | "—" for normal batches, "Unclassified" for anomalies the classifier called BENIGN |
| Alert | "category: BENIGN" for an unclassified anomaly | "category: unclassified"; no alerts while learning |
| Observed IPs | "3 local · 11 external", the broadcast address counted as a device | "2 local · 11 internet"; broadcast and multicast addresses are no devices |
| How the model decided | one row per pair of devices | device profiles first, then learned conversations, then those with too few batches; loose limits marked |

**Analysis that keeps up.** Captured windows are queued and scored up to 64 at a time by one
analysis thread, so a burst of traffic no longer blocks the packet capture. If the queue (5,000
windows) is ever full, the page says how many batches were not checked.

**API.** `POST /api/monitoring/baseline/learn` accepts `only_if_missing` (answer 200 with
`reused: true` when the earlier limits are kept). `GET /api/monitoring/status` adds
`windows_analysed`, `windows_waiting`, `windows_skipped`, `baseline.learned.profiles`, `loose`
and `times_threshold` per learned entry, and `threshold_basis` and `while_learning` per recent
batch.

## 18. Learning-period records left out of the dashboard (2026-12-18)

A batch checked while the live monitor learns normal traffic is compared with the model's strict
default threshold only, so it has no verdict. Such batches are marked in the database
(`batches.learning`) and the dashboard leaves them out of every figure: KPIs, charts, devices,
attack events, the source counts and the new-anomaly alert. The scope line under "Overview"
says how many records were left out, for example "· 3,404 records checked while learning
normal traffic not counted". Detection & History still lists them, as "While learning" with no
verdict and no category, and its CSV export has a `judged_while_learning` column.

Records stored before this change had no mark. The command

```powershell
.\.venv-win\Scripts\python -m backend.manage learning-periods           # report only
.\.venv-win\Scripts\python -m backend.manage learning-periods --apply   # back up, then mark
.\.venv-win\Scripts\python -m backend.manage learning-periods --undo    # back up, then unmark
```

finds the learning periods of earlier captures from the limits they produced. It was applied
to the project database on 2026-12-18 (7 periods, 3,404 records), after a backup of the
database.

## 19. One workspace per account (2026-12-18)

Every account sees only its own data: the dashboard, Detection & History and its export, the
monitoring page's batches and charts, the learned normal traffic and the alerts behind the bell
cover the CSV files that account uploaded and the captures it started. A new account therefore
starts with an empty dashboard and an empty monitoring page.

The server has one capture: while one account captures, every other account's monitoring page
says "In use by another account", keeps Start disabled and shows none of that capture's traffic;
the dashboard's capture badge says the same. Stopping, learning and the simulator are refused
(403) to other accounts. Pictures: `docs/screenshots/new-account-dashboard-desktop.png` and
`docs/screenshots/new-account-monitoring-desktop.png`.

## 20. Time ranges and the client package (2026-12-18)

**Time ranges.** The dashboard's period selector offers Hour, Day, Week, Month and All time
(`range` = `1h`, `24h`, `7d`, `30d`, `all`). The monitoring page no longer counts "the latest 60
batches": a selector above its KPIs (15 min, Hour, Day, Week, Month; remembered by the browser)
sets the range of the KPIs, the traffic breakdown and the verdict donut. The server counts the
batches per time bucket in SQLite (`db.live_activity`, `GET /api/monitoring/status?range=…`):
30 s buckets for 15 minutes, 2 min for an hour, 1 h for a day, 6 h for a week and 1 day for a
month, with the account's own live batches only and the learning-period batches counted apart.
On the project database a month takes about half a second, 15 minutes about 50 ms. The score
chart under "How the model decided" and the batch table still show the latest batches.

**Client package.** The delivered package holds what a client needs to install, run and
understand the application: `backend/` (without its database, secret and backups), `frontend/`,
`simulator/`, `docs/`, the training notebook, `run.bat`, `run.ps1`, `run.sh` and the README.
The trained model and the result files the Model Evaluation page reads are delivered
separately as `ciciot2023_artifacts_final-03.zip` and installed by the start script
(`docs/model-development.md` §3). Tests, specifications, captures, earlier model runs and
virtual environments are not included. The package was started from its own folder and checked
in headless Edge: registration, the dashboard's Week range, the test environment through the
page's own buttons, the monitoring page's Hour range and all 18 evaluation graphs, with no
script error.

## 21. Start on any Windows laptop, and confirmed attacks (2026-12-20)

**Start script.** Clients reported that the packages did not install on laptops with Python 3.14
or 3.15: TensorFlow 2.21 and the pinned pandas publish no builds for them, and `run.ps1` used
whatever `python` was on the computer. The script now looks for a 64-bit Python 3.12, 3.13 or
3.11 (the Python launcher, the usual installation folders, then `python` on the path). When
there is none it downloads the official Python 3.12.10 from nuget.org into `.python/` in the
project folder (14 MB, checksum verified, no installer, no administrator rights). An environment
made with an unsupported Python, or one that no longer starts, is replaced; a package
installation that did not finish is completed at the next start (a marker in the environment
holds the checksum of `backend/requirements.txt`). Packages are installed from binary builds
only, so a missing build is reported in one line instead of a failed compilation. A second
start while the application runs opens the browser and ends. `run.bat` starts the script by
double-click, opens the browser when the server answers and keeps the window open after an
error. `run.sh` chooses the Python in the same way and uses `uv` when no supported Python is
installed.

Checked on the project laptop: with Python 3.14.11 as the only visible Python and an
environment made with it, `run.bat` replaced the environment, downloaded Python 3.12.10,
created the environment and installed the packages; the complete pinned requirements installed
on that Python 3.12 and the application ran on it (the runs below). `run.sh` was not executed:
the laptop has no Linux shell.

**Confirmed attacks.** A client's capture of a quiet network showed "77 suspected attacks".
After learning, under 1% of ordinary batches are still above their limit (a limit sits just
above the 99th percentile of normal traffic), and every one of them was counted and alerted as
an attack. A third step now follows the two models in live monitoring
(`backend/detection/confirmation.py`): an anomaly is reported as a suspected attack only when
at least 8 batches from the same sending device, or to the same local device, were anomalous
within 60 seconds and they are at least half of that device's batches in that time. Any other
anomaly is an **isolated anomaly**: stored with status ANOMALY and its scores, reported without
an attack category (the classifier's answer is kept as `candidate_category`), not alerted and
not counted as an attack, an attack event or an affected device. CSV uploads are not changed.

- Monitoring page: "Suspected attacks" counts confirmed batches ("None confirmed · N isolated"
  on a quiet network); the timeline, the verdict ring, the device chart, the device cards and the
  batch table show isolated anomalies as their own outcome; the rule is sent with
  `GET /api/monitoring/status` (`confirmation`) and shown in the tile's tooltip.
- Dashboard: the amber class is named "Unconfirmed" (isolated anomalies and anomalies without an
  attack class) and says how many are isolated. Detection & History names isolated anomalies and
  explains each with the counts stored with the record.
- Alerts (banner, toast, bell) are raised for confirmed anomalies only.

Measurements are in `docs/live-feature-diagnosis.md` §11. Pictures:
`docs/screenshots/monitoring-no-attack-desktop.png` and
`docs/screenshots/monitoring-confirmed-attack-desktop.png`.

## 22. Every situation of a capturing laptop (2026-12-20)

The question was what the monitoring page shows on a phone hotspot with other devices, and
more generally in every situation in which nothing is attacking. Four situations still showed
suspected attacks; they are closed. Rules and code: `docs/live-monitoring.md` §11.
Measurements: `docs/live-feature-diagnosis.md` §12.

| Situation | Before | Now |
|---|---|---|
| Capture on a network that was never learned (laptop moved to another network; start without the page; after "Forget"; learning ended empty) | Judged with the model's own threshold: 868 of 915 ordinary batches were suspected attacks | The server starts a learning period itself and judges nothing before it has ended; on a quiet network learning goes on until it has enough traffic |
| The same adapter on another network | The limits of the old network were used | Limits belong to one network (address range). Another network is learned, at the start or during a capture when the adapter joins it; the limits of up to eight other networks and of the test environment are kept for a return |
| A device or conversation that was quiet while learning | Model's own threshold: the hotspot phone's 19 batches were 12 suspected attacks and 7 isolated anomalies | Judged by the limit of the whole network; card "Seen too seldom while learning" (25 batches: 19 normal, 6 isolated anomalies) |
| A device that joins after learning | A suspected attacker from its eighth batch within a minute | Card "New since learning · not learned"; its batches are isolated anomalies, and a suspected attack only from 40 within a minute (a flood or a scan) |
| Test environment, then a real network | Simulated attacks were counted in the figures of the real network | The page shows one source at a time and names it above the figures |

**Page.** The start request carries the chosen learning time (`learn_seconds`); "Cancel
learning" is hidden while learning cannot be skipped; the learning strip says when a quiet
network makes learning go on; the note under the card names the network of the limits, the
networks kept, and a network change during the capture; "How the model decided" lists the limit
of the whole network first and states the rule for new devices; Detection & History explains an
isolated anomaly of a device without a learned limit.

**Server.** `backend/detection/live_monitor.py` (`_ensure_learned`, `_follow_network`),
`backend/detection/local_baseline.py` (network of the limits, limits kept per network, limit of
the whole network, learning until something is learned), `backend/detection/confirmation.py`
(`MINIMUM_FLAGGED_UNLEARNED`), `backend/detection/addresses.py` (`interface_networks`),
`backend/database/db.py` and `backend/routes/api.py` (`source` of the monitoring status).

**Checked.** 56 checks of the rules with prepared scores and a replaced network reader (not kept
in the package), the acceptance run of the test environment (three attacks by a never-learned
device, one by a learned device) and a live Wi-Fi capture of eight minutes; headless Edge
loaded the monitoring page in each state without a script error. **Not checked:** a second
device joining a real network, a real change of network during a capture, an attack on a real
network, and a capture from the gateway of a network or a mirror port.

## 23. Dashboard panels that have content with and without attacks, in plain words (2026-12-20)

On a network without an attack three of the dashboard's panels were empty: the attack ×
protocol matrix, the attack categories and the attack incidents drew attack records only.
An empty panel says nothing about a healthy network. The three panels now cover every
record of the selection and show the attacks among them when there are some.

A first version of the new panels used the terms of the detector ("0.5×", "unconfirmed",
"34 / 7.4k", bare addresses) and could not be read without knowing them. The three panels of
the lower row were written again for a reader who has never seen an intrusion detector: the
title asks a plain question, one sentence at the top answers it (with a green or red mark),
devices are named by what they are, and every number has a word beside it.

| Panel | Before | Now | Without attacks | With attacks |
|---|---|---|---|---|
| Traffic by verdict and protocol | Attack type × protocol, attack records only | Verdict × protocol for every record: the rows "Normal" and "Unconfirmed", then one row per attack type; a row is shaded in its own colour, darker for more records (logarithmic), with a total | Normal and unconfirmed traffic per protocol; a row "Suspected attacks" with a dash in every cell | One row per attack type beside the ordinary traffic |
| How unusual was the traffic? | (Detected attack categories, a ring of attack records) | Records by how far their score was from the limit that judged them. Two groups, "Within the normal range" (well within it, close to the limit) and "Above the normal range" (slightly, clearly, far above), with the limit drawn between them | "99.5% of the records stayed within their normal range. 34 went above it, none as part of an attack." | "50.0% of the records went above their normal range, 231 of them as suspected attacks." |
| Busiest connections | (Attack incidents by type, bars of attack bursts) | Who sent traffic to whom, with the finding in words ("All normal", "2 unusual · no attack", "135 suspected attack records") and the number of records it rests on; uploaded files, which carry no addresses, are listed by name | The main flows: "This computer → Internet host" | Attacker → target at the top |
| Devices on the network | Addresses with "34 / 7.4k · 0% flagged" | Each local device by name with its finding; a device with suspected attack records says whether it sent them ("Suspected attacker") or received them ("Suspected target") | "2 local devices seen, none sent suspected attack traffic." | "Of 6 local devices, 2 sent suspected attack traffic and 1 received it." |
| Traffic outcomes | Three rows: normal, suspected attacks, unconfirmed | The same rows; under "Suspected attacks" one line per attack type with records, separate incidents and the classifier's mean confidence | Unchanged | Attack types and incidents, which the two removed charts showed |

- **Names instead of addresses.** `GET /api/dashboard` returns `addresses`: for every address on
  the page its kind (local device, internet host, group address) and, where it applies, its role:
  an address of this computer ("This computer", or "Monitoring computer" when the page is opened
  from another computer) and the router of its default route ("Router"); simulated devices keep
  their names. The roles describe the network the computer is on now
  (`addresses.describe_addresses`, read at most once a minute) and are not part of the cached
  figures. The address stays visible under the name.
- **Attacker or target.** `db.device_outcomes` returns `attacks_sent` and `attacks_received`
  beside `attacks`; `conversations` and `uploads` return `with_attacks`.
- **Uploaded files by protocol.** A record of the dataset format has no protocol name, only
  the shares of its flow that were TCP, UDP, ICMP or ARP. The largest of the four is now
  stored as the record's protocol when a file is analysed (`DetectionService._attach_upload_protocol`),
  so uploads appear in the matrix by protocol. A record with none of the four (the GRE floods
  of the sample file) and every record uploaded before this change appear under OTHER.
- **A selection of uploaded files only** has no devices: the panel "Devices on the network"
  steps aside and the other two share the row; "Busiest connections" becomes "Uploaded files".
- **One or two time buckets** (the first minutes of a capture, one uploaded file) drew an
  invisible line in "Traffic & threats over time"; the values are now drawn as points.
- **Narrow screens.** The outcomes panel kept half the width below 760 px because the
  two-column rule was more specific than the one-column rule; it now takes the full width.
- **Server.** `db.verdict_protocol_matrix` (replaces `attack_protocol_matrix` and the unused
  `protocol_outcomes`), `db.pair_outcomes` read once for the devices and for
  `db.conversation_outcomes`, `db.upload_outcomes`; `GET /api/dashboard` returns
  `verdict_protocol_matrix`, `conversations`, `uploads`, `addresses` and no longer
  `attack_protocol_matrix`, `protocol_outcomes` and `attack_categories`. The score bands were
  already returned (`error_ratio_buckets`) and are now shown. A click on a cell of the matrix
  opens the records of that verdict as before; a device row opens the flagged records only
  when the device has some.
- **Checked** in headless Edge, light and dark, 1,600 and 400 px wide, without a script error:
  a new account (every panel says that nothing was analysed), a capture without attacks, a
  capture with a scan by a never-learned device and a flood by a learned device, the sample
  upload alone, and all three together; and a copy of the owner's capture of 7,364 records
  without an attack (the laptop named "This computer", the hotspot phone "Router"). The clicks
  of the matrix, of the attack types and of the device rows were checked against what they open.
- **Not checked.** Whether readers without a background in security understand the panels was
  not tested with such readers. The role "Router" was seen on one network only (a phone hotspot).
- **Not changed.** Chapters 16 and 17 of the report and their screenshots still describe the
  earlier dashboard.

Pictures: `docs/screenshots/dashboard-no-attack-desktop.png`,
`docs/screenshots/dashboard-attack-desktop.png`, `docs/screenshots/new-account-dashboard-desktop.png`;
the three panels alone: `docs/screenshots/dashboard-panels-no-attack-desktop.png` and
`docs/screenshots/dashboard-panels-attack-desktop.png`.

## 24. Several interfaces in one capture (2026-12-20)

**What changed.** The interface picker of the monitoring page has tick boxes. One interface
works as before. Several interfaces of real networks (Wi-Fi and Ethernet, say) can be ticked
and are then captured at once.

**How it behaves.**

- The ticked interfaces are one selection and are monitored together: one learning period, one
  set of learned limits, one list of devices, one set of alerts and counters. The selection is
  named after its interfaces in alphabetical order ("Ethernet + Wi-Fi"), so what was learned for
  it is found again whatever the order of ticking.
- Another selection is learned on its own, like another network: limits learned for "Wi-Fi"
  alone are not used for "Ethernet + Wi-Fi". Nothing is judged before the selection has been
  learned (§21).
- A frame that two of the interfaces both deliver (a broadcast on a network both adapters are
  attached to) is counted once. The same bytes within one second on another interface are that
  frame; the same bytes on the same interface are a packet that was sent twice.
- While a capture runs, the status line names each interface with its packets, so an interface
  that receives nothing is noticed.
- When one of the adapters joins another network, the selection is learned again. While an
  adapter that was on a network is on none, nothing changes.
- The loopback interface of the test environment is captured alone: ticking it unticks the
  others, and the server refuses a mixed selection.
- The server still runs one capture at a time (§19).

**API.** `POST /api/monitoring/start` accepts `interfaces`, a list of interface names or
identifiers, besides the single `interface`. `GET /api/monitoring/status` returns `interfaces`
(for each captured interface `id`, `name`, `address`, `network` and `packets`) and
`duplicate_packets`; `interface` holds the name of the selection.

**Limits.** Results are not kept apart per interface: a stored detection does not say on which
interface its batch arrived. Two networks that use the same address range are mixed, because
the same address on both counts as one device. Capturing several busy networks at once raises
the load on the computer; when analysis falls behind, batches are skipped and counted as before.

**Verification.** 26 checks of the capture and the monitor with stand-in adapters: selection,
naming, networks, copies of a frame, change of network, refusal of loopback with others, and
the unchanged status of a single interface. On the project laptop the application was started
through its API on Wi-Fi plus a second adapter that is not connected (709 packets in 16 seconds,
all from Wi-Fi; learning started for the new selection), and the page was driven in headless
Edge: ticking, the exclusive loopback, a start with nothing ticked, start and stop on Wi-Fi, no
script errors. **Not tested:** two connected networks at the same time. The laptop has one
connected adapter.

Picture: `docs/screenshots/monitoring-interface-picker.png` (the list was filled with example
adapters for the picture).

## 25. Graph export times follow the installed bundle (2026-12-20)

The Model Evaluation page showed the graphs without saying when they were made, and the files
carried the time they were copied on this computer. The installer (`backend/artifacts.py`) now
keeps the times the training notebook exported each file. A zip stores the clock time of the
computer that packed it, without its time zone; the offset is found by comparing the stored
time of `model_metadata.json` with its `exported_utc`, rounded to a quarter of an hour. Each
installation writes `results/installed_bundle.json` (run, export time, zip name and size,
installation time, the export time of every result file). A time outside a day before to twelve
hours after the bundle's export is not trusted and not recorded.

- The page names the bundle above the graphs ("From the model bundle of run final-04, exported
  ... Installed on this computer from ciciot2023_artifacts_final-04.zip on ..."), and every graph
  shows "Exported <time>". A graph without a time of its own shows the bundle's export time; a
  graph made on this computer says so. Run provenance lists the zip and the installation time.
- `--setup` (run by `run.ps1`/`run.sh`) reads the results again when the installed model came
  from an earlier installation that recorded nothing, without touching the model files or files
  made on this computer. `GET /api/evaluation` returns `bundle` and, per graph, `exported_utc`
  and `time_source` (`file`, `bundle` or `local`); a graph address carries the file time, so a
  browser loads the pictures of a newly installed bundle.
- Checked: installing `ciciot2023_artifacts_final-04.zip` recorded 29 of 29 export times (the
  graphs from 15:36:46 IST to 16:08:36 IST, the dataset graph at 12:06:30 IST), and a second start
  changed nothing; reading `final-03` again over an installation of 13 December left the model
  files and the locally made latency graph untouched and replaced the copy times with the export
  times; a copy of the bundle zipped on a computer 5:30 ahead of UTC gave the same times; a copy
  re-zipped later with one time for every file recorded none, so the page shows the bundle's time.

## 26. Email alerts without flooding the mailbox (2026-12-22)

Suspected attacks found by live monitoring can now be emailed. The difficulty is not sending an
email but sending few: a flood produces hundreds of confirmed batches a minute, and an email per
batch (or per minute) would bury the recipient during the very attack it reports. The alerts are
therefore grouped into **incidents**, and incidents, not batches, are emailed
(`backend/alerts.py`, module text).

| Rule | Value | Why |
|---|---|---|
| An incident is one device and the suspected attack traffic it sends; when many senders flood one local device, the traffic that device receives | | One attack, one incident, whichever device confirmed its batches (§10) |
| One email when it starts | 30 s after its first confirmed batch | The first counts are known, and devices that start together share one email |
| Nothing while it continues; a reminder | every hour by default (30 min, 4 h or never) | Only while its traffic was seen in the last 2 minutes |
| One email when it ends | 15 min without a suspected attack batch, or the account's capture stopped | A shorter pause belongs to the same attack; a stopped capture is reported as "end not known" |
| At most per account | 6 emails an hour, one every 2 minutes, 10 incidents listed per email | Held-back events go into the next email, which says it was delayed; the email that reaches the limit says until when |
| Never emailed | isolated anomalies, the learning period, CSV uploads; the test environment unless chosen (then marked "[Test environment]") | The same rule as the alerts on the pages |
| Not delivered | tried again after 1, 5 and 15 minutes, then marked "Not delivered" | Waiting messages hold incidents, so they never pile up |

The grouping follows alert routers such as Prometheus Alertmanager (group wait, repeat interval,
resolved notifications). The three times are settings (`IIOT_ALERT_GATHER_SECONDS`,
`IIOT_ALERT_QUIET_SECONDS`, `IIOT_ALERT_MAX_PER_HOUR`).

**How it is built.** A background thread reads the new confirmed live detections from the
database every 5 seconds, so the capture never waits for a mail server and the capture code is
unchanged. Incidents, emails and the position in the detections table are stored
(`alert_incidents`, `alert_emails`, `alert_state`), so a restart neither repeats emails nor loses
an incident; on the first start nothing older is emailed. Each account sets its recipients (up to
5) and its own mail account on the new page **Email Alerts** (`/alerts`, `GET`/`PUT /api/alerts`,
`POST /api/alerts/test`). The password is never sent back to the browser; on Windows it is
encrypted with DPAPI for the Windows account that runs the server. Only mail ports are accepted
(25, 465, 587, 1025, 2525), and a password that would cross the network unencrypted is refused.
Mail server errors are shown in plain words (for example a refused Gmail password: "Gmail needs an
app password").

**Checked.**

- 17 scenario checks with a simulated clock and synthetic detections, all passed: an attack of
  3 hours (about 18,000 batches) gave 5 emails (start, 3 hourly reminders, end); a 10-minute pause
  gave no extra email; an attack that stopped 5 minutes before a reminder gave start and end
  only; 2-minute bursts every 20 minutes for 3 hours never gave more than 6 emails in an hour and
  reported every start and end; 30 devices starting within 10 seconds gave one email listing 10
  and "20 more"; batches confirmed by sender and by target formed one incident; a flood of one
  device from 50 addresses formed one incident about the target; isolated anomalies, learning,
  uploads, normal traffic and the unchosen test environment gave no email; a stopped capture
  ended the incident within about a minute; an attack shorter than 30 seconds followed by a
  stopped capture gave one email "started and ended"; a mail server down for two attempts
  delivered the email once on the third, one down for good marked it "Not delivered" after 4
  attempts and sent the next email when it was back; attacks while alerts were off were not
  emailed later; a restart during an attack repeated nothing; two accounts each received only
  their own attacks; a seventh new attack within an hour waited and was combined into the next
  email.
- End to end on the project laptop with a local test mail server and shortened times (10 s
  gathering, 60 s quiet): a wrong password gave the plain error, the right one delivered the test
  email; a simulated port scan gave the "started" email 11 seconds after it began; a UDP flood
  by the same device 35 seconds later joined the incident without a new email; the "ended" email
  followed 60 seconds after the last batch (219 suspected attack batches, 2 emails).
- The page in headless Edge, light and dark, 1,600 and 400 px wide, without a script error.

**Not checked.** Delivery through a real mail provider (Gmail and others): the end-to-end check
used a local test mail server, so whether a provider accepts, delays or files the messages as
spam was not observed. STARTTLS and SSL/TLS connections were not exercised end to end.

Picture: `docs/screenshots/email-alerts-desktop.png`.

### Sending without a mail server, emails with KPI cards (2026-12-22)

**Why.** Many users have no mail server, and a Gmail account accepts the application only with
2-Step Verification and an app password. Alerts are therefore sent by default through the
**Brevo** email API: its free plan sends 300 emails a day, needs no domain of one's own to start,
and is reached with one HTTPS request, so nothing has to be installed. SMTP stays available as the
second sending service on the same page (for example Gmail with an app password, which delivers
best from a Gmail address).

**Setting it up.** Create a free Brevo account, add and confirm the sender address under
**Senders**, generate an API key under **SMTP & API**, **API keys** (it starts with `xkeysib-`),
paste it on the Email Alerts page and press **Save and send a test email**. Two Brevo behaviours
are explained on the page: without a domain of one's own, Brevo sends a Gmail or other free sender
address under one of its own addresses, so the first alerts may land in spam until they are marked
as not spam; and Brevo may block a request from an IP address it does not know yet, which the test
reports with Brevo's own message and link.

**How it is built** (`backend/alerts.py`). `send_email` passes the email to `_send_brevo`
(`POST https://api.brevo.com/v3/smtp/email`, header `api-key`, sender name and address,
recipients, subject and the HTML body; 20 s timeout) or to `_send_smtp` (one text and one HTML
part, sender shown with its name). Brevo's answers are put in words: a wrong key, a sender that is
not confirmed, an unknown IP address, no credits left and too many requests, each with Brevo's
message quoted; a Brevo SMTP key (`xsmtpsib-`) pasted by mistake is refused with a hint. The key is
stored like the password (DPAPI on Windows) and never returned to the browser. The tables gain the
columns `delivery`, `api_key` and `sender_name` (`alert_settings`) and `html` (`alert_emails`) when
the server starts; an account saved before keeps SMTP, a new account is offered Brevo. The
grouping and throttling rules above are unchanged.

**The email.** Recipients skip long text, so the content is laid out as cards:

- a dark header with a coloured badge (ATTACK STARTED and STILL GOING ON in red, ATTACK ENDED in
  green, STARTED AND ENDED, TEST ENVIRONMENT) and the device;
- four KPI cards: for one attack *Attack type*, *Attack batches*, *Started*, *Going on for* (or
  *Lasted*); for several attacks *Attacks*, *Attack batches*, *Main attack type*, *Devices
  involved*;
- one card per attack with a state chip (STARTED, GOING ON, ENDED), its peers and its facts, up to
  10 cards and "n more";
- a button to Detection & History (`IIOT_PUBLIC_URL`) and short notes on what happens next.

It is built from tables with inline styles, at most 600 px wide, because mail programs such as
Gmail and Outlook drop style sheets; the text version is kept for mail programs that show no HTML.

**Checked.** 28 checks in a scratch script, all passed: the throttling scenarios again (start,
reminders, end, burst limit, stopped capture), the KPI labels, colours and button of each kind of
email, escaping of device names, the validation of keys and services, the Brevo request (path,
`api-key` header, sender, recipients, HTML body) and each Brevo error against a local stand-in
for the Brevo API, an unreachable Brevo, and the upgrade of an existing table. Through the running application, a
request with an invalid key to the real Brevo API was refused (401, "Key not found") and shown as
"Brevo refused the API key", and the saved key was never returned to the browser. The SMTP path sent a
text and an HTML part with STARTTLS and login to a stand-in server. The emails were rendered in
headless Edge at 680 and 375 px without horizontal scrolling, and the page in light and dark at
1,600 and 400 px without a script error.

**Not checked.** Delivery through the real Brevo service and real mailboxes (no Brevo account was
used, only an invalid key): whether Brevo accepts the first request from a new IP address and where
the first emails land must be seen with the test button. How each mail program draws the cards was seen only in a
browser.

Pictures: `docs/screenshots/email-alerts-desktop.png` (the page, redesigned below),
`docs/screenshots/email-alert-started.png`, `docs/screenshots/email-alert-ended.png`.

### The Email Alerts page redesigned (2026-12-22)

The first version of the page was one long form beside a column of rules in prose, with a banner
for the state. It now reads from top to bottom like the other pages of the application:

- **Status and switch.** A status panel says whether alerts are on, to how many recipients and
  through which service, and when the last alert email went out; its colour follows the state
  (grey off, blue ready to switch on, green on, amber when the last alert was not delivered or is
  waiting for a retry). The switch saves at once; when something is missing, the server's message
  ("To switch email alerts on, enter ...") is shown and the switch goes back.
- **Four status cards**: recipients (of 5), sending service (key or server saved), alert emails
  this hour (of the hourly limit, with sent, not delivered and waiting in the last 24 hours) and
  attacks being reported now (red when there is one). `GET /api/alerts` returns the counts in
  `summary`.
- **Set-up in three numbered steps** (who receives, how the emails are sent, test and switch
  on), each ticked when what it needs is entered or saved, and the test step when the last test
  email was accepted. Recipients are a list, one row per address with its initial, whether it is
  saved (and receives alerts) and a remove button, and a field below to add one (Enter or Add;
  several pasted addresses are split; an invalid address, a sixth one or a duplicate is refused
  with a message, and an address still typed in the field is added on Save); the reminder is a
  segmented choice; the two sending services are selectable cards, Brevo marked as
  recommended; the Brevo and Gmail hints are folded away.
- **Beside it**: an example of the email with its KPI cards (the sender name follows the field),
  the rules as a timeline (starts, still going on, stops) with the limits as four figures, and the
  attacks being reported.
- **Recent emails** with a type label, a coloured status and the error under a failed email.

The page has its own style sheet (`frontend/assets/css/alerts.css`) on the design tokens of the
application, so light and dark themes follow. **Checked** in headless Edge at 1,600, 1,100 and
400 px, light and dark, without a script error or horizontal scrolling: a new account (all
steps open, switch refused with the server's message and set back; recipients added one by one and pasted, refused when invalid, duplicate or over 5, removed, and a typed address saved with Save), a configured account with
alerts on, an open attack and sent emails, an email not delivered (amber state), and the switch
to SMTP (its fields shown, Gmail filled in).

Picture: `docs/screenshots/email-alerts-desktop.png` (the account and emails in it are examples).

### Slightly rounded controls (2026-12-22)

Buttons, text fields, selects, the file drop zone, segmented choices and the switch of the Email
Alerts page and its recipient list have a 4 px radius (2 px for small controls and for the parts inside a control, such
as the highlight of a segmented choice and the thumb of the switch). Panels, cards, tables, KPI
strips and badges keep their sharp edges. The two sizes are tokens (`--radius-control`,
`--radius-control-sm`) at the end of `frontend/assets/css/styles.css`. Checked in headless Edge on
the sign-in, Dashboard, Monitoring, Dataset Upload and Email Alerts pages, light and dark, without
a script error.

Pictures: `docs/screenshots/email-alerts-desktop.png` (light),
`docs/screenshots/email-alerts-desktop-dark.png` (dark) and
`docs/screenshots/controls-closeup-light-dark.png` (the controls at twice the size).

### Suspected attacks counted as attacks, not batches (2026-12-24)

The Monitoring page showed "Suspected attacks 294" for one simulated UDP flood that lasted 18
seconds: the figure counted batches (a batch is a few seconds of one device's traffic), so one
attack read as hundreds. The tile now counts **attacks**: a run of suspected attack batches of one
device in which no two consecutive batches are more than 60 seconds apart (the gap of the
Dashboard's attack events). The device is the one the batches were confirmed for, as in the alert
emails: the sender, or the target when many senders flooded one device. The line under the number
gives the batches and devices ("498 batches · 1 device"; "294 batches · from 127.0.10.66" for a
single attack), and the tooltip explains the grouping. `GET /api/monitoring/status` returns it in
`activity.attack_runs` (`count`, `devices`, `batches`, `gap_seconds`, `latest`), computed in
`live_attack_runs` (`backend/database/db.py`). Labels that count batches now say so: "suspected
attack batches" in the activity summary and the classification badge, "Attack batches" on the
device cards.

Checked on the account's own capture of 24 December (a copy of the database): 498 suspected attack
batches of 127.0.10.66 gave 2 attacks (294 batches of a UDP flood from 08:23:15, 204 of a
connection flood from 08:26:57 IST), shown in headless Edge in light and dark without a script
error.

Picture: `docs/screenshots/monitoring-attacks-kpi.png`.

### "Accepted by Brevo" instead of "Sent" (2026-12-24)

An alert email marked "Sent" did not reach the inbox: "Sent" meant that Brevo had accepted the
request (HTTP 201), not that Gmail had delivered the message. The list of emails now says
**Accepted by Brevo** (or **Accepted by mail server** for SMTP), keeps Brevo's `messageId` in
`alert_emails.provider_id` (shown in the tooltip) and explains under the table where delivery is
seen: the spam and Promotions folders, then Brevo under Transactional, Logs (delivered, deferred,
blocked or bounced, with the reason). Emails stored before are marked with the account's sending
service. Checked with a stand-in for the Brevo API (the id is kept for a test email; an SMTP email
has none; an existing table gains the columns). At the time, Brevo's API answered every request
with HTTP 522 (its servers behind Cloudflare could not be reached), so the delivery log of that
email could not be read through the API.

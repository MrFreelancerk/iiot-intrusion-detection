# CURRENT_PROJECT_AUDIT.md

**Project:** Deep Learning-Based Anomaly Detection and Intrusion Identification in IIoT Networks
**Audit date:** 2026-12-12
**Scope:** the whole repository at commit `7707a17` plus uncommitted working-tree changes
**Code changed by this audit:** none

---

## How this audit was made

| Source of evidence | What was used |
|---|---|
| Source code | Every file under `backend/`, `frontend/`, `simulator/`, `training/`, `tests/` was read |
| Stored data | `backend/database/iiot.sqlite3` was queried directly (32,788 detection rows) |
| Model bundle | `backend/models/*.json`, `*.keras`, `scaler.joblib` were read and inspected |
| Saved results | `results/metrics/*.json`, `results/dataset/*.json` were read |
| Tests | `.venv/bin/python -m unittest discover -s tests -v` was run: **118 tests, all pass, 68.5 s** |
| Documents | `specs/*.md`, `docs/*.md`, `README.md`, `PROJECT_CONTEXT.md` were read |

**What this audit did not do:** it did not start the web server, did not open a browser, did not
capture packets on an interface, did not run the training notebook, and did not run anything on
Windows. Statements about those things are marked as unverified.

### Status labels used below

| Label | Meaning |
|---|---|
| `[VERIFIED]` | I ran it or measured it in this environment, and it behaved as described |
| `[UNVERIFIED]` | The code exists and looks complete, but I did not run it |
| `[PARTIAL]` | Some of the described behaviour exists; the rest is missing |
| `[EXPERIMENTAL]` | Implemented, but the project itself labels the result as not trustworthy yet |
| `[MISSING]` | Not implemented |
| `[UNKNOWN]` | The repository does not contain enough information to answer |

---

# 1. Project overview

### 1.1 Primary objective
Detect intrusions in Industrial IoT network traffic with a two-stage deep-learning model, and
show the result in a web application. Stage 1 is an autoencoder that decides normal or anomaly.
Stage 2 is an artificial neural network (ANN) that names the attack type of an anomaly.

Evidence: `README.md` lines 1–12; `specs/architecture.md` §1; `backend/detection/predictor.py`
`hybrid_outputs()` (line 101).

### 1.2 Real-world problem it solves today
It classifies **already-recorded** CICIoT2023-format feature rows into eight classes and stores
the result. For live traffic it captures packets, builds features and classifies them, but the
live result is not yet trustworthy (§8, §14). So today the working problem it solves is:
"given a labelled-format traffic table, tell me which rows look like which attack".

### 1.3 Intended users
A final-year student team and their evaluators, plus a demonstration audience. The client
requirement document (`docs/client-requirements-review.md`) is the source of the page list and
the class names. There is no multi-tenant or analyst-workflow design.

### 1.4 Primary use cases
1. Upload a CICIoT2023 CSV and get per-row predictions, counters and a downloadable CSV.
2. Watch a live capture on an authorized interface, with per-device traffic charts.
3. Show saved training and evaluation results on a Model Evaluation page.
4. Browse, filter and export stored detections.

### 1.5 Academic demonstration, prototype, or production-oriented?
**A functional academic prototype with production-style hardening.** The code has real
authentication, security headers, a production WSGI server, WAL SQLite and 118 passing tests.
But the model's live behaviour is experimental, there is one user role, and the data is
single-machine. `[VERIFIED]` for the code and tests; the "production" parts were not run as a
deployed service.

### 1.6 Functionality status

| Area | Status |
|---|---|
| CSV upload and prediction | `[VERIFIED]` (tests) |
| Two-stage decision rule | `[VERIFIED]` (tests, `tests/test_inference_rule.py`) |
| Stored detections, filters, pagination, CSV export | `[VERIFIED]` (tests) |
| Dashboard counters with source and period scope | `[VERIFIED]` (tests) |
| Model Evaluation page from saved files | `[VERIFIED]` (tests, no invented metrics) |
| Login, registration, session lifetime, throttling | `[VERIFIED]` (tests) |
| Live packet capture | `[UNVERIFIED]` on a real interface; `[EXPERIMENTAL]` labels |
| Live feature parity with training data | `[PARTIAL]` — 26 of 39 released columns match; 12 differ; 8 training columns have no reference |
| Device simulator | `[VERIFIED]` (tests; loopback only) |
| Alert acknowledgement / incident workflow | `[MISSING]` |
| Roles and permissions | `[MISSING]` |
| Live accuracy measurement | `[MISSING]` — no ground truth for live traffic |

### 1.7 Assumptions about the operating environment
- One machine runs the server and, for the demonstration, the simulator.
- The operator is authorized to capture on the chosen interface (`IIOT_CAPTURE_AUTHORIZED`).
- The model bundle is installed locally and matches the pinned TensorFlow/Keras versions.
- The browser can reach the server over HTTP on localhost, or HTTPS through a proxy.
- Times are shown in IST (UTC+05:30), fixed offset.
- SQLite is enough for one dashboard and one writer at a time.

---

# 2. System architecture

### 2.1 Technology stack `[VERIFIED]`

| Layer | Technology | Evidence |
|---|---|---|
| Frontend | HTML, CSS, vanilla JavaScript, Chart.js bundled locally | `frontend/`, `specs/architecture.md` §1 |
| Backend | Python 3.12/3.13, Flask 3.1.3, Waitress 3.0.2 | `backend/requirements.txt` |
| Database | SQLite, WAL mode | `backend/database/db.py` `init_db()` line 135 |
| Models | TensorFlow 2.21.0, Keras 3.15.1, scikit-learn scaler (joblib) | `backend/requirements.txt`, `backend/models/` |
| Capture | Scapy 2.8.0 | `backend/detection/packet_capture.py` |
| Training | One Colab/Kaggle notebook, `training/utils.py` | `training/notebooks/CICIoT2023_Colab_Training.ipynb` |

### 2.2 Responsibilities

| Component | Responsibility |
|---|---|
| `frontend/` | Eight pages, polling JSON, all drawing and wording |
| `backend/routes/` | HTTP: pages, auth, JSON API |
| `backend/detection/` | Capture, feature extraction, preprocessing, prediction, device counters |
| `backend/database/db.py` | Schema and every SQL query |
| `backend/models/` | Installed bundle: 2 Keras models, scaler, schema, class map, threshold, fixture, manifest |
| `training/` | Offline training, evaluation, operating points, parity and diagnosis scripts |
| `simulator/` | Loopback-only fake devices and three attacks |

### 2.3 How components communicate
- Browser → Flask: HTTP JSON over `fetch` (`frontend/assets/js/common.js` `api()`).
- Flask → models: in-process Python calls on CPU (`Predictor.predict_batch`, line 234).
- Flask → SQLite: one short-lived connection per call (`db.connection()`, line 123).
- Live monitor → Flask service: direct function call from a background thread.
- No message queue, no WebSocket, no external service.

### 2.4 What happens at start-up `[VERIFIED by reading; not run]`
`backend/serve.py` `main()`:
1. `Settings()` reads `IIOT_*` environment variables (`backend/config.py`).
2. `create_app()` builds Flask, sets the secret key, session policy, CSP hashes, security headers,
   cross-origin write guard, then `db.init_db()` (creates tables, adds `origin`, renames old
   class names once, creates indexes).
3. `DetectionService` and `LiveMonitor` are created and stored in `app.extensions["iiot"]`.
4. The simulator object is created only when `IIOT_SIMULATOR_ENABLED=true`.
5. `service.status()` loads and verifies the bundle at start-up and logs the result.
6. Waitress serves on `IIOT_HOST:IIOT_PORT` (default `127.0.0.1:5001`) with 8 threads.
7. `atexit` stops capture on exit.

### 2.5 Background processes and threads
| Process | Where | Lifetime |
|---|---|---|
| Waitress worker threads (8) | `backend/serve.py` | server |
| Live monitor loop thread (`iiot-live-monitor`) | `live_monitor.py` `start()` line 90 | until stop |
| Scapy `AsyncSniffer` thread | `packet_capture.py` `start()` line 119 | until stop |
| Simulator device threads | `simulator/network.py` | until stop |

There is **no scheduler and no periodic job**. All periodic work is browser polling.

### 2.6 How real-time information reaches the frontend
HTTP polling only:

| Page | Interval | Endpoint | Evidence |
|---|---|---|---|
| Real-Time Monitoring | 2 s | `/api/monitoring/status` | `monitoring.js` line 967 |
| Dashboard | 5 s | `/api/dashboard` | `dashboard.js` line 741 |
| Detection & History | 6 s | `/api/detections` | `detection.js` line 385 |

`specs/architecture.md` §6 records polling as a deliberate choice (no extra dependency).

### 2.7 External dependencies
Python packages only (`backend/requirements.txt`). At runtime: TensorFlow, Flask, Waitress,
Scapy, pandas, numpy, scikit-learn, joblib. Optional: Npcap on Windows, root/`CAP_NET_RAW` on
Linux for capture. No cloud service, no API key, no database server.

### 2.8 End-to-end architecture diagram

```mermaid
flowchart LR
  subgraph Browser
    P1[Dashboard]:::ui
    P2[Real-Time Monitoring]:::ui
    P3[Detection & History]:::ui
    P4[Dataset Upload]:::ui
    P5[Model Evaluation]:::ui
  end

  subgraph Flask["Flask app (one process, Waitress 8 threads)"]
    AUTH[auth routes]:::be
    API[api routes]:::be
    PAGES[page routes]:::be
    SVC[DetectionService<br/>one loaded bundle + query cache]:::be
    MON[LiveMonitor<br/>thread]:::be
    STATS[DeviceStats<br/>in memory]:::be
  end

  subgraph Disk
    DB[(SQLite iiot.sqlite3<br/>users, batches, detections)]:::db
    BUNDLE[(backend/models<br/>autoencoder, ann, scaler,<br/>schema, threshold, manifest)]:::db
    RES[(results/<br/>metrics, graphs, predictions)]:::db
  end

  NIC[[Network interface]]:::net
  SIM[simulator/<br/>loopback devices]:::net

  P1 --> API
  P2 --> API
  P3 --> API
  P4 --> API
  P5 --> API
  API --> SVC
  API --> DB
  API --> RES
  SVC --> BUNDLE
  SVC --> DB
  MON --> NIC
  MON --> SVC
  MON --> STATS
  API --> STATS
  SIM --> NIC
```

### 2.9 Architectural limitations and single points of failure
1. **One process only.** Login throttling (`backend/routes/auth.py` `_FAILURES`) and the live
   monitor live in memory, so a second worker would break both. Documented in
   `specs/architecture.md` §10.
2. **One model bundle.** A missing or corrupt file disables upload and monitoring
   (`service.py` `load()` line 58). The dashboard shows a retry button.
3. **One SQLite file.** No replication, no backup job in the code. WAL allows one writer.
4. **In-memory device counters.** `DeviceStats` is cleared on restart and on each capture start
   (`device_stats.py` line 43). The page says so.
5. **Query cache keyed by a fingerprint.** Correct, but it grows to 64 entries per process
   (`service.py` `cached()` line 36).
6. **No session identity for captures.** There is no `session_id`; a capture is only a run of
   batches in time (§11.11).
7. **Polling cost.** 2 s polling of `/api/monitoring/status` runs two SQL queries plus a
   fingerprint query on every poll.

---

# 3. Data sources

### 3.1 Supported sources
1. **CSV upload** (`mode='csv'`) — CICIoT2023-format rows with the 46 feature columns.
2. **Live capture** (`mode='live'`, `origin='network'` or `NULL` for older rows).
3. **Simulated capture** (`mode='live'`, `origin='simulated'`) — loopback capture of the
   simulator.

### 3.2 How the three differ

| Aspect | CSV upload | Live capture | Simulated capture |
|---|---|---|---|
| Input | 46 numbers per row, already aggregated | packets, windowed by the app | packets, windowed by the app |
| Feature source | the file | `feature_extraction.extract_features()` | same |
| Window | the file's own rows | 10 packets or 5 s per conversation | same |
| Metadata | optional `source_ip`, `destination_ip`, `protocol` columns | always present | always present |
| Storage | `batches.mode='csv'` | `mode='live'`, `origin='network'` | `mode='live'`, `origin='simulated'` |
| UI label | "CSV upload" | "Live capture" | "Simulated" |

### 3.3 Data format produced
Both paths produce the same result dictionary (`predictor.py` `predict_batch`, line 234):
`record_id`, `traffic_status`, `predicted_category`, `detection_status`,
`reconstruction_error`, `detection_threshold`, `ann_executed`, `confidence`,
`class_probabilities`, `inference_time_ms`, `timestamp`, plus optional metadata.

### 3.4 Same extraction and preprocessing pipeline?
**Preprocessing: yes.** Both call `Preprocessor.transform()` with the saved scaler
(`service.py` `predict_frame`, line 109).
**Extraction: only live traffic needs it.** CSV rows are already aggregated by the dataset
producer, so the two sources are *not* the same representation. This is the root of the live
problem (§8).

### 3.5 How records from different sources are identified
By `batches.mode` and `batches.origin`. `db.SOURCE_BATCHES` (line 74) maps the dashboard
selector to SQL conditions. `recent_suspicious()` returns a `source_mode` field
(`db.py` line 412).

### 3.6 Are historical, simulated and live records stored together?
**Yes.** One `detections` table, separated only by the batch they belong to. The dashboard can
filter by source; the Detection & History page cannot (§15.6).

### 3.7 Duplicate prevention
**None.** Uploading the same file twice creates two batches. The database has no unique key on
content. This is visible in the data: `fixture_smoke.csv` was uploaded five times
(batches 1, 2, 3, 7719, 7720).

### 3.8 Invalid or incomplete data
- Missing or duplicate feature column → `ValueError`, HTTP 400 (`preprocessing.py`
  `align_features`).
- Non-numeric, missing, infinite or float32-overflow cell → `ValueError` naming the row and
  feature (`preprocessing.py` `numeric_features`).
- Empty file → HTTP 400.
- A late bad row leaves **no** partial batch: the whole file is validated first, and a failure
  during prediction deletes the batch (`service.py` line 109, `db.delete_batch`).
- Live window that the extractor cannot fill → the window fails and the error is shown in
  `last_error`; nothing is stored.

### 3.9 Representative records (no sensitive data)

Stored CSV row (`detections.id=4`, batch 1):

```json
{"record_id": 10, "traffic_status": "NORMAL", "predicted_category": "BENIGN",
 "detection_status": "Normal", "reconstruction_error": 0.01556737109962489,
 "detection_threshold": 0.11791198974235381, "ann_executed": false,
 "confidence": null, "class_probabilities": null,
 "inference_time_ms": 6.72, "timestamp": "2026-12-07T09:43:45.765047+00:00"}
```

Stored live row (`detections.id=32788`, simulated capture):

```json
{"record_id": 0, "traffic_status": "ANOMALY", "predicted_category": "MITM",
 "detection_status": "Suspected intrusion", "reconstruction_error": 39.97762697144811,
 "detection_threshold": 0.11835722028838791, "ann_executed": true,
 "confidence": 0.9999529123306274,
 "class_probabilities": {"BENIGN": 7.0e-12, "RECON": 4.7e-05, "DOS": 1.2e-24,
   "DDOS": 1.98e-12, "MITM": 0.99995, "MALWARE": 3.1e-30, "WEB": 1.5e-21,
   "BRUTEFORCE": 1.4e-13},
 "inference_time_ms": 14.29, "timestamp": "2026-12-12T03:18:35.149897+00:00",
 "source_ip": "127.0.0.1", "destination_ip": "127.0.0.1", "protocol": "TCP"}
```

---

# 4. Dataset and training data

### 4.1 Datasets used
CICIoT2023, user-supplied CSV subset, three files: `CICIOT23/train/train.csv`,
`validation/validation.csv`, `test/test.csv`. Evidence: `backend/models/model_metadata.json`
`dataset_files`, with byte sizes and SHA-256 for each file.

### 4.2 Industrial network environment represented
The published CICIoT2023 testbed: real and simulated IoT devices (cameras, sensors, a
thermostat, a smart speaker and others) under 33 attack types. The repository does not describe
the testbed beyond the dataset name and URL.

### 4.3 Records and features
- 5,491,971 training rows, 1,176,851 validation rows, 1,176,851 test rows (metadata).
- 46 numeric features plus `label`.
- The model was evaluated on 835,884 test rows (`results/metrics/*.json` `test_rows`), so the
  test file was filtered during cleaning.

### 4.4 Class distribution
Test partition (`autoencoder_metrics.json` `test_class_counts`):

| Class | Rows | Share |
|---|---|---|
| DDOS | 554,787 | 66.4 % |
| DOS | 175,103 | 20.9 % |
| MALWARE | 57,830 | 6.9 % |
| BENIGN | 26,757 | 3.2 % |
| MITM | 11,901 | 1.4 % |
| RECON | 8,601 | 1.0 % |
| WEB | 597 | 0.07 % |
| BRUTEFORCE | 308 | 0.04 % |

### 4.5 Supported attack categories
Eight classes: BENIGN, RECON, DOS, DDOS, MITM, MALWARE, WEB, BRUTEFORCE
(`training/config.py` `CLASSES`, `LABEL_GROUPS`). MITM holds ARP spoofing and DNS spoofing;
MALWARE holds the three Mirai attacks.

### 4.6 Input features
The 46 columns are listed in `training/config.py` `FEATURES` (lines 7–16) and in
`backend/models/feature_schema.json`. Their meaning is documented in
`docs/live-monitoring.md` §3, with a confidence rating per feature. The most important ones:

| Feature | Meaning | Live reproducibility |
|---|---|---|
| `flow_duration` | window span, seconds | yes (corrected) |
| `Header_Length` | header bytes | no (training is cumulative) |
| `Protocol Type` | IP protocol number | yes |
| `Duration` | TTL | yes, but OS-dependent |
| `Rate`, `Srate`, `Drate` | packets per second | yes (Srate=Rate, Drate=0) |
| `*_flag_number` | TCP flag present | yes, but 0/1 vs fraction differs |
| `*_count` | flag counts | no (training is not a count) |
| `HTTP`…`IRC` | service indicators | partly (port mapping differs) |
| `TCP`,`UDP`,`ARP`,`ICMP`,`IPv`,`LLC` | protocol fractions | yes |
| `Tot sum`,`Min`,`Max`,`AVG`,`Std`,`Tot size` | size statistics | yes |
| `IAT` | inter-arrival time | **no** — training values follow the class |
| `Number`,`Weight` | generator counters | no |
| `Magnitue`,`Radius` | functions of AVG and Std | yes (corrected) |
| `Covariance`,`Variance` | directional statistics | no |

### 4.7 Train/validation/test separation
A duplicate-aware stratified **row** split, 70/15/15, seed 42 (`model_metadata.json` `split`).
`"policy": "row"`, `"reportable": false`, `"group_column": null`. The metadata states that no
session information was used, so near-duplicate rows from one capture may cross partitions.

### 4.8 Class imbalance
**Not addressed.** `"sampling": "No sampling or synthetic balancing. Validation and test follow
the split distribution."` The autoencoder is trained on benign rows only, which is a design
choice, not a rebalancing.

### 4.9 Data leakage investigation
- **`IAT` leakage was found and measured** (`docs/live-feature-diagnosis.md` §3): the column's
  values follow the label class. Changing only `IAT` on real held-out rows changes 8 to 12 of
  31 predictions. This is a confirmed leakage-like shortcut.
- **Split leakage is acknowledged, not fixed**: row-level split, no session grouping.
- No other leakage test exists.

### 4.10 How closely the training data resembles live traffic
**Poorly, for 12 of 46 columns.** Measured on the loopback simulator
(`results/dataset/live_feature_diagnosis.json`): normal simulated traffic has a mean z² of 663
over the 46 features, dominated by `Variance` (≈29,346), `ack_count` (1,060), `Weight` (27),
`IAT` (17), `Duration` (14) and `psh_flag_number` (8). A value of about 1 would mean "looks like
training data".

### 4.11 Are datasets, scripts and artifacts available?
| Item | Available in the repository? |
|---|---|
| Original CSVs | **No** — `dataset/` is gitignored and absent; only hashes and sizes are recorded |
| Training notebook | **Yes** — `training/notebooks/CICIoT2023_Colab_Training.ipynb` |
| Training code | **Yes** — `training/utils.py`, `training/config.py` |
| Preprocessing artifacts | **Yes** — `backend/models/scaler.joblib`, `feature_schema.json` |
| Trained models | **Yes locally**, but gitignored (`backend/models/*`) |
| Metrics, graphs, predictions | **Yes** — `results/` |

---

# 5. Autoencoder model

### 5.1 Architecture `[VERIFIED from metadata]`
`Input(46) → Dense 32 → Dense 16 → Dense 8 → Dense 16 → Dense 32 → Dense 46`, ReLU, Adam,
learning rate 0.001, batch 256, 150 epochs, early stopping on `val_loss` with patience 10.
The bottleneck is 8. The final-02 design is named `bottleneck-8` in `training/config.py`.

### 5.2 Trained on normal traffic only?
**Yes.** `training/config.py` §"Stage 1" states the autoencoder is trained on benign traffic
only. Training rows are recorded in the metadata.

### 5.3 Input features
All 46, in the saved order, as float32, after the saved transform and the fitted
`StandardScaler`. The installed final-02 bundle has **no** `transform` key, so it uses
`"standard"` (`predictor.py` `from_directory`, line 200; `preprocessing.py`
`FEATURE_TRANSFORMS`). The newer `signed_log1p_standard` transform exists in
`training/config.py` for the next run but is not in the installed bundle.

### 5.4 Normalisation
`Preprocessor.transform()` → optional `compress_features()` → `scaler.transform()` → float32.
The scaler is the one fitted during training and shipped in the bundle. `[VERIFIED]` by tests
(`tests/test_model_development.py`).

### 5.5 Reconstruction error
Mean squared error over the 46 features, optionally divided per feature by a saved benign error
scale (`predictor.py` `reconstruction_errors`, line 27). The installed bundle's
`threshold.json` has no `feature_error_scale`, so the plain MSE is used.

### 5.6 How the threshold was determined
On **validation** rows only, by the objective recorded in `threshold.json`:
`"objective": "f1"`, `"calibration_partition": "validation"`, value
`0.11835722028838791`. The file also records three operating points. The newer default in
`training/config.py` is `THRESHOLD_OBJECTIVE = "balanced"`, which is **not** what the installed
bundle used.

### 5.7 Static, configurable or dynamic?
**Static and frozen in the bundle.** It is read from `threshold.json`, checked for finiteness,
and never recomputed at runtime (`predictor.py` `read_model_contract`, line 142). There is no
UI or environment setting to change it.

### 5.8 Above the threshold
The row is an anomaly, is passed to the ANN, and is stored as `traffic_status='ANOMALY'` with
`detection_status` either "Suspected intrusion" or "Unclassified anomaly requiring
investigation".

### 5.9 Below or equal to the threshold
The row is normal, reported BENIGN, the ANN is not run, `confidence` is `null`, and
`detection_status='Normal'`. Equality counts as normal (`tests/test_inference_rule.py`
`test_an_error_equal_to_the_threshold_is_normal`).

### 5.10 Behaviour on unseen normal traffic
**Measured and poor for live traffic.** All 32,633 stored live rows are anomalies; 0 are normal.
For CSV rows in the training format the behaviour is good: 3 of 31 held-out fixture rows are
BENIGN and all 3 are called normal (`backend/models/reload_fixture.json`).

### 5.11 Known limitations
1. 16.1 % of benign test rows are called anomalous (FPR 0.1609) at this threshold.
2. 1.09 % of attack rows are called normal and are lost (FNR 0.0109).
3. Recon, MITM, Web and Brute force separate weakly (ROC-AUC 0.66–0.78 per
   `training/config.py` comment).
4. The model depends on 12 columns that live capture cannot reproduce (§8).
5. `IAT` carries class information (§4.9).

### 5.12 Evidence that it recognises normal traffic
- Test partition: BENIGN recall 0.839, precision 0.718 (`autoencoder_metrics.json`).
- The 31 real held-out rows: the 3 benign rows score 0.0199, 0.0479 and 0.1179, all below
  0.1184 (`backend/models/reload_fixture.json`).
- Live: **no evidence**. Normal simulated traffic has a median error of 39.8, about 336 times
  the threshold.

---

# 6. ANN attack classification model

### 6.1 Architecture `[VERIFIED from metadata]`
`Input(46) → Dense 128 → Dropout → Dense 64 → Dropout → Dense 32 → Dense 8` (softmax), Adam,
learning rate 0.001, batch 256, early stopping.

### 6.2 When it is invoked
Only for rows whose reconstruction error is strictly above the threshold
(`predictor.py` `hybrid_outputs`, line 101).

### 6.3 Every record or only anomalies?
**Only anomalies.** `ann_executed` is stored per row and is `false` for normal rows. The
Evaluation page also shows the ANN-on-every-row comparison, which is a saved benchmark, not
runtime behaviour.

### 6.4 Predictable categories
The eight classes, including BENIGN.

### 6.5 Does it include a normal class?
**Yes**, index 0. An anomaly the ANN calls BENIGN becomes "Unclassified anomaly requiring
investigation" and stays an anomaly.

### 6.6 How confidence is calculated
The softmax probability of the chosen class, stored as `confidence`
(`predictor.py` `predict_batch`). It is a model score, not a calibrated probability. The pages
say "not proof that the prediction is correct".

### 6.7 Minimum confidence threshold
**None in the installed bundle.** `saved_attack_threshold()` supports an optional calibrated
threshold on 1 − P(BENIGN), but `model_metadata.json` has no such decision rule, so the plain
highest-score rule applies. The code path is tested (`tests/test_inference_rule.py`).

### 6.8 When is an anomaly "unclassified"?
When the ANN's highest score is BENIGN. Six such rows exist in the database, all from CSV
uploads except one simulated row.

### 6.9 Can it mislabel an unknown attack as a known one?
**Yes, by design.** It always returns one of eight classes. There is no "unknown" class and no
distance-to-training check. The project measures this separately in the unknown-attack
experiment (`training/config.py` §"Unknown-attack test"), but that experiment is not part of
the runtime.

### 6.10 Why are MITM predictions frequent during live capture?
Measured answer, not a guess:

| Source | MITM rows | Share of that source |
|---|---|---|
| Live, real interface (Dec 8 and 10) | 1,050 | 3.3 % of 31,948 |
| Simulated loopback (Dec 11–12) | 361 | 61 % of 590 |
| CSV uploads | 5 | 3.2 % |

So MITM is **not** the most frequent live label overall — DDOS is (30,087 rows). MITM dominates
only the **simulated loopback** captures. The reason is visible in the stored probabilities: a
normal loopback window gets MITM 0.99995 with BENIGN 7e-12. The ANN is being asked to name
traffic that is far outside its training distribution (z² 663, §4.10), and for that input its
softmax lands on MITM. This is a symptom of the feature mismatch, not evidence of spoofing.
`[VERIFIED]` from the database and `detail_json`.

### 6.11 Compatible features and preprocessing?
**Same schema, same scaler, same order — yes.** `to_schema()` enforces the exact saved order and
fails loudly on a missing name. **Same meaning — no**, for the 12 columns in §4.6.

### 6.12 Evidence of reliable attack classification
- Test partition, ANN on every row: accuracy 0.9925, macro F1 0.940, FPR 0.102, FNR 0.0044
  (`ann_metrics.json`).
- Two-stage on test: accuracy 0.9875, macro F1 0.913, FPR 0.0346, FNR 0.0117
  (`hybrid_metrics.json`).
- Simulated live traffic after the extractor corrections: port scans labelled RECON 50/50, UDP
  floods labelled MALWARE 143/143 (`docs/live-feature-diagnosis.md` §4).
- **No evidence on real labelled live traffic.** None exists.

---

# 7. Live network capture

### 7.1 How traffic is captured
Scapy `AsyncSniffer` with a BPF filter, `store=False`, one callback per packet
(`packet_capture.py` `start()`, line 119).

### 7.2 Libraries and OS capabilities
Scapy 2.8.0. Needs root or `CAP_NET_RAW` on Linux, Npcap on Windows. Scapy is imported lazily so
the app starts without it.

### 7.3 Interfaces selectable
Every interface Scapy reports, with id, friendly name, description, address and a `loopback`
flag (`live_monitor.py` `list_interfaces()`, line 20). The operator picks one in the UI; the
server validates the name before starting (`find_interface`, line 48).

### 7.4 Permissions
`IIOT_CAPTURE_AUTHORIZED=true` **and** OS capture rights. Without the flag the start endpoint
returns 403 and no socket is opened (`live_monitor.py` `start()`, line 90).

### 7.5 All traffic or filtered?
Filter: `(ip or arp) and not (tcp port <app port>)` (`packet_capture.py` line 85). So IPv4 and
ARP only; IPv6, non-IP frames and the app's own HTTP traffic are excluded. Other local services
(SSH, DNS to the internet, browser traffic) are **included**.

### 7.6 Packet information extracted
Timestamp, source and destination IP, protocol number and name, frame length, IPv4 header
length, TTL, ports, and the eight TCP flags (`summarise_packet`, line 23).

### 7.7 Protocols supported
TCP, UDP, ICMP, ARP, IGMP, IPv6-ICMP by number. Everything else is stored with its number.

### 7.8 Physical industrial devices or locally generated traffic?
Both are possible; the code does not care. In the stored data, **all** live rows are either the
loopback simulator or the laptop's own network traffic. No physical IIoT device capture exists
in this repository.

### 7.9 How packets are grouped into batches
Per conversation (the two addresses, sorted), then a non-overlapping window of 10 packets or
5 seconds, whichever comes first (`packet_capture.py` `add_packet`, line 138). A quiet
conversation is flushed by `flush_expired()` (line 166), called every 0.5 s by the monitor loop.

### 7.10 Why this batching
So each window belongs to one device and can be attributed to it
(`specs/architecture.md` §13). The official extractor windows consecutive packets of one file;
`IIOT_CAPTURE_GROUPING=interface` restores that for parity work.

### 7.11 How source and destination devices are identified
Source = the address that sent the first packet of the conversation; destination = its peer.
Direction inside the window is defined by that first packet.

### 7.12 Are incoming and outgoing distinguished?
Only relative to the first packet of the window (`outbound` mask in
`feature_extraction.extract_features`). There is no notion of "the monitored network" versus
"the internet".

### 7.13 Very high traffic volume
- Windows are emitted as soon as they fill, so memory per conversation is bounded by 10 packets.
- At most 512 conversations are kept; the longest-idle are emitted and forgotten
  (`_make_room`, line 187).
- Each window is a separate SQLite transaction and a separate model call, so throughput is
  limited by inference (about 14 ms per window measured in stored rows) and by SQLite writes.
- There is **no** queue, no back-pressure and no rate limit. A fast link will fall behind and
  the sniffer will drop packets silently.

### 7.14 Are dropped packets, failures and capture errors recorded?
- Sniffer exceptions are captured and shown as `last_error` (`live_monitor.py` `_run`, line 148).
- Window-level exceptions are also written to `last_error` (`_handle_window`, line 190).
- **Dropped packets are not recorded.** Scapy's own drop counters are not read. There is no
  "packets seen by the kernel" figure, so the page cannot say whether capture is complete.

### 7.15 Stop and restart
`stop()` sets an event, stops the sniffer, joins the thread with a 5 s timeout and clears the
conversation buffers (`packet_capture.py` `stop()`, line 126). Device counters are reset on the
next `start()`. **Stored detections are not cleared**, so the page keeps showing the previous
capture (§14.13).

### 7.16 How capture sessions are identified
**They are not.** There is no session table and no session id. A session can only be inferred
from `batches.created_at` and gaps. The database contains 8 gaps larger than 10 minutes, which
is the only available proxy.

---

# 8. Feature extraction and preprocessing

### 8.1 Every feature the models expect
The 46 names in `backend/models/feature_schema.json`, in this order:
`flow_duration, Header_Length, Protocol Type, Duration, Rate, Srate, Drate,
fin_flag_number, syn_flag_number, rst_flag_number, psh_flag_number, ack_flag_number,
ece_flag_number, cwr_flag_number, ack_count, syn_count, fin_count, urg_count, rst_count,
HTTP, HTTPS, DNS, Telnet, SMTP, SSH, IRC, TCP, UDP, DHCP, ARP, ICMP, IPv, LLC,
Tot sum, Min, Max, AVG, Std, Tot size, IAT, Number, Magnitue, Radius, Covariance, Variance,
Weight`.

### 8.2 How each is computed live
`backend/detection/feature_extraction.py` `extract_features()` (line 55). The per-feature table
with a confidence rating is `docs/live-monitoring.md` §3. Summary:

| Group | Computation |
|---|---|
| Time | window span in seconds; mean inter-packet gap in µs (`IAT`) |
| Size | sum, min, max, mean, population std of frame lengths; `Tot size` = mean |
| Protocol | fraction of packets with that protocol; service indicators = fraction using the port |
| Flags | `*_flag_number` = 1 if any packet has the flag; `*_count` = number of packets with it |
| Direction | outbound = same address as the first packet; covariance and variance from the two direction lists |
| Derived | `Magnitue` = √(2·AVG), `Radius` = √2·Std, `LLC` = `IPv`, `Srate` = `Rate`, `Drate` = 0 |

### 8.3 Identical to training in meaning, order, units and method?
| Aspect | Answer |
|---|---|
| Order | **Yes** — `to_schema()` enforces it, and a missing name is a hard error |
| Units | **No** for `IAT` (µs vs seconds) and `flow_duration` (corrected to seconds) |
| Method | **No** for `Header_Length`, the five `*_count` columns, `Number`, `Weight`, `Variance`, `Covariance` |
| Meaning | **No** for `IAT`, which follows the class in the training data |

Measured parity on one official PCAP (`docs/live-monitoring.md` §4a): of the 39 columns the
released extractor emits, **26 match within 1e-9** and 12 differ. Eight training columns are not
emitted by the released extractor at all.

### 8.4 Any required feature unavailable during live capture?
**No feature is missing** — the extractor produces all 46 names. But 12 cannot be produced
*correctly* (§8.3).

### 8.5 Are missing features replaced with zeros or estimates?
**No zero-filling.** `to_schema()` raises if a name is absent. Some values are, however,
*defined* as constants to match the training data: `Drate` is always 0, `LLC` copies `IPv`,
`Srate` copies `Rate`. That is a documented representation choice, not a silent fill.

### 8.6 Are the original scalers reused?
**Yes.** `scaler.joblib` from the bundle, loaded once (`predictor.py` `from_directory`).

### 8.7 Are categorical features encoded consistently?
There are no categorical inputs. `Protocol Type` is a number. The class names are mapped by
`class_mapping.json`, and legacy names SPOOFING/MIRAI are translated to MITM/MALWARE on load
(`predictor.py` `LEGACY_CLASS_NAMES`).

### 8.8 Are distributions comparable?
**No.** Normal simulated traffic sits 663 in mean z² from the training distribution, and the
largest contributors are the 12 unreproducible columns
(`results/dataset/live_feature_diagnosis.json`).

### 8.9 Can batching differences create wrong values?
**Yes, in three ways.**
1. Window size: the app uses 10 packets or 5 s per conversation; the dataset uses fixed windows
   per capture file.
2. Conversation grouping: interleaved devices are separated, which the official extractor does
   not do.
3. A 5-second flush produces a partial window (fewer than 10 packets), which changes `Rate`,
   `Number`, `Tot sum` and every size statistic.

### 8.10 Do loopback characteristics affect the features?
**Yes.** Loopback has no Ethernet header, and Windows senders use TTL 128 where the dataset's
devices mostly use 64. `Duration` is the mean TTL, so it sits about 3.7 standard deviations away
for any Windows sender (`docs/live-feature-diagnosis.md` §4).

### 8.11 One raw batch, its features, its input, its prediction
The repository stores the features inside `detail_json` only as the model input, not the raw
packets. A reproducible example from the stored data (simulated capture, 12 Dec 03:18 UTC):

| Stage | Value |
|---|---|
| Raw window | 10 TCP packets, 127.0.0.1 ↔ 127.0.0.1, one conversation |
| Extracted features | 46 values; `Duration` 128 (Windows TTL), `IAT` ≈ 1e5 µs, `Variance` large |
| Model input | 46 float32 values after `StandardScaler` |
| Reconstruction error | 39.98 |
| Threshold | 0.1184 |
| Stage 1 | ANOMALY |
| Stage 2 | MITM, confidence 0.99995 |
| Stored | `traffic_status=ANOMALY`, `detection_status=Suspected intrusion` |

The raw packet list is not stored, so this example cannot be re-derived from the database alone.
That is a real gap for investigation (§15.5).

### 8.12 Confirmed and potential training-serving mismatches

**Confirmed**
1. `IAT` follows the class in training and is a real gap live.
2. `Header_Length` is cumulative in training, per-packet mean live.
3. `ack_count`, `syn_count`, `fin_count`, `urg_count`, `rst_count` are not per-window counts in
   training.
4. `Number` and `Weight` take only three value pairs in the real rows.
5. `Variance` is 0–1 in training and unbounded live.
6. `Covariance` formula differs.
7. Flag columns are 0/1 in training and a fraction in the released extractor.
8. `IRC` maps to port 21 in the released extractor and 6667 live.
9. `Std` uses n−1 in the released extractor and n live.
10. `Duration` depends on the sender's OS.

**Potential**
11. `Protocol Type` is the first packet live, a window mode in the reference.
12. Service indicators are port fractions live, protocol indicators in the reference.
13. A partial 5-second window is not a 10-packet window.

---

# 9. Simulated industrial environment

### 9.1 Devices
Six (`simulator/network.py` `DEVICES`, line 26):

| Name | Address | Role |
|---|---|---|
| gateway | 127.0.10.1 | Gateway, answers every device |
| temperature-sensor | 127.0.10.11 | Sensor, one reading per second over TCP 18830 |
| plc-controller | 127.0.10.12 | Controller, request/reply twice per second over TCP 15020 |
| camera | 127.0.10.13 | Camera, about 10 frames per second over UDP 15540 |
| operator-panel | 127.0.10.14 | Operator panel, HTTP status page every 3 s on 18080 |
| compromised-device | 127.0.10.66 | Attacker, silent until an attack starts |

### 9.2 What each represents
A generic IIoT role, not a specific product. The README says so.

### 9.3 Regular communication
Periodic messages to the gateway, as in the table above. Each device is a thread with its own
loopback address.

### 9.4 Protocols
TCP, UDP, HTTP over TCP. No industrial protocol (Modbus, OPC UA, MQTT) is simulated.

### 9.5 Frequency
1 s, 2 s, 10 Hz and 3 s respectively. Rate-limited.

### 9.6 Realistic industrial communication?
**No.** It is realistic in shape (periodic polling, a gateway, mixed TCP/UDP) but not in
protocol, payload or timing jitter. The README states it tests capture and charts, not accuracy.

### 9.7 Attack scenarios
Three (`ATTACKS`): port scan, UDP flood, connection flood. Each is rate-limited, stops by
itself, and defaults to 15 s with a 60 s maximum.

### 9.8 Can normal traffic run without attacks?
**Yes.** Attacks are separate commands.

### 9.9 Can normal and malicious traffic occur at the same time?
**Yes.** The attack runs on its own thread while the devices keep sending. The stored data shows
both kinds in the same capture.

### 9.10 Are ground-truth labels available?
**Only inside the simulator.** `status()` reports what each device sent and which attack is
running. Nothing is written to the database as a label.

### 9.11 Are simulator labels kept separate from predictions?
**Yes.** The README states the "closest model class" is the simulator's description and is never
stored as a prediction. The database has no ground-truth column.

### 9.12 What happens with only normal simulated devices running?
Measured: every window is an anomaly, and the labels are MITM, MALWARE or DDOS
(`docs/live-feature-diagnosis.md` §4). One BENIGN anomaly exists in the whole simulated set.

### 9.13 Can the simulator validate model accuracy?
**No.** It can validate capture, grouping, device attribution, charts and the storage path. It
cannot validate accuracy, because its traffic is not from the training distribution and its
labels are not stored. The README says exactly this.

---

# 10. Detection pipeline

### 10.1 Lifecycle of one packet
1. Scapy callback → `summarise_packet()` → flat dictionary.
2. `DeviceStats.record_packet()` counts it per device and protocol.
3. `PacketCapture.add_packet()` puts it in its conversation buffer.
4. When the buffer reaches 10 packets or 5 s, the window is emitted.
5. `LiveMonitor._handle_window()` → `extract_features()` → `to_schema()`.
6. `DetectionService.predict_records()` → `predict_frame()` → `Preprocessor.transform()`.
7. `Predictor.predict_batch()` → autoencoder error → threshold → maybe ANN.
8. `db.create_batch()` then `db.insert_detections()`.
9. `DeviceStats.record_result()` counts the outcome per device.
10. The browser polls `/api/monitoring/status` and redraws.

### 10.2 Does every eligible batch reach the autoencoder?
**Yes.** Every emitted window is scored. There is no sampling and no pre-filter, apart from the
BPF filter and the excluded app port.

### 10.3 Are normal predictions retained and stored?
**Yes.** Normal rows are stored with `traffic_status='NORMAL'`, `confidence=null` and
`ann_executed=false`. Twenty such rows exist, all from CSV uploads.

### 10.4 Are anomalies passed to the ANN?
**Yes**, in the same call, only for the anomalous rows of the chunk.

### 10.5 All possible outcomes
| Outcome | Condition | Stored as |
|---|---|---|
| Normal | error ≤ threshold | `NORMAL` / `BENIGN` / "Normal" |
| Suspected intrusion | error > threshold and ANN names an attack | `ANOMALY` / attack class / "Suspected intrusion" |
| Unclassified anomaly | error > threshold and ANN says BENIGN | `ANOMALY` / `BENIGN` / "Unclassified anomaly requiring investigation" |

### 10.6 When inference fails
- Model load failure: `DetectionUnavailable`, HTTP 503 for upload and monitoring start; the
  dashboard shows a warning and a retry button.
- A window that fails during prediction: the exception is caught in `_handle_window`, written to
  `last_error`, and the window is **lost** (not retried, not stored).
- A failed upload batch is deleted, so no partial batch remains.

### 10.7 Incomplete or invalid batches
- CSV: rejected before storage (whole file validated first).
- Live: a partial window is still scored if it is flushed after 5 s. It is not marked as partial
  anywhere, so a 3-packet window looks like a 10-packet window in the data.

### 10.8 Are processing times and model versions recorded?
- Per-row `inference_ms` and `detected_at` are stored.
- Batch `duration_ms` is stored.
- **Model version is not stored per row.** `run_id` exists only in the bundle metadata, so a row
  cannot be traced to the model that produced it after a bundle swap.

### 10.9 How detections are grouped into attack events
`db.attack_events()` (line 505): attack records with the same category and the same origin
(source IP, or the batch for rows without an IP) where consecutive records are at most 60 s
apart form one event. This is a counting rule, not an incident.

### 10.10 Packet, batch, record, detection, alert, attack event

| Term | Meaning in this code |
|---|---|
| Packet | one captured frame |
| Batch | one `batches` row: one upload, or **one captured window** |
| Record | one row of a CSV file, or one window |
| Detection | one `detections` row: the model output for one record |
| Alert | a frontend-only notification (`raiseAnomalyAlerts` in `common.js`); not stored |
| Attack event | a time-grouped run of attack detections (60 s gap) |

### 10.11 End-to-end sequence diagram

```mermaid
sequenceDiagram
  participant NIC as Interface
  participant CAP as PacketCapture
  participant MON as LiveMonitor
  participant SVC as DetectionService
  participant MOD as Models
  participant DB as SQLite
  participant UI as Browser

  NIC->>CAP: packet
  CAP->>CAP: summarise + buffer per conversation
  CAP->>MON: window (10 pkts or 5 s)
  MON->>MON: extract_features + to_schema
  MON->>SVC: predict_records(one row, mode=live)
  SVC->>DB: create_batch
  SVC->>MOD: transform + autoencoder
  MOD-->>SVC: reconstruction error
  alt error > threshold
    SVC->>MOD: ANN on anomalous rows
    MOD-->>SVC: class + probability
  else normal
    SVC->>SVC: BENIGN, no ANN
  end
  SVC->>DB: insert_detections
  UI->>DB: GET /api/monitoring/status every 2 s
  DB-->>UI: last 60 live rows + counters
```

---

# 11. Database and storage

### 11.1 Mechanism
SQLite, one file (`backend/database/iiot.sqlite3`), WAL mode, foreign keys on, 15 s busy
timeout, one connection per call (`db.connection`, line 123).

### 11.2 Tables
| Table | Purpose |
|---|---|
| `users` | id, username (unique, case-insensitive), password hash, created_at |
| `batches` | one upload or one captured window: user, mode, filename, rows, duration, created_at, origin |
| `detections` | one model output per record, with the full payload in `detail_json` |
| `sqlite_sequence` | SQLite internal |

### 11.3 Relationships
`detections.batch_id → batches.id` with `ON DELETE CASCADE`. `batches.user_id → users.id`.
There is no device table, no session table and no alert table.

### 11.4 What is stored per level
| Level | Stored |
|---|---|
| Packet | **nothing** — no raw packets, no per-packet table |
| Batch | mode, origin, filename, row count, duration, user, time |
| Detection | status, category, detection status, error, threshold, confidence, source and destination IP, protocol, inference ms, time, full JSON |

### 11.5 Are normal, anomalous and attack records stored consistently?
**Yes.** One table, one schema, three outcomes distinguished by `traffic_status` and
`predicted_category`. Measured: 20 NORMAL, 32,762 "Suspected intrusion", 6 "Unclassified".

### 11.6 Are raw network statistics stored independently of predictions?
**No.** Per-device packet counts, bytes and protocol mix live only in memory
(`DeviceStats`) and are lost on restart. The database stores only the model's view.

### 11.7 How sessions, devices and sources are associated
- Source: `batches.mode` + `batches.origin`.
- Device: `detections.source_ip` / `destination_ip`; there is no device registry.
- Session: **not stored** (§11.11).

### 11.8 Indexes
`idx_detections_batch`, `idx_detections_time`, `idx_detections_category`,
`idx_detections_summary`, `idx_detections_time_outcome`, `idx_detections_scope`,
`idx_batches_mode`. The covering `idx_detections_scope` is what makes the dashboard counters
fast (`db.py` SCHEMA, line 20).

### 11.9 Retention policy
**None.** Nothing is deleted automatically. There is no vacuum, no archive and no size limit.

### 11.10 Increasing historical data
Queries are indexed and the dashboard uses a covering index, so counters stay fast. But:
- `detail_json` duplicates every result, so the file grows about twice as fast as the columns.
- `query()` and `all_matching()` do a full `COUNT(*)` and an unindexed `ORDER BY id DESC` for
  filters, which is fine now and slow at millions of rows.
- CSV export loads every matching row into memory (`all_matching`).

### 11.11 Can it distinguish current-session data from previous-session data?
**No.** There is no session id. `live_timeline()` and `live_monitor_stats()` (lines 567 and 584)
select the newest live rows regardless of when the capture started. This is why the monitoring
page shows the previous capture after a restart (§14.13).

### 11.12 Representative schema and record
See §3.9 for records. Schema (abridged, from `db.SCHEMA`):

```sql
CREATE TABLE batches (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id),
  mode TEXT NOT NULL CHECK (mode IN ('csv','live')),
  filename TEXT, rows INTEGER NOT NULL DEFAULT 0, duration_ms REAL,
  created_at TEXT NOT NULL, origin TEXT);

CREATE TABLE detections (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  batch_id INTEGER NOT NULL REFERENCES batches(id) ON DELETE CASCADE,
  traffic_status TEXT NOT NULL, predicted_category TEXT NOT NULL,
  detection_status TEXT NOT NULL, reconstruction_error REAL NOT NULL,
  threshold REAL NOT NULL, confidence REAL, source_ip TEXT, destination_ip TEXT,
  protocol TEXT, inference_ms REAL, detected_at TEXT NOT NULL, detail_json TEXT NOT NULL);
```

---

# 12. Backend APIs

All API routes are in `backend/routes/api.py` and `backend/routes/auth.py`. Every route except
`/api/health`, `/api/auth/*` requires a session (`@login_required`, JSON 401).

| Method and route | Purpose | Parameters | Response | Data source | Auth | Errors | Consumers |
|---|---|---|---|---|---|---|---|
| GET `/api/health` | Liveness and capability flags | none | `ok, models_available, registration_open, capture_authorized, capture_interface (signed-in only), monitor_running, simulator_enabled` | settings, service, monitor | no | 500 | monitoring.js `detectAuthorization` |
| GET `/api/model/status` | Bundle status | none | `available, message, features, classes, threshold, attack_threshold, model_directory` | bundle | yes | 401 | upload.js, dashboard |
| POST `/api/model/reload` | Retry a failed load | none | same as status | bundle | yes | 401 | dashboard.js |
| GET `/api/dashboard` | All dashboard figures | `source` ∈ all/csv/live/simulated, `range` ∈ 1h/24h/all | `summary, categories, attack_categories, recent, recent_suspicious, activity, kpis, scope, monitor, model` | detections, batches | yes | 400 unknown scope, 401 | dashboard.js |
| POST `/api/upload` | Predict a CSV | multipart `file` | `batch_id, rows, duration_ms, normal, anomalies, attacks, category_counts, preview, preview_truncated, filename` | model + DB | yes | 400 bad file, 413 too large, 503 no model | upload.js |
| GET `/api/batches/<id>/predictions.csv` | Per-row CSV for one batch | path id | CSV | detections | yes | 404 | upload.js |
| GET `/api/detections` | Paged history | `limit` 1–500, `offset`, `category`, `status` | `total, items[]` with parsed `detail` | detections | yes | 400 | detection.js |
| GET `/api/detections/export.csv` | Export filtered history | `category`, `status` | CSV | detections | yes | 401 | detection.js |
| GET `/api/monitoring/status` | Live page payload | none | monitor status + `recent` (60) + `stats` + `traffic` + `simulator` | monitor, DB, memory | yes | 401 | monitoring.js |
| GET `/api/monitoring/interfaces` | Interface list | none | `interfaces[], configured` | Scapy | yes | 503 no Scapy | monitoring.js |
| POST `/api/monitoring/start` | Start capture | JSON `interface` | monitor status | monitor | yes | 403 not authorized, 400 bad interface, 503 no model | monitoring.js |
| POST `/api/monitoring/stop` | Stop capture | none | monitor status | monitor | yes | 401 | monitoring.js |
| POST `/api/simulator/start` | Start fake devices | none | simulator status | simulator | yes | 403 disabled | monitoring.js |
| POST `/api/simulator/stop` | Stop fake devices | none | simulator status | simulator | yes | 403 | monitoring.js |
| POST `/api/simulator/attack` | Start an attack | JSON `kind, source, target, seconds` | simulator status | simulator | yes | 400 bad kind/address, 403 | monitoring.js |
| POST `/api/simulator/attack/stop` | Stop the attack | none | simulator status | simulator | yes | 403 | monitoring.js |
| GET `/api/evaluation` | Saved metrics and graphs | none | `metrics, graphs, missing, model_metadata, threshold` | results/ | yes | 401 | evaluation.js |
| GET `/api/graphs/<folder>/<file>` | Serve a PNG | path | image | results/ | yes | 404 | evaluation.js |
| GET `/api/evaluation/report.csv` | Flattened metrics CSV | none | CSV | results/ | yes | 404 no metrics | evaluation.js |
| POST `/api/auth/register` | Create account | JSON/form `username, password` | `ok, username` | users | no | 400 invalid, 403 closed | auth.js |
| POST `/api/auth/login` | Sign in | JSON/form `username, password, remember` | `ok, username` | users | no | 401, 429 throttled | auth.js |
| POST `/api/auth/logout` | Sign out | none | `ok` | session | no | — | common.js |
| GET `/api/auth/session` | Session check | none | `authenticated, username` | session | no | 401 | common.js |

### 12.1 Do APIs return both normal and abnormal traffic?
- `/api/detections` and the exports: **yes**, unless a filter is applied.
- `/api/dashboard`: **yes** in `summary` and `activity`; `recent_suspicious` is anomalies only by
  design.
- `/api/monitoring/status`: **yes** in `recent` (60 rows, mixed); `stats` reports anomalies and
  attacks only.

### 12.2 Are time-range and device filters applied consistently?
- Time range: only the dashboard has one. Monitoring and detection have none.
- Device filter: **frontend only** (`monitoring.js` `deviceFiltered`). The API always returns all
  devices, and the device charts ignore the selection by design (the page says so).
- The dashboard's `recent` field is deliberately **unscoped** (it feeds the new-anomaly alert),
  so it can disagree with the scoped counters. This is documented in `_dashboard_data`.

### 12.3 Backend or frontend aggregation?
Mixed. The backend aggregates counters, buckets, attack events and device addresses. The
frontend aggregates the monitoring timeline buckets, the attack-type ranking and the device
filter. Two different bucketing implementations therefore exist.

### 12.4 Inconsistent record counts across endpoints?
**Yes, by design but confusing.** On one screen the user can see:
- `summary.total` (scoped records),
- `stats.window` (last 60 live rows, all sessions),
- `recent.length` (60 rows, all sessions),
- `kpis.attack_events` (grouped events, not records).

All are labelled, but the numbers do not add up, and nothing states the scope of `stats`.

### 12.5 Are historical results mixed with current-session results?
**Yes, on the monitoring page.** `live_timeline()` and `live_monitor_stats()` have no session
bound. The dashboard separates sources but not sessions.

### 12.6 Concurrency and polling
- Waitress with 8 threads; each request opens its own SQLite connection.
- WAL lets readers continue during a write.
- `DetectionService.cached()` returns one shared result per key while the data fingerprint is
  unchanged, so many open dashboards do not multiply the work.
- The frontend guards against overlapping polls (`requestsInFlight`, `refreshVersion`,
  `loadVersion`).
- The live monitor writes one batch per window, so a busy capture is a stream of small writes.

---

# 13. Dashboard page

### 13.1 Purpose
A security overview of stored detections for one source and one period: how much was analysed,
what was flagged, how it changed over time, which devices were associated, and whether the
system is running.

### 13.2 Components

| Component | What it communicates | API field | Calculation |
|---|---|---|---|
| Source selector (4) | Scope: all / CSV / live / simulated | `scope.source` | SQL condition from `SOURCE_BATCHES` |
| Period selector (3) | Scope: 1 h / 24 h / all | `scope.range` | `since` timestamp |
| KPI Devices observed | Distinct local addresses in scope | `kpis.devices` | `device_addresses()` filtered by `is_local_address` |
| KPI Records analyzed | Records in scope | `summary.total` | `COUNT(*)` |
| KPI Detected attack events | Grouped attack runs | `kpis.attack_events` | `attack_events()` sum |
| KPI Unclassified anomalies | Flagged but unnamed | `summary.unclassified` | `ANOMALY AND category='BENIGN'` |
| KPI Affected devices | Local addresses in flagged records | `kpis.affected_device_count` | `flagged_records_by_address()` |
| KPI Anomaly rate | Flagged share | `summary.anomaly_rate` | `anomalous / total` |
| Network activity chart | Records per IST bucket, split normal/unclassified/attack | `activity` | `processing_activity()` |
| Detection outcomes | Three outcomes with counts and share | `summary` | frontend |
| Suspicious activity trend | Flagged records per bucket | `activity` | frontend |
| Detected attack categories | Attack records per class | `attack_categories` | `category_distribution(attacks_only=True)` |
| Most affected devices | Top 10 local addresses | `kpis.affected_devices` | `flagged_records_by_address()` |
| Recent detection alerts | Latest 10 flagged records, filterable | `recent_suspicious` | `recent_suspicious()` |
| System status strip | Model, capture, last record | `model`, `monitor`, `summary.last_detection` | — |

### 13.3 What each component communicates
Counts and trends of stored predictions. The page states "System state only · not network
safety" next to the status strip.

### 13.4 Supporting fields
`summary` (total, normal, anomalous, attacks, unclassified, autoencoder_flagged, last_detection,
batches, anomaly_rate, attack_rate, autoencoder_rate), `kpis`, `activity.buckets`,
`attack_categories`, `recent_suspicious`.

### 13.5 How each KPI is calculated
See the table in §13.2. All are backend SQL except the outcome list and the trend split.

### 13.6 How records and attack events are counted
Records are `COUNT(*)` over the scope. Attack events are runs of attack records with the same
category and origin, at most 60 s apart (`ATTACK_EVENT_GAP_SECONDS = 60`).

### 13.7 Do all components respect the selected source and time range?
**Almost.** `recent` (the alert feed used for the toast) is unscoped on purpose. Everything else
follows the selector. `[VERIFIED]` by `tests/test_dashboard_overview.py`.

### 13.8 Are benchmark metrics mixed with operational metrics?
**No longer.** The accuracy card and the "Model performance" panel were removed in
`specs/architecture.md` §17. The dashboard now shows only stored detections.

### 13.9 Redundant or misleading components?
- "Records analyzed" and "Anomaly rate" are consistent, but the page shows the same outcome
  split in three places (activity chart, outcomes chart, suspicious trend). The trend is
  flagged-only, so it is not a duplicate, but the visual repetition is real.
- "Affected devices" counts association, not compromise. The tooltip says so.
- "Detected attack events" is a grouping rule. The tooltip says so.

### 13.10 When no attacks are detected
Counters show 0, the attack-category chart hides and shows "No attacks detected yet", the
devices chart shows "No flagged records in this selection", and the alert feed shows an empty
message. `[VERIFIED]` by reading the render functions; not viewed in a browser.

### 13.11 Missing functionality
- No time-range filter on any other page.
- No comparison between two periods.
- No drill-down from a KPI to the filtered list (only a link to the detection page).
- No export of the dashboard itself.

### 13.12 Difference from Real-Time Monitoring
| Dashboard | Real-Time Monitoring |
|---|---|
| Stored results, all sources, selectable period | Current or last capture, live rows only |
| Counters and trends | Capture control, per-device packet rates, protocol mix |
| No capture control | Start/stop capture, interface picker, simulator panel |
| Attack events | Per-window outcomes |

---

# 14. Real-Time Monitoring page

### 14.1 Purpose
Start and stop capture, show whether it is running, and show the recent detection results and
per-device traffic of that capture.

### 14.2 Every component

| Component | Type | Data | Calculation |
|---|---|---|---|
| Network capture panel | Control | `monitor` status | server |
| Status badge | Label | `running`, `last_error` | server |
| "Simulated devices · test environment" badge | Label | `origin` | server |
| Interface picker | Control | `/api/monitoring/interfaces` | Scapy |
| Start / Stop / Refresh | Controls | POST endpoints | server |
| Packets captured | KPI | `packets_captured` | sniffer counter |
| Capture rate | KPI | `traffic.packets_per_second_by_device` | last complete 2 s bucket |
| Recent anomalous batches | KPI | `stats.anomalies` of `stats.window` | last 60 live rows |
| Experimental warning | Text | static | — |
| Simulator panel | Control | `simulator` | simulator |
| Devices filter | Control | `recent[].source_ip` | frontend |
| Traffic breakdown over time | Stacked bar | `recent` | frontend buckets |
| Latest packet batches | Table (12) | `recent` | frontend |
| Packets per second by device | Line chart | `traffic` | server buckets |
| Protocol mix over time | Stacked area | `traffic` | server buckets |
| Suspected attacks per device | Stacked bar | `traffic.devices` | server counters |
| Attack types detected | Ranking list | `recent` | frontend |
| Devices in this capture | Cards | `traffic.devices` | server counters |
| Reconstruction error (collapsed) | Scatter | `recent` | frontend |

### 14.3 Data source and calculation behind each
See the table. Two different sources are mixed on one page: the **database** (last 60 live rows,
all sessions) and **in-memory counters** (this capture only). The page labels the second as
"this capture" and the first as "last 60 batches", but does not say that the first spans
sessions.

### 14.4 Does the page monitor network activity independently of the model?
**Partly.** Packets per second, protocol mix and device cards come from raw packet counters and
do not depend on the model. The outcome charts, the KPI and the table do depend on it.

### 14.5 Does normal traffic appear in charts and detection feeds?
**In the code: yes.** `liveErrorOutcome()` maps `NORMAL` to "Normal", the timeline has a normal
series, the table shows "Normal", and the error chart has a normal marker.
**In the data: no.** All 32,633 live rows are anomalies, so no normal series is ever drawn.

### 14.6 Why do recent detection results predominantly show suspected attacks?
Three measured causes, in order of size:

1. **The features do not match the training data.** 12 of 46 columns cannot be reproduced from
   live packets, and normal simulated traffic sits at mean z² 663. Every window's reconstruction
   error is 6.8 to 44.9 against a threshold of 0.1184 — 57 to 380 times too high.
2. **`IAT` carries the class.** Live `IAT` is small; the training benign value is about 166
   million. The model uses it.
3. **The ANN is then asked to name out-of-distribution traffic**, and it answers with high
   confidence (MITM 0.99995 for normal loopback traffic).

The threshold is not the cause, and raising it to about 40 would call everything normal,
including attacks.

### 14.7 Are normal records absent from the data or only from the frontend?
**From the data.** The frontend has no filter that hides them, `live_timeline()` has no status
filter, and 20 NORMAL rows exist from CSV uploads. There are zero NORMAL live rows.

### 14.8 How are packets per second and protocol statistics calculated?
`DeviceStats.record_packet()` counts each accepted packet into a 2-second bucket per source
address and per protocol. `snapshot()` returns 150 buckets (5 minutes), converts to packets per
second, names the five busiest devices and groups the rest as "Other devices". The page's
"Capture rate" reads the last complete bucket.

### 14.9 When the model fails but capture continues
- `start()` loads the model first, so capture does not start without a model.
- If the model fails **during** a capture, every window raises, `last_error` is set, and no rows
  are stored. Capture keeps running and the packet counters keep moving.
- The page shows "Capturing with errors" and the error text under "Technical details".

### 14.10 When there are no attacks
The attack charts show their empty messages, the attack ranking shows "No suspected attacks",
and the device cards show "Normal" for devices whose last batch was normal. The page remains
useful because the traffic charts are model-independent. `[VERIFIED]` by reading; not viewed.

### 14.11 When there is no network traffic
`packets_captured` stays 0, the traffic charts show "No packets captured in the last 5 minutes",
the table keeps its empty message, and the status stays "Capturing". There is no "idle" state
distinct from "capturing and receiving nothing".

### 14.12 How does the page distinguish idle capture from active capture?
Only by the badge ("Capturing" / "Idle") and by `last_window_at`. A capture that is running but
receiving nothing looks the same as one that is running and receiving traffic that never fills a
window. There is no "no packets in the last N seconds" warning.

### 14.13 Why do previous detection results remain visible when capture is stopped?
Because `live_timeline()` and `live_monitor_stats()` read the newest live rows from the database
with no session bound (`db.py` lines 567 and 584), and the page keeps polling after stop. The
badge says "Idle", but the charts and table still show the last capture's rows — and, after a
new capture starts, rows from **older** captures too, until 60 new rows push them out.

### 14.14 Are current-session and historical metrics clearly separated?
**No.** The packet counters are session-only; the outcome charts are last-60-rows across
sessions. The labels "current capture" and "last 60 batches" hint at this but do not state it.

### 14.15 How are device filters applied across components?
Frontend only, on `recent`: the timeline, the table, the attack ranking and the error chart
follow the selection. The device rate chart, protocol mix, attack-per-device chart and device
cards always show every device. The page says so.

### 14.16 Update frequency
Every 2 s (`monitoring.js` line 967), plus on demand with Refresh and after each command.

### 14.17 Are chart instances updated efficiently?
Mixed:
- Device rate, protocol mix and attack-per-device charts are created once and updated in place
  (`chart.update('none')`).
- The timeline and the error chart are **destroyed and recreated** whenever their data key
  changes, which is every poll that brings a new row (`destroyChart` then `new Chart`).
- A theme change destroys and rebuilds the device charts.

So the page recreates two charts per new batch, which is acceptable at 2 s but not free.

### 14.18 Does the page remain useful when the network is normal for a long time?
**Not today.** With normal traffic, every window is an anomaly, so the page fills with
"suspected attacks" and the normal series stays empty. The traffic charts remain truthful, but
the detection part becomes noise.

---

# 15. Detection and History page

### 15.1 Records displayed
Every stored detection, newest first, 25 per page (`detection.js` `PAGE_SIZE = 25`).

### 15.2 Does it include normal, anomalies and suspected attacks?
**Yes.** The status filter offers All / Anomaly / Normal, and the category filter offers all
eight classes. Normal rows are shown with "Normal" and no confidence.

### 15.3 Search, filtering and sorting
- Filters: traffic status, predicted category. No text search, no device filter, no date range,
  no source filter.
- Sorting: fixed `ORDER BY id DESC`. No column sorting.

### 15.4 Information available when examining a detection
The detail panel shows the stored fields and the class probabilities from `detail_json`
(`detection.js` `renderDetail`). The error chart shows the record against the threshold.

### 15.5 Can users investigate the evidence behind a prediction?
**Partly.** They see the reconstruction error, the threshold, the confidence and all eight
probabilities. They **cannot** see the 46 input features or the packets, because neither is
stored. So a wrong prediction cannot be explained from the page.

### 15.6 Can users distinguish data sources and capture sessions?
**No.** The table has no source column, `/api/detections` does not return `mode` or `origin`, and
there is no session id. A CSV row and a captured window look the same except for the IP columns.
This is a confirmed gap.

### 15.7 Alert acknowledgement and resolution
**Not implemented.** There is no state, no table and no endpoint.

### 15.8 Can users identify false positives?
Only by judgement. There is no label, no ground truth and no marking mechanism.

### 15.9 Pagination
**Yes.** Newer/Older buttons, page indicator, 25 rows, and the offset is corrected when the total
shrinks.

### 15.10 Export and reporting
**Yes.** "Download CSV" follows the active filters (`/api/detections/export.csv`). The file is
named `attack_history.csv` even when normal rows are included — a naming inconsistency.

---

# 16. Alert and notification system

### 16.1 What generates alerts
Two frontend mechanisms:
- `raiseAnomalyAlerts(rows)` in `common.js`, called by the dashboard and the monitoring page,
  shows a toast when a new flagged record appears.
- The dashboard's "Recent detection alerts" panel lists the latest 10 flagged records.

### 16.2 Is an alert generated for every anomalous batch?
**Effectively yes**, because every new anomaly triggers the toast. There is no rule beyond
"new and flagged".

### 16.3 Are repeated detections grouped or deduplicated?
- The dashboard list groups records into `<details>` blocks by device and category for display.
- The toast is deduplicated only by record id.
- Attack **events** (60 s grouping) exist in the counters, not in the alert feed.

### 16.4 How is severity determined?
**It is not.** There is no severity field. The UI uses one alarm style for attacks and one warn
style for unclassified anomalies.

### 16.5 Is classification confidence treated as severity?
**No.** Confidence is displayed as a percentage and explicitly described as "not proof that the
prediction is correct". It does not affect styling or ordering.

### 16.6 How are notifications generated and delivered?
In the browser only. Nothing is sent by email, webhook or SMS. Closing the page loses them.

### 16.7 Can users acknowledge, investigate or resolve alerts?
**No.** There is no acknowledgement, assignment, comment or resolution.

### 16.8 How are false positives handled?
They are not. There is no feedback loop and no way to mark a detection as a false positive.

### 16.9 Is alert fatigue considered?
**Partially.** The wording stays "suspected", the dashboard groups repeats, and the monitoring
page shows a summary rather than one alert per row. But with 100 % of live windows flagged, the
current behaviour is maximum alert fatigue.

### 16.10 What evidence and recommended steps accompany an alert?
The dashboard alert shows time, device, category, error, threshold, confidence and a short
"what to check" line (`summarizeAlertAction`). No runbook, no packet evidence.

### 16.11 Are suspected attacks distinguished from confirmed incidents?
**Yes, in wording.** Every label says "suspected", and the pages state that live predictions are
experimental. No incident concept exists.

---

# 17. Dataset Upload page

### 17.1 File formats
`.csv` only, checked by extension on the client and the server.

### 17.2 How uploads are validated
- Extension check.
- Size limit: 64 MB by default (`IIOT_MAX_UPLOAD_MB`).
- Row limit: 200,000 by default (`IIOT_MAX_UPLOAD_ROWS`), enforced while reading in 5,000-row
  chunks.
- UTF-8 check.
- All 46 feature columns present, no duplicates.
- Every cell numeric and finite, with a precise error message naming the row and feature.
- The whole file is validated before any row is stored.

### 17.3 Missing features
HTTP 400 with the missing column names (`align_features`). Nothing is stored.

### 17.4 Preprocessing
The saved scaler and transform, exactly as live traffic. No per-file fitting.

### 17.5 Are predictions done in batches?
**Yes**, `IIOT_INFERENCE_BATCH` rows per model call (default 2048), each chunk stored in one
transaction.

### 17.6 Large datasets
Chunked reading and chunked inference keep memory bounded. Only the first 100 rows are returned
as a preview; every row is stored.

### 17.7 Processing progress
**No.** The request is synchronous and the page shows a static "large files can take a while"
message. There is no progress bar, no job id and no polling.

### 17.8 Upload errors
Shown in the status box with the server's message. 413 has a dedicated message.

### 17.9 Are uploaded results separated from live results?
**In storage: yes** (`mode='csv'`). **On the detection page: no** (§15.6). On the dashboard: yes,
by the source selector.

### 17.10 Does the user get meaningful analysis?
Counters (rows, normal, anomalous, attacks), a 100-row preview, a per-row CSV download and a link
to the stored results. No per-class summary on this page (the dashboard has it).

---

# 18. Model Evaluation page

### 18.1 Metrics displayed
- Held-out table: accuracy, macro precision, macro recall, macro F1, false positive rate,
  ROC-AUC, for the two-stage system and for the ANN on every row.
- Class-wise table: precision, recall, F1, support, switchable between the two systems.
- All saved graphs as images.
- Run provenance from `model_metadata.json`.

### 18.2 How each metric was calculated
During training, on the held-out test partition, and saved to `results/metrics/*.json`. The page
only reads files (`service.evaluation()`, line 173). It never computes a metric.

### 18.3 Which datasets
The CICIoT2023 test partition, 835,884 rows.

### 18.4 Are the autoencoder and ANN evaluated separately?
**Yes.** `autoencoder_metrics.json` (binary, threshold only) and `ann_metrics.json` (ANN on every
row), plus `hybrid_metrics.json` (the delivered two-stage system).

### 18.5 Confusion matrices
**Yes**, in the JSON and as PNG graphs (`ann_confusion_matrix.png`, `hybrid_confusion_matrix.png`).
The page shows them as images, not as tables.

### 18.6 Per-class precision, recall, F1
**Yes**, from `classification_report.csv`, in the class-wise table.

### 18.7 False positive rate for normal traffic
Displayed: 0.1609 (autoencoder), 0.1020 (ANN), 0.0346 (two-stage).

### 18.8 False negative rate for malicious traffic
Stored in the JSON (0.0109 / 0.0044 / 0.0117) but **not shown** in the table. The page shows FPR
and ROC-AUC only.

### 18.9 Was the complete combined pipeline evaluated?
**Yes**, `hybrid_metrics.json` with the two-stage rule and gate diagnostics.

### 18.10 Saved benchmarks or calculated dynamically?
**Saved benchmarks only.** The page is honest about this and shows "Missing outputs" when files
are absent.

### 18.11 Evaluated on independently labelled live traffic?
**No.** No such data exists.

### 18.12 Are benchmark results distinguished from real-world performance?
**Yes.** The page says "Held-out performance", the metadata carries
`"reportable": false` and a limitations string, and the dashboard no longer shows accuracy. But
the page does **not** display the `reportable: false` warning, so a reader must open the
provenance panel to see it.

---

# 19. Frontend and user experience

### 19.1 Pages and shared components
Eight pages: `index.html` (login), `register.html`, `dashboard.html`, `monitoring.html`,
`detection.html`, `upload.html`, `evaluation.html`, `about.html`. Shared: `common.js` (shell,
navigation, theme, API helper, formatters, toasts, alert helper) and `styles.css`.

### 19.2 Framework, chart library, styling
No framework. Vanilla JS, one hand-written stylesheet, Chart.js bundled locally, inline SVG
icons.

### 19.3 Consistent design system?
**Mostly.** One stylesheet, shared shell, shared badges and cards, one palette function
(`chartPalette()`), one time formatter. Some page-specific classes exist, but the look is
consistent.

### 19.4 Colours and status labels
Consistent: green normal, amber unclassified, red attack, grey muted. The same three outcome
names are used on the dashboard, monitoring and detection pages.

### 19.5 Are all visualisations genuinely useful?
Mostly. Weak points:
- The monitoring page has **two attack-only charts** (attacks per device, attack types) that show
  nothing when traffic is normal.
- The dashboard repeats the outcome split in three charts.
- The reconstruction-error chart is collapsed by default on the monitoring page, although it is
  the most informative chart there.

### 19.6 Redundant charts or KPIs
See above. The monitoring "Recent anomalous batches" KPI duplicates the timeline summary.

### 19.7 Loading, empty, error, disconnected and stale states
| State | Implemented? |
|---|---|
| Loading | Yes (badges, "Loading…", aria-busy) |
| Empty | Yes (explicit empty messages per chart) |
| Error | Yes (toasts, alert boxes, "refresh failed") |
| Disconnected | Partly — a failed poll shows "Status unavailable" and keeps the last data |
| Stale | Yes on the dashboard ("last update … refresh failed"); not on monitoring |

### 19.8 Are normal and abnormal traffic represented appropriately?
**In design: yes** (three outcomes, three colours, three markers). **In practice: no**, because
live normal traffic never occurs, so the design cannot be seen working.

### 19.9 Does the interface distinguish observed activity from model predictions?
**Yes.** Packet counts, rates and protocol mix are labelled as counted by the server; outcomes
are labelled as predictions; the monitoring page carries an "Experimental live predictions"
warning.

### 19.10 Responsive and accessible?
Responsive: yes, with breakpoints and a collapsible sidebar; the earlier audit recorded zero
horizontal overflow at 1920/1366/820/390 px. Accessible: skip link, landmarks, `aria-label` on
charts, `role="img"`, focus styles, keyboard-operable controls, `aria-pressed` on toggles. Not
verified with a screen reader. `[UNVERIFIED]` in this session.

### 19.11 Are technical explanations understandable to non-ML users?
**Mostly yes.** Each chart has a plain-language note, and the detection page has a "How to read
this page" list. Some terms (reconstruction error, threshold, softmax confidence) still need the
glossary that the notes provide.

### 19.12 Are experimental features clearly identified?
**Yes.** The monitoring page has a permanent warning, the simulated origin has a badge, and the
evaluation page names its source.

---

# 20. Security and operational reliability

### 20.1 Authentication
Username and password, hashed with Werkzeug's `generate_password_hash`, signed cookie sessions
(`backend/routes/auth.py`, `backend/security.py`).

### 20.2 Authorization and access control
**One role.** Every signed-in user can do everything, including start capture and run simulated
attacks. There is no admin role, no per-user data separation (all users see all detections) and
no audit of who viewed what.

### 20.3 Are capture and simulator endpoints protected?
**Yes, by session and by configuration.** Capture needs `IIOT_CAPTURE_AUTHORIZED=true`; the
simulator needs `IIOT_SIMULATOR_ENABLED=true`. Both return 403 otherwise. Any signed-in user can
still use them.

### 20.4 Are uploaded files validated securely?
Yes: extension, size, row count, UTF-8, schema, numeric and finite values, and no partial batch.
Files are parsed by pandas, never executed. No path from the filename is used for storage.

### 20.5 Credentials and secrets
No hardcoded secrets. `IIOT_SECRET_KEY` from the environment, or a random key written to
`backend/database/.flask_secret` with mode 0600 and gitignored. Passwords are hashed. The
database file itself is not encrypted.

### 20.6 Is captured network information protected?
Partly: the database is a local file with default permissions, and the API requires a session.
There is no field-level encryption and no retention limit. Captured traffic includes the
addresses of internet hosts the laptop talks to (measured: Cloudflare and ISP addresses in the
stored data), which is a privacy consideration for a shared deployment.

### 20.7 Are security-sensitive actions logged?
**Yes**, to the `iiot.audit` logger: sign-in success and failure, lockout, registration, model
reload, upload, capture start and stop, simulator commands, cross-origin rejection. Optional
rotating file via `IIOT_LOG_FILE`.

### 20.8 When the database is unavailable
Every query raises; the API returns 500 with a generic message and the details go to the log.
There is no retry, no read-only mode and no queue.

### 20.9 When model artifacts fail to load
`DetectionUnavailable` → 503 for upload and capture start, a warning and a retry button on the
dashboard. The rest of the app (history, evaluation, pages) keeps working.

### 20.10 Can monitoring continue when inference fails?
**Capture continues, detection does not.** Windows fail and are lost; the error is shown.

### 20.11 Application logs and health metrics
Console and optional rotating file (5 × 5 MB). `/api/health` reports model, capture and
simulator state. There are no counters, timings or dashboards for the server itself.

### 20.12 Resource limits and scalability
- One process, 8 threads, one SQLite file.
- Upload: 64 MB / 200k rows.
- Capture: 512 conversations, 10 packets each.
- Device stats: 5 minutes of 2 s buckets, 24 device trends.
- Inference: about 8–14 ms per row on CPU.
- No horizontal scaling: in-memory state forbids a second worker.

---

# 21. Testing and validation

### 21.1 Automated tests
**118 tests in 10 files, all pass** in this environment (`.venv`, Python 3.12.13, 68.5 s).

| File | Tests | Covers |
|---|---|---|
| `test_backend.py` | 16 | pages, auth lifecycle, throttling, upload, export, dashboard counters, monitoring authorization, feature extraction |
| `test_model_development.py` | 19 | inference contract, two-stage rule, transforms, threshold objectives, operating points |
| `test_dashboard_overview.py` | 8 | source and period scope, attack events, devices, buckets, index migration |
| `test_device_monitoring.py` | 15 | conversation grouping, flush, device stats, interface names, origin column, simulator |
| `test_production.py` | 16 | CSP, cross-origin, session lifetime, registration switch, CLI, health, bounded throttle, atomic upload, cache, WAL, error hiding, stop race, settings |
| `test_artifact_import.py` | 6 | checksum, development refusal, zip extraction, missing results |
| `test_inference_rule.py` | 5 | normal never reaches ANN, equality is normal, optional attack threshold |
| `test_operating_points.py` | 4 | rescoring, name translation, fixture expectations |
| `test_feature_parity.py` | 5 | replay grouping, schema fill, covariance, comparison, reproduction check |
| `test_notebook_sync.py` | 3 | notebook cells are valid Python and match the modules |

### 21.2 Manual and browser testing recorded in the repository
`docs/frontend-audit/` holds screenshots and a page probe from an earlier headless-Chrome pass,
and `docs/web-application.md` §14 records a seeded-database render with matching KPI values and
zero overflow at four widths. **I did not repeat that pass.**

### 21.3 Scenario validation

| Scenario | Expected | Actual observed | Evidence | Result |
|---|---|---|---|---|
| Normal traffic only (CSV) | BENIGN, ANN not run | 3 benign fixture rows are normal; 20 normal rows stored | `reload_fixture.json`, DB | **Pass** |
| Normal traffic only (live) | BENIGN in most windows | 0 normal; median error 39.8 | `live_feature_diagnosis.json`, DB | **Fail** |
| Malicious traffic only (CSV) | Attack categories | 31-row fixture: 29 of 31 correct | `docs/live-feature-diagnosis.md` §3 | **Pass** |
| Malicious traffic only (live) | Matching categories | Port scan RECON 50/50, UDP flood MALWARE 143/143; connection flood mixed | same §4 | **Partial** |
| Mixed normal and malicious | Both appear | Both stored; normal never labelled normal live | DB | **Fail** for live |
| Previously unseen normal communication | Normal or unclassified | Every live window is an anomaly | DB | **Fail** |
| Unknown attack behaviour | Unclassified anomaly | Not tested at runtime; experiment exists in training only | `training/config.py` | **Not performed** |
| No network traffic | Empty states, no errors | Empty messages exist; not run | code | **Not performed** |
| Multiple communicating devices | One window per device | Verified by unit tests | `test_device_monitoring.py` | **Pass** |
| High traffic volume | No loss, bounded memory | Bounded buffers; **drops not measured** | code | **Not performed** |
| Capture interruption and restart | Clean restart, no stale rows | Restart works; **stale rows remain** | `db.py` 567/584 | **Fail** (stale data) |
| Model inference failure | 503, visible error, no partial batch | Tested for upload; live window is lost | `test_production.py`, code | **Partial** |
| Database failure | Clear error, no crash | Generic 500, logged | code | **Not performed** |
| Invalid dataset upload | 400, nothing stored | Tested, including a late bad row | `test_backend.py`, `test_production.py` | **Pass** |
| Repeated alerts | Grouped or deduplicated | Grouped in the list, not in the toast | `dashboard.js` | **Partial** |
| Historical vs current-session separation | Clear separation | Not implemented | `db.py` | **Fail** |

### 21.4 What the tests do not cover
- Real packet capture on any interface.
- Windows behaviour, Npcap, PowerShell launcher.
- The training notebook executed end to end.
- Browser rendering, accessibility and responsive layout (only recorded from an earlier pass).
- Any live accuracy claim.
- Load, concurrency and long-run stability.

---

# 22. Deployment and production readiness

### 22.1 How it is installed and launched
```bash
python3 -m venv .venv
.venv/bin/pip install -r backend/requirements.txt
.venv/bin/python -m backend.serve      # Waitress, http://127.0.0.1:5001
```
Windows: `.\.venv-win\Scripts\python -m backend.serve`. One-command helpers `run.sh` and
`run.ps1` create the environment, enable authorized capture and the simulator, and start the
server. `python -m backend.artifacts --bundle <zip>` installs a trained run.

### 22.2 Where it is intended to run
A single laptop for the demonstration; optionally a lab server behind an HTTPS reverse proxy
(`docs/deployment.md`).

### 22.3 Hardware and OS requirements
- Python 3.12 or 3.13 (TensorFlow 2.21 has no 3.14 wheels).
- About 1 GB of RAM for TensorFlow plus the models; CPU-only inference.
- Windows with Npcap, or Linux with root/`CAP_NET_RAW`, for capture.
- No GPU needed.

### 22.4 Does it need a physical industrial network?
**No for the demonstration** (simulator on loopback). **Yes for a meaningful live result**, and
even then the model is not validated on real devices.

### 22.5 Can capture and inference run continuously?
Technically yes: a daemon thread, bounded buffers, WAL writes. In practice there is no retention
policy, no drop monitoring and no restart recovery, so a long run will grow the database and may
silently lose packets.

### 22.6 How are models versioned and deployed?
A nine-file bundle with a manifest of SHA-256 checksums, `run_id`, a `development` flag and
metadata. `backend.artifacts` verifies and installs it. `POST /api/model/reload` retries a failed
load. **Per-row model version is not stored**, so old rows cannot be attributed to a model.

### 22.7 How are application updates handled?
Manually: pull the code, reinstall requirements if they changed, restart the process. No
migration framework; the schema is upgraded in place at start-up (`init_db`).

### 22.8 Scalability limitations
Single process, single SQLite file, in-memory state, no queue, no sharding, one model per
process, synchronous uploads.

### 22.9 What prevents real industrial use
1. Live features do not match the training representation, so live labels are not trustworthy.
2. No validation on real IIoT devices or real industrial protocols.
3. No session or incident model, no acknowledgement, no roles.
4. No retention, backup or drop monitoring.
5. No HTTPS by default and no per-user data separation.
6. The training split is row-level, so the reported metrics are optimistic.

### 22.10 Which parts are demonstration-only
The simulator, the loopback capture path, the "suspected" live labels, the attack-event grouping
as an incident proxy, and the single-role account model.

---

# Final section 1 — Executive summary

The project is a **working, well-tested academic prototype** with a real two-stage model, a
complete web application, 118 passing tests and honest documentation. Its **offline** behaviour
is sound: on held-out CICIoT2023 rows the two-stage system reaches 98.75 % accuracy, 3.46 % false
positives and 1.17 % false negatives.

Its **live** behaviour is not trustworthy, and the cause is measured, not guessed. Twelve of the
46 input columns cannot be reproduced from captured packets, and one of them (`IAT`) carries the
label class in the training data. As a result, every one of the 32,633 stored live windows is an
anomaly, with reconstruction errors 57 to 380 times the threshold. Normal traffic is therefore
invisible in the product, and the Real-Time Monitoring page shows only suspected attacks.

Three secondary findings matter for the demonstration:
1. The monitoring page mixes **this capture** (in-memory counters) with **the last 60 live rows
   across all captures** (database), so old results stay on screen after a stop or restart.
2. The Detection & History page cannot show whether a record came from a CSV, a real capture or
   the simulator, because the API does not return the batch mode or origin.
3. The stored live data includes the laptop's own internet traffic (public addresses), which is
   labelled "live capture" and is not IIoT traffic at all.

Nothing was changed by this audit.

---

# Final section 2 — Complete feature inventory

| # | Feature | Status | Where |
|---|---|---|---|
| 1 | CSV upload and prediction | `[VERIFIED]` | `api.py` `/upload`, `service.py` |
| 2 | Two-stage decision rule | `[VERIFIED]` | `predictor.py` `hybrid_outputs` |
| 3 | Eight-class mapping, legacy name translation | `[VERIFIED]` | `class_mapping.json`, `predictor.py` |
| 4 | Per-row evidence (error, threshold, probabilities) | `[VERIFIED]` | `detail_json`, detection page |
| 5 | Stored history with filters and pagination | `[VERIFIED]` | `detection.js`, `db.query` |
| 6 | CSV export of history and of one batch | `[VERIFIED]` | `api.py` |
| 7 | Dashboard with source and period scope | `[VERIFIED]` | `dashboard.js`, `db.summary` |
| 8 | Attack-event grouping | `[VERIFIED]` | `db.attack_events` |
| 9 | Model Evaluation from saved files | `[VERIFIED]` | `evaluation.js`, `service.evaluation` |
| 10 | Login, registration, sessions, throttling | `[VERIFIED]` | `auth.py`, `security.py` |
| 11 | Security headers, CSP, cross-origin guard | `[VERIFIED]` | `security.py` |
| 12 | Account CLI | `[VERIFIED]` | `backend/manage.py` |
| 13 | Bundle verification and import | `[VERIFIED]` | `artifacts.py`, `predictor.verify_bundle` |
| 14 | Live capture with authorization gate | `[UNVERIFIED]` on hardware | `live_monitor.py`, `packet_capture.py` |
| 15 | Conversation grouping and device attribution | `[VERIFIED]` (unit) | `packet_capture.py` |
| 16 | Per-device and per-protocol counters | `[VERIFIED]` (unit) | `device_stats.py` |
| 17 | Device cards and traffic charts | `[UNVERIFIED]` visually | `monitoring.js` |
| 18 | Interface picker with friendly names | `[UNVERIFIED]` on hardware | `live_monitor.list_interfaces` |
| 19 | Device simulator with three attacks | `[VERIFIED]` (unit) | `simulator/` |
| 20 | Simulated-origin labelling | `[VERIFIED]` | `origin` column, badges |
| 21 | Live feature extraction (46 names) | `[EXPERIMENTAL]` | `feature_extraction.py` |
| 22 | Live feature parity | `[PARTIAL]` 26/39 | `docs/live-monitoring.md` §4a |
| 23 | Live accuracy | `[MISSING]` | — |
| 24 | Capture session identity | `[MISSING]` | — |
| 25 | Alert acknowledgement and incidents | `[MISSING]` | — |
| 26 | Roles and per-user data separation | `[MISSING]` | — |
| 27 | Data retention and backup | `[MISSING]` | — |
| 28 | Upload progress | `[MISSING]` | — |
| 29 | Packet-level evidence for a detection | `[MISSING]` | — |
| 30 | Per-row model version | `[MISSING]` | — |
| 31 | Unknown-attack handling at runtime | `[MISSING]` (experiment only) | `training/config.py` |
| 32 | HTTPS by default | `[MISSING]` (proxy only) | `docs/deployment.md` |

---

# Final section 3 — System architecture diagram

See §2.8. In one line: **browser → Flask (Waitress) → DetectionService → Keras models on CPU →
SQLite**, with a **LiveMonitor thread → Scapy → feature extractor → the same service**, and a
**loopback simulator** feeding the same capture path.

---

# Final section 4 — End-to-end data flow diagram

```mermaid
flowchart TD
  A[CSV file] --> B[read_csv chunks<br/>64 MB / 200k rows]
  B --> C[validate 46 columns<br/>numeric, finite]
  C --> D[StandardScaler<br/>saved scaler]
  E[Packets on interface] --> F[summarise_packet]
  F --> G[conversation buffer<br/>10 pkts or 5 s]
  G --> H[extract_features<br/>46 values]
  H --> I[to_schema<br/>exact order]
  I --> D
  D --> J[Autoencoder<br/>MSE error]
  J --> K{error > 0.1184?}
  K -- no --> L[NORMAL / BENIGN<br/>ANN not run]
  K -- yes --> M[ANN softmax]
  M --> N{highest = BENIGN?}
  N -- yes --> O[Unclassified anomaly]
  N -- no --> P[Suspected intrusion<br/>+ category + confidence]
  L --> Q[(detections table)]
  O --> Q
  P --> Q
  Q --> R[Dashboard / Monitoring / Detection pages]
  Q --> S[CSV exports]
```

---

# Final section 5 — Page-wise component and API mapping

| Page | Components | API | Backend functions |
|---|---|---|---|
| Dashboard | 6 KPIs, 5 charts, alert feed, status strip, 2 selectors | `GET /api/dashboard`, `POST /api/model/reload` | `_dashboard_data`, `db.summary`, `db.processing_activity`, `db.attack_events`, `db.device_addresses`, `db.flagged_records_by_address`, `db.recent_suspicious` |
| Real-Time Monitoring | capture panel, 3 KPIs, 5 charts, 1 table, device filter, device cards, simulator panel, error chart | `GET /api/monitoring/status`, `GET /api/monitoring/interfaces`, `POST /api/monitoring/start`, `POST /api/monitoring/stop`, `POST /api/simulator/*`, `GET /api/health` | `LiveMonitor`, `PacketCapture`, `DeviceStats`, `db.live_timeline`, `db.live_monitor_stats` |
| Detection & History | filters, 10-column table, pagination, error chart, detail panel, export | `GET /api/detections`, `GET /api/detections/export.csv` | `db.query`, `db.all_matching` |
| Dataset Upload | file picker, submit, 4 counters, preview table, download | `GET /api/model/status`, `POST /api/upload`, `GET /api/batches/<id>/predictions.csv` | `service.predict_frame`, `db.insert_detections` |
| Model Evaluation | metrics table, class-wise table, graph grid, provenance | `GET /api/evaluation`, `GET /api/evaluation/report.csv`, `GET /api/graphs/<folder>/<file>` | `service.evaluation` |
| Login / Register | forms | `POST /api/auth/login`, `POST /api/auth/register`, `GET /api/auth/session` | `auth.py` |
| About | static text | none | — |

---

# Final section 6 — Confirmed bugs and inconsistencies

| # | Finding | Evidence | Impact |
|---|---|---|---|
| 1 | Every live window is an anomaly; 0 of 32,633 live rows are normal | DB query | The product cannot show normal live traffic |
| 2 | 12 of 46 live features do not match the training representation | `docs/live-feature-diagnosis.md` §2.2, `live_feature_diagnosis.json` | Root cause of #1 |
| 3 | `IAT` follows the class in training | `docs/live-feature-diagnosis.md` §3 | Leakage-like shortcut; live values are meaningless |
| 4 | Monitoring outcome panels are not bound to a capture session | `db.py` 567, 584 | Old results stay visible after stop/restart |
| 5 | Detection page cannot show the data source of a record | `api.py` `/detections`, `detection.js` | CSV, live and simulated rows are indistinguishable |
| 6 | Stored "live" data includes the laptop's own internet traffic | DB: 10.103.29.62 ↔ public addresses | Misleading "live capture" label |
| 7 | No session id anywhere | schema | Cannot separate captures |
| 8 | No per-row model version | schema | Old rows cannot be attributed to a model |
| 9 | Export file is named `attack_history.csv` even when it contains normal rows | `api.py` `detections_export` | Misleading name |
| 10 | Monitoring "Recent anomalous batches" KPI is attack-only in wording and mixes sessions | `monitoring.js` `renderStatus` | Looks like 60/60 attacks |
| 11 | Two monitoring charts are attack-only | `monitoring.html` | Nothing to show when traffic is normal |
| 12 | One live batch has `rows = 0` | DB | Empty batch in history |
| 13 | Duplicate uploads are not detected | DB: 5 identical fixture uploads | Inflated counters |
| 14 | `specs/plan.md`, `requirements.md`, `tasks.md` are empty | file sizes 0 | Mandatory reading is incomplete |
| 15 | `dataset/` is absent and gitignored | `.gitignore` | A fresh clone cannot reproduce training |
| 16 | Model files are gitignored | `.gitignore` | A fresh clone has no model until a bundle is installed |

---

# Final section 7 — Potential problems requiring investigation

1. **Why the 12 Dec 03:16–03:18 UTC capture contains only 127.0.0.1 ↔ 127.0.0.1** instead of the
   simulator's 127.0.10.x addresses. The simulator was presumably not running, or the wrong
   loopback adapter was chosen. Needs the operator's answer.
2. **Why the 8 Dec capture (31,183 windows) recorded the laptop's own internet traffic.** Which
   interface was selected, and was that intended?
3. **Whether `IAT` really is a timestamp in the full dataset.** The repository proposes a Kaggle
   cell to check all 7.8 million rows; it has not been run.
4. **Whether the 46-column generator can be obtained.** Without it, 8 columns cannot be verified.
5. **How much of the reported accuracy depends on `IAT`.** Unknown until a retrain without it.
6. **Whether the row-level split inflates the metrics.** The metadata says `reportable: false`;
   the size of the effect is unmeasured.
7. **Whether Scapy drops packets at realistic rates.** No measurement exists.
8. **Whether the ANN's high confidence on out-of-distribution input is systematic.** Only a few
   examples were inspected.

---

# Final section 8 — Missing real-world capabilities

1. Live labels that mean something (needs the feature-contract decision and a retrain).
2. Capture session identity and per-session views.
3. Incident workflow: acknowledge, assign, comment, close, mark false positive.
4. Roles and per-user data separation.
5. Data retention, archiving and backup.
6. Packet-level evidence for a detection (raw window or PCAP reference).
7. Per-row model and threshold version.
8. Upload progress and background jobs.
9. Drop and completeness monitoring for capture.
10. Real industrial protocol coverage (Modbus, OPC UA, MQTT) in the simulator and in validation.
11. HTTPS by default and a deployment script.
12. Alert delivery outside the browser.

---

# Final section 9 — Technical limitations

| Area | Limitation |
|---|---|
| Model input | 12 of 46 columns are not reproducible live; `IAT` is a class shortcut |
| Model output | No "unknown" class; the ANN always names one of eight |
| Threshold | Frozen at 0.1184, chosen for F1 on a 97 %-attack validation set, giving 16 % benign false alarms |
| Evaluation | Row-level split, `reportable: false`, no live ground truth |
| Capture | IPv4/ARP only; no drop accounting; 512 conversations; no queue |
| Windowing | 10 packets or 5 s per conversation; partial windows are unmarked |
| Storage | One SQLite file, no retention, no per-row model version, no session id |
| Concurrency | Single process required by in-memory state |
| Frontend | Polling only; two charts rebuilt per new batch; no progress for uploads |
| Time | IST fixed offset everywhere; stored UTC |
| Platform | Windows and Npcap paths are written but were never executed here |

---

# Final section 10 — Production readiness assessment

| Dimension | Rating | Reason |
|---|---|---|
| Offline prediction | **Ready for academic use** | Verified, tested, reproducible bundle |
| Live detection | **Not ready** | Feature mismatch; 0 normal live rows; no live validation |
| Security | **Reasonable for a lab** | Hashing, sessions, CSP, CSRF-style guard, audit log; but one role, no HTTPS by default |
| Reliability | **Basic** | WAL, atomic uploads, error surfacing; no retention, no backup, no drop monitoring |
| Operability | **Basic** | Logs and health endpoint; no metrics, no jobs, no migrations beyond in-place schema |
| Scalability | **Single machine only** | In-memory state forbids more than one process |
| Documentation | **Strong** | Specs, docs, decision records, honest limitations |
| Test coverage | **Strong for the backend** | 118 tests; no capture, browser or load tests |

**Overall:** a good final-year academic deliverable and a credible demonstration of the offline
pipeline. It is **not** production-ready for a real industrial network, and the report must say
so until the live feature contract is fixed and validated.

---

# Final section 11 — Open questions for the project owner and client

1. **Feature contract:** approve retraining on 25 columns, on about 35 (drop only the 12
   unreproducible ones), or keep 46 and state that live labels are not meaningful?
2. **`IAT`:** is it acceptable to remove a column that carries class information, given that the
   reported accuracy will probably fall?
3. **Which interface** was captured on 8 Dec (internet traffic) and on 12 Dec (loopback only)?
   Was the simulator running during the 12 Dec capture?
4. **Session scope:** should the monitoring page show only the current capture, or the last 60
   windows across captures? If the first, a session id is needed.
5. **Detection page:** should it show the data source (CSV / live / simulated) per record?
6. **Alerts:** is an acknowledgement and incident workflow in scope for the submission, or is the
   current read-only alert list enough?
7. **Retention:** how long should detections be kept, and is a backup expected?
8. **Roles:** is a single role acceptable, or is an admin/analyst split required?
9. **Reportable metrics:** the bundle says `reportable: false` because the split is row-level.
   Should the final report present these numbers as development results only, or should a
   session-grouped split be run first?
10. **Real devices:** will any physical IIoT device be available before submission, or is the
    simulator the only live demonstration?
11. **Client page list:** the client document names "Attack Detection" and "Attack History"
    separately; the merged page satisfies one entry. Is that accepted?
12. **Empty specs:** `specs/plan.md`, `specs/requirements.md` and `specs/tasks.md` are empty. Are
    they intentionally retired, or should they be filled before submission?

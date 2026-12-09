# PROJECT_CONTEXT.md

**Purpose:** a single briefing for AI coding assistants. Read this first, then the documents it
points to. It describes the project as it exists today, including what is *not* verified.

Last updated: 2026-12-08.

---

## 1. What the project is

An academic final-year project: **deep-learning anomaly detection and intrusion identification
in IIoT networks**, trained on the public **CICIoT2023** dataset.

Two-stage detection:

1. **Autoencoder** (trained only on benign traffic) computes a reconstruction error. An error
   strictly **above** a frozen threshold marks the flow as `ANOMALY`; otherwise `NORMAL`.
2. **ANN classifier** (8 classes) runs **only** on anomalous flows and proposes an attack
   category. Benign flows never reach the ANN.

The deliverable is a local web application: a Flask + SQLite backend serving a plain
HTML/CSS/JavaScript dashboard, with CSV upload prediction, a model-evaluation page, and
authorization-gated live packet capture. Training happens in **Kaggle/Colab**, never on the
student laptop; inference runs on the **local CPU**.

## 2. Read these in order

| File | What it settles |
|---|---|
| `AGENTS.md` | Mandatory rules for AI assistants |
| `specs/constitution.md` | Non-negotiable principles (simplicity, integrity, security) |
| `specs/architecture.md` | Approved stack, folder layout, recorded frontend change (§7) |
| `specs/model-development.md` | Feature contract, split, threshold, inference contract (the most detailed spec) |
| `specs/model-tasks.md` | Tasks M01–M08 and their acceptance criteria |
| `docs/model-development.md` | How to run the training notebooks and transfer artifacts |
| `docs/web-application.md` | Setup, endpoints, schema, verified/unverified lists |
| `docs/live-monitoring.md` | Live extractor, confidence per feature, parity gate |
| `specs/dataset-audit.md` | M01 audit requirements |

`specs/requirements.md`, `specs/plan.md` and `specs/tasks.md` are **empty placeholders**. Do not
invent their contents; the requirements live in the files above.

## 3. Repository map

```text
frontend/            9 pages (login, register, dashboard, upload, evaluation, monitoring,
                     detection, history, about), one stylesheet, vanilla JS, bundled Chart.js
backend/
  app.py             Flask factory; session config; JSON error handlers
  config.py          Settings from env vars, paths, limits
  artifacts.py       Installer: exported bundle/zip -> backend/models + results
  routes/auth.py     register / login / logout / session + guards + login throttling
  routes/pages.py    Serves HTML, redirects unauthenticated users to /login
  routes/api.py      JSON API for dashboard, upload, history, monitoring, evaluation
  database/db.py     SQLite schema and every query (users, batches, detections)
  detection/         predictor.py, preprocessing.py, service.py, feature_extraction.py,
                     packet_capture.py, live_monitor.py
  models/            Installed model bundle (nine files); empty until installed
  requirements.txt   Pinned backend stack
training/
  config.py          46 FEATURES, 8 CLASSES, LABEL_GROUPS, hyperparameters, threshold policy
  utils.py           audit / prepare / train / evaluate / export + local CPU verify CLI
  notebooks/         CICIoT2023_Colab_Training.ipynb (the only notebook; runs every stage)
results/             Real metrics, graphs, dataset reports (empty until a run is imported)
tests/               Synthetic unit tests (no dataset, no training, no real models)
docs/, specs/        Documentation and approved specifications
```

## 4. Data contract

**46 features**, in this exact order (from `training/config.py`):

```text
flow_duration, Header_Length, Protocol Type, Duration, Rate, Srate, Drate,
fin_flag_number, syn_flag_number, rst_flag_number, psh_flag_number, ack_flag_number,
ece_flag_number, cwr_flag_number, ack_count, syn_count, fin_count, urg_count, rst_count,
HTTP, HTTPS, DNS, Telnet, SMTP, SSH, IRC, TCP, UDP, DHCP, ARP, ICMP, IPv, LLC,
Tot sum, Min, Max, AVG, Std, Tot size, IAT, Number, Magnitue, Radius, Covariance,
Variance, Weight
```

Note the dataset's own misspelling **`Magnitue`** — never "fix" it.

**8 classes:** `BENIGN, RECON, DOS, DDOS, SPOOFING, MIRAI, WEB, BRUTEFORCE`.
`LABEL_GROUPS` maps every raw CICIoT2023 label spelling to one of these; the audit fails on an
unmapped label instead of dropping it.

The project owner confirmed the **46-feature** contract on 2026-12-08. Do not add or fabricate
features to reach 71. Display aliases
`SPOOFING -> MITM` and `MIRAI -> MALWARE` are used in the UI for `CATEGORY_ALIASES` but still
await written client approval (`specs/architecture.md` §6).

Preprocessing: deduplicate exact feature vectors (conflicting labels discarded), stratified
70/15/15 split with seed 42, `StandardScaler` fitted on **training rows only**, persisted with
the model bundle and reused at inference. Never re-fit at inference.

## 5. Model artifacts

A run (`models/<run-id>/` and `results/<run-id>/`) is produced by training. Nine files form the
bundle that `backend/detection/predictor.py` loads from a flat directory:

```text
manifest.json        checksums + versions
autoencoder.keras    reconstruction model
ann.keras            8-class classifier
scaler.joblib        fitted StandardScaler
feature_schema.json  the 46 names in training order
class_mapping.json   index -> class name
threshold.json       frozen value + operating_points.{f1_max,target_fpr}
model_metadata.json  run settings, package versions, provenance
reload_fixture.json  fixed held-out rows for reload comparison
```

Install an exported run with:

```bash
python -m backend.artifacts --bundle path/to/ciciot2023_artifacts_final-01.zip
```

The importer verifies every manifest checksum **before** writing, flattens the nine files into
`backend/models/`, copies `results/<run-id>/{metrics,graphs,dataset,predictions,training_history}`
into `results/`, refuses development runs by default, and never copies multi-GB audit caches.
If the bundle is missing or incomplete the app reports that honestly; it does not fall back to
sample numbers.

**Two operating points are always recorded:** the anomaly-F1 maximiser (`f1_max`) and the
lowest threshold whose benign false-positive rate is ≤ 1% (`target_fpr`).
`THRESHOLD_OBJECTIVE` (default `"f1"`) chooses which becomes the frozen `value`. Report both
against the same held-out evidence; neither is universally "correct".

## 6. Application layer

**Auth (implemented, tested):** username (3–32 `[A-Za-z0-9_]`) + password (min 8), stored as
salted `werkzeug` hashes. Flask signed-cookie sessions (`HttpOnly`, `SameSite=Lax`, 8 h,
not `Secure` because the demo is `http://localhost`). Session is cleared on sign-in (fixation)
and on logout. Login failures return one generic message so usernames cannot be enumerated;
repeated failures lock the username+IP for `IIOT_LOGIN_LOCKOUT_SECONDS` (in-process counters,
cleared by restart). Page routes redirect to `/login`; API routes return JSON `401`, never HTML.

**Database:** `users`, `batches(mode CHECK('csv','live'))`, `detections` (includes
`detail_json`, the full predictor payload). "Detected attacks" requires
`traffic_status = 'ANOMALY'` **and** a non-BENIGN category, so an anomaly classified benign stays
an anomaly requiring investigation.

**Pages:** login, register, dashboard, upload, evaluation, monitoring, detection, history, about.
No build step, no framework. `frontend/assets/js/common.js` holds the API helper, sidebar/topbar
shell, badges, formatters and the 401 redirect.

**API (all except `/api/health`, login, register require a session):**

```text
POST /api/auth/register | login | logout      GET /api/auth/session
GET  /api/health                              GET /api/model/status
POST /api/model/reload                        GET /api/dashboard
POST /api/upload                              GET /api/batches/<id>/predictions.csv
GET  /api/detections                          GET /api/detections/export.csv
POST /api/monitoring/start | stop             GET /api/monitoring/status
GET  /api/evaluation                          GET /api/evaluation/report.csv
GET  /api/graphs/<folder>/<file>
```

**Settings (environment variables):** `IIOT_SECRET_KEY`, `IIOT_DATABASE_PATH`, `IIOT_MODEL_DIR`,
`IIOT_RESULTS_DIR`, `IIOT_MAX_UPLOAD_MB` (64), `IIOT_MAX_UPLOAD_ROWS` (200000),
`IIOT_MAX_BATCH_ROWS` (50000), `IIOT_CAPTURE_INTERFACE`, `IIOT_CAPTURE_AUTHORIZED`,
`IIOT_CAPTURE_WINDOW` (10), `IIOT_CAPTURE_WINDOW_SECONDS` (5),
`IIOT_LOGIN_MAX_ATTEMPTS` (5), `IIOT_LOGIN_LOCKOUT_SECONDS` (60).

## 7. Live capture — read this before touching it

Capture is **opt-in twice**: an interface must be named *and* `IIOT_CAPTURE_AUTHORIZED=true`.
Without both, `/api/monitoring/start` returns `403` and no socket opens. Capture needs root or
`CAP_NET_RAW` and an explicitly authorized network.

Pipeline: Scapy `AsyncSniffer` → non-overlapping window of 10 packets or 5 s →
`extract_features` (46 values) → `to_schema` (exact saved order; a missing name is a hard error,
never zero-filled) → the same predictor used for CSV upload → `detections` table.

**Feature parity is measured on one official capture, but incomplete.** The Tier 0 experiment
(`docs/live-monitoring.md` §4a) replayed the official `Recon-PingSweep` PCAP through this
pipeline and compared it with the released 39-column CSV: 26 columns match within 1e-9 and 12
differ (`IAT`, `Header_Length`, the flag columns, `Protocol Type`, `IRC`, `LLC`, `Std`,
`Variance`). The official extractor reproduced the released CSV to 9.3e-10, so the baseline is
trustworthy. Differences and per-feature numbers are in `results/dataset/feature_parity.csv`.
The training CSVs use the paper's 46-column schema, whose generator is not distributed; the
eight training-only columns therefore cannot be validated against the released extractor, and
`IAT` (training mean 8.3e7) is still unresolved. Do not claim live accuracy, improve the model,
or tune thresholds around live capture until parity with the training generator passes.

## 8. Honest status (as of this file)

| Area | State |
|---|---|
| Training pipeline code | Implemented; the full `final-01` run was executed on Kaggle |
| Model bundle | `final-01` installed locally (gitignored): 9 files, checksums verified, CPU reload passes |
| Flask backend, auth, SQLite, APIs | Implemented; full suite (**48** tests) passes on Python 3.12 + TF 2.21 |
| Artifact importer | Implemented; **6** tests pass |
| Model-dev logic tests | Pass (thresholds, gating, validation, inference contract) |
| Frontend | Implemented; all nine pages rendered in headless Chrome at 1440x1000 with no console errors; phone/tablet widths not checked |
| CSV upload prediction | Verified with the real bundle (300-row CICIoT2023 sample) |
| Live capture | Implemented and authorization-gated; parity measured on one official PCAP (26/39 released columns match; `IAT`, `Header_Length`, flags, `LLC` differ). Never run on a real interface, so live inference remains unverified |
| Evaluation API | Verified with the real `results/` (`missing: []`, 16 graphs); the page itself was not opened in a browser |

A `dev-fast-01` practice run existed once (3 epochs → ANN test accuracy ≈ 0.62, degenerate
autoencoder with FPR 1.0). Those numbers only prove the workflow ran; **never** quote them as
project results.

Environment note: the project `.venv` is **Python 3.12.13** with the pinned stack
(TensorFlow 2.21.0, Keras 3.13.2), matching the export environment. The system Python 3.14 has
no TensorFlow wheels — always use `.venv/bin/python`.

## 9. Parallel (Kaggle) workflow

`training/notebooks/CICIoT2023_Colab_Training.ipynb` is the standalone notebook: it contains the
whole pipeline inline (no `backend.*`/`training.*` imports, no Drive mount, no `%%writefile`),
reads `/kaggle/input/ciciot2023`, writes under `OUTPUT_ROOT` (`/content/iiot_run` by default; a
`/kaggle/working/iiot_run` run is also found), and its final section
builds a lean zip of `models/<run>` + `results/<run>` + tiny stage JSON files. Kaggle's
`files.download()` does not work there; the notebook detects `/kaggle/working` and prints
Output-panel instructions instead. The multi-GB `audit_index.sqlite3` is never zipped.

Run IDs: `dev-fast-01`/`dev-01` for short workflow checks, `final-01` for the report (the
notebook's default is now `final-02`, so set it explicitly when reproducing `final-01`).
Development runs contain no reportable metrics and the importer refuses them.

## 10. Rules that must not be broken

1. **Never fabricate** predictions, metrics, graphs or training histories.
2. **Never present CSV upload results as live network capture**, and vice versa.
3. **No expensive training locally** (Colab/Kaggle only); local work is CPU inference and tests.
4. **Do not change the technology stack, folder layout or accepted requirements** without
   project-owner approval; record approved changes in `specs/architecture.md` §7.
5. **Do not commit** datasets, packet captures, model artifacts or the SQLite database/secrets
   (see `.gitignore`).
6. **Do not re-fit preprocessing** at inference; reuse `scaler.joblib` and the saved feature order.
7. **Distinguish implemented from verified** in every report, and report checks that could not run.
8. **Keep it explainable** — a final-year student must be able to defend every component;
   prefer plain Flask, SQLite and vanilla JS over new abstractions or dependencies.

## 11. Commands

```bash
# tests (`.venv` is Python 3.12.13 with TensorFlow 2.21; the system 3.14 has no TF wheels)
.venv/bin/python -m unittest tests.test_backend -v
.venv/bin/python -m unittest tests.test_artifact_import -v
.venv/bin/python -m unittest discover -s tests -v      # all 48 tests

# run the app
.venv/bin/python -m backend.app            # http://127.0.0.1:5001

# install an exported training run
.venv/bin/python -m backend.artifacts --bundle ciciot2023_artifacts_final-01.zip

# verify reloaded CPU models against the held-out fixture
.venv/bin/python -m training.utils --models backend/models --results results

# re-score held-out predictions at every calibrated threshold (writes operating_points.json)
.venv/bin/python -m training.operating_points
```

## 12. Open items and likely next work

1. ~~First live-capture feature parity pass.~~ Done 2026-12-08 on the official
   `Recon-PingSweep` PCAP: 26/39 released columns match, 12 differ, 8 training-only columns
   cannot be compared (see `docs/live-monitoring.md` §4a). Remaining: obtain the generator
   for the 46-column training CSVs (or a PCAP whose CSV used it), resolve `IAT`, then repeat
   on a captured interface.
2. Confirm whether MITM/MALWARE display aliases are approved, and review the label mapping
   for malware labels currently grouped under WEB.
3. Inspect the rendered frontend in a browser and complete a real-interface capture test on an
   explicitly authorized network after feature parity passes.
4. ~~Decide the reported threshold operating point.~~ Decided 2026-12-08: the report quotes the
   shipped `f1_max` point (0.120) and prints the held-out table for the alternatives;
   `benign_p90` (0.175) is the recommended future export. See `docs/model-development.md`,
   "Reported operating point", and `results/metrics/operating_points.json`.
5. Fill `specs/requirements.md`, `specs/plan.md` and `specs/tasks.md`, which are still empty; the
   accepted requirements currently live in `specs/model-development.md` and `specs/model-tasks.md`.

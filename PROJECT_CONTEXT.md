# PROJECT_CONTEXT.md

**Purpose:** a single briefing for AI coding assistants. Read this first, then the documents it
points to. It describes the project as it exists today, including what is *not* verified.

Last updated: 2026-12-11.

---

## 1. What the project is

An academic final-year project: **deep-learning anomaly detection and intrusion identification
in IIoT networks**, trained on the public **CICIoT2023** dataset.

Detection is a two-stage model (decision rule `two_stage`, the architecture of the client's
requirement document; restored 2026-12-11, `specs/model-development.md` §19):

1. **Stage 1, autoencoder** (trained only on benign traffic) computes a reconstruction error.
   An error strictly **above** the frozen threshold makes the record an ANOMALY; every other
   record is NORMAL and is reported BENIGN without running the classifier.
2. **Stage 2, ANN classifier** (8 classes) runs on anomalies only and names the attack
   category with its probability. An anomaly it calls BENIGN is reported as "Unclassified
   anomaly requiring investigation" and is never counted as a detected attack.

Between 2026-12-10 and 2026-12-11 the ANN classified every record and the autoencoder was
advisory (`ann_primary`); the measured comparison of the two rules is in
`docs/model-development.md`, "Decision rule and operating point".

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
| `docs/client-requirements-review.md` | The client's requirement document (2026-12-11) checked item by item: met, partly met, open |
| `specs/dataset-audit.md` | M01 audit requirements |

`specs/requirements.md`, `specs/plan.md` and `specs/tasks.md` are **empty placeholders**. Do not
invent their contents; the requirements live in the files above.

## 3. Repository map

```text
frontend/            8 pages (login, register, dashboard, upload, evaluation, monitoring,
                     detection [+ history, merged 2026-12-11], about), one stylesheet, vanilla JS,
                     bundled Chart.js
backend/
  app.py             Flask factory; session config; JSON error handlers
  config.py          Settings from env vars, paths, limits
  artifacts.py       Installer: exported bundle/zip -> backend/models + results
  routes/auth.py     register / login / logout / session + guards + login throttling
  routes/pages.py    Serves HTML, redirects unauthenticated users to /login
  routes/api.py      JSON API for dashboard, upload, history, monitoring, evaluation
  database/db.py     SQLite schema and every query (users, batches, detections)
  detection/         predictor.py, preprocessing.py, service.py, feature_extraction.py,
                     packet_capture.py, live_monitor.py, local_baseline.py (limits learned
                     from the monitored network's normal traffic)
  models/            Installed model bundle (nine files); empty until installed
  requirements.txt   Pinned backend stack
simulator/           Loopback-only simulated IIoT devices and attack buttons (test environment,
                     off unless IIOT_SIMULATOR_ENABLED=true; see simulator/README.md)
training/
  config.py          46 DATASET_FEATURES, 25 model FEATURES (21 REMOVED_FEATURES with reasons),
                     8 CLASSES, LABEL_GROUPS, hyperparameters, threshold policy
  utils.py           audit / prepare / train / evaluate / export + local CPU verify CLI
  notebooks/         CICIoT2023_Colab_Training.ipynb (the only notebook; runs every stage)
results/             Real metrics, graphs, dataset reports (empty until a run is imported)
tests/               Synthetic unit tests (no dataset, no training, no real models)
docs/, specs/        Documentation and approved specifications
```

## 4. Data contract

**46 dataset columns**, in this exact order (`DATASET_FEATURES` in `training/config.py`):

```text
flow_duration, Header_Length, Protocol Type, Duration, Rate, Srate, Drate,
fin_flag_number, syn_flag_number, rst_flag_number, psh_flag_number, ack_flag_number,
ece_flag_number, cwr_flag_number, ack_count, syn_count, fin_count, urg_count, rst_count,
HTTP, HTTPS, DNS, Telnet, SMTP, SSH, IRC, TCP, UDP, DHCP, ARP, ICMP, IPv, LLC,
Tot sum, Min, Max, AVG, Std, Tot size, IAT, Number, Magnitue, Radius, Covariance,
Variance, Weight
```

Note the dataset's own misspelling **`Magnitue`** — never "fix" it.

**25 model features** (`FEATURES`), approved by the project owner on 2026-12-12
(`specs/architecture.md` §18): the columns a window of captured packets can reproduce.

```text
Protocol Type, Duration, Rate,
fin_flag_number, syn_flag_number, rst_flag_number, psh_flag_number, ack_flag_number,
HTTP, HTTPS, DNS, SMTP, SSH, TCP, UDP, DHCP, ARP, ICMP, IPv,
Tot sum, Min, Max, AVG, Std, Tot size
```

The other 21 are in `REMOVED_FEATURES` with the reason for each: `IAT` follows the class label,
eleven are generator internals that live packets cannot reproduce, four repeat a kept column and
five are constant. The training code reads the 25 from run `final-03` on. **The installed bundle
is `final-03` since 2026-12-13**; `final-02`, which reads all 46, is kept in
`ciciot2023_artifacts_final-02/` and can be put back with `python -m backend.artifacts`. The
application takes the names from whichever bundle is installed.

**8 classes:** `BENIGN, RECON, DOS, DDOS, MITM, MALWARE, WEB, BRUTEFORCE`. MITM and MALWARE are
the client's names for the dataset groups "Spoofing" and "Mirai" (same labels; the installed
`final-02` bundle still stores SPOOFING and MIRAI and is translated when it is loaded).
`LABEL_GROUPS` maps every raw CICIoT2023 label spelling to one of these; the audit fails on an
unmapped label instead of dropping it.

The project owner confirmed the **46-column** dataset contract on 2026-12-08. Do not add or
fabricate features to reach 71; the clients confirmed on 2026-12-11 that "71" in their document
was a mistake. Do not change the 25 model features without the project owner's approval.

Preprocessing: deduplicate exact feature vectors (conflicting labels discarded), capture-session-
isolated 70/15/15 split with seed 42, `StandardScaler` fitted on **training rows only**, persisted
with the model bundle and reused at inference. Never re-fit at inference. Sessions come from a
supplied session column or one source CSV per capture; a merged multi-label CSV is rejected, and
the duplicate-aware row split is development-only and marked `reportable: false`
(`SPLIT_POLICY` in `training/config.py`).

## 5. Model artifacts

A run (`models/<run-id>/` and `results/<run-id>/`) is produced by training. Nine files form the
bundle that `backend/detection/predictor.py` loads from a flat directory:

```text
manifest.json        checksums + versions
autoencoder.keras    reconstruction model
ann.keras            8-class classifier
scaler.joblib        fitted StandardScaler
feature_schema.json  the feature names in training order (46 up to final-02, 25 from final-03)
class_mapping.json   index -> class name
threshold.json       frozen stage-1 threshold, decision rule + the recorded candidates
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
salted `werkzeug` hashes. Flask signed-cookie sessions (`HttpOnly`, `SameSite=Lax`; `Secure`
only with `IIOT_SECURE_COOKIES=true` behind HTTPS). Lifetime is 8 h, or 30 days with "Keep me
signed in", decided per session and enforced by the server (`backend/security.py`). Session is
cleared on sign-in (fixation) and on logout. Login failures return one generic message so
usernames cannot be enumerated; repeated failures lock the username+IP for
`IIOT_LOGIN_LOCKOUT_SECONDS` (bounded in-process table, cleared by restart). Self-registration
can be closed with `IIOT_ALLOW_REGISTRATION=false`; accounts are then created with
`python -m backend.manage`. API `POST` requests whose `Origin`/`Referer` names another site get
`403`. Every response carries a CSP and hardening headers; API responses are `no-store`.
Sign-ins, failures, lockouts, uploads, reloads and capture start/stop go to the `iiot.audit`
log. Page routes redirect to `/login`; API routes return JSON `401`, never HTML.

**Database:** `users`, `batches(mode CHECK('csv','live'))`, `detections` (includes
`detail_json`, the full predictor payload). "Detected attacks" requires
`traffic_status = 'ANOMALY'` **and** a non-BENIGN category, so an anomaly classified benign stays
an anomaly requiring investigation.

**Pages:** login, register, dashboard, upload, evaluation, monitoring, detection (Attack Detection &
History, merged 2026-12-11; `/history` redirects to it), about.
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
`IIOT_LOGIN_MAX_ATTEMPTS` (5), `IIOT_LOGIN_LOCKOUT_SECONDS` (60), `IIOT_INFERENCE_BATCH`
(2048), `IIOT_ALLOW_REGISTRATION` (true), `IIOT_HOST` (127.0.0.1), `IIOT_PORT` (5001),
`IIOT_THREADS` (8), `IIOT_SECURE_COOKIES` (false), `IIOT_TRUSTED_PROXIES` (0),
`IIOT_LOG_LEVEL` (INFO), `IIOT_LOG_FILE`. Full table in `docs/deployment.md`.

## 7. Live capture — read this before touching it

Capture is **opt-in twice**: an interface must be named *and* `IIOT_CAPTURE_AUTHORIZED=true`.
Without both, `/api/monitoring/start` returns `403` and no socket opens. Capture needs root or
`CAP_NET_RAW` and an explicitly authorized network.

Pipeline: Scapy `AsyncSniffer` → non-overlapping window of 10 packets or 5 s →
`extract_features` (all 46 dataset columns) → `to_schema` (the names of the installed bundle in
their saved order; a missing name is a hard error, never zero-filled) → the same predictor used
for CSV upload → `detections` table.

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

**Learned limits (2026-12-13).** A live batch is judged against the bundle threshold unless its
conversation (the two addresses) has a limit learned from the monitored network's own normal
traffic: `max(bundle threshold, 1.5 × 99th percentile of its errors)` over a learning period of
180 seconds, at least five batches (`backend/detection/local_baseline.py`,
`POST /api/monitoring/baseline/learn|cancel|forget`, `baseline` in the monitoring status,
`backend/database/live_baseline.json`, which is ignored by Git). The limits belong to one model
bundle and are unused after another is installed. Only live monitoring uses them; CSV uploads,
the evaluation and every reported metric use the bundle threshold. Read
`specs/architecture.md` §20 and `docs/live-feature-diagnosis.md` §9 before changing it.

## 8. Honest status (as of this file)

| Area | State |
|---|---|
| Training pipeline code | Implemented; `final-02` (ANN 50 epochs, autoencoder 150) was executed on Kaggle |
| Model bundle | `final-02` installed locally (gitignored): 9 files, checksums verified. On Windows (Python 3.11.4, TF 2.21.0) all 31 reload-fixture rows match the Kaggle outputs (categories exact, max relative error delta 3e-6) |
| Held-out metrics | `final-02`, 835,884 test rows: ANN accuracy 0.9835, macro-F1 0.729, attack recall 0.9956, benign FPR 10.2%. Split is row-level without session isolation (`reportable: false`): development metrics only |
| Flask backend, auth, SQLite, APIs | Implemented; suite of **73** tests passes on Windows (Python 3.11.4 + TF 2.21.0); 7 training tests skip without matplotlib |
| Production serving | `python -m backend.serve` (Waitress) verified on Windows with the real bundle: 50,000-row upload in 16-22 s while 8 clients poll the dashboard with no errors (idle poll p95 39 ms). See `docs/deployment.md` |
| Artifact importer | Implemented; **6** tests pass |
| Model-dev logic tests | Pass (thresholds, gating, validation, inference contract) |
| Frontend | Implemented; all nine pages rendered in headless Chrome at 1440x1000 with no console errors; phone/tablet widths not checked |
| CSV upload prediction | Verified with the real bundle (300-row CICIoT2023 sample) |
| Live capture | Implemented and authorization-gated; parity measured on one official PCAP (26/39 released columns match; `IAT`, `Header_Length`, flags, `LLC` differ). Run on simulated loopback devices and, by the project owner on 2026-12-13, for four minutes on a Wi-Fi adapter; never on IIoT hardware. Normal traffic is shown as normal only after its limits have been learned (§7), and live accuracy is not measured |
| Evaluation API | Verified with the real `results/` (`missing: []`, 16 graphs); the page itself was not opened in a browser |

A `dev-fast-01` practice run existed once (3 epochs → ANN test accuracy ≈ 0.62, degenerate
autoencoder with FPR 1.0). Those numbers only prove the workflow ran; **never** quote them as
project results.

Environment note: `.venv` (Python 3.12) and `.venv313` were created on Linux and only run there.
On Windows use `.venv-win` (Python 3.11.4, TensorFlow 2.21.0, Keras 3.15.1, Waitress 3.0.2),
created with `python -m venv .venv-win` and `backend/requirements.txt`. TensorFlow 2.21 has no
wheels for Python 3.14.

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
# tests (Linux .venv; on Windows use .\.venv-win\Scripts\python)
.venv/bin/python -m unittest discover -s tests -v      # all 73 tests

# run the app
.venv/bin/python -m backend.serve          # production server (Waitress), http://127.0.0.1:5001
.venv/bin/python -m backend.app            # Flask development server

# accounts when IIOT_ALLOW_REGISTRATION=false
.venv/bin/python -m backend.manage create-user analyst

# install an exported training run
.venv/bin/python -m backend.artifacts --bundle ciciot2023_artifacts_<run>.zip

# verify reloaded CPU models against the held-out fixture
.venv/bin/python -m training.utils --models backend/models --results results

# compare the two-stage rule with the ANN on every row (writes decision_rule.json)
.venv/bin/python -m training.operating_points
# rebuild the reports, graphs and bundle records of a run that was evaluated under another rule
.venv/bin/python -m training.operating_points --apply
```

## 12. Open items and likely next work

1. ~~First live-capture feature parity pass.~~ Done 2026-12-08 on the official
   `Recon-PingSweep` PCAP: 26/39 released columns match, 12 differ, 8 training-only columns
   cannot be compared (see `docs/live-monitoring.md` §4a). Remaining: obtain the generator
   for the 46-column training CSVs (or a PCAP whose CSV used it), resolve `IAT`, then repeat
   on a captured interface.
2. ~~Confirm whether MITM/MALWARE display aliases are approved.~~ Done 2026-12-11: the client's
   requirement document lists MITM and MALWARE, so they are the class names. The label groups
   are unchanged; `Backdoor_Malware` stays in WEB as in the dataset's own grouping.
3. Inspect the rendered frontend in a browser and complete a real-interface capture test on an
   explicitly authorized network after feature parity passes.
4. ~~Decide the reported threshold operating point.~~ The rule changed to `ann_primary` on
   2026-12-10 and back to `two_stage` on 2026-12-11 (item 8). The installed `final-02` threshold
   is its validation anomaly-F1 optimum, 0.1184; new runs freeze the balanced-accuracy optimum.
   See `specs/model-development.md` §14 and §19, `docs/model-development.md` "Decision rule and
   operating point", and `results/metrics/decision_rule.json`.
5. ~~Retrain the autoencoder past the epoch cap.~~ Done in `final-02` (150 epochs); its
   validation loss was still improving slightly at epoch 150. The decision rule did not change.
6. Fill `specs/requirements.md`, `specs/plan.md` and `specs/tasks.md`, which are still empty; the
   accepted requirements currently live in `specs/model-development.md` and `specs/model-tasks.md`.
7. Retrain with capture-session isolation so the reported metrics become `reportable: true`
   (the current row-level split may place near-duplicate records from one capture in both
   train and test).
8. ~~Production decision between `ann_primary` and the gate.~~ Decided 2026-12-11 by the client's
   requirement document: `two_stage`. On the `final-02` models it reports 3.5% of benign test
   rows as attacks (926) and misses 1.17% of attacks (9,497), against 10.2% (2,730) and 0.44%
   (3,561) for the ANN on every row; 38% to 61% of Recon, MITM, Web and Brute force rows are
   called normal by the autoencoder (`results/metrics/decision_rule.json`,
   `hybrid_metrics.json`). The installed reports, graphs and reload fixture were rebuilt for
   this rule with `python -m training.operating_points --apply`.
9. **Run `final-03` on Kaggle/Colab.** The notebook and `training/` carry the `final-03`
   logic (`specs/model-development.md` §17 and §18, `docs/model-development.md` §4):
   - ANN: signed-log feature transform, 34 original labels summed into the 8 categories,
     class-balanced batches, checkpoint selection on validation macro-F1, 256-128-64 network.
   - Decision rule `two_stage` (§19): the autoencoder decides normal or anomaly, the ANN names
     the anomalies. Classes are exported as MITM and MALWARE.
   - Autoencoder: four candidate designs and two anomaly scores; the pair that separates the
     attack categories from benign validation rows best (mean ROC-AUC) is frozen, and its
     threshold maximizes balanced accuracy with every attack category counted equally.
   - Three outcomes per record: attack, unclassified anomaly, normal.
   - Unknown-attack test (notebook section 11b): both stages are prepared without one attack
     category and that category's test rows are followed through them.

   **`final-03` was trained on Kaggle on 2026-12-12 and installed on 2026-12-13.** Held-out
   results, development-grade because the split is row-level: two-stage accuracy 0.857 and
   macro-F1 0.621 (0.981 and 0.700 for `final-02`), 6.7% of benign rows reported as attacks,
   1.75% of attacks not reported. The fall is mostly DoS against DDoS (F1 0.674 and 0.909),
   which `final-02` separated through `IAT`. On the 25 columns 30% of the dataset rows are
   duplicates and 126,912 rows (1.6%) were excluded as label conflicts. The
   application reads the new bundle fields (`feature_schema.json` → `transform`,
   `threshold.json` → `feature_error_scale`, `model_metadata.json` →
   `model_training_config.ann.decision`) and treats their absence as the `final-02` behaviour.
   Item 7 below (the feature contract) was decided on 2026-12-12: the run trains on 25 columns.
   `tests/test_notebook_sync.py` fails if the notebook's inline code drifts from `training/` or
   `backend/detection/`.
7. **Feature contract: trained and installed; live acceptance NOT passed (2026-12-13).**
   `docs/live-feature-diagnosis.md` shows that the training data's `IAT` column follows the
   class and that the model uses it, and that eleven more columns cannot be reproduced from live
   packets. The project owner approved training on 25 of the 46 columns
   (`specs/architecture.md` §18, `specs/model-development.md` §20); `training/config.py`, the
   notebook, the diagnosis script and the tests were changed for it. With `final-03` installed,
   **0 of 108 normal simulated windows were called normal** (median error 3.56 against a
   threshold of 0.712; it was 336 times the threshold for `final-02`, now 5 times). Measured
   causes and the open decisions are in `docs/live-feature-diagnosis.md` §7: the live flag
   columns use an "any packet" rule the training rows do not support, loopback frames are 10
   bytes shorter than Ethernet frames, the normalized score is strict, and the simulator is not
   the dataset's benign traffic. The simulated attacks were scored the same day (§8): they score
   far above the normal traffic of three of the four devices, but the operator panel's normal
   traffic scores like an attack, so no single threshold works. A limit per device learned from
   a recording of its own normal traffic called 98% to 100% of later normal windows normal and
   flagged the attacks of three of the four attacking devices.
   **Built into the application on 2026-12-13** after the project owner reported that the page
   still did not show the regular traffic (`specs/architecture.md` §20; the owner's
   confirmation of the design is still open). In one acceptance run of the application with
   the simulated devices, 590 of 594 normal-traffic batches were called normal after 180
   seconds of learning and all 513 batches from the attacker's address were flagged; in the
   owner's own Wi-Fi capture 307 of 313 batches were called normal in the minute after learning
   (`docs/live-feature-diagnosis.md` §9). **What may be said:** the page shows the monitored
   network's usual traffic as normal once it has learned it, and flags traffic that differs
   from it. **What may not be said:** that the model recognises normal traffic by itself, that
   live accuracy is known, or that this was tested on IIoT hardware. Known blind spots: an
   attack that runs while normal traffic is learned, and a conversation whose normal traffic
   already scores like an attack (the simulated operator panel). Open: on the project computer
   the capture falls far behind after a simulated UDP or connection flood (a connection flood
   was not analysed at all in the second run, and "Stop test" took 21 s); the cause has not
   been investigated. The port scan is shown while it runs.

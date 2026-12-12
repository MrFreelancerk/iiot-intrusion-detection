# Project Architecture

**Status:** Approved  
**Version:** 1.1

## 1. Technology Stack

| Component | Technology |
|---|---|
| Frontend | HTML, CSS and vanilla JavaScript (changed from React + Vite, see §7) |
| Styling | Single handwritten stylesheet |
| Charts | Chart.js (bundled locally) for live data; server-rendered PNGs for training/evaluation graphs |
| Icons | Inline SVG |
| Backend | Python + Flask |
| Database | SQLite |
| Deep Learning | TensorFlow/Keras |
| Training Environment | Google Colab |
| Inference Environment | Local CPU |
| Dataset | CICIoT2023 |
| Version Control | GitHub |

## 2. Approved Directory Structure

```text
iiot-intrusion-detection/
├── frontend/
│   ├── index.html          # login
│   ├── register.html
│   ├── dashboard.html
│   ├── upload.html
│   ├── evaluation.html
│   ├── monitoring.html
│   ├── detection.html      # attack detection and history (merged, see §12)
│   ├── about.html
│   └── assets/
│       ├── css/styles.css
│       ├── js/
│       └── vendor/chart.umd.min.js
├── backend/
│   ├── routes/
│   ├── detection/
│   │   ├── packet_capture.py
│   │   ├── device_stats.py     # per-device traffic counters (§13)
│   │   ├── feature_extraction.py
│   │   ├── preprocessing.py
│   │   ├── predictor.py
│   │   ├── service.py
│   │   └── live_monitor.py
│   ├── models/
│   ├── database/
│   ├── app.py
│   ├── config.py
│   └── requirements.txt
├── simulator/              # loopback-only device simulator, test environment (§13)
│   ├── network.py
│   ├── __main__.py
│   └── README.md
├── training/
│   ├── notebooks/
│   │   └── CICIoT2023_Colab_Training.ipynb
│   ├── utils.py
│   ├── config.py
│   └── requirements.txt
├── dataset/
├── results/
│   ├── dataset/
│   ├── graphs/
│   ├── metrics/
│   ├── predictions/
│   └── training_history/
├── tests/
├── docs/
├── specs/
│   ├── constitution.md
│   ├── requirements.md
│   ├── architecture.md
│   ├── model-development.md
│   ├── model-tasks.md
│   ├── plan.md
│   └── tasks.md
├── AGENTS.md
├── .gitignore
└── README.md
```

## 3. Module Boundaries

- frontend/: User interface and API communication.
- backend/: Application services, network monitoring and model inference.
- training/: Google Colab training and evaluation notebooks.
- backend/models/: Trained models and fitted preprocessing artifacts.
- dataset/: Local dataset references and instructions.
- results/: Actual experimental outputs.
- tests/: Automated verification.
- docs/: Student-facing documentation.
- specs/: Development specifications and acceptance criteria.

## 4. Architectural Constraints

- Preserve the approved directory structure.
- Do not rename or relocate existing modules without approval.
- Create implementation files progressively as required.
- Keep training independent from application execution.
- Maintain consistent feature definitions and preprocessing across training and inference.
- Do not perform expensive model training locally.
- Do not introduce unnecessary architectural complexity.
- Keep implementation understandable for final-year students.
- Store large datasets and model artifacts outside Git.
- Ensure the delivered application operates without an active Colab session.

## 5. Change Management

See §7 for the recorded frontend change.


Any proposed architectural change must document:

1. The reason for the change.
2. The affected modules.
3. The benefits and risks.
4. The impact on existing specifications.

Changes require explicit project owner approval before implementation.

## 6. Unresolved Technical Decisions

- Live packet feature extraction and training compatibility (still open; the live
  representation is explicitly experimental until a PCAP/CSV parity experiment passes).
- ~~Display names MITM and MALWARE.~~ Resolved 2026-12-11 (§15): the client's requirement
  document lists them, so they are the class names. `Backdoor_Malware` stays in WEB, as in the
  dataset's own grouping; MALWARE is the Mirai group.

Dashboard updates use one-second HTTP polling of JSON endpoints. Polling was chosen over
WebSockets because it needs no extra dependency and is easier for students to explain.

These decisions require technical validation and must not be silently assumed.

## 7. Recorded Change: Frontend replaced with HTML/CSS/JavaScript

1. **Reason:** The client specification (§5 Web Application Requirements and §12 Final
   Deliverables) requires the delivered frontend in HTML, CSS and JavaScript. The
   previously approved React/Vite/Tailwind stack would not satisfy the client deliverable.
2. **Affected modules:** `frontend/` only. Flask remains the backend; the JSON API and
   SQLite schema are unchanged by this decision.
3. **Benefits and risks:** Removes the Node.js/Vite build step and dependency tree, keeps the
   demonstration runnable from a single Flask process, and is easier for final-year students
   to explain. Risk: no component framework, so shared markup is duplicated across pages and
   must be maintained by hand.
4. **Impact on existing specifications:** `specs/model-development.md` training artifacts,
   feature contract and inference contract are unaffected. Chart.js replaces Recharts for
   live charts; the training notebooks already emit static PNG graphs, which the evaluation
   page displays directly.

Approved by the project owner in the request dated 2026-12-07.

## 8. Recorded Change: six stage notebooks replaced by one standalone notebook

1. **Reason:** The project owner runs the whole pipeline from a single self-contained notebook
   (`training/notebooks/CICIoT2023_Colab_Training.ipynb`, executed on Kaggle) and asked for the
   six stage notebooks to be removed on 2026-12-08.
2. **Affected modules:** `training/notebooks/` only. `training/config.py`, `training/utils.py`,
   the exported artifact contract and every inference module are unchanged.
3. **Benefits and risks:** One file to run, review and submit, with no hidden state passed
   between six Colab sessions. Risk: the export no longer consists of six small,
   independently reviewable stages, so the notebook itself must keep the stage boundaries,
   printed summaries and persistent outputs readable.
4. **Impact on existing specifications:** `specs/model-development.md` §2 (repository tree)
   and §10 (notebook execution contract) and `specs/model-tasks.md` M08 now describe one
   notebook instead of six. The 46-feature contract, split, threshold policy, hold-out
   evaluation and artifact/manifest requirements are unaffected.

Approved by the project owner in the request dated 2026-12-08.

## 9. Recorded Decision: 46-feature contract confirmed

1. **Reason:** The project owner confirmed that the intended CICIoT2023 input contract is the
   existing 46 numerical features, not 71.
2. **Affected modules:** Documentation only. `training/config.py`, the exported feature schema,
   models and inference code already use the same 46 source columns.
3. **Benefits and risks:** Removes ambiguity and prevents fabricated or incompatible inputs.
   The live extractor still needs parity validation against the dataset-producing extractor.
4. **Impact on existing specifications:** The 46-feature list in
   `specs/model-development.md` remains authoritative; references describing 71 as a pending
   requirement are superseded.

Confirmed by the project owner on 2026-12-08.

Confirmed with the clients on 2026-12-11: the "71 numerical features" in their requirements
document (sections 2, 4 and 11) was an error in a generated draft. The 46 features of the
CICIoT2023 CSV files are the agreed input, and the clients accept corrections to that document
where it contradicts the dataset.

## 10. Recorded Change: production server and hardening

1. **Reason:** The project owner asked on 2026-12-11 for the application to be made
   production ready. Flask's built-in server is documented as development-only, the session
   lifetime was set by mutating application-wide state per request (unsafe under a threaded
   server), and the app had no security headers, cross-site write protection, audit log or
   way to close self-registration.
2. **Affected modules:** `backend/` only: new `backend/security.py` (per-session lifetimes,
   security headers, cross-origin write check, logging), `backend/serve.py` (Waitress entry
   point), `backend/manage.py` (account CLI); changes to `app.py`, `config.py`,
   `routes/auth.py`, `routes/api.py`, `database/db.py`, `detection/service.py`,
   `detection/live_monitor.py` and `artifacts.py`. `backend/requirements.txt` adds
   `waitress==3.0.2`. The frontend, JSON API shapes, SQLite schema, model contract and
   training pipeline are unchanged.
3. **Benefits and risks:** A multi-threaded server that runs the same way on Windows and
   Linux, server-enforced session lifetimes, CSP and related headers, cross-site write
   protection, closed registration with a command-line alternative, WAL-mode SQLite, no
   half-written upload batches and an audit log. Risk: one more pinned dependency (pure
   Python, no native code), and the app must still run as a single process because login
   throttling and the live monitor are held in memory.
4. **Impact on existing specifications:** The technology stack table is unchanged (Flask,
   SQLite, vanilla JS). Waitress is the serving layer for Flask; `python -m backend.app`
   remains the development server. Operation is documented in `docs/deployment.md`.

Approved by the project owner in the request dated 2026-12-11.

## 11. Recorded Decision: all times displayed in IST

1. **Reason:** The pages mixed local 12-hour times and UTC (for example 10:56 PM and 5:26 PM
   for the same event), and "10/12/2026" was ambiguous. The project owner asked on
   2026-12-11 for every time to be shown in IST for consistency.
2. **Affected modules:** `frontend/assets/js/common.js` (shared IST formatters), the dashboard,
   monitoring, detection, history and evaluation pages and scripts; `backend/config.py`
   (`DISPLAY_TIMEZONE`), `backend/database/db.py` (IST-hour grouping), `backend/routes/api.py`
   (IST timestamps in CSV exports); `tests/test_backend.py`.
3. **Benefits and risks:** One clock across the app and its exports. Stored data stays in UTC,
   so nothing is migrated. Risk: a reviewer outside India sees IST rather than local time;
   every label says "IST" to make that explicit.
4. **Impact on existing specifications:** None on the model, feature or API contracts. The
   `activity[].hour` value is still a UTC instant, now aligned to IST hours. Details are in
   `docs/web-application.md` §10.

Approved by the project owner in the request dated 2026-12-11.

## 12. Recorded Change: Detection and History merged; anomaly-score charts moved

1. **Reason:** The frontend audit of 2026-12-11 found that Attack Detection and Attack History
   showed the same table, and that the dashboard's reconstruction-error charts no longer
   decide any outcome under `ann_primary`. The project owner approved merging the two pages
   and moving those charts off the dashboard.
2. **Affected modules:** `frontend/` (`detection.html`, `assets/js/detection.js`,
   `dashboard.html`, `assets/js/dashboard.js`, `assets/js/common.js`, `upload.html`,
   `assets/css/styles.css`; `history.html` and `assets/js/history.js` deleted) and
   `backend/routes/pages.py` (`/history` now redirects to `/detection`). The SQLite schema and
   model contract are unchanged. In the JSON API, the two responses that only fed the removed
   dashboard charts were deleted at the owner's request the same day: the `timeline` field of
   `/api/dashboard` and the `/api/dashboard/sources` endpoint (with their queries in
   `backend/database/db.py` and the endpoint's test).
3. **Benefits and risks:** One place to filter, export and inspect stored predictions, with
   the anomaly score shown beside the record it explains. Risk: the client's page list names
   "Attack Detection" and "Attack History" separately; the merged page is titled
   "Attack Detection & History" and the old address still works, but confirm with the client
   that one combined page satisfies that list.
4. **Impact on existing specifications:** §2 now lists eight pages. Details are in
   `docs/web-application.md` §11.

Approved by the project owner in the request dated 2026-12-11.

## 13. Recorded Change: per-device capture, device simulator and device charts

1. **Reason:** The project owner asked on 2026-12-11 for multi-device live monitoring (packets
   per device, suspected attacks per device, protocol mix, device cards) and approved a test
   environment with simulated devices and attack buttons, because no physical IIoT devices are
   available yet. The same code must work unchanged for real devices later.
2. **Affected modules:**
   - New top-level folder `simulator/` (approved): simulated devices and three rate-limited
     attacks on loopback addresses only.
   - `backend/detection/packet_capture.py`: packets are grouped per conversation (the two
     addresses exchanging them) before the fixed windows are formed, and each window is
     attributed to the device that started the conversation. `IIOT_CAPTURE_GROUPING=interface`
     keeps the previous consecutive-packet windows. The application's own TCP port is left out
     of the capture.
   - New `backend/detection/device_stats.py`: in-memory per-device and per-protocol counters.
   - `backend/detection/live_monitor.py`: interface list and friendly-name matching (Windows
     adapters are `\Device\NPF_{...}`), capture origin, device counters.
   - `backend/database/db.py`: nullable `batches.origin` ('network' or 'simulated'), added to
     existing databases automatically. `backend/detection/service.py` passes it through.
   - `backend/routes/api.py`: `/api/monitoring/interfaces`, `/api/simulator/*`, and `traffic`
     and `simulator` in `/api/monitoring/status`. `backend/config.py`:
     `IIOT_CAPTURE_GROUPING`, `IIOT_SIMULATOR_ENABLED`.
   - `frontend/monitoring.html`, `assets/js/monitoring.js`, `assets/css/styles.css`,
     one label in `assets/js/dashboard.js`; `tests/test_device_monitoring.py`.
3. **Benefits and risks:** Multi-device monitoring can be developed, tested and demonstrated
   on one laptop, and moves to real devices by choosing another interface. Risks: (a) simulated
   traffic says nothing about model accuracy, so it is labelled "simulated" in storage and on
   every page that shows it; (b) per-conversation windows differ from the official extractor,
   which windows consecutive packets of one capture file, whenever several devices talk at
   once; this is a deliberate choice for device attribution, not a parity fix, and live feature
   parity remains unverified; (c) the simulator sends traffic, so it only ever uses loopback
   addresses, is rate-limited, and is disabled unless `IIOT_SIMULATOR_ENABLED=true`.
4. **Impact on existing specifications:** The technology stack is unchanged (Flask, SQLite,
   vanilla JS, Chart.js; the simulator uses only the Python standard library). §2 gains
   `simulator/` and `device_stats.py`. Details: `docs/web-application.md` §12,
   `docs/live-monitoring.md` §6 and `simulator/README.md`.

Approved by the project owner in the requests dated 2026-12-11.

## 14. Recorded Change: six live feature definitions corrected; feature contract under review

1. **Reason:** The project owner asked on 2026-12-11 for the live-feature mismatch to be
   fixed. A measurement against the training scaler and the real rows stored with the model
   (`docs/live-feature-diagnosis.md`) showed six live definitions that contradict the training
   data, and found that the training data's `IAT` column follows the class.
2. **Affected modules:** `backend/detection/feature_extraction.py` (`LLC`, `Srate`, `Drate`,
   `flow_duration`, `Magnitue`, `Radius`), `tests/test_backend.py`, new
   `training/live_feature_diagnosis.py` and `results/dataset/live_feature_diagnosis.json`.
   No model, threshold, training code or stored data was changed.
3. **Benefits and risks:** Live anomaly scores fell by four orders of magnitude and simulated
   port scans and UDP floods now receive matching labels. Risk: the corrections reproduce the
   training data's representation, including a generator quirk (`Drate` always 0), and could
   not be re-checked against the released extractor because the official PCAP is not on the
   Windows computer.
4. **Impact on existing specifications:** None yet. **Open decision:** the diagnosis proposes
   retraining on 25 of the 46 columns (§9 confirmed 46). That changes the feature contract and
   needs the project owner's approval and a new training run before anything in `training/`
   is edited.

Extractor corrections made at the project owner's request dated 2026-12-11; the feature
contract is unchanged pending a decision.

## 15. Recorded Change: two-stage decision rule restored; client class names; dashboard counters

1. **Reason:** The client's requirement document, received on 2026-12-11, specifies a two-stage
   model (autoencoder first; the ANN only if the traffic is anomalous), the classes MITM and
   MALWARE, and a dashboard that shows total records, normal traffic, anomalous traffic, detected
   attacks, the attack category distribution, model performance metrics, live status and recent
   attack alerts. The project owner asked for the application to follow it.
2. **Affected modules:** `backend/detection/predictor.py` (two-stage rule; older bundles'
   class names translated on load), `backend/database/db.py` (stored category names renamed
   once), `training/config.py`, `training/utils.py`, `training/operating_points.py` and the
   training notebook, `frontend/` (dashboard counters and "Model performance" panel; the terms
   reconstruction error, detection threshold, prediction confidence and unclassified anomaly on
   the dashboard, detection, monitoring and evaluation pages), the installed `final-02` reports,
   graphs and bundle records (rebuilt, see `specs/model-development.md` §19), and the tests.
   The JSON API, the SQLite schema and the nine-file bundle format are unchanged.
3. **Benefits and risks:** The application now implements the architecture the client asked
   for, and every page uses the client's field names. Risk, measured on the `final-02` models:
   the two-stage rule reports fewer benign records as attacks (3.5% against 10.2%) but misses
   more attacks (1.17% against 0.44%), because the autoencoder calls 38% to 61% of Recon, MITM,
   Web and Brute force rows normal. Detections stored before the change can show an attack
   whose reconstruction error is below the threshold; the detection page says so for such a
   record.
4. **Impact on existing specifications:** `specs/model-development.md` DATA-003, AE-002, §7,
   §8 and §9 were rewritten for the two-stage rule, and §19 records the change and its
   evidence. §6 of this document no longer lists the class names as open. The decision
   recorded in §12 (reconstruction-error charts moved off the dashboard) is unaffected.

Approved by the project owner in the request dated 2026-12-11.

## 16. Recorded Change: dashboard overview with a source and period selector and six KPI cards

1. **Reason:** The project owner specified six KPI cards for the dashboard on 2026-12-11
   (devices, records analyzed, normal traffic, malicious traffic, attacks detected, detection
   accuracy) and approved four corrections: devices are the addresses seen, because no device
   registry exists; records are counted, not packets; "attacks detected" counts grouped attack
   events; the accuracy is labelled as a result on the test data. All counting cards follow
   one source and period selector.
2. **Affected modules:**
   - `backend/database/db.py`: `summary`, `category_distribution`, `recent_suspicious` and
     `processing_activity` accept a source and a start time; new `records_by_source`,
     `device_addresses` and `attack_events`; new covering index `idx_detections_scope`, added
     to existing databases at start-up. No table or column changed.
   - `backend/routes/api.py`: `GET /api/dashboard` accepts the optional parameters `source`
     and `range` and returns the new fields `scope` and `kpis`. Without parameters the
     existing fields mean what they did before.
   - `frontend/dashboard.html`, `assets/js/dashboard.js`, `assets/css/styles.css`;
     new `tests/test_dashboard_overview.py`.
3. **Benefits and risks:** The top of the dashboard answers how many devices, records and
   attacks there are, for one source and period at a time, so CSV, live and simulated results
   are no longer mixed without a way to separate them. Risks: (a) "Devices seen" counts
   local addresses, not registered devices, and says so; (b) an attack event is a grouping
   rule (same device, same attack type, records at most 60 seconds apart), not an incident
   confirmed by a person; (c) the accuracy card repeats a benchmark figure next to live
   counts, so it carries the tag "Test data" and, for the installed run, "Development result";
   (d) the cards show stored predictions, which for live traffic remain experimental (§14).
4. **Impact on existing specifications:** The technology stack and the feature contract are
   unchanged; no dependency was added. The four dashboard totals of §15 remain visible: total
   records, normal traffic, anomalous traffic (on the "Malicious traffic" card and in the
   traffic breakdown) and detected attacks. Details: `docs/web-application.md` §13.

Approved by the project owner in the requests dated 2026-12-11.

## 17. Recorded Change: dashboard refined into a security overview

1. **Reason:** The project owner supplied a dashboard improvement specification on 2026-12-11.
   The overview had to answer how much data was analyzed, what suspicious activity was
   detected, how it changed over time, which devices were associated with it and whether the
   detection system was operational, without duplicating the Model Evaluation or
   Real-Time Monitoring pages.
2. **Affected modules:**
   - `backend/database/db.py`: `processing_activity` now buckets the selected scope and time
     range (IST-aligned; 5 minutes for 1h, hourly for 24h, adaptive for all time, at most 60
     buckets) and returns `{"bucket_seconds", "buckets"}`; new `flagged_records_by_address`
     counts flagged records per address. No table, column or other query changed.
   - `backend/routes/api.py`: `GET /api/dashboard` returns the new activity shape and the new
     `kpis` fields `affected_device_count` and `affected_devices` (top ten local addresses).
     No endpoint was added or removed; `/api/evaluation` is unchanged and still serves the
     Model Evaluation page.
   - `frontend/dashboard.html`, `assets/js/dashboard.js`, `assets/css/styles.css`: six KPI
     cards (devices observed, records analyzed, detected attack events, unclassified
     anomalies, affected devices, anomaly rate); the normal/malicious meter cards, the
     accuracy card and the Model performance panel were removed; the activity chart is a
     visible line chart; new suspicious-activity-trend and most-affected-devices charts;
     simplified System status; Recent attack alerts renamed Recent detection alerts;
     Chart.js instances are reused across polls (`chart.update('none')`); the legacy
     detection-history fallback is scope-guarded and labelled. Dead CSS removed.
   - `tests/test_dashboard_overview.py`, `tests/test_backend.py`: activity-bucket and
     affected-device coverage; activity shape test rewritten.
3. **Benefits and risks:** The dashboard no longer presents benchmark metrics as live
   performance or repeats the outcome chart in three places, and every figure names its
   unit and follows the selected source and period. Risks: (a) "Affected devices" and the
   devices chart count local addresses seen in flagged records — association, not a
   confirmed role or compromise; (b) attack events remain a grouping rule; (c) activity
   buckets are processing times, so a CSV upload's timeline shows when the file was
   analyzed, not when the traffic occurred (the page says so); (d) all-time buckets older
   than 60 weeks are dropped from the chart (the counts still cover them).
4. **Impact on existing specifications:** Technology stack, feature contract, SQLite schema
   and the other pages are unchanged. §16's selector and `kpis`/`scope` API fields remain;
   its normal/malicious/accuracy cards were replaced by this section's cards, keeping the
   client's four totals visible as records analyzed, the Detection outcomes chart, the
   unclassified-anomalies card and the attack-events card. Details: `docs/web-application.md`
   §14.

Approved by the project owner in the specification dated 2026-12-11.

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

*Superseded in part by §18 (2026-12-12): the dataset files still hold these 46 columns, but the
models read 25 of them.*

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

*Decision taken on 2026-12-12: the 25-column contract was approved (§18).*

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

## 18. Recorded Change: the models read the 25 dataset columns a packet window can reproduce

1. **Reason:** The Real-Time Monitoring page showed only suspected attacks. The page does not
   hide normal traffic; the installed `final-02` models never call a live window normal (0 of
   the 32,633 live records stored on 2026-12-12). The measured cause is the feature set
   (`docs/live-feature-diagnosis.md`): the training column `IAT` follows the class label
   instead of the traffic, and eleven more columns are computed inside the dataset generator
   and cannot be reproduced from captured packets. The project owner asked on 2026-12-12 for
   normal traffic to be shown as normal with the model flagging the attacks within it, and
   approved the proposal of that document's §5.
2. **Affected modules:**
   - `training/config.py`: `DATASET_FEATURES` (the 46 CSV columns), `REMOVED_FEATURES` (21
     columns, each with its reason) and `FEATURES` (the 25 model inputs, derived from the two).
     `training/utils.py`: the audit reads, de-duplicates and checks conflicts on the model
     features only; `feature_schema.json` records the removed columns. The training notebook
     mirrors both. `training/feature_parity.py` still compares every dataset column.
     `training/live_feature_diagnosis.py` works with a bundle of either width and prints the
     share of simulated windows called normal.
   - `backend/`: no behaviour changed. The application already takes the feature names from
     the installed bundle, so a 25-column bundle loads as it is; the live extractor still
     computes all 46 columns and `to_schema` selects the saved ones; a CSV upload may contain
     the other columns, which are ignored. `frontend/about.html`: one line of text.
   - Tests: the contract test, a test that a full 46-column file is audited on the model
     features only, and `tests/test_live_feature_diagnosis.py`.
3. **Benefits and risks:** On the 25 kept columns, normal simulated traffic sits at a mean
   squared z-score of 1.6 against the training statistics (663 over all 46), so a model
   trained on them can meet live traffic inside its training distribution. Risks: (a) reported
   accuracy will probably fall, most for DoS against DDoS, because `final-02` could read the
   label from `IAT`; how far is unknown until the run exists; (b) rows that differ only in a
   removed column are now duplicates, and identical rows under different labels are excluded
   as conflicts, so the cleaned dataset shrinks and the audit's two counts must be read and
   reported; (c) the comparison with `final-02` is no longer like for like; (d) `Duration`
   (the IP time to live) depends on the sender's operating system, and the flag and protocol
   columns are 0/1 in the training data, so both need the acceptance check below; (e) the
   simulator is not IIoT traffic: passing the check shows that normal traffic can be recognised
   as normal, not what the accuracy is on real devices.
4. **Impact on existing specifications:** §9 (46-feature contract) is superseded for the model
   inputs; the dataset files and their 46 columns are unchanged. The open decision of §14 is
   closed. `specs/model-development.md` DATA-001 and §20 carry the column list. The nine-file
   bundle format, the inference contract, the SQLite schema, the JSON API and the technology
   stack are unchanged. Bundles trained on all 46 columns (`final-02`) still load.

**Not verified.** No model has been trained on the 25 columns; the installed bundle is still
`final-02`. Acceptance after the Kaggle/Colab run: install the bundle, run
`python -m training.live_feature_diagnosis`, and read the share of simulated normal windows
called normal (expected: most) and of each simulated attack called normal (expected: few). The
pass mark must be fixed before the result is read.

**Outcome, 2026-12-13: trained and installed; acceptance not passed.** `final-03` was trained
on Kaggle on 2026-12-12 and installed on 2026-12-13. The pass mark was fixed beforehand at 80%
of normal simulated windows called normal. Measured on 108 normal windows of the running
simulator: 0% called normal, median error 3.56 against a threshold of 0.712 (five times; it
was 336 times for `final-02`). Risk (d) is confirmed for the flag columns, and risk (a) for
the held-out figures (two-stage accuracy 0.857 against 0.981, mostly DoS against DDoS). The
simulated attacks have not been scored. Causes, evidence and the decisions that remain open
are in `docs/live-feature-diagnosis.md` §7. The Real-Time Monitoring page therefore still
shows normal traffic as suspected attacks.

Approved by the project owner in the request dated 2026-12-12.

## 19. Recorded Change: the traffic charts of a stopped capture hold still

1. **Reason:** The project owner reported on 2026-12-12 that after stopping a capture the
   "Packets per second by device" and "Protocol mix over time" charts kept moving and ended
   empty. They showed the last five minutes up to the present whether or not a capture was
   running, so a stopped capture read as devices going silent and was gone five minutes later,
   while the panels below kept their last values.
2. **Affected modules:** `backend/detection/device_stats.py` (`end()`; `snapshot()` stays on
   the ended capture's last five minutes and returns `ended_at`),
   `backend/detection/live_monitor.py` (marks the end when a capture stops or fails),
   `frontend/assets/js/monitoring.js` and `frontend/monitoring.html` (status "Stopped", stop
   time, chart badges, empty message, device dots), `tests/test_device_monitoring.py`,
   `tests/test_production.py`.
3. **Benefits and risks:** A stopped capture stays readable until the next one starts, and
   every panel of the page holds still. Risks: (a) the bucket in which the capture ended is
   not drawn, because it was counted for less than two seconds, so up to two seconds of
   packets are in the device totals but not in the two charts; (b) the counters are still in
   memory, so a server restart clears the stopped capture as before.
4. **Impact on existing specifications:** `GET /api/monitoring/status` gains the field
   `traffic.ended_at`; nothing was removed or renamed. No table, endpoint or dependency
   changed. The outcome panels still read the latest 60 live records across captures; binding
   them to one capture needs a capture identifier and is not part of this change. Details:
   `docs/web-application.md` §12.

Approved by the project owner in the request dated 2026-12-12.

## 20. Recorded Change: live monitoring learns the normal traffic of the monitored network

1. **Reason:** With `final-03` installed the Real-Time Monitoring page still showed every
   batch as a suspected attack: none of the 4,268 live batches of the simulated devices stored
   on 2026-12-13 between 08:30 and 08:49 IST was called normal. The stage-1 threshold of a
   bundle (0.712) is calibrated on the dataset's validation rows, and the normal traffic of
   the simulated devices scores 2 to 1,170 with the same model
   (`docs/live-feature-diagnosis.md` §7 and §8). The project owner reported on 2026-12-13 that
   the page still did not show the regular traffic and asked for it to be checked. §8 of that
   document had measured that limits learned from the local normal traffic separate it from
   the simulated attacks, and had proposed this step.
2. **Affected modules:**
   - `backend/detection/local_baseline.py` (new): a learning period of 180 seconds by default
     (30 to 900), in which the reconstruction error of every captured batch is recorded for
     its conversation (the two addresses, in either direction). Afterwards every conversation
     with at least five batches has the limit
     `max(bundle threshold, 1.5 × 99th percentile of its errors)`. The limits belong to the
     model that produced the errors (run id, SHA-256 of the autoencoder, bundle threshold) and
     are kept in `live_baseline.json` beside the database (`Settings.baseline_path`, ignored
     by Git).
   - `backend/detection/predictor.py`: `predict_batch(records, thresholds=None)` accepts one
     stage-1 threshold per record; without it nothing changes. The training notebook mirrors
     it. `backend/detection/service.py`: `model_identity()`; `predict_frame` and
     `predict_records` pass `thresholds` and `annotations` through.
   - `backend/detection/live_monitor.py`: a batch of a learned conversation is judged against
     that conversation's limit and stored with `threshold_source`; every other batch is judged
     against the bundle threshold as before. Learning ends on time on a silent network and is
     cancelled when the capture stops.
   - `backend/routes/api.py`: `POST /api/monitoring/baseline/learn`, `/cancel` and `/forget`;
     `GET /api/monitoring/status` gains `baseline`.
   - `backend/detection/packet_capture.py`: the device a conversation is attributed to. On a
     loopback adapter the refusal of a connection can be delivered before the attempt it
     answers, and a port scan was then shown as coming from its target. Until the first window
     of a conversation is complete, the opener of a TCP connection (SYN without ACK) decides.
   - Frontend: `monitoring.html`, `monitoring.js`, `styles.css` (the learning state with its
     countdown, the learned limits, "Cancel learning" and "Forget learned limits") and
     `detection.js` (a record's detail says when a learned limit judged it). The arrangement
     of the page's controls was reworked in separate work on the same day and is not part of
     this record; at the time of writing the page starts a learning period after every
     capture start.
   - Tests: `tests/test_local_baseline.py` (new) and an attribution test in
     `tests/test_device_monitoring.py`.
3. **Benefits and risks:** In the acceptance run (the application itself, `final-03`, its
   simulated devices, loopback capture, 180 seconds of learning) none of 49 batches was called
   normal before learning; afterwards 590 of the 594 normal-traffic batches of the four devices
   were (99.3%), all 513 batches from the simulated attacker's address were flagged, and so were
   the 24 analysed batches of a UDP flood sent from the camera's address. In the owner's own
   capture on a Wi-Fi adapter the same morning, 58 of 935 batches were called normal before
   learning ended and 307 of 313 in the minute after it. Evidence and limits:
   `docs/live-feature-diagnosis.md` §9. Risks:
   (a) "normal" now means "like this conversation's traffic while it was learned", so an attack
   that runs during a learning period is learned as normal, and a page that learns after every
   start assumes that the first minutes of every capture are free of attacks;
   (b) a conversation whose normal traffic already scores like an attack gets a limit that
   hides attacks inside it: 1,757 for the simulated operator panel, and six of the nine limits
   learned on the Wi-Fi capture were above 350, one of them 38,953;
   (c) a conversation that was not there during learning keeps the bundle threshold, which
   flagged 94% of the batches of the Wi-Fi capture before learning ended; on a network with
   changing peers, such as a laptop on the internet, every new server is such a conversation;
   (d) the capture did not keep up with the simulated floods on the project computer: in a
   second run through the page a connection flood was not analysed at all and "Stop test" took
   21 seconds, so the share of each attack type that is flagged was not measured in the
   application and the cause of the slow-down is open;
   (e) live results now depend on a calibration made on the monitored network, which the
   report must say (`specs/model-development.md` §21).
4. **Impact on existing specifications:** `specs/model-development.md` AE-002 and §7 are
   extended by its §21: the bundle threshold is unchanged and remains the only threshold for
   CSV uploads, the evaluation and the benchmark figures. The JSON API gains three endpoints
   and one field of `GET /api/monitoring/status`; nothing was removed or renamed. The SQLite
   schema is unchanged: `detections.threshold` holds the limit that judged the batch, and
   `detail_json` holds `threshold_source` for batches judged by a learned limit. One runtime
   file is added beside the database. No dependency changed. Details: `docs/web-application.md`
   §15 and `docs/live-monitoring.md` §8.

Built on the project owner's request of 2026-12-13. The design is the proposal of
`docs/live-feature-diagnosis.md` §8, which the owner had not answered separately; the owner's
confirmation of the design is still open.

## 21. Recorded Change: one "Live monitoring" card; learning starts with every capture

1. **Reason:** On 2026-12-13 the project owner found the monitoring page's separate cards for
   the capture, the simulated devices and the learning of normal traffic confusing, and
   decided: one card with a "Real network" / "Test environment" switch, one start and one stop
   per source, and no separate button for learning. Learning (§20) starts automatically after
   every start, on a real network as well as in the test environment.
2. **Affected modules:** `frontend/monitoring.html`, `frontend/assets/js/monitoring.js` and
   `frontend/assets/css/styles.css` only. The card calls the existing endpoints
   (`/api/monitoring/start`, `/stop`, `/api/monitoring/baseline/learn`, `/cancel`, `/forget`,
   `/api/simulator/*`); no server code, table or dependency changed.
3. **Benefits and risks:** One place starts and stops everything, and a capture can no longer
   run without the simulated devices, or the devices without a capture, by oversight. Risks:
   (a) learning at every start assumes that the first minutes of a capture contain no attack
   (§20 risk a). The page enforces it in the test environment by locking the attack buttons
   and can only state it for a real network; (b) the request that starts learning is sent by
   the page, so a capture started through the API alone does not learn; (c) a finished
   learning period replaces the earlier limits, so every start re-learns unless the operator
   cancels the period.
4. **Impact on existing specifications:** With this card, limits learned on the monitored
   network are the normal case for live traffic and no longer an optional step, which is what
   §20 and `specs/model-development.md` §21 require the report to state. Nothing else changes:
   the technology stack, the API, the schema and the model files are untouched. Details and
   what was checked: `docs/web-application.md` §16.
5. **The card redesigned, same day:** At the project owner's request the card was laid out
   again: the two sources as tabs, a status tile with a headline, one large action, the three
   steps Capture, Learn normal traffic and Monitor, and a strip in place of the "Status
   unavailable" badge when the server does not answer. The same three frontend files and the
   same endpoints; no server code, table or dependency changed. One change concerns what a
   number on the card means: "Recent anomalous batches" has no verdict colour while normal
   traffic is learned, and right after learning it counts only the batches checked since
   learning ended, until the server's 60 latest batches are all of that kind. The server's
   count, the charts and the stored detections are unchanged. Details and what was checked:
   `docs/web-application.md` §16.1.
6. **Empty chart area, same day:** Before the first capture since the server started, the
   charts that are counted in memory (§13, §19) have nothing to show. The page then shows one
   panel in place of four empty blocks. Frontend only; details in
   `docs/web-application.md` §16.2.

Decided by the project owner in the requests dated 2026-12-13.

## 22. Recorded Change: offline Model Performance Summary card added to the dashboard

1. **Reason:** On 2026-12-13 the project owner requested adding an executive **Model
   Performance Summary (CICIoT2023 Evaluation Split)** card at the bottom of the Detection
   Dashboard (`/dashboard`, below Recent detection alerts), populated exclusively with real
   saved evaluation and local CPU latency measurements and linking directly to the saved
   graphs on `/evaluation`.
2. **Affected modules:**
   - `backend/detection/service.py`: `DetectionService.evaluation()` reads
     `metrics/local_cpu_latency.json` alongside existing metric JSONs (`None` when missing;
     never synthesizes figures).
   - `frontend/dashboard.html`, `assets/js/dashboard.js`, `assets/css/styles.css`: adds the
     `#model-summary-card` benchmark grid reading `/api/evaluation` once on load (hidden
     when saved hybrid metrics are absent).
   - `frontend/evaluation.html`: adds `#graphs-section` anchor on the graphs card.
3. **Scientific integrity:** Updates §17 so the offline held-out evaluation card is clearly
   labelled as the offline CICIoT2023 evaluation split and run ID (never live operational
   accuracy), using exact saved binary detection metrics (`accuracy`, `macro_precision`,
   `macro_recall`, `macro_f1`, `roc_auc`, `false_positive_rate`) and measured median CPU
   latency rather than placeholder figures.

Approved by the project owner on 2026-12-13.

## 23. Recorded Change: one plainly worded row for the model's evidence on the monitoring page

1. **Reason:** The project owner found the two closed rows at the foot of the Real-Time
   Monitoring page, "Learned limits" and "How unusual each batch looks · Reconstruction
   error", not understandable for a normal user or a reviewer.
2. **Affected modules:** `frontend/monitoring.html`, `frontend/assets/js/monitoring.js`,
   `frontend/assets/css/styles.css`. One closed row, "How the model decided", holds the score
   chart and what was learned as normal, each introduced by a plain sentence; the table has a
   status per pair of devices; the button reads "Forget what was learned"; the card at the top
   says in one sentence what "normal" is based on while a capture runs.
3. **Benefits and risks:** The page explains its own terms where they appear
   (`docs/web-application.md` §9.3). Risk: the sentence in the top card is shown for as long as
   a capture runs with learned thresholds, which adds one line to the card.
4. **Impact on existing specifications:** None on the API, the database or the decision rule.
   The client's field names "reconstruction error" and "detection threshold" are kept.
   Details: `docs/web-application.md` §15.

Approved by the project owner in the request dated 2026-12-13.

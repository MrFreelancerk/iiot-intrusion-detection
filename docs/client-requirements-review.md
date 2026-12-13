# Client requirements review (2026-12-11)

**Source.** The client's requirement document (twelve sections), received on 2026-12-11.
**Purpose.** For every requirement: what the project does today, how that was checked, and
what still has to be done. Nothing the client asked for is changed here; where the document
contradicts the dataset, the correction the client agreed to is noted.

**State reviewed.** The installed models are run `final-02` (trained on Kaggle), converted to
the two-stage rule on 2026-12-11. No `final-03` run exists yet.

Status words: **Met** (works and was checked), **Partly** (works with a stated gap),
**Not met**, **Pending run** (code is ready; needs the Kaggle/Colab training run).

## 1. What blocks the client's main expectation

The document's main requirement is real-time attack detection, and its section 11 says not to
claim it "unless live traffic capture, feature extraction, inference and dashboard updating are
all working". Three of the four parts work. Feature extraction does not yet produce the values
the models were trained on, so the claim cannot be made today.

| # | Gap | Evidence | What closes it |
|---|---|---|---|
| A | Live features do not match the training data. Normal traffic is never recognised as normal in the simulator, and the training column `IAT` follows the class label instead of the traffic | `docs/live-feature-diagnosis.md` (measured 2026-12-11 on 540 simulated windows and the 31 real rows stored with the model; §7 measured 2026-12-13 with `final-03`) | Decided on 2026-12-12: the models are trained on the 25 columns that can be reproduced live (`specs/architecture.md` §18). Run `final-03` was trained and installed on 2026-12-13. **Still not closed:** 0 of 108 normal simulated windows were called normal, at five times the threshold instead of 336. The remaining causes and decisions are in that document's §7 |
| B | The two-stage design depends on the autoencoder, and the `final-02` autoencoder calls 38% to 61% of Recon, MITM, Web and Brute force test rows normal, so the ANN never sees them | `results/metrics/hybrid_metrics.json` → `outcomes`; `docs/model-development.md`, "Decision rule and operating point" | The `final-03` run, which selects the autoencoder by how well it separates each attack category. Whether it closes the gap is unknown until the run exists |
| C | No demonstration on an authorized test network. Capture has only been exercised with the loopback simulator on the development computer | `PROJECT_CONTEXT.md` §12 item 3 | After A: the client's ten-step sequence, first with the simulator, then on an isolated test network with benign and replayed attack traffic |

The feature decision of gap A was taken before the `final-03` run, so one training run covers
both A and B.

## 2. Requirement by requirement

### Section 2, dataset

| Requirement | Status | Notes |
|---|---|---|
| CICIoT2023 for training and evaluation | Met | Kaggle copy `himadri07/ciciot2023`, 7.85 million rows, a sample of the full release |
| Cleaning and preprocessing | Met | Audit, duplicate and label-conflict handling, train-only scaler; unit tests |
| "71 numerical features" | Corrected | The dataset has 46. The client confirmed on 2026-12-11 that 71 was a mistake (`specs/architecture.md` §9). See gap A for the open question of how many of the 46 are usable live |
| Feature scaling | Met | `StandardScaler` fitted on training rows; `final-03` adds a signed-log transform first |
| Class imbalance | Met (`final-02`: class weights); Pending run (`final-03`: class-balanced batches) | |
| Same feature names and order in training and testing | Met | `feature_schema.json` travels with the models and is enforced at inference |

### Section 3, model architecture

| Requirement | Status | Notes |
|---|---|---|
| Stage 1: autoencoder trained on benign traffic; reconstruction error against an optimized threshold gives Normal or Anomaly | Met | Restored 2026-12-11. The threshold is fixed on validation data; `final-02` froze its anomaly-F1 optimum, new runs freeze the balanced-accuracy optimum |
| Stage 2: only anomalous traffic goes to the ANN, which names the category | Met | Unit-tested: the ANN receives the anomalous rows and no others. Verified on the real `final-02` models (31 of 31 fixture rows) |
| Confidence from the model's actual output probabilities | Met | The probability of the reported category. A normal record has no confidence, because the ANN is not run on it |
| Classes BENIGN, RECON, DOS, DDOS, MITM, MALWARE, WEB, BRUTEFORCE | Met | MITM is the dataset's "Spoofing" group (ARP spoofing, DNS spoofing); MALWARE is its "Mirai" group. The dataset's `Backdoor_Malware` label stays in WEB, as in the dataset's own grouping. State this mapping in the report |

### Section 4, real-time detection (main requirement)

| Step | Status | Notes |
|---|---|---|
| 1 Capture from an authorized network or simulator | Partly | Capture on a configured interface (needs `IIOT_CAPTURE_AUTHORIZED=true`, Npcap and an administrator terminal on Windows) and a loopback device simulator exist. Not yet run on a real test network |
| 2 Extract flow features | Partly | 46 values per packet batch. Six definitions were corrected on 2026-12-11; eleven more cannot be reproduced from live packets (gap A) |
| 3 Same feature format as training | Partly | Same names and order; not the same meaning for the columns of gap A |
| 4 Same preprocessing and scaling | Met | One shared predictor for CSV and live |
| 5 to 8 Autoencoder, threshold, ANN on anomalies, category | Met | The same two-stage code as for CSV |
| 9 Immediate display | Met | Monitoring page and dashboard poll every few seconds |
| 10 Store in attack logs | Met | Every result is stored and listed on the detection page |
| Continuous monitoring without CSV uploads | Met | |
| Demonstration with benign and simulated attack traffic | Not met | In the simulator a port scan is labelled RECON and a UDP flood MALWARE, but normal traffic is not recognised as normal (gap A) |

### Section 5, web application

| Requirement | Status | Notes |
|---|---|---|
| Flask backend; HTML, CSS and JavaScript frontend | Met | |
| Pages: login, registration, dashboard, upload, evaluation, monitoring, about, logout | Met | |
| "Attack Detection / Prediction" and "Attack History / Logs" as two pages | Partly | They were merged into one page, "Detection & History", on 2026-12-11 (`specs/architecture.md` §12). The document lists them separately: confirm with the client or add the second entry back |
| Dashboard: total records, normal, anomalous, detected attacks | Partly | Records, normal traffic and attacks are headline numbers of the six KPI cards (`docs/web-application.md` §13). The anomalous total is a figure on the "Malicious traffic" card ("N anomalous in total, M unclassified") and its two parts are in the traffic breakdown; it has no card of its own. "Attacks detected" counts grouped attack events. Confirm with the client that this placement is acceptable |
| Dashboard: attack category distribution, live detection status, recent attack alerts | Met | |
| Dashboard: model performance metrics | Met | Added 2026-12-11: accuracy, macro precision, recall and F1, false positive rate and ROC-AUC of the two-stage system, with the run and the number of test records |

### Section 6, output for every processed flow

| Field | Status | Notes |
|---|---|---|
| Traffic status, predicted category, reconstruction error, detection threshold, confidence, timestamp, source and destination IP, protocol | Met | Detection page table and selected-record panel, and the CSV export. Checked with a CSV upload through the running application |
| BENIGN for normal traffic | Met | |
| No actual class or correctness claim for live traffic | Met | |

### Sections 7 and 8, graphs and metrics

| Requirement | Status | Notes |
|---|---|---|
| Graphs 1 to 12 and 15 from real training and evaluation results | Met for `final-02` | `results/graphs/`. The reports and graphs of `final-02` were rebuilt for the two-stage rule from its stored test predictions; the training curves are unchanged |
| Graphs 13 and 14 (real-time traffic, attack timeline) | Met as live charts | They show data once traffic is captured (gap C) |
| Graphs on the dashboard and evaluation pages; download of graphs and reports | Met | |
| Accuracy, macro precision, recall, F1, class-wise scores, confusion matrix, ROC-AUC, false positive rate, inference time | Met for `final-02` | Two-stage system on 835,884 test rows: accuracy 98.07%, macro F1 0.700, false positive rate 3.46%, attacks not reported 1.17%. The split is row-level, so these are development results (`reportable: false`) |

### Section 9, additional requirements

Met: dashboard alerts, live traffic charts, history with date and time, CSV download of
predictions, evaluation report download, source and destination details, confidence score,
error handling for invalid CSV files and missing features, one preprocessing path, secure
login, folder structure, `requirements.txt` with installation instructions.
Pending: trained model files and backup of the final run (the `final-02` bundle and the three
records changed by its conversion are kept); the complete demonstration (gap C).

### Section 10, demonstration sequence

Steps 1, 2, 9 and 10 work today. Steps 3 to 8 need gap A closed: at present the benign phase
would be shown as anomalous.

### Section 11, technical conditions

| Condition | Status |
|---|---|
| Title unchanged; autoencoder + ANN; CICIoT2023; no GCN | Met |
| No sample values shown as detection results | Met. Before a demonstration, clear the detections stored while testing: some were stored under the earlier rule and show an attack below the threshold |
| "71 features" | Corrected to 46 with the client |
| Do not claim real-time detection unless every part works | Respected: the application labels live predictions experimental |
| Validation in an authorized IIoT test environment | Not met (gap C) |

## 3. Points to state in the report

- CICIoT2023 was recorded in an IoT laboratory (105 devices). The project uses it as its IIoT
  traffic source; say so in one sentence.
- The reported metrics describe held-out benchmark rows. With the merged Kaggle CSVs the split
  is row-level and marked `reportable: false`; a capture-isolated split needs the release's
  original one-file-per-capture layout.
- MITM and MALWARE are the names of the dataset's Spoofing and Mirai groups.
- What the two-stage rule costs against running the ANN on every record, with the measured
  table (`docs/model-development.md`).

## 4. Order of work

1. Decide the feature set (gap A). The six-line Kaggle cell in `docs/live-feature-diagnosis.md`
   §3 confirms the `IAT` pattern on the full data in about a minute.
2. Run `final-03` on Kaggle/Colab and install it with `python -m backend.artifacts`.
3. Restart the server, clear the test detections, and run the client's sequence with the
   simulator; then on an isolated test network.
4. Settle the page list and the dashboard totals with the client (section 5 above).

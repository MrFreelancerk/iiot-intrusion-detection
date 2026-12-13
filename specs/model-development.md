# Model Development Specification

**Project:** Deep Learning-Based Anomaly Detection and Intrusion Identification in IIoT Networks  
**Phase:** Machine learning development  
**Status:** Proposed implementation baseline; experimental decisions require verification.

## 1. Objective and scope

Train, evaluate and export a two-stage intrusion detection pipeline using the available CICIoT2023 CSV dataset. Stage 1 is a benign-trained autoencoder; stage 2 is an eight-class ANN invoked only for anomalous records. Support shared single-record and batch inference on a local CPU. This phase does not implement React, Flask routes, authentication, database services, packet capture or live dashboard streaming.

Read `AGENTS.md`, `specs/constitution.md` and `specs/architecture.md` before implementation. Preserve the frozen architecture. Report conflicts rather than silently changing approved requirements.

## 2. Execution environment and structure

- Local laptop: Ryzen 3 U-series, approximately 5.2 GB RAM. No expensive training or full dataset processing locally.
- Google Colab: CPU for audit/preprocessing; available GPU for training when beneficial. GPU availability is not guaranteed.
- Google Drive root: `/content/drive/MyDrive/IIoT-Intrusion-Detection/`; use configurable paths and discover CSV files in `dataset/`. Dataset size reported as approximately 510 MB; verify files and size.
- Python, NumPy, Pandas, scikit-learn, TensorFlow/Keras, Joblib, Matplotlib; add Seaborn only if useful. Record actual versions and provide compatible training and local inference dependencies.
- Use memory-efficient processing, float32 when suitable, bounded batches and persistent checkpoints. Do not assume previous notebook variables or an active Colab session.

```text
training/
  notebooks/
    CICIoT2023_Colab_Training.ipynb
  utils.py
  config.py
  requirements.txt
backend/
  detection/
    preprocessing.py
    predictor.py
  models/                 # exported inference artifacts
  requirements.txt        # local dependencies, only relevant additions
results/
  dataset/
  graphs/
  metrics/
  predictions/
  training_history/
tests/
docs/
specs/
  model-development.md
  model-tasks.md
frontend/                 # unchanged during this phase
```

Persist intermediates under Drive `processed/`, checkpoints under `checkpoints/`, artifacts under `models/`, and reports under `results/`. Provide explicit instructions to transfer the notebooks and shared utilities together into Colab and to download artifacts into `backend/models/` and reports into repository `results/`. No large datasets, private captures or model binaries in Git. Do not reorganize existing directories.

## 3. DATA — Dataset discovery and audit

### DATA-001: Schema

The 46 numerical columns of the dataset files, in order (preserve exact names). The models read
25 of them; see the list after this one.

```text
flow_duration
Header_Length
Protocol Type
Duration
Rate
Srate
Drate
fin_flag_number
syn_flag_number
rst_flag_number
psh_flag_number
ack_flag_number
ece_flag_number
cwr_flag_number
ack_count
syn_count
fin_count
urg_count
rst_count
HTTP
HTTPS
DNS
Telnet
SMTP
SSH
IRC
TCP
UDP
DHCP
ARP
ICMP
IPv
LLC
Tot sum
Min
Max
AVG
Std
Tot size
IAT
Number
Magnitue
Radius
Covariance
Variance
Weight
```

Target: `label`. The project owner confirmed on 2026-12-08 that the contract is these 46 original
numerical features; 71 is not a requirement. Do not invent features. Any future feature subset
change must be recorded and approved before changing the training or inference contract.

**Model features (approved 2026-12-12, §20).** From run `final-03` the models read these 25
columns, in dataset order. A dataset file must contain them; its other columns are ignored.

```text
Protocol Type
Duration
Rate
fin_flag_number
syn_flag_number
rst_flag_number
psh_flag_number
ack_flag_number
HTTP
HTTPS
DNS
SMTP
SSH
TCP
UDP
DHCP
ARP
ICMP
IPv
Tot sum
Min
Max
AVG
Std
Tot size
```

### DATA-002: Audit

Discover files, sizes, record counts, schema and types. Report original label counts and percentages, missing/non-numeric/infinite values, constants, descriptive statistics, duplicate feature vectors and conflicting labels. Document any limits on exact duplicate detection. Record data provenance where available and file fingerprints. Preserve raw data unchanged.

Outputs: `results/dataset/audit_summary.json`, `audit_report.md`, `class_distribution.csv`, `feature_statistics.csv`, `class_distribution.png`.

### DATA-003: Class mapping

Canonical internal class order: 0 BENIGN, 1 RECON, 2 DOS, 3 DDOS, 4 MITM, 5 MALWARE, 6 WEB, 7 BRUTEFORCE. Verify actual labels against the original dataset documentation; export an explicit original-label-to-category mapping. Preserve original labels separately. Unknown labels must trigger a clear error or documented quarantine, never silently become benign. If any required category is absent, report it and block the claimed eight-class model until resolved.

MITM and MALWARE are the class names of the client's requirement document for the CICIoT2023 groups published as "Spoofing" (`MITM-ArpSpoofing`, `DNS_Spoofing`) and "Mirai" (`Mirai-greeth_flood`, `Mirai-greip_flood`, `Mirai-udpplain`). They rename the two groups; they do not change which original labels belong to them. In particular the dataset's `Backdoor_Malware` label stays in WEB, as in the dataset's own grouping, so MALWARE means Mirai botnet traffic and nothing else. Runs up to `final-02` exported the names SPOOFING and MIRAI (§19).

## 4. PRE — Preprocessing

- PRE-001: Validate numerical inputs; define and document a consistent invalid-value policy. Baseline: reject invalid inference records and remove invalid training rows with counts and reasons. Do not automatically remove extreme values; they may represent attacks. Exclude labels, indices and metadata from model inputs.
- PRE-002: Explicitly resolve conflicting labels and duplicate records. Prevent identical feature records crossing partitions, using grouping or deduplication. Reported metrics require a capture-session-isolated split (`SPLIT_POLICY = "capture"`): a supplied session identifier column, otherwise one source CSV per capture, which is the CICIoT2023 release layout. A CSV that mixes original labels is a merged extract whose capture boundaries are gone; it is rejected instead of being grouped by fiction. A class captured in a single session is divided into contiguous `CAPTURE_BLOCK_ROWS` blocks so it can still reach train, validation and test, and that exception is recorded in `split_metadata.json`. The duplicate-aware stratified row split (`"row"`) remains available only for development runs; it marks the split `reportable: false` and `evaluate_models` refuses to produce reported metrics from it. Baseline proportions 70/15/15, seed 42; verify class support and report actual proportions. Whole groups are assigned per class, so train and test keep every category while validation may miss one that exists in too few sessions. Persist split membership and provenance. Never tune on test data.
- PRE-003: Baseline StandardScaler, fitted on training records only, with saved fitted artifact. Apply identical transformations in all modes. Adjust scaling only with documented justification. Record final feature names, order, types and transformations.
- PRE-004: Analyze imbalance; use training-only class weighting for ANN as initial baseline if warranted. Do not apply SMOTE by default; do not artificially balance validation or test partitions. Report class counts, weights and sampling policy. Preserve rare classes when sampling; distinguish development experiments from final evaluation.
- PRE-005: Persist processed train/validation/test inputs, targets, original labels and split metadata in memory-efficient formats. Validate prerequisites before each notebook runs.

Acceptance: no target leakage; no duplicate overlap under the chosen policy; no capture session spanning partitions; required classes represented in train and test; scaler fitted exclusively on training data; raw input untouched; consistent feature order and dimensionality.

## 5. AE — Autoencoder

Purpose: learn normal traffic reconstruction. Train exclusively on benign training rows; monitor reconstruction loss on benign validation rows. Attack rows may be used for validation threshold calibration, never reconstruction training.

Proposed small baseline architecture (input/output dimension D equals approved feature count):

```text
Input(D) -> Dense(32, ReLU) -> Dense(16, ReLU)
 -> Dense(8, ReLU) -> Dense(16, ReLU) -> Dense(32, ReLU)
 -> Dense(D, Linear)
```

Linear output suits standardized, unbounded feature values. Adam learning rate 0.001, MSE loss, batch size 256, maximum 50 epochs, early stopping patience 5, restore best validation weights, persist best checkpoint. These are starting hyperparameters, not guaranteed optimal settings. Log changes and reasons.

Per-record reconstruction error: `np.mean((original - reconstructed)**2, axis=1)` in scaled feature space. Never reduce across the full batch into one error.

### AE-002: Threshold calibration

Use labelled validation data only to compare candidate thresholds. Include benign error percentiles as a baseline. Report precision, recall, false positive rate and missed attack rate for every candidate; document trade-offs and tie-breaking. Freeze threshold before test evaluation. Error greater than threshold means ANOMALY; error at or below threshold means NORMAL. Validate finite threshold and scores.

One frozen `value` is recorded, and it is the stage-1 decision of the application (§7): `role: "gate"`, `decision_rule: "two_stage"`. Three candidates are measured on the same validation rows and stored beside it under `operating_points`: `balanced` (highest balanced accuracy, with the attack side averaged over the attack categories), `f1_max` (highest anomaly F1, the objective of the runs up to `final-02`) and `target_fpr` (lowest threshold inside a benign false-positive-rate target). `THRESHOLD_OBJECTIVE` selects the one that is frozen; the default is `balanced` (§19). All of it is calibrated on validation rows before any test row is scored.

Live monitoring may judge the batches of a single conversation against a higher limit learned from the monitored network's own normal traffic (§21). The frozen `value` is not changed by that, and it remains the only threshold for CSV uploads, the evaluation and every reported metric.

Export `autoencoder.keras`, `threshold.json` and actual training history. Generate loss curves, benign versus attack error distribution, threshold visualization and binary evaluation.

## 6. ANN — Eight-class classifier

Train on labelled training rows from all eight approved categories, including benign. Use same fitted preprocessing and feature schema as AE.

```text
Input(D) -> Dense(128, ReLU) -> Dropout(0.2)
 -> Dense(64, ReLU) -> Dropout(0.2) -> Dense(32, ReLU)
 -> Dense(8, Softmax)
```

Baseline Adam 0.001, sparse categorical cross-entropy, batch size 256, maximum 50 epochs, early stopping patience 5 and best validation checkpoint. Use class weights if justified. Select architecture and hyperparameters using validation only. Export `ann.keras`, actual training history, accuracy/loss curves, class-wise evaluation and ROC curves. Output all eight probabilities in saved class order, argmax class and maximum probability. A softmax score is not proof of correctness or necessarily calibrated confidence.

## 7. HYB — Shared inference contract

Implement `backend/detection/preprocessing.py` and `predictor.py`. Load trusted model artifacts once. Validate schema and types, align columns to saved order, apply fitted preprocessing, compute row-level reconstruction errors and run the ANN on every row. Support single records and batches on CPU. Reject missing/duplicate required columns and invalid numbers clearly; document handling of extra columns. Never use actual labels as features.

The decision rule is `two_stage`, as required by the client's architecture (§19):

1. **Stage 1, autoencoder.** A row whose reconstruction error is strictly above the frozen threshold is an ANOMALY; every other row is NORMAL and is reported BENIGN.
2. **Stage 2, ANN.** Only anomalous rows are passed to the ANN. Its highest score names the category, and that score is the confidence.

| Autoencoder | ANN result | Final category | Detection status | Confidence |
|---|---|---|---|---|
| NORMAL (error ≤ threshold) | not run | BENIGN | Normal | none |
| ANOMALY | Attack category | ANN category | Suspected intrusion | probability of that category |
| ANOMALY | BENIGN | BENIGN | Unclassified anomaly requiring investigation | probability of BENIGN |

An anomaly is not proof of an attack and never creates a category: an anomaly the ANN calls BENIGN is reported as unclassified and is not counted as a detected attack. A row the autoencoder calls normal never reaches the ANN, so an attack missed in stage 1 is lost; evaluation must report that loss (§8).

Output fields: `record_id`, `traffic_status` (the stage-1 result), `predicted_category`, `detection_status`, `reconstruction_error`, `detection_threshold`, `ann_executed` (true for anomalies only), `confidence` and `class_probabilities` (null when the ANN did not run), `inference_time_ms`, `timestamp`, and `actual_class` only if ground truth is supplied. Network metadata (source/destination IP, protocol) may be provided by the future network engine; do not fabricate missing values. Define timing scope and timestamp format. Batch timing must not be misrepresented as measured individual latency.

Acceptance: valid input predicts; reordered columns align; invalid input is handled; the ANN receives the anomalous rows and no others, and this is testable; an error exactly at the threshold is normal; single and batch results agree within numerical tolerance; no probability vector is invented for a row the ANN did not score; model files are not repeatedly loaded.

## 8. EVAL — Evaluation

Use the same untouched held-out test records for three experiments: AE-only binary detection, ANN-only classification, and hybrid classification. Compare all three on a common binary task (define binary conversion for ANN/hybrid and distinguish anomaly flags from final attack predictions); compare ANN and hybrid separately on eight-class classification. Do not assume the hybrid is superior.

Under `two_stage` the hybrid reports an attack only on rows the autoencoder calls anomalous. The ANN is also scored on every held-out row, as a reference that is not the delivered rule. Report what each stage loses: attacks the autoencoder calls normal, benign rows it calls anomalous, anomalies the ANN calls BENIGN, and attacks the ANN would have named in rows stage 1 called normal. Report, for every actual class, the share of rows that ended as attack, unclassified anomaly or normal, and the two-stage result at every threshold recorded on validation rows.

Report applicable accuracy, macro precision/recall/F1, weighted F1, class-wise precision/recall/F1 and support, confusion matrices, binary false positive and false negative rates, ROC-AUC and inference latency. Declare metric definitions and undefined values rather than inventing results. Report gate-missed attacks, benign false alarms and anomalies classified benign. Disclose class imbalance, capture overlap limitations and untested unknown-attack generalization.

ROC-AUC: use genuine ANN probabilities for multiclass one-vs-rest; AE reconstruction errors for binary ROC-AUC. The two-stage system's scores are defined by its own output: a row the autoencoder calls normal is BENIGN with certainty, and an anomalous row keeps its ANN probabilities. State that definition next to the hybrid ROC-AUC. The multiclass ROC graph shows the ANN on every held-out row. Never manufacture probability vectors in the application.

Measure latency with warm-up and repeated runs, recording hardware, batch size, sample count and timing method. Separate model execution from capture, feature extraction, CSV I/O and UI. Verify local CPU latency separately from Colab; no real-time performance claim based solely on Colab timing.

Required actual graphs:
1. AE training vs validation loss.
2. ANN training vs validation accuracy.
3. ANN training vs validation loss.
4. Benign vs attack reconstruction errors.
5. Threshold visualization.
6. Normal vs anomaly distribution.
7. Eight-class confusion matrix (label ANN/hybrid clearly; preferably both).
8. Class-wise precision, recall, F1.
9. Predicted category distribution.
10. ANN multiclass ROC-AUC curves.
11. Comparable model performance comparison.
12. ANN confidence distribution (label evaluated population).
13. Model inference time graph.

Save PNGs and underlying numerical values when applicable. Live traffic chart and attack timeline belong to the application phase. Never generate sample metrics as actual experimental results.

## 9. EXPORT — Artifact contract

Persist to Drive `models/`, then transfer to `backend/models/`:

- `autoencoder.keras`, `ann.keras`
- `scaler.joblib` (trusted artifacts only)
- `feature_schema.json` (names/order/types, verified definitions, aggregation and transformations)
- `class_mapping.json` (original label map and ordered canonical classes)
- `threshold.json` (frozen stage-1 value and its role, the recorded candidates, comparison rule, calibration method, decision rule, the anomaly score and its per-feature scale)
- `model_metadata.json` (dataset fingerprints, split strategy, seeds, architectures, training configs, versions, date, limitations)

Persist reports under Drive `results/` and transfer appropriate outputs to local `results/`:

- `metrics/autoencoder_metrics.json`, `ann_metrics.json`, `hybrid_metrics.json`, `classification_report.csv` (identify model or provide separate reports)
- `predictions/test_predictions.csv`
- `training_history/autoencoder_history.json`, `ann_history.json`
- `graphs/` and `dataset/` outputs.

Verify reloaded models reproduce predictions within tolerance on a small fixed test fixture; validate dimensions, class order, feature order and threshold. Export a manifest linking artifacts from the same training run, with checksums where practical. Do not mix artifacts from incompatible runs. Document local CPU installation and loading instructions.

## 10. Notebook execution contract

One standalone notebook, `training/notebooks/CICIoT2023_Colab_Training.ipynb`, runs the whole
pipeline in order, with visible stage boundaries:

1. environment and dataset checks;
2. audit and data validation;
3. class mapping, cleaning, split, scaling and processed export;
4. benign autoencoder training and validation threshold calibration;
5. eight-class ANN training;
6. frozen-model test evaluation and graphs;
7. artifact checks, manifest and packaging.

For a definition of each stage see tasks M01–M07 in `specs/model-tasks.md`. The notebook
contains its own copies of the pipeline functions: it must not import `backend.*` or
`training.*`, mount Drive, or write modules with `%%writefile`, so it runs unmodified on
Kaggle. It reads the dataset from `/kaggle/input/ciciot2023`, writes one run directory, and
builds a lean zip of `models/<run-id>` and `results/<run-id>`.

Each stage explains its purpose, inputs, outputs and significant decisions in
student-friendly Markdown; prints the checks it performed; has explicit path and dependency
checks; and persists outputs so a later stage can start in a new session. Set reproducibility
seeds and disclose remaining nondeterminism. Provide checkpoint/resume guidance and a small
development mode, with results clearly distinguished from final experiments.

## 11. Live feature compatibility — unresolved integration gate

Matching CSV column names is not enough. The original CICIoT2023 methodology uses different packet aggregation windows for different traffic categories, which can cause training/live mismatch. Do not select live windows using ground-truth attack labels. Verify definitions, units, aggregation, packet ordering and reproducibility against the original extractor and suitable paired PCAP/CSV evidence. Run this feasibility investigation in parallel with offline model development. If a consistent live feature representation requires a different subset or re-extraction of training data, document it, obtain approval and retrain both models. Do not silently zero-fill unavailable features or claim live detection based on CSV inference/replay of feature rows. Capture only authorized traffic; distinguish actual capture of replayed packets from newly generated traffic and offline analysis.

Offline training can proceed, but live deployment readiness is blocked until feature compatibility and end-to-end capture/inference are verified. No production IIoT generalization claim follows from benchmark results alone.

## 12. Tests and definition of done

Implement lightweight local tests using small clearly labelled synthetic fixtures or test doubles; these are not experimental results. Cover schema validation, mapping, missing/non-finite features, feature order, leakage checks, per-record error, threshold equality boundary, advisory-flag handling, benign anomaly handling, probability order, batch/single agreement, and artifact loading after export. Do not require training locally. Record test commands and actual outcomes.

Create `specs/model-tasks.md` with ordered tasks, dependencies, requirement IDs and acceptance criteria. Report implemented vs executed vs verified requirements separately, deviations, assumptions, blockers and exact Colab instructions. Keep code readable, avoid unnecessary abstractions and preserve frontend and unrelated backend code.

Phase complete only after real audit, preprocessing, successful training of both models, validation threshold calibration, held-out evaluation, actual graph/report generation, persistent export, reload tests and local CPU inference verification. The final live detection application has additional acceptance criteria outside this phase. Baseline architectures, scaler, split, optimizer and threshold objective are proposed choices subject to evidence and approval of material deviations. No guaranteed accuracy or deadline success.

## 13. References

- Official dataset: https://www.unb.ca/cic/datasets/iotdataset-2023.html
- Original research paper: https://doi.org/10.3390/s23135941

## 14. Change record — decision rule (2026-12-10)

**Change.** The inference rule moved from `hard_gate` to `ann_primary`. The ANN now classifies
every row; the autoencoder flag is advisory and cannot suppress a detection. `threshold.json`
gained `role: "advisory"`, `decision_rule: "ann_primary"` and an `advisory` block.

**Why.** Re-scoring the stored `final-01` test predictions (`training/operating_points.py`,
reproduced against `results/metrics/hard_gate_reference.json` with zero delta) showed the gate
was costing detection rather than filtering noise:

| rule | attack F1 | 8-class macro F1 | benign FPR | missed attacks |
|---|---|---|---|---|
| `hard_gate` | 0.9936 | 0.7015 | 3.77% | 1.14% |
| `ann_primary` | 0.9961 | 0.7288 | 10.20% | 0.44% |

The gate traded 5,681 extra missed attacks for 1,722 fewer false alarms. At the same time the
autoencoder could not separate the ANN's missed attacks from benign traffic: median error 0.0595
versus 0.0525, and no threshold out of 201 candidates improved attack F1 by more than 0.000001.
The gate was therefore removing detections it had no signal to justify.

**Cost accepted.** Benign false-positive rate rises from 3.77% to 10.20%, and single-flow
latency rises because both networks now run on every row (16.7 ms versus 12.8 ms measured on
the local CPU at batch size 1). A false alarm is a review cost; a missed intrusion is not
recoverable after the fact, which is why the trade was taken. The advisory threshold flags 0.95%
of benign rows for operator review without inflating the attack count.

**Not changed.** Both models, the scaler, the split, the feature contract and the class order are
untouched. This is a calibration and decision change, not a retrain. The autoencoder remains
below convergence (validation loss was still falling at the epoch cap), so the advisory signal
may improve after the retrain described in `docs/model-development.md`.

## 15. Change record — capture-session-aware split (2026-12-10)

**Change.** Preprocessing now builds capture sessions before splitting (`SPLIT_POLICY`,
`CAPTURE_BLOCK_ROWS` in `training/config.py`). Priority is a supplied session column, then one
source CSV per capture. Groups are assigned whole per class, and the stage records the source,
the group count, the classes confined to one capture and a zero `sessions_spanning_partitions`
check. The row split is kept only for development runs and is marked `reportable: false`;
`evaluate_models` raises rather than report metrics from it.

**Why.** The `final-01` dataset arrives as three merged, already shuffled CSVs
(`CICIOT23/{train,validation,test}/*.csv`) with no session column, so the old row split could not
prove that near-duplicate records from one capture stay on one side of a boundary. A leakage
review would reject the resulting metrics on that ground alone. Reversing the stored prediction
order confirms the shuffling: adjacent `record_id`s mix `DOS` and `DDOS` labels, so a contiguous
capture cannot be recovered from row order.

**Consequence.** The existing `final-01` split is now `reportable: false`. Reportable metrics
require re-running the pipeline on session-aware input: the original per-attack CICIoT2023 CSVs
(one capture per file, picked up automatically) or a CSV carrying a session identifier column.
A class appearing in a single capture is split into contiguous blocks and disclosed; if a class
still cannot reach train and test, preprocessing stops with the class named.

## 16. Open requirement — weak WEB and BRUTEFORCE classes

Measured on the stored `final-01` test predictions: WEB F1 0.230 (support 597) and BRUTEFORCE
F1 0.298 (support 308), against macro F1 0.7288. The errors are almost entirely RECON and
SPOOFING: true WEB rows fall to RECON (168) and SPOOFING (144), and predicted WEB comes mostly
from SPOOFING (403) and RECON (299).

Per-class one-vs-rest AUC is 0.9963 (WEB) and 0.9958 (BRUTEFORCE), so ranking is strong; the
loss is decision-level overlap at extreme prevalence. Decision-layer tuning cannot recover them:
a free per-class score threshold reaches only 0.237 and 0.343, per-class argmax bias adds at most
0.003, and a temperature/prior-adjustment grid reproduces the base argmax. These are diagnostic
measurements made with test labels, not approved operating points.

The remaining levers are training-side and change the model contract, so they need approval
before implementation: (a) supervising the 33 original attack labels and aggregating their
probabilities into the eight categories at inference, which gives WEB's six and RECON's five
heterogeneous sub-attacks their own boundaries; (b) additional capture diversity for these
classes. Neither can be verified on the current data without a retrain in Kaggle/Colab.

## 17. Change record — `final-03` training logic (2026-12-11)

*Superseded in part by §19: the decision rule is `two_stage` again, item 6 (the alert threshold)
is recorded but no longer applied by default, and the classes are named MITM and MALWARE.
Items 1 to 5 and 7 stand.*

Requested by the project owner on 2026-12-11 to address two measured problems of `final-02`:
weak detection outside the flood classes (held-out recall: Recon 71%, Spoofing 70%, Web 32%,
Brute force 31%) and a 10.2% benign false-positive rate. This section approves and records
lever (a) of §16 and the changes around it. Every item is one setting in `training/config.py`
(mirrored in the notebook), so each can be reverted to measure its effect.

| # | Change | Setting | Reason (measured on `final-02`) |
|---|---|---|---|
| 1 | `sign(x)·log(1+|x|)` before the training-only `StandardScaler` | `FEATURE_TRANSFORM = "signed_log1p_standard"` | Features are heavy-tailed: maxima sit 20 to 2,800 standard deviations above the mean (`results/dataset/feature_statistics.csv`), so direct scaling squeezes ordinary traffic into a narrow band |
| 2 | ANN trained on the 34 original labels; two fixed layers in the saved model sum them into the eight categories | `ANN_TARGETS = "original_labels"` | §16 lever (a): WEB merges six attacks and RECON five |
| 3 | Class-balanced training batches (share ∝ n^(1−balance)), unweighted loss, fixed-length epochs | `ANN_CLASS_BALANCE = 0.5`, `ANN_BATCH_SIZE`, `ANN_STEPS_PER_EPOCH` | A natural 256-row batch holds a Brute force row about once in eleven batches; loss weights up to 338 made single rows dominate a step |
| 4 | 256-128-64 hidden layers | `ANN_UNITS`, `ANN_DROPOUT` | More capacity for 34 targets |
| 5 | Checkpoint, early stopping and learning-rate schedule follow validation macro-F1 on the natural validation rows | `ANN_SELECTION_METRIC = "val_macro_f1"`, `ANN_PATIENCE` | Validation loss is dominated by DDoS and DoS and ignores the weak classes |
| 6 | The highest score names the category; an attack is reported only when `1 − P(BENIGN)` is also strictly above a threshold frozen on validation rows for a target benign false-positive rate. The threshold only removes alerts | `ANN_DECISION = "target_fpr"`, `ANN_TARGET_FALSE_POSITIVE_RATE = 0.02` | The false-alarm rate was a side effect of class weighting, not a chosen setting |
| 7 | Optional: add real rows of chosen categories from a second CSV folder at audit time | `SUPPLEMENT_DIR`, `SUPPLEMENT_CATEGORIES` (notebook settings) | §16 lever (b); the Kaggle dataset is a sample of the full release |

**Contract impact.**

- *Artifacts.* The nine bundle files and the manifest format are unchanged. `ann.keras` still
  maps 46 scaled features to eight category probabilities. `feature_schema.json` gains
  `"transform"`; `model_metadata.json` carries the frozen rule under
  `model_training_config.ann.decision`.
- *Inference (§7).* `backend/detection/preprocessing.py` applies the transform named in the
  schema before the scaler; absent means `"standard"`. `backend/detection/predictor.py`
  (`decide_categories`) applies the saved alert threshold; absent means the highest score
  decides. Bundles up to `final-02` therefore behave exactly as before.
- *Decision rule (§14).* Still `ann_primary`: the ANN decides every row and the autoencoder
  flag stays advisory. Item 6 only replaces "highest score" by a calibrated operating point,
  chosen on validation rows and never on the test partition.
- *Evaluation (§8).* `hybrid_metrics.json` adds `decision`, with every recorded operating point
  re-measured on the test rows using the validation thresholds. The `ann` report keeps the
  highest-score rule for comparison. `ann_macro_f1.png` is added to the graphs.
- *Preprocessing (§4).* The scaler is still fitted on training rows only; the transform has no
  fitted parameters. Class weights are no longer computed or stored.

**Evidence available before the retrain (analysis of the stored `final-02` test predictions, not
an approved result).** Applying item 6 alone to `final-02` would give a 2.0% false-positive rate
with 0.90% of attacks missed (macro-F1 0.722 against 0.729), but the misses concentrate in the
weak classes: 34% of Recon, 33% of Spoofing, 47% of Web and 43% of Brute force rows would raise
no alert, against 17%, 17%, 14% and 12% under the highest-score rule. Items 1 to 5 exist to
improve that separation; item 6 then states the remaining trade-off instead of hiding it.

**Not verified.** No `final-03` model exists yet. Whether items 1 to 5 improve the weak classes
is an experimental question that only the Kaggle/Colab run answers; notebook section 10b prints
the held-out results beside `final-02`. Labels in CICIoT2023 are assigned per capture, so part
of the Web and Brute force traffic may be indistinguishable from benign traffic in these 46
window features, which would bound what any training change can achieve. Verified locally:
unit tests for every new function, a three-epoch synthetic run of all stages, an execution of
the notebook's own cells on synthetic data, and a reload of that bundle by the application code.

## 18. Change record — hybrid plan: autoencoder candidates, false-alarm budget, unknown-attack test (2026-12-11)

*Superseded in part by §19: items 1 and 2 stand; the selection measure (item 3), the false-alarm
budget (item 4) and the reading of the unknown-attack test (item 5) were rewritten for the
`two_stage` rule.*

Plan approved by the project owner on 2026-12-11. It changes what the two models are for: the ANN
names known attacks; the autoencoder is kept only for what the ANN cannot do, namely flagging traffic
that does not look benign, including attack categories the ANN was never trained on. Whether it
succeeds is measured, not assumed.

**Why.** On `final-02` the two models overlapped. The autoencoder flagged 64 of the 3,561 attacks
the ANN missed (1.8%) against 1.0% of benign rows, and across 201 thresholds letting it add alerts
recovered at most one attack (`results/metrics/decision_rule.json`).

| # | Change | Settings |
|---|---|---|
| 1 | Several autoencoder designs are trained (bottleneck 4, 8, 16; a denoising variant) | `AUTOENCODER_CANDIDATES` |
| 2 | Two anomaly scores are compared for each: mean squared error, and squared error per feature divided by that feature's typical error on benign training rows (floored) | `AUTOENCODER_SCORES`, `AUTOENCODER_ERROR_FLOOR` |
| 3 | The design and score that flag the largest share of attack traffic at the review threshold, averaged over attack categories, are frozen. Validation rows only | (selection rule in `select_autoencoder`) |
| 4 | False-alarm budget: at most 1.5% of benign rows may raise an attack alert and at most 0.5% may be flagged for review. Both thresholds are frozen on validation rows; the flag threshold is an observed benign validation score, so the bound holds on those rows | `ANN_TARGET_FALSE_POSITIVE_RATE = 0.015`, `ADVISORY_BENIGN_PERCENTILE = 99.5` |
| 5 | Unknown-attack test: for each attack category, an ANN is trained without it and calibrated on the remaining validation rows; the category's test rows are scored by that ANN and by the autoencoder | `UNKNOWN_ATTACK_FAMILIES`, `UNKNOWN_ATTACK_EPOCHS`, `RUN_UNKNOWN_ATTACK_TEST` (notebook) |

**Decision rule (§14) — unchanged in kind.** Still `ann_primary`. Every record ends as one of three
outcomes: *attack* (ANN alert rule of §17), *needs review* (ANN says BENIGN, autoencoder flag
raised; the existing "Unclassified anomaly requiring investigation" status) or *normal*. A
needs-review record is reported separately and is never counted as a detected attack. The
autoencoder still cannot suppress or relabel an ANN detection.

**Leakage controls in the unknown-attack test.** The held-out category is removed from ANN
training and from the validation rows that select the ANN checkpoint and calibrate its alert
threshold. The autoencoder is trained on benign rows only; its design is re-selected with the
held-out category excluded from the average; its threshold comes from benign validation rows.
The category's test rows are scored once.

**Contract impact.** No new bundle file. `threshold.json` gains `score`, `feature_error_scale`
(46 positive numbers, or null for the plain error) and `review_false_positive_rate`;
`backend/detection/predictor.py` divides each feature's squared error by the scale when one is
present, so bundles up to `final-02` are scored exactly as before. `hybrid_metrics.json` gains
`outcomes` (attack / needs review / normal per actual class, with the budget). New result files:
`results/metrics/unknown_attack_detection.json` and `results/graphs/unknown_attack_detection.png`.
The stage marker `unknown_attacks.json` is not required for export.

**How to read the result.** If the autoencoder flag notices a material share of held-out
categories that the ANN reported BENIGN, at the budgeted false-alarm rate, the hybrid is
justified by evidence. If it does not, the defensible description is "ANN classifier with an
advisory anomaly flag" and the experiment is the evidence for that statement. A held-out
category of this benchmark shares the capture environment and extractor with the training data,
so real unknown attacks may be harder; the report must say so.

**Not verified.** No run on CICIoT2023 exists yet. Verified locally: unit tests for every new
function, a three-epoch synthetic run of every stage including this test, and an execution of
the notebook's own cells on synthetic data with a reload of the bundle by the application code.

## 19. Change record — two-stage rule restored, class names of the client (2026-12-11)

**Change.** The decision rule is `two_stage` again (§7): the autoencoder decides normal or
anomaly and only anomalies are passed to the ANN. The classes are named as in the client's
requirement document: MITM (formerly SPOOFING) and MALWARE (formerly MIRAI); the label groups
are unchanged (DATA-003). Requested by the project owner on 2026-12-11.

**Why.** The client's requirement document, received on 2026-12-11, specifies the architecture
as Stage 1 autoencoder (reconstruction error against an optimized threshold, Normal or Anomaly)
and Stage 2 ANN *if anomalous traffic is detected*, and lists the eight classes with MITM and
MALWARE. The `ann_primary` rule of §14 ran the ANN on every record, which is a different
architecture from the one the client asked for. The document's "71 features" is an error the
client confirmed; the model keeps the 46 features of the dataset (`specs/architecture.md` §9).

**Cost, measured.** §14 changed the rule because the gate lost detections, and that evidence
stands. Re-scoring the stored `final-02` test predictions (835,884 rows) with its own validation
threshold (`python -m training.operating_points`, which first reproduces the stored file exactly):

| rule on the `final-02` models | accuracy | 8-class macro F1 | benign reported as attack | attacks not reported |
|---|---|---|---|---|
| `two_stage` (delivered) | 0.9807 | 0.7002 | 3.46% | 1.17% |
| ANN on every row (`ann_primary`) | 0.9835 | 0.7288 | 10.20% | 0.44% |

The autoencoder calls 16.09% of benign rows anomalous (12.62% end as unclassified anomalies) and
1.09% of attack rows normal. Against the ANN on every row it loses 5,936 attack detections and
avoids 1,804 benign false alarms. The loss is concentrated in four classes: 38% of Recon, 42% of
MITM, 57% of Web and 61% of Brute force rows are called normal, while DoS, DDoS and MALWARE are
called anomalous almost without exception. The reason is the autoencoder itself: its error
separates benign rows from the floods with ROC-AUC 0.98 to 1.00, but from Recon, MITM, Web and
Brute force with only 0.66 to 0.78. Under this rule the system can only be as good as stage 1.

**What changes with it.**

| # | Change | Setting |
|---|---|---|
| 1 | `hybrid_outputs` passes only anomalous rows to the ANN; normal rows are BENIGN with no ANN output | `DECISION_RULE = "two_stage"` |
| 2 | The autoencoder design and anomaly score (§18 items 1 and 2) are selected by the ROC-AUC of benign validation rows against each attack category, averaged over the categories | `select_autoencoder`, `separation_by_category` |
| 3 | The frozen threshold maximizes balanced accuracy, with the attack side averaged over the attack categories. The anomaly-F1 threshold and a fixed false-positive-rate threshold are recorded beside it | `THRESHOLD_OBJECTIVE = "balanced"` |
| 4 | The ANN's highest score names the category. The calibrated attack threshold of §17 item 6 is still measured and recorded for the ANN on its own, but is off by default | `ANN_DECISION = "argmax"` |
| 5 | The false-alarm budget of §18 item 4 is removed; `ADVISORY_BENIGN_PERCENTILE` and the advisory block of `threshold.json` no longer exist | |
| 6 | The unknown-attack test follows a held-out category through both stages: share called anomalous, share named as a known attack, share left unclassified, with the ANN on its own for comparison. Design, score and threshold of the autoencoder are chosen without the category | `unknown_attack_experiment` |
| 7 | Classes MITM and MALWARE in `CLASSES`, `LABEL_GROUPS` and every report and graph of new runs | `training/config.py` |

*Why balanced accuracy (item 3).* 97% of the validation rows are attacks, so anomaly F1 hardly
moves when benign false alarms rise; on `final-02` its optimum called 15.9% of benign validation
rows anomalous, and in a local workflow check on synthetic rows it chose threshold 0, which
makes every record anomalous and the first stage meaningless. Balanced accuracy does not depend on how many
rows of each kind the dataset contains, and averaging over the categories keeps Web and Brute
force from being outvoted by DDoS.

**Contract impact.**

- *Inference (§7).* `traffic_status` is the autoencoder's result. `ann_executed` is true for
  anomalies only; `confidence` and `class_probabilities` are null for normal rows.
  `autoencoder_flag` is no longer emitted. `read_model_contract` uses `threshold.json → value`
  as the stage-1 threshold for every bundle.
- *Artifacts (§9).* Same nine files. `threshold.json` carries `role: "gate"`,
  `decision_rule: "two_stage"`, `selected_point`, and per operating point `balanced_accuracy`
  and `detected_by_category`; `advisory` and `review_false_positive_rate` are gone.
  `class_mapping.json` of new runs names MITM and MALWARE.
- *Older bundles.* The application translates SPOOFING and MIRAI when it loads a bundle
  (`LEGACY_CLASS_NAMES`), and stored detections are renamed once (`db.init_db`, SQLite
  `user_version` 1), so history, filters and exports use one set of names.
- *Evaluation (§8).* `hybrid_metrics.json`: `gate_diagnostics` (attacks called normal, benign
  rows called anomalous, anomalies classified BENIGN, ANN detections outside the gate),
  `outcomes` (attack / unclassified anomaly / normal per actual class) and
  `threshold_sensitivity` (the two-stage result at every recorded threshold, on test rows).
  `ann_metrics.json` carries the ANN's recorded decision candidates. The hybrid ROC-AUC uses
  the two-stage scores defined in §8.
- *Installed `final-02` run.* `python -m training.operating_points --apply` rebuilt its metric
  reports and graphs from the stored predictions under `two_stage`, marked its threshold as the
  stage-1 threshold (the validation anomaly-F1 optimum that run froze, 0.1184) and rebuilt its
  reload fixture. Model weights, scaler, schema and class mapping are untouched; the three
  changed records are kept in `backend/models/before-two-stage/`. The stored prediction file is
  unchanged and still carries the columns of the rule it was written under.

**Not verified.** No `final-03` model exists. Whether the autoencoder candidates, the normalized
score and the feature transform of §17 raise the separation of Recon, MITM, Web and Brute force,
and therefore what the two-stage system achieves, is an experimental result of the Kaggle/Colab
run; notebook section 10b prints it beside both `final-02` references. Verified locally: the unit
tests (two-stage rule, threshold objectives, selection, outcome table, re-scoring, renaming), a
three-epoch synthetic run of every stage, an execution of the notebook's own cells on synthetic
rows, and a reload of the converted `final-02` bundle by the application code that reproduces its
31 fixture rows.

## 20. Change record — model features reduced to 25 reproducible columns (2026-12-12)

Requested and approved by the project owner on 2026-12-12 (`specs/architecture.md` §18), on the
measurements of `docs/live-feature-diagnosis.md`. It is part of the `final-03` run, which had not
been started; no trained model is affected.

**What changed.** `training/config.py` (mirrored in the notebook's configuration cell):

| Name | Content |
|---|---|
| `DATASET_FEATURES` | The 46 columns of DATA-001, unchanged |
| `REMOVED_FEATURES` | 21 columns, each with its reason |
| `FEATURES` | The 25 model inputs: `DATASET_FEATURES` without `REMOVED_FEATURES`, in dataset order |

| Removed columns | Reason |
|---|---|
| `IAT` | Follows the class label instead of the traffic: in the real rows stored with `final-02` its values sit in three bands by class, and changing only this column changes 9 to 12 of 31 predictions |
| `flow_duration`, `Header_Length`, `ack_count`, `syn_count`, `fin_count`, `urg_count`, `rst_count`, `Number`, `Covariance`, `Variance`, `Weight` | Computed inside the dataset generator over a flow or capture; a window of captured packets cannot reproduce them |
| `Srate`, `LLC`, `Magnitue`, `Radius` | Repeat or are a simple function of a kept column (`Rate`, `IPv`, `AVG`, `Std`) |
| `Drate`, `ece_flag_number`, `cwr_flag_number`, `Telnet`, `IRC` | Constant, or constant in practice, in the training data |

Emptying `REMOVED_FEATURES` trains on all 46 columns again, so the effect can be measured.

**Contract impact.**

- *Audit (DATA-002).* A file must contain the 25 model features and `label`; its other columns
  are listed as `extra_columns` and not read. Feature statistics cover the model features.
- *Cleaning (PRE).* Duplicates and conflicts are decided on the 25-column vector. Rows that
  differ only in a removed column are now one vector, and identical vectors under different
  original labels are excluded as before. Both counts rise; the audit report now also states
  the number of rows in conflicting vectors. These rows are absent from training and from
  every reported metric, which must be said wherever the metrics are quoted.
- *Artifacts (§9).* Same nine files. `feature_schema.json` lists 25 names and gains `removed`
  (name and reason of every unused dataset column); `autoencoder.keras` and `ann.keras` take 25
  inputs; `scaler.joblib` is fitted on 25 columns; `threshold.json → feature_error_scale`, when
  present, holds 25 numbers.
- *Inference (§7).* Unchanged code. The predictor takes the names from the bundle, so it
  requires 25 columns from a `final-03` bundle and 46 from an older one; extra columns in a
  record are ignored. The live extractor computes all 46 and the schema selects.
- *Evaluation (§8).* The held-out rows of `final-03` are not exactly those of `final-02`,
  because de-duplication uses fewer columns. Notebook section 10b still prints both, as an
  indication and not a like-for-like comparison.

**Expected, not measured.** Lower held-out figures than `final-02`, most for DoS against DDoS
and for the classes whose `IAT` band separated them from benign rows. `final-02`'s figures
partly reflected that column, so a fall is the honest result and not a defect of the run.

**Not verified.** No model has been trained on the 25 columns. Verified locally on 2026-12-12:
the unit tests, including a three-epoch synthetic run of every stage on 25 columns with export
and reload, the notebook-module sync test, an audit of a synthetic 46-column file, and the
diagnosis script on synthetic windows for bundles of both widths. Acceptance on real data is the
Kaggle/Colab run followed by `python -m training.live_feature_diagnosis` with the new bundle
installed (`docs/live-feature-diagnosis.md` §5).

**Outcome, 2026-12-13.** `final-03` was trained on Kaggle on 2026-12-12 and installed on
2026-12-13; `python -m training.utils` reproduced its 31 stored rows on the project computer.
The audit on the 25 columns counted 2,387,484 duplicate rows of 7,845,673 (30.4%) and 18,982
conflicting vectors holding 126,912 rows (1.6%), all excluded. Held-out results on 815,882 test
rows, development-grade because the split is row-level:

| Measure | `final-03` | `final-02` (two-stage) |
|---|---|---|
| Benign rows called anomalous by the autoencoder | 17.9% | 16.1% |
| Benign rows reported as attacks | 6.65% | 3.46% |
| Attacks not reported | 1.75% | 1.17% |
| Accuracy over the eight classes | 0.857 | 0.981 |
| Macro-F1 | 0.621 | 0.700 |
| F1 DOS / DDOS | 0.674 / 0.909 | 0.989 / 0.996 |
| F1 BENIGN / RECON / MITM | 0.763 / 0.571 / 0.571 | 0.832 / 0.626 / 0.636 |
| F1 MALWARE / WEB / BRUTEFORCE | 0.996 / 0.183 / 0.305 | 0.996 / 0.230 / 0.297 |

The fall is the expected one: without `IAT` the model can no longer tell DoS from DDoS by the
column that carried the label. The two runs were not scored on exactly the same rows. The
autoencoder ran all 150 epochs and had levelled off: its validation loss moved from 0.01593 to
0.01591 over the last five. The live acceptance check was not passed: none of 108 normal
simulated windows was called normal (`docs/live-feature-diagnosis.md` §7).

## 21. Change record — a stage-1 threshold per record for live monitoring (2026-12-13)

Built on the project owner's request of 2026-12-13 that the monitoring page show regular
traffic as normal (`specs/architecture.md` §20). The design was proposed in
`docs/live-feature-diagnosis.md` §8; the owner's confirmation of it is still open. No model,
artifact or training step is affected.

**Requirement touched.** AE-002 and §7 say that one frozen threshold, calibrated on the
dataset's validation rows, is the stage-1 decision of the application. That stays true for
every path except one: a live batch whose conversation has a limit learned from the monitored
network's normal traffic is judged against that limit.

**What changed.**

- `Predictor.predict_batch(records, thresholds=None)` in `backend/detection/predictor.py`, and
  its copy in the notebook. `thresholds` gives one stage-1 threshold per record, in record
  order. It must hold exactly one finite, nonnegative number per record, otherwise the call is
  rejected. Without it every record is judged against the frozen threshold, as before.
- The rule of §7 is the same with either threshold: a record is an ANOMALY when its
  reconstruction error is strictly above the threshold it is judged against, and only anomalies
  reach the ANN. The output field `detection_threshold` holds the threshold the record was
  judged against.
- The only caller that passes `thresholds` is live monitoring
  (`backend/detection/live_monitor.py`). The values come from
  `backend/detection/local_baseline.py`:
  `max(frozen threshold, 1.5 × 99th percentile of the conversation's errors in the learning period)`,
  so a learned limit is never below the frozen threshold.

**Contract impact.**

- *Artifacts (§9).* None. `threshold.json` is not read differently and not written.
- *Evaluation (§8).* None. Held-out metrics, the benchmark figures and CSV uploads use the
  frozen threshold only.
- *Reporting.* A statement about live detection must say that live batches are judged against
  limits calibrated on the monitored network's own normal traffic, that an attack present
  during that calibration is learned as normal, and that the step was tested on simulated
  devices and for one minute on one Wi-Fi adapter. The held-out metrics do not describe it.

**Verified locally on 2026-12-13.** `tests/test_local_baseline.py`: a record at or below its
own threshold is normal and is not passed to the ANN, a record above it is an anomaly, and a
threshold list of the wrong length or with an invalid number is rejected. The notebook-module
sync test covers the copy in the notebook. Live measurements: `docs/live-feature-diagnosis.md`
§9.

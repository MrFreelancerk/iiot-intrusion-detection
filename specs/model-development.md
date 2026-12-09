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

Expected original 46 candidate numerical features, in order (preserve exact names):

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

### DATA-002: Audit

Discover files, sizes, record counts, schema and types. Report original label counts and percentages, missing/non-numeric/infinite values, constants, descriptive statistics, duplicate feature vectors and conflicting labels. Document any limits on exact duplicate detection. Record data provenance where available and file fingerprints. Preserve raw data unchanged.

Outputs: `results/dataset/audit_summary.json`, `audit_report.md`, `class_distribution.csv`, `feature_statistics.csv`, `class_distribution.png`.

### DATA-003: Class mapping

Proposed canonical internal class order: 0 BENIGN, 1 RECON, 2 DOS, 3 DDOS, 4 SPOOFING, 5 MIRAI, 6 WEB, 7 BRUTEFORCE. Verify actual labels against the original dataset documentation; export an explicit original-label-to-category mapping. Preserve original labels separately. Unknown labels must trigger a clear error or documented quarantine, never silently become benign. If any required category is absent, report it and block the claimed eight-class model until resolved.

The client's initial names MITM and MALWARE are not exact equivalents of SPOOFING and MIRAI. Treat alternative display aliases as pending client approval, not automatic semantic substitutions.

## 4. PRE — Preprocessing

- PRE-001: Validate numerical inputs; define and document a consistent invalid-value policy. Baseline: reject invalid inference records and remove invalid training rows with counts and reasons. Do not automatically remove extreme values; they may represent attacks. Exclude labels, indices and metadata from model inputs.
- PRE-002: Explicitly resolve conflicting labels and duplicate records. Prevent identical feature records crossing partitions, using grouping or deduplication. Prefer original capture/session groups where available. Otherwise use a duplicate-aware stratified split and report the limitations of merged CSV evaluation. Baseline train/validation/test proportions 70/15/15, seed 42; verify class support and report actual proportions. Persist split membership and provenance. Never tune on test data.
- PRE-003: Baseline StandardScaler, fitted on training records only, with saved fitted artifact. Apply identical transformations in all modes. Adjust scaling only with documented justification. Record final feature names, order, types and transformations.
- PRE-004: Analyze imbalance; use training-only class weighting for ANN as initial baseline if warranted. Do not apply SMOTE by default; do not artificially balance validation or test partitions. Report class counts, weights and sampling policy. Preserve rare classes when sampling; distinguish development experiments from final evaluation.
- PRE-005: Persist processed train/validation/test inputs, targets, original labels and split metadata in memory-efficient formats. Validate prerequisites before each notebook runs.

Acceptance: no target leakage; no duplicate overlap under the chosen policy; required classes represented; scaler fitted exclusively on training data; raw input untouched; consistent feature order and dimensionality.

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

Use labelled validation data only to compare candidate thresholds. Include benign error percentiles as a baseline. Proposed selection objective: maximize binary anomaly F1 while reporting precision, recall, false positive rate and missed attack rate; document trade-offs and tie-breaking. Freeze threshold before test evaluation. Error greater than threshold means ANOMALY; error at or below threshold means NORMAL. Validate finite threshold and scores.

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

Implement `backend/detection/preprocessing.py` and `predictor.py`. Load trusted model artifacts once. Validate schema and types, align columns to saved order, apply fitted preprocessing, run AE, compute row-level errors, then invoke ANN only for anomalous rows. Support single records and batches on CPU. Reject missing/duplicate required columns and invalid numbers clearly; document handling of extra columns. Never use actual labels as features.

| AE result | ANN result | Final category | Detection status | Confidence |
|---|---|---|---|---|
| NORMAL | Not executed | BENIGN | Normal | null |
| ANOMALY | Attack category | ANN category | Suspected intrusion | Actual max ANN probability |
| ANOMALY | BENIGN | BENIGN | Unclassified anomaly requiring investigation | Actual max ANN probability |

Keep anomaly status separate from final class. For skipped ANN, class probabilities are null. Do not treat anomaly alone as proof of an attack.

Output fields: `record_id`, `traffic_status`, `predicted_category`, `detection_status`, `reconstruction_error`, `detection_threshold`, `ann_executed`, `confidence`, `class_probabilities`, `inference_time_ms`, `timestamp`, and `actual_class` only if ground truth is supplied. Network metadata (source/destination IP, protocol) may be provided by the future network engine; do not fabricate missing values. Define timing scope and timestamp format. Batch timing must not be misrepresented as measured individual latency.

Acceptance: valid input predicts; reordered columns align; invalid input is handled; ANN gating is testable; single and batch results agree within numerical tolerance; normal confidence is null; model files are not repeatedly loaded.

## 8. EVAL — Evaluation

Use the same untouched held-out test records for three experiments: AE-only binary detection, ANN-only classification, and hybrid classification. Compare all three on a common binary task (define binary conversion for ANN/hybrid and distinguish anomaly flags from final attack predictions); compare ANN and hybrid separately on eight-class classification. Do not assume the hybrid is superior.

Report applicable accuracy, macro precision/recall/F1, weighted F1, class-wise precision/recall/F1 and support, confusion matrices, binary false positive and false negative rates, ROC-AUC and inference latency. Declare metric definitions and undefined values rather than inventing results. Report gate-missed attacks, benign false alarms and anomalies classified benign. Disclose class imbalance, capture overlap limitations and untested unknown-attack generalization.

ROC-AUC: use genuine ANN probabilities for multiclass one-vs-rest; AE reconstruction errors for binary ROC-AUC. Do not manufacture hybrid probability vectors for skipped ANN records; report hybrid multiclass ROC-AUC as unavailable unless a valid separately documented scoring method is approved.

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
- `threshold.json` (value, comparison rule, calibration method)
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

Implement lightweight local tests using small clearly labelled synthetic fixtures or test doubles; these are not experimental results. Cover schema validation, mapping, missing/non-finite features, feature order, leakage checks, per-record error, threshold equality boundary, ANN gating and benign anomaly handling, probability order, batch/single agreement, and artifact loading after export. Do not require training locally. Record test commands and actual outcomes.

Create `specs/model-tasks.md` with ordered tasks, dependencies, requirement IDs and acceptance criteria. Report implemented vs executed vs verified requirements separately, deviations, assumptions, blockers and exact Colab instructions. Keep code readable, avoid unnecessary abstractions and preserve frontend and unrelated backend code.

Phase complete only after real audit, preprocessing, successful training of both models, validation threshold calibration, held-out evaluation, actual graph/report generation, persistent export, reload tests and local CPU inference verification. The final live detection application has additional acceptance criteria outside this phase. Baseline architectures, scaler, split, optimizer and threshold objective are proposed choices subject to evidence and approval of material deviations. No guaranteed accuracy or deadline success.

## 13. References

- Official dataset: https://www.unb.ca/cic/datasets/iotdataset-2023.html
- Original research paper: https://doi.org/10.3390/s23135941

# CICIoT2023 model development

The offline experiment compares a benign-trained autoencoder, an eight-class ANN, and a hybrid that runs the ANN only when the autoencoder flags a row. Use Kaggle/Colab for all dataset processing and model training. Use the laptop for the small tests and exported CPU check.

## 1. Run the standalone notebook

`training/notebooks/CICIoT2023_Colab_Training.ipynb` is the whole pipeline in one file. It
contains its own copies of the audit, preprocessing, training, evaluation and export
functions, so it does not import `backend.*` or `training.*`, mount Google Drive, or write
modules with `%%writefile`. Run the repository copy as-is; there are no stage notebooks to
open in sequence.

1. Create a Kaggle notebook and attach the CICIoT2023 dataset (`himadri07/ciciot2023`). The
   dataset appears at `/kaggle/input/ciciot2023`, which the settings cell expects.
2. Upload the notebook file and select **Run all**. A GPU is optional for the two training
   stages; CPU is supported.
3. In the settings cell (section 1) set `DEVELOPMENT = False` for the report run. With
   `DEVELOPMENT = True` the run is a workflow check: preprocessing caps each deduplicated
   class at 2,000 rows and training stops after 3 epochs. `RUN_ID` follows from that flag
   (`dev-01` / `final-02`); change it explicitly if you want another id.
4. Outputs go to `/content/iiot_run/<run-id>/` (`models/`, `results/`, `processed/`,
   `checkpoints/`). The last cell copies the model bundle, the result folders and the small
   stage markers into `/kaggle/working/artifacts/<run-id>/` and zips it as
   `ciciot2023_artifacts_<run-id>.zip`. On Kaggle, download it from the **Output** panel
   (click **Save Version** first if it is not listed); `files.download()` does not work there.
   The multi-GB audit index is deliberately left behind.
5. Download the archive before the session is deleted. A disconnected session keeps nothing
   except what already reached `/kaggle/working` or the downloaded zip.

The notebook prints a summary after every stage, and a stage that fails stops the run instead
of continuing with partial files. An unknown raw label blocks preprocessing rather than being
dropped. Interrupted training restarts that stage from epoch one, so its history, best
checkpoint and threshold all come from one attempt; use a fresh run id to repeat a completed
stage or to change the dataset, settings or source.

## 2. Stages inside the notebook

| Stage | Main checks and persistent outputs |
|---|---|
| 1 · Settings and runtime check | Dataset path and CSVs are visible, TensorFlow imports, Python and package versions are printed. |
| 2 · Configuration | The 46-feature order, eight classes, label mapping, hyperparameters and threshold policy, shared by every later stage. |
| 3 · Shared utilities | Run layout, stage markers, JSON writers and progress reporting. |
| 4 · Audit | Raw sizes, fingerprints, observed labels, invalid values, constants and duplicate counts in `results/<run-id>/dataset/`. |
| 5 · Preprocessing | Cleaned class counts, actual split ratios and training-only weights; arrays, membership CSV and scaler under `processed/<run-id>/`. |
| 6 · Autoencoder | Best benign validation reconstruction loss and the frozen validation-calibrated threshold in `models/<run-id>/threshold.json`. |
| 7 · ANN | Eight-class training and validation history; the best checkpoint is saved under `models/<run-id>/`. |
| 8 · Evaluation | Held-out metrics, graphs, test predictions and warmed CPU timings under `results/<run-id>/`. |
| 9 · Export | Batch and single-row reload checks, then a checksummed manifest, metadata and the fixed held-out fixture. |

Development runs produce no reportable metrics and the bundle importer refuses them.

## 3. Transfer and verify locally

Unzip the downloaded archive and install it as a unit:

```sh
.venv/bin/python -m backend.artifacts --bundle path/to/ciciot2023_artifacts_final-01.zip
```

The importer verifies every manifest checksum before writing, copies the nine model files into
`backend/models/` and the result folders into `results/`, and refuses development runs. Replace
the bundle as a unit when switching runs. Keep the fixture with the trusted model bundle; it
contains a small set of held-out feature rows.

From the repository root, use uv with Python 3.12:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r training/requirements.txt
.venv/bin/python -m unittest discover -s tests -v
.venv/bin/python -m training.utils --models backend/models --results results
```

The last command checks reloaded CPU predictions and writes `results/metrics/local_cpu_latency.json` and `results/graphs/local_cpu_inference_time.png`. It warms the models and times repeated calls on the small fixture. Its scope is model execution on already scaled inputs, including the hybrid gate and output conversion. Use the JSON batch sizes and sample counts when reporting latency.

For application-side imports, the inference module needs only `backend/requirements.txt`. Load once per process, then reuse the predictor:

```python
from backend.detection.predictor import Predictor

predictor = Predictor.from_directory("backend/models")
# record is a mapping containing the 46 required CICIoT2023 features.
prediction = predictor.predict(record)
# records is a DataFrame or an iterable of feature mappings.
predictions = predictor.predict_batch(records)
```

Supply all required numerical features. Column order may vary. The predictor ignores extra columns for scoring and returns supplied `record_id`, `actual_class`, `source_ip`, `destination_ip` and `protocol` metadata when present. It generates a zero-based row ID when none is supplied. Timestamps are UTC ISO 8601. Batch `inference_time_ms` values divide a chunk's preprocessing and inference time by its row count. A gated-out record has null ANN confidence and probabilities. An anomaly classified BENIGN remains an anomaly requiring investigation.

## Split and evaluation decisions

- The audited disk index compares the model input vectors after parsing to float32 and normalizing signed zero. It counts equality across all three files, excludes invalid records, discards all copies of vectors with conflicting original labels, and keeps the first representative of other duplicates. Source row numbers count CSV data records starting at one. Near duplicates and capture overlap remain possible.
- The supplied split directories provide source provenance. Their headers contain no capture/session IDs or evidence that those partitions are group-isolated. The full run creates a new stratified 70/15/15 split of unique valid vectors. A separately verified capture/session column enables the group-isolated approach. Group isolation may move actual proportions away from the targets. The stage blocks if any required class is missing.
- The autoencoder monitors benign validation MSE, then sets its threshold using the full labeled validation partition. Two operating points are always written to `threshold.json`: the anomaly-F1 maximiser (`operating_points.f1_max`) and the lowest threshold whose benign false-positive rate stays at or below 1% (`operating_points.target_fpr`). `THRESHOLD_OBJECTIVE` in `training/config.py` selects which one becomes the frozen `value`; the default is `f1`. The trade-off is measured, not argued: see "Reported operating point" below. A row triggers the ANN only when reconstruction error strictly exceeds the threshold. Evaluation reports binary scores for all three methods and eight-class scores for both classifiers. The hybrid has no probability vector for normal rows, so its ROC-AUC is unavailable.
- The seed is 42 and TensorFlow deterministic operations are enabled. Package versions and training settings are recorded for every model. CPU and GPU numerical results may differ slightly. The reload fixture compares results within a numeric tolerance and checks the gate and class decisions exactly.

## Reported operating point

**Decision (2026-12-08): the report quotes the frozen `f1_max` threshold, 0.119997, as the
delivered system's operating point, and prints the full alternative table from the same held-out
rows underneath it.**

Why the shipped point is the one reported:

- The installed bundle, every stored metric and graph, the web application and the held-out
  fixture all use the frozen value. Quoting a different threshold for the headline numbers would
  describe a system that was not delivered. `threshold.json` is covered by the manifest
  checksums, so choosing another objective needs a new Kaggle export, not a local edit.
- The alternatives are not free. `python -m training.operating_points` re-scores the stored
  predictions at every calibrated point and writes `results/metrics/operating_points.json`:

| point | threshold | FPR | missed attacks | attack F1 | 8-class macro F1 | rows gated |
|---|---|---|---|---|---|---|
| `f1_max` (shipped) | 0.120 | 17.02% | 1.06% | 0.992 | 0.701 | 805,130 |
| `benign_p90` | 0.175 | 9.94% | 1.33% | 0.992 | 0.689 | 801,058 |
| `benign_p95` | 0.306 | 5.13% | 7.02% | 0.963 | 0.611 | 753,730 |
| `benign_p97.5` | 0.407 | 2.55% | 38.15% | 0.764 | 0.475 | 501,167 |
| `target_fpr` / `benign_p99` | 0.620 | 0.94% | 63.76% | 0.532 | 0.355 | 293,553 |
| `benign_p99.5` | 0.858 | 0.45% | 77.25% | 0.371 | 0.240 | 184,161 |

- The table is trustworthy because the frozen row reproduces the stored evaluation exactly:
  gate and hybrid-category agreement are 1.0 and both macro-F1 and accuracy deltas are 0.0.
- `benign_p90` beats the shipped point on false alarms: it halves the FPR (17.0% → 9.9%) for
  +0.27 percentage points of missed attacks and 0.012 of 8-class macro F1. It is the recommended
  operating point for a future export, and the honest answer to "could you reduce the false
  alarms?" — but it is **not** what the delivered bundle runs, so it is reported as an
  alternative, never as the system's result.
- The 1% false-alarm point costs 64% of the attacks. That is a finding about how well this
  autoencoder separates benign from attack traffic, not a configuration preference: low-FPR
  operation is not reachable with this model and threshold, and the report should say so rather
  than quietly quoting the F1-optimal point.
- Prevalence caveat: 3.2% of the held-out rows are benign, while real IIoT traffic is almost
  entirely benign. Precision and F1 therefore flatter the gate out of sample, and a 17% false
  positive rate would be the dominant operational complaint. Print FPR and the missed-attack
  rate next to every F1, and never quote benchmark precision as expected production precision.
- The confusable weak classes do not change with the gate: 8-class macro F1 falls as the
  threshold rises because gated-out attacks become BENIGN, so the gate cannot be tuned to fix
  WEB (0.230) or BRUTEFORCE (0.298).

## Live-feature compatibility

The original paper describes averaging packet features over 10- or 100-packet windows chosen by traffic type. Column names and published meanings establish the offline input contract, while the original extractor's precise units, ordering and aggregation still need comparison against suitable paired PCAP/CSV evidence. A live extractor cannot choose a window based on the traffic's ground-truth class. A label-independent representation would require review and might require regenerating training features and retraining both models. Benchmark results apply to the supplied CSV representation. [CICIoT2023 benchmark paper, section 4](https://doi.org/10.3390/s23135941)

## Implementation verification

`python -m unittest discover -s tests -v` passes 48 tests in the local Python 3.12.13
environment with TensorFlow 2.21.0, including the reload test against the installed `final-01`
bundle. The tests use synthetic records and deterministic model doubles to verify the audit,
separate dataset and output locations, split, scaling, threshold, gating, evaluation graphs and
metrics, checksummed packaging and the reload workflow. The standalone notebook was executed on
Kaggle for the `final-01` run (50 epochs); its bundle was installed with
`python -m backend.artifacts`, checked against the held-out fixture on CPU, and exercised
through a 300-row CSV upload in the web application.

Live feature parity was measured on one official PCAP (26/39 released columns match; see
`docs/live-monitoring.md` §4a), but agreement with the generator behind the 46-column training
CSVs and real interface capture remain open. The reported operating point is decided above.

# CICIoT2023 model development

The application uses two models trained on the CICIoT2023 dataset and applied as a **two-stage
system**. Stage 1, an autoencoder trained on benign traffic only, decides whether a record is
normal or an anomaly. Stage 2, an eight-class ANN, receives only the anomalies and names the
attack category (BENIGN, RECON, DOS, DDOS, MITM, MALWARE, WEB, BRUTEFORCE). An anomaly the ANN
calls BENIGN is reported as an *unclassified anomaly*.

The installed model is run **`final-03`**. Training happens on Kaggle or Google Colab, never on
the application computer.

A second notebook trains run **`final-04`**: the settings of `final-03`, on the complete CICIoT2023
dataset (46.7 million rows) instead of the 7.85-million-row sample. Until its zip is installed,
`final-03` stays the installed model and every figure on this page describes `final-03`.

## 1. The training notebooks

There are two notebooks in `training/notebooks/`. They contain the same steps and the same code;
only the dataset, the name of the run and the text that describes the dataset differ.

| Notebook | Dataset | Run |
|---|---|---|
| `CICIoT2023_Colab_Training.ipynb` | The sample `himadri07/ciciot2023`: 3 CSV files, 7,845,673 rows, about 2.3 GB | `final-03`, the installed model |
| `CICIoT2023_Colab_Training_Full_46M.ipynb` | The complete dataset `madhavmalhotra/unb-cic-iot-dataset`: 169 CSV files, 46,686,579 rows, about 13 GB | `final-04` |

Each notebook is the whole training pipeline in one file: dataset audit, cleaning, split and
scaling, both models, held-out evaluation, export with a reload check, an unknown-attack test and
the final zip. It imports nothing from the project folders and does not use Google Drive.

The text cells are written for students. Every section opens with a text cell in the same form:
what the section does in short, why it is done, what the code does step by step, what the output
shows, and one sentence to remember. Every code cell starts with a comment that says what the cell
does. The notebook starts with the terms and measures in plain words and ends with the questions
that are asked most often, with short answers and the limitations to report. Read it alongside
this page.

A change to the code must be made in both notebooks. Their code cells differ only in the dataset
cell, in the settings cell (input folder, `RUN_ID`) and in `DEVELOPMENT_FILES` of the configuration
cell.

## 2. Training a model

1. Open one of the two notebooks on Kaggle or Google Colab. Choose a GPU: training falls back to
   the CPU, but a run is then much slower.
2. The dataset cell downloads the dataset of that notebook from Kaggle with `kagglehub`. Without
   internet access, attach the dataset to the session instead and skip the cell; the settings cell
   then uses `/kaggle/input/ciciot2023` (sample) or `/kaggle/input/unb-cic-iot-dataset` (complete
   dataset).
3. Run all cells. `DEVELOPMENT = True` in the settings cell runs a quick workflow check (2,000 rows
   per class, 3 epochs; on the complete dataset only the first 2 CSV files are read); its numbers
   are never results, and the application refuses to install a development run unless told to.
   The full run is the default. Both durations are estimates, not measured: about one to two hours
   for the sample, and 4 to 6 hours with about 40 GB of temporary disk space for the complete
   dataset. The settings cell prints the free space and warns when it looks too small. For the
   complete dataset use Kaggle's **Save Version → Save & Run All**, so the run continues in the
   background.
4. Outputs are written under `/content/iiot_run/` in `processed/<run>/`, `checkpoints/<run>/`,
   `models/<run>/` and `results/<run>/`. Each finished stage writes a marker file, so a rerun in
   the same session skips it; use a new `RUN_ID` to repeat a stage with other data or settings.
5. The last cell zips the model bundle and the results as `ciciot2023_artifacts_<run>.zip`
   (Kaggle: in `/kaggle/working`, downloaded from the **Output** panel, after **Save Version** if
   it is not listed; Colab: downloaded by the browser). Download it before the session ends.
   A result file larger than 500 MB is packed into a second zip, `large_results_<run>.zip`. On
   the full release that is the per-row test predictions; keep it with the project records. The
   application does not need it.

## 3. Installing a model in the application

Copy the zip, unchanged, into the application folder next to `run.ps1` and start the application
(`.\run.ps1` on Windows, `./run.sh` on Linux). The start script runs
`python -m backend.artifacts --setup`, which:

- installs the newest `ciciot*.zip` in the folder, and skips the step when exactly that model is
  already installed;
- verifies the SHA-256 checksum of every file against the bundle's `manifest.json` before writing;
- refuses a development run (unless `--allow-development` is given for a workflow check);
- keeps the current model when the zip is damaged or incomplete;
- copies the nine model files into `backend/models/` and the metrics, graphs and dataset reports
  into `results/`.

A zip kept elsewhere can be named directly: `.\run.ps1 -Bundle C:\path\to\ciciot2023_artifacts_final-03.zip`
(Linux: `IIOT_BUNDLE=/path/to/zip ./run.sh`), or `python -m backend.artifacts --bundle <zip>`.

| Bundle file | Content |
|---|---|
| `autoencoder.keras` | Stage 1 model |
| `ann.keras` | Stage 2 model; outputs the eight class probabilities |
| `scaler.joblib` | `StandardScaler` fitted on the training rows |
| `feature_schema.json` | The 25 features in order and the feature transform |
| `class_mapping.json` | Class order |
| `threshold.json` | The frozen detection threshold, the anomaly score it applies to and the recorded operating points |
| `model_metadata.json` | Run, dataset files, split description, training settings, package versions and limitations |
| `reload_fixture.json` | Fixed held-out rows with the predictions made during evaluation |
| `manifest.json` | SHA-256 checksum of every other file |

## 4. Using the predictor in code

The application's inference module needs only `backend/requirements.txt`. Load it once per
process and reuse it:

```python
from backend.detection.predictor import Predictor

predictor = Predictor.from_directory("backend/models")
# record is a mapping containing the features named in the bundle's feature_schema.json
# (the 25 CICIoT2023 columns of run final-03).
prediction = predictor.predict(record)
# records is a DataFrame or an iterable of feature mappings.
predictions = predictor.predict_batch(records)
```

Supply all required numerical features; column order may vary. Extra columns are ignored for
scoring, and supplied `record_id`, `actual_class`, `source_ip`, `destination_ip` and `protocol`
values are returned with the result. A zero-based row ID is generated when none is supplied.
Timestamps are UTC ISO 8601. In a batch, `inference_time_ms` is a chunk's preprocessing and
inference time divided by its row count. A record the autoencoder calls normal is reported BENIGN
and carries no ANN confidence or probabilities, because the classifier runs on anomalies only.

## 5. How `final-03` is trained

The previous run, `final-02`, scored well on the benchmark but never called a live packet window
normal. `final-03` fixes the causes; each change is one setting in the notebook's configuration
cell:

| Setting | `final-03` | `final-02` | What it does |
|---|---|---|---|
| `REMOVED_FEATURES` | 21 columns removed, 25 read | none removed, 46 read | The models read only the columns a window of captured packets can reproduce. `IAT` follows the class label; 11 columns are computed inside the dataset's generator; 4 repeat a kept column; 5 are constant |
| `DECISION_RULE` | `"two_stage"` | ANN on every row, autoencoder advisory | The autoencoder decides normal or anomaly; only anomalies go to the ANN |
| `AUTOENCODER_CANDIDATES`, `AUTOENCODER_SCORES` | four designs, two anomaly scores | one design, mean squared error | The pair with the highest ROC-AUC against the attack categories, averaged over them, on validation rows is frozen |
| `THRESHOLD_OBJECTIVE` | `"balanced"` | `"f1"` | Threshold with the highest balanced accuracy, every attack category counted equally; the F1 and fixed false-positive-rate points are recorded beside it |
| `FEATURE_TRANSFORM` | `"signed_log1p_standard"` | `"standard"` | `sign(x)·log(1+|x|)` before the scaler, because the features are heavy-tailed |
| `ANN_TARGETS` | `"original_labels"` | `"categories"` | Trains on the 34 original labels; the saved model sums them into the 8 categories |
| `ANN_CLASS_BALANCE` | `0.5` | `0` (plus loss weights) | A label with n training rows is drawn in proportion to √n, so rare attacks appear in every batch |
| `ANN_UNITS` | `(256, 128, 64)` | `(128, 64, 32)` | Hidden layer sizes |
| `ANN_SELECTION_METRIC` | `"val_macro_f1"` | `"val_loss"` | What picks the checkpoint, stops training and lowers the learning rate |
| `ANN_DECISION` | `"argmax"` | `"argmax"` | The highest probability names the category and is shown as the confidence |
| `CLASSES` | MITM, MALWARE | SPOOFING, MIRAI | The class names of the client's document; the label groups are unchanged |

Other fixed choices: seed 42 with TensorFlow's deterministic operations; a 70/15/15 split; the
scaler fitted on training rows only; every choice (epochs, autoencoder design, threshold, ANN
checkpoint) made on validation rows; the test rows used once, for the reported figures.

**Split policy.** The published CSV files were merged and shuffled and every file mixes several
labels, in the sample as well as in the full release, so capture sessions cannot be identified.
`final-03` therefore uses a duplicate-aware, stratified
row split (`SPLIT_POLICY = "row"`): exact duplicates are reduced to one copy and conflicting rows
removed before the split, but records of the same capture session can fall on both sides. The run
is marked `reportable: false`, and its test figures may be optimistic. A session-isolated split
(`SPLIT_POLICY = "capture"`) needs CSV files that each hold a single capture, which neither Kaggle
copy provides. A run on the full release (`final-04`) keeps the row split for the same reason.

## 6. Results of the installed model (`final-03`)

Held-out test partition, 815,882 rows, two-stage rule (from `results/metrics/hybrid_metrics.json`):

| Measure | Value |
|---|---|
| Attack vs normal accuracy | 98.09% |
| Benign rows reported as an attack (false positive rate) | 6.65% |
| Attack rows not reported (false negative rate) | 1.75% |
| Attack vs normal ROC-AUC | 0.990 |
| Eight-class accuracy | 85.71% |
| Eight-class macro-F1 | 0.621 |

| Class | F1 | Test rows | Share stage 1 called normal |
|---|---|---|---|
| BENIGN | 0.763 | 26,756 | 82.1% (correct) |
| RECON | 0.571 | 8,597 | 41.5% |
| DOS | 0.674 | 171,905 | 1.0% |
| DDOS | 0.909 | 538,710 | 0.3% |
| MITM | 0.571 | 11,901 | 45.5% |
| MALWARE | 0.996 | 57,108 | 0.4% |
| WEB | 0.183 | 597 | 48.9% |
| BRUTEFORCE | 0.305 | 308 | 53.6% |

- **Stage 1.** The frozen design is `bottleneck-8` with the `normalized_mse` score (mean ROC-AUC
  over the attack categories 0.850 on validation rows; DoS 0.983, DDoS 0.991, MALWARE 0.993, but
  Recon 0.771, MITM 0.755, Web 0.751, Brute force 0.709). The threshold is 0.7122. Stage 1 alone
  calls 17.9% of benign test rows anomalous; the ANN clears most of them.
- **The weak classes are limited by stage 1.** Between 41% and 54% of Recon, MITM, Web and Brute
  force rows are called normal and never reach the ANN. That is the honest result of the two-stage
  design with these features; the threshold was not moved after looking at the test rows.
- **Lower eight-class accuracy than `final-02` (0.857 against 0.981)** comes mostly from DoS
  against DDoS. `final-02` could read the class from `IAT`; without it, single-source and
  multi-source floods look alike in the remaining features.
- **Latency.** CPU timings measured on the project laptop are in
  `results/metrics/local_cpu_latency.json`.

The graphs of the run (confusion matrices, ROC curves, threshold, reconstruction errors,
class-wise scores, training curves) are in `results/graphs/` and on the Model Evaluation page.

## 7. Why the two-stage rule

On the `final-02` models, on the same 835,884 held-out rows, the two-stage rule was compared with
running the ANN on every row:

| Rule (`final-02` models) | Accuracy | Macro-F1 | Benign reported as attack | Attacks not reported |
|---|---|---|---|---|
| Two-stage | 0.9807 | 0.7002 | 3.46% | 1.17% |
| ANN on every row | 0.9835 | 0.7288 | 10.20% | 0.44% |

The two-stage rule cuts false alarms on benign traffic to about a third, at the cost of the attacks
stage 1 misses. It is the architecture of the client's requirement document, and it lets the
system flag unusual traffic that matches no known attack. Because the system can only be as good
as stage 1, `final-03` selects the autoencoder by how well it separates every attack category and
sets the threshold for balanced accuracy.

## 8. Live traffic

The CICIoT2023 paper averages packet features over 10- or 100-packet windows chosen by traffic
type; a live extractor cannot know the traffic type in advance, so live features can only
approximate the training representation
([CICIoT2023 paper, section 4](https://doi.org/10.3390/s23135941)). `final-03` reads only the 25
columns that can be rebuilt from captured packets. In addition, live monitoring first learns the
normal traffic of the monitored network and judges each device against limits learned from it
(`docs/live-monitoring.md` §8 and §9). Measurements of live traffic against the models are in
`docs/live-feature-diagnosis.md`. Benchmark results apply to the dataset's CSV representation;
live predictions are experimental.

## 9. Limitations

- Benchmark data from one laboratory; results on another network can differ.
- Row-level split (no capture-session isolation), so the test figures may be optimistic.
- Web and Brute force have only a few hundred test rows; their scores are the least stable.
- An attack that stage 1 calls normal is never seen by the ANN.
- Rows with identical features but different labels were excluded; such traffic cannot be
  separated with these features in practice either.

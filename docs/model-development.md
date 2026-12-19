# CICIoT2023 model development

The offline experiment trains a benign-trained autoencoder and an eight-class ANN and evaluates them as a two-stage system: the autoencoder decides whether a record is normal or an anomaly, and only anomalies are passed to the ANN, which names the attack category. The ANN on its own is reported beside it for comparison. Use Kaggle/Colab for all dataset processing and model training. Use the laptop for the small tests and exported CPU check.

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
   (`dev-03` / `final-03`); change it explicitly if you want another id.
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
| 2 · Configuration | The 46 dataset columns, the 25 of them the models read and the reason each of the other 21 is removed, eight classes, label mapping, hyperparameters and threshold policy, shared by every later stage. |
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

The last command checks reloaded CPU predictions and writes `results/metrics/local_cpu_latency.json` and `results/graphs/local_cpu_inference_time.png`. It warms the models and times repeated calls on the small fixture. Its scope is model execution on already scaled inputs, with the autoencoder on every row, the ANN on the anomalous rows, and output conversion. Use the JSON batch sizes and sample counts when reporting latency.

For application-side imports, the inference module needs only `backend/requirements.txt`. Load once per process, then reuse the predictor:

```python
from backend.detection.predictor import Predictor

predictor = Predictor.from_directory("backend/models")
# record is a mapping containing the features named in the bundle's feature_schema.json
# (25 CICIoT2023 columns from run final-03, all 46 for an older bundle).
prediction = predictor.predict(record)
# records is a DataFrame or an iterable of feature mappings.
predictions = predictor.predict_batch(records)
```

Supply all required numerical features. Column order may vary. The predictor ignores extra columns for scoring and returns supplied `record_id`, `actual_class`, `source_ip`, `destination_ip` and `protocol` metadata when present. It generates a zero-based row ID when none is supplied. Timestamps are UTC ISO 8601. Batch `inference_time_ms` values divide a chunk's preprocessing and inference time by its row count. A record the autoencoder calls normal is reported BENIGN and carries no ANN confidence or probabilities, because the classifier runs on anomalies only. An anomaly the ANN calls BENIGN keeps that category and is reported as an unclassified anomaly requiring investigation.

## 4. `final-03` training logic

`final-03` keeps the dataset, the split policy and the artifact contract of `final-02`. It reads
25 of the 46 dataset columns, restores the two-stage decision rule of the client's architecture,
changes how the autoencoder is chosen and its threshold calibrated, and changes how the ANN is
prepared, trained and selected. The reasons and the contract impact are recorded in
`specs/model-development.md` §17 to §20. Each change is one setting in the notebook's
configuration cell (and `training/config.py`):

| Setting | `final-03` | In `final-02` | What it does |
|---|---|---|---|
| `REMOVED_FEATURES` | 21 columns removed, 25 read | none removed, 46 read | The models read only the columns a window of captured packets can reproduce. `IAT` is removed because it follows the class label; the rest are generator internals, copies of kept columns or constants (`specs/model-development.md` §20) |
| `DECISION_RULE` | `"two_stage"` | ANN on every row, autoencoder advisory | The autoencoder decides normal or anomaly; only anomalies go to the ANN |
| `AUTOENCODER_CANDIDATES`, `AUTOENCODER_SCORES` | four designs, two anomaly scores | one design, mean squared error | The pair with the highest ROC-AUC against the attack categories (averaged over them) on validation rows is frozen |
| `THRESHOLD_OBJECTIVE` | `"balanced"` | `"f1"` | Threshold with the highest balanced accuracy, every attack category counted equally; `f1` and `target_fpr` are recorded beside it |
| `FEATURE_TRANSFORM` | `"signed_log1p_standard"` | `"standard"` | `sign(x)·log(1+|x|)` before the scaler, because the features are heavy-tailed |
| `ANN_TARGETS` | `"original_labels"` | `"categories"` | Trains on the 34 original labels; the saved model sums them into the 8 categories |
| `ANN_CLASS_BALANCE` | `0.5` | `0` (plus loss weights, removed) | Share of each target in a training batch ∝ n^(1−balance) |
| `ANN_UNITS` | `(256, 128, 64)` | `(128, 64, 32)` | Hidden layer sizes |
| `ANN_SELECTION_METRIC` | `"val_macro_f1"` | `"val_loss"` | What picks the checkpoint, stops training and lowers the learning rate |
| `ANN_DECISION` | `"argmax"` | `"argmax"` | The highest score names the category. `"target_fpr"` keeps an attack label only above a threshold frozen on validation rows; its candidates are recorded either way |
| `CLASSES` | MITM, MALWARE | SPOOFING, MIRAI | The class names of the client's document; the label groups are unchanged |
| `SUPPLEMENT_DIR` (settings cell) | `None` | `None` | Optional folder with a fuller CICIoT2023 CSV release; adds rows of `SUPPLEMENT_CATEGORIES` |

**Reading the run.**

- Section 6 prints the duplicates and the label conflicts found on the 25 model features, with
  the number of rows the conflicts exclude. Both are higher than for `final-02`, because rows
  that differ only in a removed column are now one vector. Excluded rows are absent from
  training and from every metric, so quote the number with the results.
- Section 8 trains the four autoencoder designs and prints, for each design and each anomaly
  score, the ROC-AUC of benign validation rows against every attack category. This is the number
  that decides what the two-stage system can achieve: on `final-02` it was 0.98 to 1.00 for DoS,
  DDoS and Mirai but 0.66 to 0.78 for Recon, MITM, Web and Brute force. It then prints the three
  threshold candidates with the share of benign rows and of each attack category called anomalous.
- Section 9 prints the ANN on its own on every validation row, for the highest-score rule and for
  the stricter candidates.
- Section 10b prints the held-out two-stage results beside two `final-02` references: its models
  under the same two-stage rule (benign reported as attack 3.46%, attacks not reported 1.17%,
  macro-F1 0.700) and the rule it was delivered with (10.20%, 0.44%, 0.729). It also prints how
  every actual class ended, as **attack**, **unclassified anomaly** or **normal**; for an attack
  class the *normal* share is what stage 1 missed. It is an indication, not a like-for-like
  comparison: `final-03` reads fewer columns, so its held-out rows are not exactly those of
  `final-02`, and `final-02` could read the class from `IAT`. Expect lower figures, most for
  DoS against DDoS. Run once with `SUPPLEMENT_DIR = None`.
- `results/metrics/hybrid_metrics.json` → `threshold_sensitivity` holds the two-stage result at
  every threshold recorded on validation rows, measured on the test rows. It states the trade-off;
  choosing a threshold from it would tune on the test partition.
- Section 11b is the unknown-attack test. For each attack category it trains an ANN that never saw
  that category, chooses the autoencoder and its threshold without it, and prints the share of the
  category's test rows the autoencoder still calls anomalous, the part of those the ANN names as
  an attack it knows, and the part left unclassified. It runs after the export, so the bundle is
  safe if the session ends; set `RUN_UNKNOWN_ATTACK_TEST = False` to skip it, or shorten
  `UNKNOWN_ATTACK_FAMILIES`.

**Suggested order of runs.** (1) `final-03` as delivered. (2) If a setting is in doubt, change
that one setting, give the run a new `RUN_ID` and compare section 10b. (3) Attach a fuller
CICIoT2023 CSV release (46 feature columns plus `label`), set `SUPPLEMENT_DIR` to its folder and
use a new `RUN_ID`; this changes the class mix of validation and test, so compare per-class
scores, not the overall accuracy.

**If the autoencoder still does not separate the weak classes.** Then a large share of Recon,
MITM, Web and Brute force rows stays *normal* in section 10b whatever the ANN has learned, and
that is the honest result of the two-stage design on this dataset. Report the per-class table and
the autoencoder ROC-AUC table; do not move the threshold after looking at the test rows.

**What a retrain cannot fix.** Labels in CICIoT2023 are given per capture file. If part of a
Web or Brute force capture is ordinary background traffic, those rows are indistinguishable
from benign rows in these 46 window features and no training setting separates them. Live
capture also still depends on feature parity (`docs/live-monitoring.md`); a better classifier
does not make mismatched live inputs valid.

## Split and evaluation decisions

- The audited disk index compares the model input vectors after parsing to float32 and normalizing signed zero. It counts equality across all three files, excludes invalid records, discards all copies of vectors with conflicting original labels, and keeps the first representative of other duplicates. Source row numbers count CSV data records starting at one. Near duplicates and capture overlap remain possible.
- The supplied split directories provide source provenance. Their headers contain no capture/session IDs and their rows are already shuffled, so neither partition membership nor row order identifies a capture. Preprocessing therefore builds capture sessions itself (`SPLIT_POLICY = "capture"`): a supplied session column if present, otherwise one source CSV per capture, which is the CICIoT2023 release layout. A CSV that mixes original labels is a merged extract and is rejected, because its capture boundaries cannot be recovered. Groups are assigned whole and per class, so no session spans partitions and train and test keep every category; validation may miss a class that exists in too few sessions. A class captured in one session is divided into contiguous `CAPTURE_BLOCK_ROWS` blocks, and `split_metadata.json` records that exception, the group source and a zero-sessions-torn check.
- The duplicate-aware stratified row split is retained only for development runs. It writes `reportable: false`, and `evaluate_models` refuses to produce reported metrics from it, because near-duplicate records from one capture can cross a row boundary. Any `final-01` metric predates this policy and must be regenerated on session-aware input before it is quoted.
- The autoencoder monitors benign validation MSE, then calibrates on the full labeled validation partition. `threshold.json` holds one frozen `value`, which is what the application compares against, and the candidates it was chosen from: the balanced-accuracy optimum, the anomaly-F1 optimum and a fixed false-positive-rate point. `THRESHOLD_OBJECTIVE` in `training/config.py` selects the frozen one (`final-02` froze the anomaly-F1 optimum, 0.1184). The trade-off is measured in "Decision rule and operating point" below.
- The seed is 42 and TensorFlow deterministic operations are enabled. Package versions and training settings are recorded for every model. CPU and GPU numerical results may differ slightly. The reload fixture compares results within a numeric tolerance and checks the anomaly decision and the class decisions exactly.

## Decision rule and operating point

**Decision (2026-12-11): the delivered system uses `two_stage`.** The autoencoder decides normal
or anomaly, and only anomalies are passed to the ANN, which names the attack category. This is
the architecture of the client's requirement document (`specs/model-development.md` §19). It
replaces the `ann_primary` rule of 2026-12-10, whose record follows below, and it was restored
knowing what that record measured.

What the rule costs on the installed `final-02` models, same 835,884 held-out rows, no retraining
(`python -m training.operating_points`, written to `results/metrics/decision_rule.json`):

| rule (`final-02` models) | accuracy | 8-class macro F1 | benign reported as attack | attacks not reported |
|---|---|---|---|---|
| `two_stage` (delivered) | 0.9807 | 0.7002 | 3.46% (926 rows) | 1.17% (9,497 rows) |
| ANN on every row | 0.9835 | 0.7288 | 10.20% (2,730 rows) | 0.44% (3,561 rows) |

- The autoencoder calls 16.09% of benign test rows anomalous (4,304); the ANN clears most of
  them, leaving 3.46% reported as attacks and 12.62% as unclassified anomalies.
- It calls 1.09% of attack rows normal (8,820), and those are lost: 5,936 of them the ANN would
  have named. In exchange 1,804 benign false alarms of the ANN never arise.
- The loss falls on four classes. Share of each class the autoencoder calls normal: Recon 38%,
  MITM 42%, Web 57%, Brute force 61%; DoS, DDoS and MALWARE under 0.1%. The cause is the
  autoencoder's separation of each class from benign traffic (ROC-AUC on the test rows): DoS 0.98,
  DDoS 0.99, MALWARE 1.00, but Recon 0.78, MITM 0.78, Web 0.68, Brute force 0.66.
- `results/metrics/operating_points.json` and `hybrid_metrics.json → threshold_sensitivity` give
  the two-stage result at every threshold recorded at calibration. A stricter threshold lowers
  the benign anomalies and loses more of the weak classes (at the benign 95th percentile: 5.1%
  of benign rows anomalous, macro F1 0.661); none of them recovers the weak classes.
- The script first reproduces the stored prediction file from its own numeric columns (every
  `ae_status` and `hybrid_category` under the rule the file was written with), so the re-scored
  numbers rest on a file that is read correctly. With `--apply` it rewrote the metric reports and
  graphs of the installed run and converted the bundle's threshold record and reload fixture;
  `python -m training.utils` then reloaded the bundle and reproduced all 31 fixture rows.
- Under this rule the system can only be as good as stage 1. `final-03` therefore selects the
  autoencoder by its separation of the attack categories and calibrates the threshold for
  balanced accuracy (§4). Whether that closes the gap is unmeasured until the run exists.

### Record of the earlier decision (2026-12-10): `ann_primary`

*Kept as written, for the evidence it contains. The script it describes has since been rewritten
for the two-stage rule, and the class then called SPOOFING is now MITM.*

**Decision (2026-12-10): the delivered system uses `ann_primary`. The ANN classifies every row
and the autoencoder flag is advisory; a flag can never suppress or relabel a detection.** The
previous hard gate was not deleted: it is recomputed and reported beside the new rule in
`results/metrics/decision_rule.json`, so the claim is measured rather than argued.

Why the rule changed — same models, same 835,884 held-out rows, no retraining:

| rule | attack F1 | 8-class macro F1 | benign FPR | missed attacks | suppressed detections |
|---|---|---|---|---|---|
| `hard_gate` (previous) | 0.9936 | 0.7015 | 3.77% | 1.14% | 5,681 |
| `ann_primary` (current) | 0.9961 | 0.7288 | 10.20% | 0.44% | 0 |

**Re-measured on the installed `final-02` run (2026-12-11).** `final-02` retrained the
autoencoder for 150 epochs; its ANN results are identical to the table above. With the new
autoencoder the previous gate would score:

| rule (`final-02`) | attack F1 | 8-class macro F1 | benign FPR | missed attacks | suppressed detections |
|---|---|---|---|---|---|
| `hard_gate` | 0.9935 | 0.7002 | 3.46% (926 rows) | 1.17% (9,497 rows) | 5,936 |
| `ann_primary` (delivered) | 0.9961 | 0.7288 | 10.20% (2,730 rows) | 0.44% (3,561 rows) | 0 |

The trade-off is the same as before: the gate removes about 1,800 false alarms and adds about
5,900 missed attacks. Its numbers are in `results/metrics/decision_rule.json` (now tagged with
`run_id`). The stored hard-gate reference belongs to the earlier autoencoder, so for `final-02`
the script reports that comparison as not applicable and checks only that the predictions
file agrees with its own recomputation (zero delta).

- The gate traded 5,681 extra missed attacks for 1,722 fewer false alarms. A false alarm costs a
  review; a missed intrusion is not recoverable. The trade was therefore taken.
- The gate could not have been doing useful filtering. On the rows the ANN missed, the
  autoencoder's median reconstruction error was 0.0595, against 0.0525 on benign rows the ANN
  correctly cleared: overlapping distributions. Across 201 candidate thresholds, letting the
  autoencoder *add* alerts never improved attack F1 by more than 0.000001, recovering at most 2
  of the 3,561 missed attacks. There is no autoencoder signal here to rank attacks by.
- `python -m training.operating_points` reproduces the table and writes
  `results/metrics/decision_rule.json` and `operating_points.json`. It first re-derives the
  previous rule from the stored predictions and checks it against
  `results/metrics/hard_gate_reference.json`; the agreement is exact (zero delta). The archive
  under `ciciot2023_artifacts_final-01/` is a different run variant and is not used as the
  reference.
- The advisory threshold is the benign 99th percentile of validation error: 0.619565 for the
  earlier autoencoder (0.95% of benign test rows, 253; 61 of the 3,561 missed attacks) and
  **0.566013 for the installed `final-02` autoencoder** (1.01% of benign test rows, 269; 64 of
  the 3,561 missed attacks).
  Treat it as an operator cue, not a detection: it is reported as `autoencoder_flag`, never as a
  category, and it never enters the attack count.
- Cost accepted: single-flow latency rises from 12.8 ms to 16.7 ms on the local CPU at batch
  size 1, because both networks now run on every row. At batch size 32 the cost is 0.36 ms per
  row. CSV uploads are unaffected by this in practice; live monitoring has less headroom.
- Prevalence caveat: 3.2% of the held-out rows are benign, while real IIoT traffic is almost
  entirely benign. Benchmark precision and F1 therefore flatter any rule, and a 10.2% false
  positive rate would be the dominant operational complaint. Print FPR and the missed-attack rate
  next to every F1, and never quote benchmark precision as expected production precision.
- Weak classes are unchanged by the rule: WEB (F1 0.230, support 597) and BRUTEFORCE (0.298,
  support 308) were already poor and the gate was never what limited them. The confusion is
  contained between the low-rate classes: true WEB falls to RECON (168) and SPOOFING (144), and
  predicted WEB comes mostly from SPOOFING (403) and RECON (299).
- Their one-vs-rest AUC is still 0.9963 and 0.9958, so the probabilities rank them; the loss is
  overlap at extreme prevalence (554,787 DDOS rows against 597 WEB rows). Decision-layer tuning is
  exhausted: a free per-class threshold reaches only 0.237 and 0.343, scaling a class score in
  argmax adds at most 0.003, and a temperature/prior grid returns the base argmax. Those are
  diagnostic ceilings computed with test labels, not operating points. The remaining levers are
  training-side — supervising the 33 original labels and aggregating them into the eight
  categories, or adding capture diversity for these classes — and they change the model contract,
  so they are recorded as an open requirement in `specs/model-development.md` §16 pending
  approval.

## Live-feature compatibility

The original paper describes averaging packet features over 10- or 100-packet windows chosen by traffic type. Column names and published meanings establish the offline input contract, while the original extractor's precise units, ordering and aggregation still need comparison against suitable paired PCAP/CSV evidence. A live extractor cannot choose a window based on the traffic's ground-truth class. A label-independent representation would require review and might require regenerating training features and retraining both models. Benchmark results apply to the supplied CSV representation. [CICIoT2023 benchmark paper, section 4](https://doi.org/10.3390/s23135941)

## Implementation verification

State on 2026-12-11, after the two-stage rule was restored:

- `python -m unittest discover -s tests` passes 110 tests on Windows with Python 3.11 and
  TensorFlow 2.21.0. They use synthetic records, deterministic model doubles and one real
  three-epoch run of every stage, and cover the audit, split, scaling, threshold objectives,
  the two-stage rule (the ANN receives the anomalous rows and no others), autoencoder
  selection, evaluation reports and graphs, the unknown-attack test, checksummed packaging,
  the reload workflow, the re-scoring script and the notebook's agreement with these modules.
- The notebook's own code cells were executed locally on synthetic rows, once in development
  mode and once as a short full-mode run, through audit, preprocessing, both training
  stages, evaluation, the `final-02` comparison, export and the unknown-attack test.
  Synthetic rows prove that the cells run; they say nothing about CICIoT2023.
- The installed `final-02` bundle was converted to the two-stage rule
  (`python -m training.operating_points --apply`), reloaded with the real models
  (`python -m training.utils`: 31 of 31 fixture rows reproduced) and exercised through a CSV
  upload of those rows in the web application.
- `final-03` was trained on Kaggle on 2026-12-12 with the 25-column feature set and installed
  on 2026-12-13; its held-out results beside `final-02` are in `specs/model-development.md`
  §20 (accuracy 0.857 against 0.981, mostly DoS against DDoS). It also uses a row-level split
  and is marked `reportable: false`. Its live acceptance check was not passed
  (`docs/live-feature-diagnosis.md` §7). The `final-02` bundle and results are kept in
  `ciciot2023_artifacts_final-02/`; the sections above that describe "the installed `final-02`"
  were written while it was installed.

Live feature parity was measured on one official PCAP (26/39 released columns match; see
`docs/live-monitoring.md` §4a), and `docs/live-feature-diagnosis.md` records why live labels
are not yet meaningful. Agreement with the generator behind the 46-column training CSVs and a
capture on IIoT hardware remain open.

Since 2026-12-13 live monitoring can judge the batches of a conversation against a limit
learned from the monitored network's own normal traffic instead of the bundle threshold
(`specs/model-development.md` §21). No model, artifact or held-out figure is changed by that;
the measurements are in `docs/live-feature-diagnosis.md` §9.

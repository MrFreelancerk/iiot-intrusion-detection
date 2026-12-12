"""Rebuild the held-out reports of an installed run under the two-stage decision rule.

The stored predictions hold, for every held-out row, the reconstruction error of
the autoencoder and the probabilities the ANN gives that row on its own. Neither
depends on the decision rule, so the reports of an installed run can be rebuilt
for the current rule without retraining and without touching a model file:

* ``two_stage`` (the delivered rule): a row is an anomaly when its error is above
  the frozen threshold, and only anomalies are named by the ANN. A row the
  autoencoder calls normal is reported BENIGN.
* ``ann_on_every_row`` (the rule run ``final-02`` was exported with): the ANN
  names every row and the autoencoder is only advisory.

The script first checks that it reads the stored file correctly: the file's own
``ae_status`` and ``hybrid_category`` columns must be reproduced from its numeric
columns under the rule the file was written with. It then writes the comparison
of the two rules, and with ``--apply`` rewrites the metric reports and graphs and
converts the installed bundle's rule-dependent records (threshold role and reload
fixture) so the application, its reports and its self-check describe one rule. A
run that was already evaluated under the two-stage rule is left exactly as exported.

    python -m training.operating_points            # comparison only
    python -m training.operating_points --apply    # also rewrite reports, graphs and bundle records
"""

import argparse
from pathlib import Path
import shutil
from types import SimpleNamespace

import numpy as np
import pandas as pd

from backend.detection.predictor import (ARTIFACT_FILES, LEGACY_CLASS_NAMES, decide_categories,
                                         saved_attack_threshold, verify_bundle)
from training.config import CLASSES, DECISION_RULE
from training.utils import (classification_metrics, now, read_json, report_evaluation, sha256, two_stage_point,
                            write_json)

STATUS = ("Normal", "Suspected intrusion", "Unclassified anomaly requiring investigation")
# Where the bundle records of the previous rule are kept when --apply converts them.
BACKUP_FOLDER = "before-two-stage"


def current_names(names):
    """Class names as the application reports them (bundles up to final-02 used two older names)."""
    return [LEGACY_CLASS_NAMES.get(name, name) for name in names]


def load_predictions(path, stored_classes, chunk_size=250_000):
    """Read the rule-independent columns of a stored prediction file, and what the file itself decided."""
    probability_columns = [f"ann_p_{name}" for name in stored_classes]
    columns = ["actual_class", "reconstruction_error", "detection_threshold", "ae_status", "hybrid_category",
               *probability_columns]
    parts = {name: [] for name in ("truth", "errors", "scores", "stored_threshold", "stored_status",
                                   "stored_category")}
    for chunk in pd.read_csv(path, usecols=columns, chunksize=chunk_size):
        truth = pd.Categorical(chunk["actual_class"], categories=stored_classes).codes
        category = pd.Categorical(chunk["hybrid_category"], categories=stored_classes).codes
        if (truth < 0).any() or (category < 0).any():
            raise ValueError("The stored predictions contain a class the bundle does not define.")
        parts["truth"].append(truth.astype(np.int64))
        parts["errors"].append(chunk["reconstruction_error"].to_numpy(dtype=np.float64))
        parts["scores"].append(chunk[probability_columns].to_numpy(dtype=np.float32))
        parts["stored_threshold"].append(chunk["detection_threshold"].to_numpy(dtype=np.float64))
        parts["stored_status"].append((chunk["ae_status"] == "ANOMALY").to_numpy())
        parts["stored_category"].append(category.astype(np.int64))
    if not parts["truth"]:
        raise ValueError(f"No rows in {path}")
    return SimpleNamespace(**{name: np.concatenate(values) for name, values in parts.items()})


def stored_rule_check(rows, attack_threshold=None):
    """Reproduce the file's own decisions from its numeric columns.

    ``ae_status`` must equal error > the threshold the file recorded. The stored
    category must equal the ANN's category either on every row (the file was
    written under ``ann_on_every_row``) or only on the rows above that threshold
    (``two_stage``). Anything else means the file is not being read correctly.
    """
    above = rows.errors > rows.stored_threshold
    ann = decide_categories(rows.scores, attack_threshold)
    agreement = {
        "ae_status": float((above == rows.stored_status).mean()),
        "ann_on_every_row": float((ann == rows.stored_category).mean()),
        "two_stage": float((np.where(above, ann, 0) == rows.stored_category).mean()),
    }
    written_under = max(("ann_on_every_row", "two_stage"), key=lambda name: agreement[name])
    if agreement["ae_status"] != 1.0 or agreement[written_under] != 1.0:
        raise ValueError(f"The stored predictions are not reproduced by either rule: {agreement}")
    return {"rows": int(len(rows.truth)), "written_under": written_under, "agreement": agreement,
            "stored_threshold": float(rows.stored_threshold[0])}


def rule_report(truth, final):
    """Binary and eight-class scores of one rule's final categories."""
    matrix = np.zeros((len(CLASSES), len(CLASSES)), dtype=np.int64)
    np.add.at(matrix, (truth, final), 1)
    tn, fp = int(matrix[0, 0]), int(matrix[0, 1:].sum())
    fn, tp = int(matrix[1:, 0].sum()), int(matrix[1:, 1:].sum())
    return {"binary": classification_metrics(np.array([[tn, fp], [fn, tp]]), ("BENIGN", "ATTACK")),
            "multiclass": classification_metrics(matrix, CLASSES)}


def compare_rules(rows, threshold, attack_threshold=None):
    """Both rules on the same rows, and what the autoencoder decision costs and saves."""
    truth, anomaly = rows.truth, rows.errors > threshold
    ann = decide_categories(rows.scores, attack_threshold)
    two_stage = np.where(anomaly, ann, 0)
    attacked = truth != 0
    return {
        "two_stage": {
            "description": "The autoencoder decides normal or anomaly; only anomalies are named by the ANN.",
            **rule_report(truth, two_stage),
        },
        "ann_on_every_row": {
            "description": "The ANN names every row; the autoencoder is advisory.",
            **rule_report(truth, ann),
        },
        "effect_of_the_autoencoder_decision": {
            "benign_rows_called_anomalous": int((~attacked & anomaly).sum()),
            "attack_rows_called_normal": int((attacked & ~anomaly).sum()),
            # Rows where the two rules differ: the ANN named an attack and stage 1 called the row normal.
            "attack_detections_lost": int((attacked & ~anomaly & (ann != 0)).sum()),
            "benign_false_alarms_avoided": int((~attacked & ~anomaly & (ann != 0)).sum()),
        },
    }


def two_stage_fixture(fixture, threshold, classes, attack_threshold=None):
    """Expected reload results of the fixture rows under the two-stage rule.

    The fixture stores, for every row, the evaluated reconstruction error and the
    probabilities the ANN gives the row on its own; the rule is applied to those.
    """
    expected = []
    for row in fixture["expected"]:
        anomaly = row["reconstruction_error"] > threshold
        scores = np.asarray([row["ann_only_probabilities"]], dtype=np.float64)
        category = int(decide_categories(scores, attack_threshold)[0]) if anomaly else 0
        expected.append({
            "record_id": row["record_id"], "reconstruction_error": row["reconstruction_error"],
            "ann_executed": bool(anomaly), "predicted_category": classes[category],
            "detection_status": STATUS[0] if not anomaly else STATUS[1] if category else STATUS[2],
            "class_probabilities": row["ann_only_probabilities"] if anomaly else None,
            "ann_only_probabilities": row["ann_only_probabilities"],
        })
    records = [{**record, "actual_class": LEGACY_CLASS_NAMES.get(record["actual_class"], record["actual_class"])}
               if "actual_class" in record else record for record in fixture["records"]]
    return {**fixture, "records": records, "expected": expected}


def convert_bundle(models, calibration, attack_threshold=None):
    """Mark the installed bundle's threshold as stage 1 and rebuild its reload fixture.

    Model weights, scaler, schema and class mapping are not touched. The three
    records that change are copied to a backup folder first, once.
    """
    backup = models / BACKUP_FOLDER
    changed = ("threshold.json", "reload_fixture.json", "manifest.json")
    if not backup.is_dir():
        backup.mkdir()
        for name in changed:
            shutil.copy2(models / name, backup / name)
    previous = {key: calibration[key] for key in ("role", "decision_rule", "advisory") if key in calibration}
    converted = {key: value for key, value in calibration.items() if key != "advisory"}
    converted.update(role="gate", decision_rule=DECISION_RULE,
                     selected_point={"f1": "f1_max", "target_fpr": "target_fpr",
                                     "balanced": "balanced"}[calibration["objective"]])
    if previous.get("decision_rule") not in (None, DECISION_RULE):
        converted["previous_rule"] = previous
    classes = current_names(read_json(models / "class_mapping.json")["classes"])
    write_json(models / "threshold.json", converted)
    write_json(models / "reload_fixture.json",
               two_stage_fixture(read_json(models / "reload_fixture.json"), converted["value"], classes,
                                 attack_threshold))
    manifest = read_json(models / "manifest.json")
    manifest["sha256"] = {name: sha256(models / name) for name in ARTIFACT_FILES}
    manifest["converted"] = {"utc": now(), "decision_rule": DECISION_RULE,
                             "files": ["threshold.json", "reload_fixture.json"],
                             "originals": f"{BACKUP_FOLDER}/"}
    write_json(models / "manifest.json", manifest)
    verify_bundle(models)
    return converted


def main():
    parser = argparse.ArgumentParser(
        description="Rebuild the held-out reports of the installed run under the two-stage rule.")
    parser.add_argument("--predictions", type=Path, default=Path("results/predictions/test_predictions.csv"))
    parser.add_argument("--models", type=Path, default=Path("backend/models"))
    parser.add_argument("--results", type=Path, default=Path("results"))
    parser.add_argument("--apply", action="store_true",
                        help="Rewrite the metric reports and graphs and convert the bundle records.")
    arguments = parser.parse_args()

    metadata = read_json(arguments.models / "model_metadata.json")
    stored_classes = read_json(arguments.models / "class_mapping.json")["classes"]
    if current_names(stored_classes) != list(CLASSES):
        raise ValueError("The installed bundle's classes differ from training.config.CLASSES.")
    calibration = read_json(arguments.models / "threshold.json")
    decision = metadata.get("model_training_config", {}).get("ann", {}).get("decision") or {}
    attack_threshold = saved_attack_threshold(metadata)
    threshold = float(calibration["value"])

    rows = load_predictions(arguments.predictions, stored_classes)
    check = stored_rule_check(rows, attack_threshold)
    comparison = compare_rules(rows, threshold, attack_threshold)
    recorded = {**{name: point["value"] for name, point in calibration.get("operating_points", {}).items()},
                **{f"benign_p{name}": point["value"]
                   for name, point in calibration.get("benign_percentiles", {}).items()}}
    ann = decide_categories(rows.scores, attack_threshold)
    provenance = {"run_id": metadata["run_id"], "evaluation_partition": "test", "test_rows": check["rows"],
                  "source_predictions": arguments.predictions.as_posix(), "rescored_utc": now()}
    write_json(arguments.results / "metrics" / "decision_rule.json", {
        **provenance, "decision_rule": DECISION_RULE,
        "threshold": {"value": threshold, "objective": calibration.get("objective"),
                      "calibration_partition": calibration.get("calibration_partition")},
        "stored_file_check": check, "rules": comparison,
        "note": ("Both rules use the same frozen models and the same held-out rows. The reconstruction errors "
                 "and ANN probabilities come from the stored predictions; only the decision differs."),
    })
    write_json(arguments.results / "metrics" / "operating_points.json", {
        **provenance, "decision_rule": DECISION_RULE, "frozen_threshold": threshold,
        "method": ("The two-stage result at every threshold recorded on validation rows, measured on the "
                   "held-out rows. Choosing a threshold from this table would tune on the test partition."),
        "operating_points": {name: two_stage_point(rows.errors, ann, rows.truth, value)
                             for name, value in recorded.items()},
    })

    # A run that was already evaluated under the delivered rule has nothing to rebuild.
    rebuild = arguments.apply and check["written_under"] != DECISION_RULE
    if rebuild:
        calibration = convert_bundle(arguments.models, calibration, attack_threshold)
        split = dict(metadata["split"])
        split["counts"] = {**split["counts"],
                           "test": {LEGACY_CLASS_NAMES.get(name, name): count
                                    for name, count in split["counts"]["test"].items()}}
        latencies = read_json(arguments.results / "metrics" / "colab_latency.json")
        latencies["note"] = ("The hybrid timings were measured when the run was evaluated, with the ANN on "
                             "every row. The two-stage rule runs the ANN on anomalous rows only, so they "
                             "are an upper bound for it.")
        anomaly = rows.errors > threshold
        run = SimpleNamespace(run_id=metadata["run_id"], development=metadata["development"],
                              results=arguments.results)
        report_evaluation(run, rows.truth, rows.errors, anomaly, rows.scores, np.where(anomaly, ann, 0),
                          calibration, decision, latencies, split)
        # Say on the delivered report that it was rebuilt from stored predictions.
        hybrid_path = arguments.results / "metrics" / "hybrid_metrics.json"
        hybrid = read_json(hybrid_path)
        hybrid["rescored"] = {**provenance, "stored_file_rule": check["written_under"],
                              "latency_note": latencies.get("note")}
        write_json(hybrid_path, hybrid)

    print(f"run {metadata['run_id']}: {check['rows']:,} held-out rows; the stored file was written under "
          f"{check['written_under']} and is reproduced exactly")
    print(f"{'rule':<20}{'accuracy':>10}{'macro-F1':>10}{'benign as attack':>18}{'attacks missed':>16}")
    for name in ("two_stage", "ann_on_every_row"):
        report = comparison[name]
        print(f"{name:<20}{report['multiclass']['accuracy']:>10.4f}{report['multiclass']['macro_f1']:>10.4f}"
              f"{report['binary']['false_positive_rate']:>18.4f}{report['binary']['false_negative_rate']:>16.4f}")
    effect = comparison["effect_of_the_autoencoder_decision"]
    print(f"autoencoder threshold {threshold:.6g}: {effect['benign_rows_called_anomalous']:,} benign rows called "
          f"anomalous, {effect['attack_rows_called_normal']:,} attack rows called normal")
    print(f"against the ANN on every row: {effect['attack_detections_lost']:,} attack detections lost, "
          f"{effect['benign_false_alarms_avoided']:,} benign false alarms avoided")
    if rebuild:
        print("rewrote the metric reports and graphs; converted threshold.json and reload_fixture.json "
              f"(originals in {arguments.models / BACKUP_FOLDER})")
    elif arguments.apply:
        print(f"this run was evaluated under {DECISION_RULE}; its reports and bundle were left as exported")


if __name__ == "__main__":
    main()

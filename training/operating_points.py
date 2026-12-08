"""Re-score the stored held-out predictions at every calibrated operating point.

`threshold.json` records one frozen autoencoder threshold plus the alternatives
that were considered on the validation partition. Which one the report quotes
is a trade-off between missed attacks and false alarms, so this script
recomputes the gate and hybrid metrics for each candidate on the same held-out
test rows and writes one comparable table. It reads stored predictions only:
nothing is retrained and no model is changed.

The frozen point is reproduced first and compared with the stored evaluation
metrics, so the alternative rows are only trusted when the recomputation
agrees with the original run.
"""

import argparse
import json
from pathlib import Path

import numpy as np
import pandas as pd

from training.config import CLASSES


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def write_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, allow_nan=False) + "\n", encoding="utf-8")


def candidate_points(threshold_record):
    """Every operating point recorded at calibration, ordered by threshold."""
    points = [(name, float(entry["value"]))
              for name, entry in threshold_record["operating_points"].items()]
    points += [(f"benign_p{label}", float(entry["value"]))
               for label, entry in threshold_record["benign_percentiles"].items()]
    return sorted(points, key=lambda item: item[1])


def ratio(numerator, denominator):
    return float(numerator / denominator) if denominator else None


def binary_metrics(counts):
    tp, fn = counts["true_positive"], counts["false_negative"]
    fp, tn = counts["false_positive"], counts["true_negative"]
    return {
        **{key: int(value) for key, value in counts.items()},
        "attack_precision": ratio(tp, tp + fp),
        "attack_recall": ratio(tp, tp + fn),
        "attack_f1": ratio(2 * tp, 2 * tp + fp + fn),
        "false_positive_rate": ratio(fp, fp + tn),
        "missed_attack_rate": ratio(fn, fn + tp),
        "accuracy": ratio(tp + tn, tp + tn + fp + fn),
    }


def count_binary(attack, predicted_attack):
    return {
        "true_positive": int(np.sum(attack & predicted_attack)),
        "false_negative": int(np.sum(attack & ~predicted_attack)),
        "false_positive": int(np.sum(~attack & predicted_attack)),
        "true_negative": int(np.sum(~attack & ~predicted_attack)),
    }


def confusion_metrics(matrix, categories):
    """Same definitions as the training notebook: undefined ratios are null."""
    matrix = np.asarray(matrix, dtype=np.int64)
    expected = matrix.sum(axis=1)
    predicted = matrix.sum(axis=0)
    correct = matrix.diagonal()
    rows = [
        {"category": name, "precision": ratio(c, p), "recall": ratio(c, n),
         "f1": ratio(2 * c, p + n), "support": int(n)}
        for name, c, p, n in zip(categories, correct, predicted, expected)
    ]
    total = int(matrix.sum())
    return {
        "accuracy": ratio(int(correct.sum()), total),
        "macro_precision": float(np.mean([row["precision"] or 0 for row in rows])),
        "macro_recall": float(np.mean([row["recall"] or 0 for row in rows])),
        "macro_f1": float(np.mean([row["f1"] or 0 for row in rows])),
        "class_wise": rows,
        "confusion_matrix": matrix.tolist(),
    }


def score_points(predictions_path, points, frozen, classes, chunk_size=250_000):
    """One chunked pass over the predictions, accumulating every candidate point."""
    probability_columns = [f"ann_p_{name}" for name in classes]
    usecols = ["actual_class", "reconstruction_error", "ae_status", "hybrid_category",
               *probability_columns]
    state = {name: {"gate": {"true_positive": 0, "false_negative": 0,
                             "false_positive": 0, "true_negative": 0},
                    "hybrid": {"true_positive": 0, "false_negative": 0,
                               "false_positive": 0, "true_negative": 0},
                    "gated_rows": 0, "benign_rows_gated": 0,
                    "matrix": np.zeros((len(classes), len(classes)), dtype=np.int64)}
             for name, _ in points}
    agreement = {"rows": 0, "gate_matches": 0, "category_matches": 0}
    frozen_name = next(name for name, value in points if abs(value - frozen) < 1e-12)

    for chunk in pd.read_csv(predictions_path, usecols=usecols, chunksize=chunk_size):
        actual = chunk["actual_class"].to_numpy()
        actual_index = pd.Categorical(actual, categories=classes).codes
        if (actual_index < 0).any():
            raise ValueError("Predictions contain a class outside training.config.CLASSES.")
        attack = actual_index != 0
        errors = chunk["reconstruction_error"].to_numpy(dtype=np.float64)
        probabilities = chunk[probability_columns].to_numpy(dtype=np.float64)
        ann_index = probabilities.argmax(axis=1)

        for name, threshold in points:
            gate = errors > threshold
            predicted_attack = gate & (ann_index != 0)
            predicted_index = np.where(gate, ann_index, 0)
            accumulator = state[name]
            for key, value in count_binary(attack, gate).items():
                accumulator["gate"][key] += value
            for key, value in count_binary(attack, predicted_attack).items():
                accumulator["hybrid"][key] += value
            accumulator["gated_rows"] += int(gate.sum())
            accumulator["benign_rows_gated"] += int(np.sum(gate & ~attack))
            np.add.at(accumulator["matrix"], (actual_index, predicted_index), 1)

        stored_gate = chunk["ae_status"].to_numpy() == "ANOMALY"
        frozen_gate = errors > frozen
        stored_category = chunk["hybrid_category"].to_numpy()
        recomputed_category = np.where((frozen_gate & (ann_index != 0)),
                                       np.asarray(classes)[ann_index],
                                       np.asarray(classes)[0])
        agreement["rows"] += len(chunk)
        agreement["gate_matches"] += int(np.sum(stored_gate == frozen_gate))
        agreement["category_matches"] += int(np.sum(stored_category == recomputed_category))

    table = []
    for name, threshold in points:
        accumulator = state[name]
        table.append({
            "name": name,
            "threshold": threshold,
            "gated_rows": accumulator["gated_rows"],
            "benign_rows_gated": accumulator["benign_rows_gated"],
            "autoencoder_binary": binary_metrics(accumulator["gate"]),
            "hybrid_binary": binary_metrics(accumulator["hybrid"]),
            "hybrid_multiclass": confusion_metrics(accumulator["matrix"], classes),
        })
    checks = {
        "frozen_point": frozen_name,
        "gate_agreement": agreement["gate_matches"] / agreement["rows"],
        "category_agreement": agreement["category_matches"] / agreement["rows"],
    }
    return table, agreement["rows"], checks


def main():
    parser = argparse.ArgumentParser(
        description="Re-score stored held-out predictions at every calibrated operating point.")
    parser.add_argument("--predictions", type=Path,
                        default=Path("results/predictions/test_predictions.csv"))
    parser.add_argument("--threshold", type=Path, default=Path("backend/models/threshold.json"))
    parser.add_argument("--reference", type=Path,
                        default=Path("results/metrics/hybrid_metrics.json"))
    parser.add_argument("--output", type=Path, default=Path("results/metrics/operating_points.json"))
    arguments = parser.parse_args()

    classes = list(CLASSES)
    threshold_record = read_json(arguments.threshold)
    frozen = float(threshold_record["value"])
    points = candidate_points(threshold_record)
    table, rows, checks = score_points(arguments.predictions, points, frozen, classes)

    reference = read_json(arguments.reference)["multiclass"]
    frozen_row = next(row for row in table if row["name"] == checks["frozen_point"])
    deltas = {
        "hybrid_macro_f1": abs(frozen_row["hybrid_multiclass"]["macro_f1"] - reference["macro_f1"]),
        "hybrid_accuracy": abs(frozen_row["hybrid_multiclass"]["accuracy"] - reference["accuracy"]),
        "gate_agreement": abs(checks["gate_agreement"] - 1.0),
        "category_agreement": abs(checks["category_agreement"] - 1.0),
    }

    report = {
        "source_predictions": str(arguments.predictions),
        "threshold_source": str(arguments.threshold),
        "reference_metrics": str(arguments.reference),
        "evaluation_partition": "test",
        "test_rows": int(rows),
        "frozen_threshold": frozen,
        "method": "Every point re-scored on the same held-out rows with the frozen models; "
                  "no refitting, no retraining. Gate: reconstruction error > threshold. "
                  "Hybrid: the ANN category is used only for gated rows, otherwise BENIGN.",
        "reproduction_check": {
            **{key: float(value) for key, value in checks.items() if key != "frozen_point"},
            "frozen_point": checks["frozen_point"],
            "deltas": deltas,
            "agrees_with_stored_run": max(deltas.values()) < 1e-9,
        },
        "operating_points": table,
    }
    write_json(arguments.output, report)

    print(f"{rows:,} held-out rows, {len(table)} operating points")
    print(f"{'point':<12}{'threshold':>10}{'FPR':>9}{'missed':>9}{'attackF1':>10}"
          f"{'8-class F1':>12}{'gated':>12}")
    for row in table:
        binary = row["autoencoder_binary"]
        print(f"{row['name']:<12}{row['threshold']:>10.3f}{binary['false_positive_rate']:>9.3%}"
              f"{binary['missed_attack_rate']:>9.3%}{binary['attack_f1']:>10.3f}"
              f"{row['hybrid_multiclass']['macro_f1']:>12.3f}{row['gated_rows']:>12,}")
    print("reproduction agreement:", report["reproduction_check"]["agrees_with_stored_run"],
          "| max delta", f"{max(deltas.values()):.2e}")


if __name__ == "__main__":
    main()

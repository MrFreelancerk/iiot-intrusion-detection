"""Tests for the operating-point re-scoring script (synthetic rows only)."""

import tempfile
import unittest
from pathlib import Path

import pandas as pd

from training.config import CLASSES
from training.operating_points import binary_metrics, confusion_metrics, score_points


class OperatingPointTests(unittest.TestCase):

    def setUp(self):
        self.work = Path(tempfile.mkdtemp(prefix="operating-points-"))
        self.predictions = self.work / "test_predictions.csv"

    def write_predictions(self, rows):
        """rows: (actual_class, reconstruction_error, ann_category)."""
        records = []
        for index, (actual, error, category) in enumerate(rows):
            probabilities = {f"ann_p_{name}": (0.9 if name == category else 0.1 / 7)
                             for name in CLASSES}
            records.append({
                "actual_class": actual,
                "reconstruction_error": error,
                "ae_status": "ANOMALY" if error > 0.12 else "NORMAL",
                "hybrid_category": category if error > 0.12 else "BENIGN",
                **probabilities,
            })
        pd.DataFrame(records).to_csv(self.predictions, index=False)

    def test_binary_metrics_report_rates_from_counts(self):
        metrics = binary_metrics({"true_positive": 90, "false_negative": 10,
                                  "false_positive": 25, "true_negative": 75})
        self.assertAlmostEqual(metrics["attack_precision"], 90 / 115)
        self.assertAlmostEqual(metrics["attack_recall"], 0.9)
        self.assertAlmostEqual(metrics["attack_f1"], 2 * 90 / (2 * 90 + 25 + 10))
        self.assertAlmostEqual(metrics["false_positive_rate"], 25 / 100)
        self.assertAlmostEqual(metrics["missed_attack_rate"], 0.1)
        self.assertAlmostEqual(metrics["accuracy"], 165 / 200)

    def test_undefined_ratio_is_null_and_counts_as_zero_in_the_macro_average(self):
        matrix = [[2, 0], [0, 0]]
        metrics = confusion_metrics(matrix, ["BENIGN", "ATTACK"])
        self.assertIsNone(metrics["class_wise"][1]["precision"])
        self.assertAlmostEqual(metrics["macro_f1"], 0.5)

    def test_gate_and_hybrid_follow_each_threshold(self):
        self.write_predictions([
            ("BENIGN", 0.05, "BENIGN"),  # gated out: correct normal
            ("BENIGN", 0.50, "DOS"),     # gated in, ANN wrong: false alarm
            ("DOS", 0.50, "DOS"),        # gated in, ANN right: detected attack
            ("DOS", 0.05, "BENIGN"),     # gated out: missed attack
        ])
        table, rows, checks = score_points(self.predictions, [("low", 0.12), ("high", 0.60)],
                                           frozen=0.12, classes=list(CLASSES))
        self.assertEqual(rows, 4)
        low, high = table
        self.assertEqual(low["gated_rows"], 2)
        self.assertEqual(low["benign_rows_gated"], 1)
        self.assertEqual(low["autoencoder_binary"],
                         {"true_positive": 1, "false_negative": 1,
                          "false_positive": 1, "true_negative": 1,
                          "attack_precision": 0.5, "attack_recall": 0.5, "attack_f1": 0.5,
                          "false_positive_rate": 0.5, "missed_attack_rate": 0.5,
                          "accuracy": 0.5})
        self.assertEqual(low["hybrid_binary"]["false_positive"], 1)
        self.assertEqual(high["gated_rows"], 0)
        self.assertEqual(high["hybrid_binary"]["true_positive"], 0)
        # The stored columns and the recomputation agree on both thresholds.
        self.assertEqual(checks["gate_agreement"], 1.0)
        self.assertEqual(checks["category_agreement"], 1.0)


if __name__ == "__main__":
    unittest.main()

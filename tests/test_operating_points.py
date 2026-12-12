"""Tests for the script that rebuilds stored held-out reports under the two-stage rule (synthetic rows only)."""

import tempfile
import unittest
from pathlib import Path

import pandas as pd

from training.config import CLASSES
from training.operating_points import (compare_rules, current_names, load_predictions, stored_rule_check,
                                       two_stage_fixture)

# The class names of bundles exported up to final-02, as their prediction files spell them.
STORED = ("BENIGN", "RECON", "DOS", "DDOS", "SPOOFING", "MIRAI", "WEB", "BRUTEFORCE")
THRESHOLD = 0.12


class RescoringTests(unittest.TestCase):

    def setUp(self):
        self.predictions = Path(tempfile.mkdtemp(prefix="operating-points-")) / "test_predictions.csv"

    def write_predictions(self, rows, two_stage=False):
        """rows: (actual_class, reconstruction_error, ANN category), written under one of the two rules."""
        records = []
        for actual, error, category in rows:
            anomaly = error > THRESHOLD
            records.append({
                "actual_class": actual, "reconstruction_error": error, "detection_threshold": THRESHOLD,
                "ae_status": "ANOMALY" if anomaly else "NORMAL",
                "hybrid_category": category if anomaly or not two_stage else "BENIGN",
                **{f"ann_p_{name}": (0.9 if name == category else 0.1 / 7) for name in STORED},
            })
        pd.DataFrame(records).to_csv(self.predictions, index=False)
        return load_predictions(self.predictions, STORED)

    ROWS = [
        ("BENIGN", 0.05, "BENIGN"),  # normal, and the ANN agrees
        ("BENIGN", 0.50, "DOS"),     # anomaly the ANN names: false alarm under both rules
        ("BENIGN", 0.05, "RECON"),   # the ANN alone raises a false alarm; stage 1 calls the row normal
        ("DOS", 0.50, "DOS"),        # detected under both rules
        ("DOS", 0.05, "DOS"),        # the ANN knows it, but stage 1 calls the row normal
        ("MIRAI", 0.50, "BENIGN"),   # anomaly the ANN calls BENIGN: unclassified, not a detection
    ]

    def test_stored_names_are_translated_to_the_current_class_list(self):
        self.assertEqual(current_names(STORED), list(CLASSES))
        rows = self.write_predictions(self.ROWS)
        self.assertEqual(rows.truth.tolist(), [0, 0, 0, 2, 2, 5])
        self.assertEqual(rows.scores.shape, (6, 8))

    def test_the_file_is_reproduced_under_the_rule_it_was_written_with(self):
        check = stored_rule_check(self.write_predictions(self.ROWS))
        self.assertEqual((check["written_under"], check["rows"], check["stored_threshold"]),
                         ("ann_on_every_row", 6, THRESHOLD))
        self.assertLess(check["agreement"]["two_stage"], 1)
        check = stored_rule_check(self.write_predictions(self.ROWS, two_stage=True))
        self.assertEqual(check["written_under"], "two_stage")
        # A file whose decisions follow neither rule is refused instead of being re-scored.
        frame = pd.read_csv(self.predictions)
        frame.loc[3, "hybrid_category"] = "WEB"
        frame.to_csv(self.predictions, index=False)
        with self.assertRaisesRegex(ValueError, "not reproduced"):
            stored_rule_check(load_predictions(self.predictions, STORED))

    def test_two_stage_reports_an_attack_only_inside_the_anomalies(self):
        comparison = compare_rules(self.write_predictions(self.ROWS), THRESHOLD)
        two_stage, ann = comparison["two_stage"], comparison["ann_on_every_row"]
        # Rows 1 and 3 are reported under the two-stage rule; the ANN alone also reports rows 2 and 4.
        self.assertEqual(two_stage["binary"]["confusion_matrix"], [[2, 1], [2, 1]])
        self.assertEqual(ann["binary"]["confusion_matrix"], [[1, 2], [1, 2]])
        self.assertEqual(two_stage["multiclass"]["classes"], list(CLASSES))
        self.assertEqual(two_stage["multiclass"]["confusion_matrix"][2][2], 1)
        self.assertEqual(ann["multiclass"]["confusion_matrix"][2][2], 2)
        self.assertEqual(comparison["effect_of_the_autoencoder_decision"], {
            "benign_rows_called_anomalous": 1, "attack_rows_called_normal": 1,
            "attack_detections_lost": 1, "benign_false_alarms_avoided": 1})

    def test_fixture_expectations_follow_the_two_stage_rule(self):
        def scores(category, probability=0.9):
            return [probability if index == category else (1 - probability) / 7 for index in range(8)]

        fixture = {
            "records": [{"record_id": 1, "actual_class": "MIRAI", "flow_duration": 1.0},
                        {"record_id": 2, "actual_class": "BENIGN", "flow_duration": 2.0},
                        {"record_id": 3, "actual_class": "DOS", "flow_duration": 3.0}],
            "expected": [
                {"record_id": 1, "reconstruction_error": 0.5, "ann_executed": True, "predicted_category": "MIRAI",
                 "detection_status": "Suspected intrusion", "class_probabilities": scores(5),
                 "ann_only_probabilities": scores(5)},
                {"record_id": 2, "reconstruction_error": 0.5, "ann_executed": True, "predicted_category": "BENIGN",
                 "detection_status": "Unclassified anomaly requiring investigation",
                 "class_probabilities": scores(0), "ann_only_probabilities": scores(0)},
                {"record_id": 3, "reconstruction_error": 0.05, "ann_executed": True, "predicted_category": "DOS",
                 "detection_status": "Suspected intrusion", "class_probabilities": scores(2),
                 "ann_only_probabilities": scores(2)},
            ],
            "rtol": 1e-4, "atol": 1e-6,
        }
        converted = two_stage_fixture(fixture, THRESHOLD, list(CLASSES))
        named, unclassified, normal = converted["expected"]
        self.assertEqual((named["predicted_category"], named["detection_status"], named["ann_executed"]),
                         ("MALWARE", "Suspected intrusion", True))
        self.assertEqual(named["class_probabilities"], scores(5))
        self.assertEqual((unclassified["predicted_category"], unclassified["detection_status"]),
                         ("BENIGN", "Unclassified anomaly requiring investigation"))
        # Below the threshold the row is normal whatever the ANN would have said.
        self.assertEqual((normal["predicted_category"], normal["detection_status"], normal["ann_executed"],
                          normal["class_probabilities"]), ("BENIGN", "Normal", False, None))
        self.assertEqual(normal["ann_only_probabilities"], scores(2))
        self.assertEqual([record["actual_class"] for record in converted["records"]], ["MALWARE", "BENIGN", "DOS"])
        self.assertEqual((converted["rtol"], converted["atol"]), (1e-4, 1e-6))


if __name__ == "__main__":
    unittest.main()

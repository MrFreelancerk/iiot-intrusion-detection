"""Tests for the live-feature diagnosis script (synthetic packets, no capture, no TensorFlow).

The script is the acceptance check after a retrain: it reports, for each kind of simulated
traffic, the share of windows the installed models call normal. These tests make sure it
works for a bundle trained on the 25 reproducible columns as well as for one trained on all
46 dataset columns.
"""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

import numpy as np
import pandas as pd
from sklearn.preprocessing import StandardScaler

from backend.detection.feature_extraction import extract_features
from backend.detection.predictor import Predictor
from backend.detection.preprocessing import Preprocessor, compress_features
from training.config import CLASSES, DATASET_FEATURES, FEATURES
from training.live_feature_diagnosis import diagnose, distance_table


def window(truth, start, length, flags="ack", gap=0.125):
    """Ten TCP packets of one conversation, as `packet_capture.summarise_packet` returns them.

    The gap between packets is a binary fraction, so every window of a group has exactly the
    same packet rate and the synthetic scaler sees no rounding noise.
    """
    packets = []
    for index in range(10):
        outbound = index % 2 == 0
        packets.append({
            "timestamp": start + gap * index, "length": length + index, "header_length": 20, "ttl": 128,
            "protocol_number": 6, "protocol": "TCP",
            "source_ip": "127.0.10.11" if outbound else "127.0.10.1",
            "destination_ip": "127.0.10.1" if outbound else "127.0.10.11",
            "src_port": 40000 if outbound else 18830, "dst_port": 18830 if outbound else 40000,
            "flags": {name: name == flags for name in ("fin", "syn", "rst", "psh", "ack", "urg", "ece", "cwr")},
        })
    return {"packets": packets, "source": "127.0.10.11", "destination": "127.0.10.1", "truth": truth}


class DiagnosisTests(unittest.TestCase):
    def setUp(self):
        self.models = Path(tempfile.mkdtemp(prefix="live-diagnosis-"))
        self.windows = [window("normal", 10.0 * index, 100 + index) for index in range(6)]
        self.windows += [window("port_scan", 100.0 + index, 60, flags="syn", gap=0.0625) for index in range(4)]

    def bundle(self, names):
        """A fitted scaler, real-row fixture and predictor for the given feature schema."""
        rows = pd.DataFrame([extract_features(item["packets"]) for item in self.windows])[list(names)]
        scaler = StandardScaler().fit(rows.to_numpy())
        records = [{"record_id": index, "actual_class": actual, **rows.iloc[index].to_dict()}
                   for index, actual in enumerate(("BENIGN", "MIRAI", "RECON"))]
        (self.models / "reload_fixture.json").write_text(json.dumps({"records": records}), encoding="utf-8")

        def classify(values):
            output = np.zeros((len(values), 8), dtype=np.float32)
            output[:, CLASSES.index("MALWARE")] = 1.0
            return output

        # The autoencoder stub answers with the average window, so the reconstruction error is
        # the mean squared distance from the scaler's mean. The four port-scan windows are the
        # minority and sit further out; the threshold is placed between the two groups.
        errors = np.mean(scaler.transform(rows.to_numpy()) ** 2, axis=1)
        normal, scan = errors[:6], errors[6:]
        self.assertLess(normal.max(), scan.min())
        predictor = Predictor(Preprocessor(names, scaler), Mock(side_effect=np.zeros_like),
                              Mock(side_effect=classify), CLASSES,
                              threshold=float((normal.max() + scan.min()) / 2))
        return predictor, scaler

    def test_bundle_without_iat_reports_the_share_of_windows_called_normal(self):
        self.assertNotIn("IAT", FEATURES)
        predictor, scaler = self.bundle(FEATURES)
        report = diagnose(self.windows, predictor, scaler, list(FEATURES), self.models)

        self.assertEqual(report["model_features"], 25)
        self.assertEqual(report["windows_by_truth"], {"normal": 6, "port_scan": 4})
        self.assertEqual(len(report["feature_distance"]), 25)
        # None of the six corrected columns and no IAT: one extractor, no IAT experiments.
        self.assertEqual(list(report["model_outputs"]), ["current_definitions"])
        self.assertEqual(list(report["mean_z_squared_over_model_features"]), ["current"])
        self.assertEqual(list(report["real_rows_predictions"]), ["unchanged"])
        self.assertNotIn("iat_by_class", report["real_rows"])

        outputs = report["model_outputs"]["current_definitions"]
        self.assertEqual(outputs["normal"]["windows"], 6)
        self.assertEqual(outputs["normal"]["share_labelled_normal"], 1.0)
        self.assertEqual(outputs["port_scan"]["share_labelled_normal"], 0.0)
        self.assertEqual(outputs["port_scan"]["predicted_categories"], {"MALWARE": 4})
        json.dumps(report)  # the report must be writable as JSON

    def test_real_rows_use_the_project_class_names(self):
        """A bundle that stored MIRAI is compared with the predictor's answer MALWARE."""
        predictor, scaler = self.bundle(FEATURES)
        predictor.threshold = 0.0   # every real row is an anomaly, so the ANN stub names it MALWARE
        report = diagnose(self.windows, predictor, scaler, list(FEATURES), self.models)
        unchanged = report["real_rows_predictions"]["unchanged"]
        self.assertEqual(unchanged["correct_of_rows"], 1)
        self.assertEqual(unchanged["changed_rows"], [{"actual": "BENIGN", "predicted": "MALWARE"},
                                                     {"actual": "RECON", "predicted": "MALWARE"}])

    def test_bundle_with_all_dataset_columns_keeps_the_iat_and_extractor_comparisons(self):
        predictor, scaler = self.bundle(DATASET_FEATURES)
        report = diagnose(self.windows, predictor, scaler, list(DATASET_FEATURES), self.models)

        self.assertEqual(report["model_features"], 46)
        self.assertEqual(list(report["mean_z_squared_over_model_features"]), ["previous", "current"])
        self.assertEqual(list(report["model_outputs"]), [
            "previous_definitions", "current_definitions",
            "current_definitions_with_iat_of_benign_and_recon_rows",
            "current_definitions_with_iat_of_ddos_dos_mirai_rows",
            "current_definitions_with_iat_of_spoofing_web_bruteforce_rows",
        ])
        self.assertEqual(list(report["real_rows_predictions"]), [
            "unchanged", "benign_and_recon_rows", "ddos_dos_mirai_rows", "spoofing_web_bruteforce_rows"])
        self.assertIn("iat_by_class", report["real_rows"])
        self.assertTrue(report["real_rows"]["LLC_equals_IPv_in_every_row"])
        json.dumps(report)

    def test_distances_are_measured_after_the_bundle_feature_transform(self):
        """A final-03 scaler is fitted on log-compressed features; live values must be too."""
        normal = [item for item in self.windows if item["truth"] == "normal"]
        rows = pd.DataFrame([extract_features(item["packets"]) for item in normal])[list(FEATURES)]
        transform = "signed_log1p_standard"
        scaler = StandardScaler().fit(compress_features(rows.to_numpy(dtype=np.float64), transform))

        table, totals, count = distance_table(self.windows, list(FEATURES), scaler, transform)
        self.assertEqual(count, 6)
        # The windows the scaler was fitted on are, by construction, one standard deviation
        # from its mean on every feature that varies and zero on every constant one.
        spread = table["mean_z_squared_current"]
        self.assertAlmostEqual(float(spread.max()), 1.0, places=6)
        self.assertTrue(((spread < 1e-9) | ((spread - 1).abs() < 1e-6)).all())
        self.assertLessEqual(totals["current"], 1.0)
        self.assertEqual(float(table.loc["Tot sum", "live_median_current"]), float(rows["Tot sum"].median()))

        # Comparing raw live values with those statistics would report a huge, meaningless distance.
        _, raw_totals, _ = distance_table(self.windows, list(FEATURES), scaler, "standard")
        self.assertGreater(raw_totals["current"], 1000)


if __name__ == "__main__":
    unittest.main()

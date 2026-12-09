"""Small synthetic tests. No dataset processing or model training takes place here."""

from contextlib import nullcontext
import csv
import importlib.util
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

import numpy as np
import pandas as pd
from sklearn.preprocessing import StandardScaler

from backend.detection.predictor import Predictor, reconstruction_errors, verify_bundle
from backend.detection.preprocessing import Preprocessor, numeric_features
from training.config import CLASSES, FEATURES, FEATURE_DEFINITIONS, LABEL_GROUPS, Run
from training.utils import (
    audit_dataset, classification_metrics, evaluate_models, export_models, feature_schema, finish_stage,
    label_id, make_model, model_dataset, prepare_data, read_json, scan_dataset,
    sha256, split_indices, threshold_candidates, verify_local, versions, write_json,
)


HAS_MATPLOTLIB = importlib.util.find_spec("matplotlib") is not None
HAS_TENSORFLOW = importlib.util.find_spec("tensorflow") is not None


class InferenceTests(unittest.TestCase):
    def setUp(self):
        processor = Preprocessor(("first", "second"), StandardScaler().fit([[-1, -1], [1, 1]]))
        self.ae = Mock(side_effect=lambda x: np.zeros_like(x))

        def classify(values):
            output = np.zeros((len(values), 8), dtype=np.float32)
            output[:, 0] = 0.2
            output[:, 1] = 0.8
            output[values[:, 0] < 0, :2] = [0.9, 0.1]
            return output

        self.ann = Mock(side_effect=classify)
        self.predictor = Predictor(processor, self.ae, self.ann, CLASSES, 1.0)

    def test_reordered_features_ignore_metadata_and_labels(self):
        result = self.predictor.predict({"second": "0", "label": "irrelevant", "first": "0",
                                         "actual_class": "DOS", "record_id": "r1"})
        self.assertEqual(result["record_id"], "r1")
        self.assertEqual(result["actual_class"], "DOS")
        self.assertNotIn("source_ip", result)
        np.testing.assert_array_equal(self.ae.call_args.args[0], [[0, 0]])

    def test_missing_duplicate_and_nonfinite_input(self):
        bad = [
            ({"second": 1}, "Missing"),
            (pd.DataFrame([[0, 0, 1]], columns=["first", "first", "second"]), "duplicates"),
            ({"first": "bad", "second": 0}, "non_numeric"),
            ({"first": None, "second": 0}, "missing"),
            ({"first": np.inf, "second": 0}, "infinite"),
            ({"first": 1e100, "second": 0}, "float32_overflow"),
        ]
        for record, reason in bad:
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                self.predictor.predict_batch(record)
        self.ae.assert_not_called()

    def test_threshold_equality_and_normal_gating(self):
        result = self.predictor.predict({"first": 1, "second": 1})
        self.assertEqual(result["reconstruction_error"], 1)
        self.assertEqual(result["traffic_status"], "NORMAL")
        self.assertEqual(result["predicted_category"], "BENIGN")
        self.assertFalse(result["ann_executed"])
        self.assertIsNone(result["confidence"])
        self.assertIsNone(result["class_probabilities"])
        self.assertNotIn("actual_class", result)
        self.ann.assert_not_called()

    def test_mixed_gating_benign_anomaly_and_batch_agreement(self):
        records = [{"first": 0, "second": 0}, {"first": 2, "second": 0}, {"first": -2, "second": 0}]
        results = self.predictor.predict_batch(records)
        np.testing.assert_array_equal(self.ann.call_args.args[0], [[2, 0], [-2, 0]])
        self.assertEqual(results[1]["detection_status"], "Suspected intrusion")
        self.assertEqual(tuple(results[1]["class_probabilities"]), CLASSES)
        self.assertAlmostEqual(results[1]["confidence"], 0.8)
        self.assertEqual(results[2]["predicted_category"], "BENIGN")
        self.assertEqual(results[2]["traffic_status"], "ANOMALY")
        self.assertEqual(results[2]["detection_status"], "Unclassified anomaly requiring investigation")
        for record, batch in zip(records, results):
            single = self.predictor.predict(record)
            for key in ("traffic_status", "predicted_category", "ann_executed", "class_probabilities"):
                self.assertEqual(single[key], batch[key])
            self.assertAlmostEqual(single["reconstruction_error"], batch["reconstruction_error"])

    def test_per_record_error_and_validation(self):
        np.testing.assert_allclose(reconstruction_errors(np.array([[1, 2], [3, 4]]), np.zeros((2, 2))),
                                   [2.5, 12.5])
        with self.assertRaisesRegex(ValueError, "shape"):
            reconstruction_errors(np.zeros((2, 2)), np.zeros((2, 1)))
        with self.assertRaisesRegex(ValueError, "non-finite"):
            reconstruction_errors(np.zeros((1, 1)), np.array([[np.nan]]))


class DataTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.raw = self.root / "dataset"
        self.raw.mkdir()
        self.labels = [LABEL_GROUPS[category][0] for category in CLASSES]
        self.source_rows = [
            [*[float(category * 100 + count + column) for column in range(len(FEATURES))], label]
            for category, label in enumerate(self.labels) for count in range(30)
        ]
        self.write_csv("first.csv", self.source_rows)
        conflicting = [*self.source_rows[1][:-1], self.labels[1]]
        invalid = ["bad", *self.source_rows[2][1:]]
        self.write_csv("second.csv", [self.source_rows[0], conflicting, invalid])
        self.run = Run(self.root, "synthetic")

    def write_csv(self, name, records, columns=(*FEATURES, "label")):
        with (self.raw / name).open("w", newline="", encoding="utf-8") as stream:
            writer = csv.writer(stream)
            writer.writerow(columns)
            writer.writerows(records)

    def test_feature_definitions_match_the_46_feature_contract(self):
        self.assertEqual(len(FEATURES), 46)
        self.assertEqual(len(FEATURE_DEFINITIONS), len(FEATURES))
        schema = feature_schema()
        definitions = {feature["name"]: feature["definition"] for feature in schema["features"]}
        self.assertEqual(definitions["Tot sum"], "Sum of flow packet lengths")
        self.assertEqual(definitions["Min"], "Minimum flow packet length")
        self.assertEqual(definitions["Weight"], "Product of incoming and outgoing packet counts")

    def test_label_mapping_is_explicit(self):
        self.assertEqual([label_id(label) for label in self.labels], list(range(8)))
        with self.assertRaisesRegex(ValueError, "Unknown"):
            label_id("made_up_label")

    def test_audit_checks_grouped_duplicate_and_conflict_counts(self):
        index = self.root / "index.sqlite3"
        summary, statistics = scan_dataset(self.raw, index)
        self.assertEqual(summary["rows"], 243)
        self.assertEqual(summary["duplicate_rows_after_first"], 2)
        self.assertEqual(summary["rows_in_conflicting_vectors"], 2)
        self.assertEqual(summary["invalid_rows"], 1)
        self.assertEqual(statistics[0]["non_numeric"], 1)
        self.assertFalse(summary["missing_categories"])
        self.assertEqual(summary["files"][0]["sha256"], sha256(self.raw / "first.csv"))
        connection = sqlite3.connect(index)
        self.addCleanup(connection.close)
        count, = connection.execute("SELECT COUNT(*) FROM vectors WHERE NOT conflict").fetchone()
        self.assertEqual(count, 239)

    def test_raw_headers_reject_duplicate_required_column(self):
        self.write_csv("broken.csv", [], (*FEATURES, "label", FEATURES[0]))
        with self.assertRaisesRegex(ValueError, "duplicate headers"):
            scan_dataset(self.raw, self.root / "broken.sqlite3")

    def test_capture_group_isolation(self):
        for group_count in (3, 20):
            with self.subTest(group_count=group_count):
                groups = np.repeat(np.arange(group_count), 8)
                targets = np.tile(np.arange(8), group_count)
                split = split_indices(targets, groups)
                memberships = [set(groups[part]) for part in split.values()]
                self.assertEqual(sum(map(len, memberships)), group_count)
                self.assertEqual(set.union(*memberships), set(range(group_count)))
                for part in split.values():
                    self.assertEqual(set(targets[part]), set(range(8)))

    @unittest.skipUnless(HAS_MATPLOTLIB, "Matplotlib is required for audit graphs.")
    def test_preprocessing_is_grouped_by_vector_and_scaler_is_train_only(self):
        fingerprints = {path: sha256(path) for path in self.raw.iterdir()}
        audit_dataset(self.run)
        split = prepare_data(self.run)
        self.assertEqual(list(split["counts"]["train"]), list(CLASSES))
        self.assertEqual(sum(split["counts"]["train"].values()), split["scaler_fit_rows"])
        with (self.run.processed / "split_membership.csv").open(newline="", encoding="utf-8") as stream:
            membership = list(csv.DictReader(stream))
        self.assertEqual(len(membership), 239)
        self.assertEqual(len({row["record_id"] for row in membership}), len(membership))
        self.assertTrue(all(row["source_file"] == "first.csv" for row in membership))
        self.assertNotIn("2", {row["source_row"] for row in membership})
        train = [self.source_rows[int(row["source_row"]) - 1][:-1] for row in membership
                 if row["partition"] == "train"]
        held_out = [self.source_rows[int(row["source_row"]) - 1][:-1] for row in membership
                    if row["partition"] == "test"]
        expected = StandardScaler().fit(train)
        np.testing.assert_allclose(np.load(self.run.processed / "train_x.npy"), expected.transform(train), atol=1e-6)
        np.testing.assert_allclose(np.load(self.run.processed / "test_x.npy"), expected.transform(held_out), atol=1e-6)
        self.assertEqual(fingerprints, {path: sha256(path) for path in self.raw.iterdir()})
        self.assertTrue((self.run.results / "dataset/class_distribution.png").is_file())

    @unittest.skipUnless(HAS_MATPLOTLIB, "Matplotlib is required for audit graphs.")
    def test_cached_input_is_independent_of_persistent_run_storage(self):
        run = Run(self.root / "drive", "cached")
        cache = self.raw.rename(self.root / "mounted_dataset")
        summary = audit_dataset(run, dataset_dir=cache)
        self.assertEqual(summary["input_directory"], str(cache))
        self.assertTrue((run.processed / "audit_index.sqlite3").is_file())
        cache.rename(self.root / "disconnected_cache")
        split = prepare_data(run)
        self.assertEqual(sum(sum(counts.values()) for counts in split["counts"].values()), 239)

    @unittest.skipUnless(HAS_MATPLOTLIB, "Matplotlib is required for audit graphs.")
    def test_unknown_labels_persist_audit_and_block_preprocessing(self):
        self.write_csv("unsupported.csv", [[*range(len(FEATURES)), "new_class"]])
        with self.assertRaisesRegex(ValueError, "blocked"):
            audit_dataset(self.run)
        report = read_json(self.run.results / "dataset/audit_summary.json")
        self.assertEqual(report["unknown_labels"], ["new_class"])
        with self.assertRaisesRegex(FileNotFoundError, "audit notebook"):
            prepare_data(self.run)

    def save_fixture_artifacts(self, save_model, environment):
        audit_dataset(self.run)
        prepare_data(self.run)
        self.run.models.mkdir(parents=True)
        for name in ("autoencoder", "ann"):
            path = self.run.models / f"{name}.keras"
            save_model(name, path)
            files = {path.name: sha256(path)}
            if name == "autoencoder":
                threshold = self.run.models / "threshold.json"
                write_json(threshold, {"value": 1.0, "comparison": ">"})
                files[threshold.name] = sha256(threshold)
            # Dummy histories stay in a temporary directory for this workflow check.
            history = self.run.results / "training_history" / f"{name}_history.json"
            write_json(history, {"loss": [1.0], "val_loss": [1.0],
                                 "accuracy": [0.2], "val_accuracy": [0.2]})
            finish_stage(self.run, name, files=files, history_sha256=sha256(history),
                         config={"test_double": True}, versions=environment)

    def check_evaluation_and_export(self):
        evaluate_models(self.run)
        self.assertEqual(len(list((self.run.results / "graphs").glob("*.png"))), 14)
        metrics = read_json(self.run.results / "metrics/hybrid_metrics.json")
        self.assertIsNone(metrics["multiclass"]["roc_auc_ovr_macro"])
        self.assertGreater(metrics["gate_diagnostics"]["anomalies_classified_benign"], 0)
        export_models(self.run)
        self.assertGreater(verify_local(self.run.models, self.run.results), 0)
        self.assertTrue((self.run.results / "metrics/local_cpu_latency.json").is_file())
        self.assertEqual(verify_bundle(self.run.models)["run_id"], self.run.run_id)
        with (self.run.models / "threshold.json").open("a") as stream:
            stream.write(" ")
        with self.assertRaisesRegex(ValueError, "checksum mismatch"):
            Predictor.from_directory(self.run.models)

    @unittest.skipUnless(HAS_MATPLOTLIB, "Matplotlib is required for evaluation graphs.")
    def test_evaluation_and_export_with_deterministic_doubles(self):
        autoencoder = lambda x, training=False: Mock(numpy=lambda: np.zeros_like(x))
        ann = lambda x, training=False: Mock(numpy=lambda: np.full((len(x), 8), 0.125, dtype=np.float32))
        mock_tensorflow = Mock(device=lambda _: nullcontext())
        self.save_fixture_artifacts(lambda name, path: path.write_text(name), {"test": "doubles"})
        with (
            patch.dict(sys.modules, {"tensorflow": mock_tensorflow}),
            patch("backend.detection.predictor.keras_models", return_value=(autoencoder, ann)) as load,
            patch("training.utils.versions", return_value={"test": "doubles"}),
        ):
            self.check_evaluation_and_export()
        self.assertEqual(load.call_count, 3)  # Evaluation, export verification, local verification.

    @unittest.skipUnless(HAS_TENSORFLOW and HAS_MATPLOTLIB, "Requires TensorFlow and Matplotlib.")
    def test_untrained_models_evaluate_export_and_reload_on_cpu(self):
        import tensorflow as tf

        def save_model(name, path):
            model = make_model(tf, name)
            for variable in model.weights:
                variable.assign(tf.zeros_like(variable))
            model.save(path)

        with tf.device("/CPU:0"):
            self.save_fixture_artifacts(save_model, versions())
            x = np.arange(16 * len(FEATURES), dtype=np.float32).reshape(16, -1)
            y = np.tile(np.arange(8, dtype=np.int8), 2)
            ae_x, ae_y = next(iter(model_dataset(tf, {"x": x, "y": y}, True, training=False)))
            np.testing.assert_array_equal(ae_x, x[y == 0])
            np.testing.assert_array_equal(ae_y, ae_x)
            ann_x, ann_y, weights = next(iter(model_dataset(tf, {"x": x, "y": y}, False,
                                                          training=True, weights=np.arange(1, 9, dtype=np.float32))))
            np.testing.assert_array_equal(ann_x[:, 0] / len(FEATURES) % 8, ann_y)
            np.testing.assert_array_equal(weights, ann_y + 1)

        self.check_evaluation_and_export()


class EvaluationTests(unittest.TestCase):
    def test_threshold_objective_and_equality_rule(self):
        threshold = threshold_candidates(np.array([0, 1, 1, 2, 2, 3], dtype=float),
                                         np.array([False, False, False, True, True, True]))
        self.assertGreaterEqual(threshold["value"], 1)
        self.assertLess(threshold["value"], 2)
        self.assertEqual(threshold["f1"], 1)
        self.assertEqual(threshold["false_positive_rate"], 0)
        self.assertEqual(len(threshold["benign_percentiles"]), 5)
        self.assertEqual(threshold["objective"], "f1")
        self.assertEqual(set(threshold["operating_points"]), {"f1_max", "target_fpr"})

    def test_fixed_false_positive_rate_operating_point(self):
        generator = np.random.default_rng(3)
        # Reconstruction errors are nonnegative, so both groups use gamma draws.
        errors = np.r_[generator.gamma(1.0, 1.0, 2000), generator.gamma(1.0, 6.0, 1000)]
        attacks = np.r_[np.zeros(2000, dtype=bool), np.ones(1000, dtype=bool)]
        declared = threshold_candidates(errors, attacks, objective="target_fpr",
                                       target_false_positive_rate=0.01)
        self.assertEqual(declared["objective"], "target_fpr")
        self.assertLessEqual(declared["false_positive_rate"], 0.01)
        self.assertEqual(declared["value"], declared["operating_points"]["target_fpr"]["value"])
        self.assertGreaterEqual(declared["operating_points"]["f1_max"]["f1"],
                                declared["operating_points"]["target_fpr"]["f1"])
        tighter = threshold_candidates(errors, attacks, target_false_positive_rate=0.0005)
        self.assertEqual(tighter["objective"], "f1")
        self.assertLessEqual(tighter["operating_points"]["target_fpr"]["false_positive_rate"], 0.0005)
        self.assertGreater(tighter["operating_points"]["target_fpr"]["value"], declared["value"])
        with self.assertRaises(ValueError):
            threshold_candidates(errors, attacks, objective="accuracy")
        with self.assertRaises(ValueError):
            threshold_candidates(errors, attacks, target_false_positive_rate=1.5)

    def test_undefined_precision_and_binary_rates(self):
        values = classification_metrics([[10, 0], [2, 0]], ("BENIGN", "ATTACK"))
        self.assertIsNone(values["class_wise"][1]["precision"])
        self.assertEqual(values["false_positive_rate"], 0)
        self.assertEqual(values["false_negative_rate"], 1)

    def test_non_numeric_value_masks_are_distinct(self):
        values, reasons = numeric_features(pd.DataFrame({"f": ["", "bad", "inf", "1e80", "-0"]}), ("f",))
        self.assertEqual([int(mask.sum()) for mask in reasons.values()], [1, 1, 1, 1])
        self.assertFalse(np.signbit(values[-1, 0]))


if __name__ == "__main__":
    unittest.main()

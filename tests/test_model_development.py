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

from backend.detection.predictor import (Predictor, decide_categories, hybrid_outputs, reconstruction_errors,
                                         saved_attack_threshold, saved_error_scale, verify_bundle)
from backend.detection.preprocessing import Preprocessor, compress_features, numeric_features
from training.config import (AUTOENCODER_CANDIDATES, AUTOENCODER_SCORES, CLASSES, DATASET_FEATURES,
                             FEATURES, FEATURE_DEFINITIONS, FEATURE_TRANSFORM, LABEL_GROUPS,
                             REMOVED_FEATURES, Run)
from training.utils import (
    ann_decision, ann_target_names, attack_threshold_for, audit_dataset, category_membership,
    category_scores, class_sampling_probabilities, class_scores,
    classification_metrics, deployable_ann, evaluate_models, export_models, f1_by_class, feature_error_scale,
    feature_schema, finish_stage, label_id, make_model, model_dataset, outcome_table,
    prepare_data, read_json, scan_dataset, select_autoencoder, separation_by_category,
    assign_groups, capture_groups, sha256, split_indices, threshold_candidates, train_model,
    training_targets, two_stage_point, unknown_attack_experiment, validation_report, verify_local, versions,
    write_json,
)


HAS_MATPLOTLIB = importlib.util.find_spec("matplotlib") is not None
HAS_TENSORFLOW = importlib.util.find_spec("tensorflow") is not None


class InferenceTests(unittest.TestCase):
    def setUp(self):
        processor = Preprocessor(("first", "second"), StandardScaler().fit([[-1, -1], [1, 1]]))
        self.ae = Mock(side_effect=lambda x: np.zeros_like(x))

        def classify(values):
            output = np.zeros((len(values), 8), dtype=np.float32)
            output[:, 0] = 0.9  # BENIGN unless the flow looks like reconnaissance
            output[:, 1] = 0.1
            attack = values[:, 0] > 0
            output[attack, 0] = 0.1
            output[attack, 1] = 0.9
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

    def test_an_error_equal_to_the_threshold_is_normal(self):
        # First feature 1 would make the ANN say RECON, but the error lands exactly on the threshold.
        result = self.predictor.predict({"first": 1, "second": 1})
        self.assertEqual(result["reconstruction_error"], 1)
        # Strict comparison: an error exactly at the threshold is normal, and stage 2 never runs.
        self.assertEqual(result["traffic_status"], "NORMAL")
        self.assertEqual(result["predicted_category"], "BENIGN")
        self.assertEqual(result["detection_status"], "Normal")
        self.assertFalse(result["ann_executed"])
        self.assertIsNone(result["confidence"])
        self.assertIsNone(result["class_probabilities"])
        self.ann.assert_not_called()
        self.assertNotIn("actual_class", result)

    def test_only_anomalies_reach_the_ann(self):
        records = [{"first": 0, "second": 0}, {"first": 2, "second": 0}, {"first": -2, "second": 0}]
        results = self.predictor.predict_batch(records)
        # Stage 2 received the two anomalous rows and nothing else.
        np.testing.assert_array_equal(self.ann.call_args.args[0], [[2, 0], [-2, 0]])
        self.assertEqual((results[0]["traffic_status"], results[0]["predicted_category"]), ("NORMAL", "BENIGN"))
        self.assertFalse(results[0]["ann_executed"])
        self.assertEqual(results[1]["traffic_status"], "ANOMALY")
        self.assertEqual(results[1]["predicted_category"], "RECON")
        self.assertEqual(results[1]["detection_status"], "Suspected intrusion")
        self.assertEqual(tuple(results[1]["class_probabilities"]), CLASSES)
        self.assertAlmostEqual(results[1]["confidence"], 0.9)
        # Third row: an anomaly the ANN calls BENIGN. It stays an anomaly, without a
        # named attack, and is never counted as a detected attack.
        self.assertEqual(results[2]["predicted_category"], "BENIGN")
        self.assertEqual(results[2]["traffic_status"], "ANOMALY")
        self.assertEqual(results[2]["detection_status"], "Unclassified anomaly requiring investigation")
        self.assertTrue(results[2]["ann_executed"])
        self.assertAlmostEqual(results[2]["confidence"], 0.9)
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
        # The synthetic fixture is a merged extract without session identity, so it
        # exercises the explicitly non-reportable row split and development mode.
        self.run = Run(self.root, "synthetic", development=True)

    def write_csv(self, name, records, columns=(*FEATURES, "label"), directory=None):
        directory = self.raw if directory is None else directory
        with (directory / name).open("w", newline="", encoding="utf-8") as stream:
            writer = csv.writer(stream)
            writer.writerow(columns)
            writer.writerows(records)

    def test_model_features_are_the_25_dataset_columns_a_packet_window_can_reproduce(self):
        self.assertEqual(len(DATASET_FEATURES), 46)
        self.assertEqual(FEATURES, (
            "Protocol Type", "Duration", "Rate",
            "fin_flag_number", "syn_flag_number", "rst_flag_number", "psh_flag_number", "ack_flag_number",
            "HTTP", "HTTPS", "DNS", "SMTP", "SSH", "TCP", "UDP", "DHCP", "ARP", "ICMP", "IPv",
            "Tot sum", "Min", "Max", "AVG", "Std", "Tot size",
        ))
        # Every dataset column is either a model feature or removed with a reason, never both.
        self.assertEqual(sorted((*FEATURES, *REMOVED_FEATURES)), sorted(DATASET_FEATURES))
        self.assertTrue(all(REMOVED_FEATURES.values()))
        self.assertIn("IAT", REMOVED_FEATURES)
        self.assertEqual(len(FEATURE_DEFINITIONS), len(FEATURES))
        schema = feature_schema()
        self.assertEqual(schema["names"], list(FEATURES))
        definitions = {feature["name"]: feature["definition"] for feature in schema["features"]}
        self.assertEqual(definitions["Tot sum"], "Sum of flow packet lengths")
        self.assertEqual(definitions["Min"], "Minimum flow packet length")
        self.assertEqual(definitions["Duration"], "IP time to live")
        self.assertEqual(definitions["Tot size"], "Packet length")
        self.assertEqual([entry["name"] for entry in schema["removed"]],
                         [name for name in DATASET_FEATURES if name in REMOVED_FEATURES])
        self.assertEqual({entry["name"]: entry["reason"] for entry in schema["removed"]}, REMOVED_FEATURES)

    def test_audit_compares_only_the_model_features_of_a_full_dataset_file(self):
        """A CICIoT2023 file holds all 46 columns; the removed ones must not influence the audit."""
        directory = self.root / "full_release"
        directory.mkdir()
        benign, recon = self.labels[0], self.labels[1]

        def row(seed, label, removed_value):
            values = {name: float(seed + position) for position, name in enumerate(DATASET_FEATURES)}
            values.update(dict.fromkeys(REMOVED_FEATURES, removed_value))
            return [*values.values(), label]

        self.write_csv("capture.csv", [
            row(100, benign, 1.0),
            row(100, benign, 2.0),     # differs only in removed columns: a duplicate
            row(200, benign, 3.0),
            row(200, recon, 166e6),    # same model features under another label: a conflict
        ], columns=(*DATASET_FEATURES, "label"), directory=directory)
        summary, statistics = scan_dataset(directory, self.root / "full.sqlite3")
        self.assertEqual(summary["files"][0]["extra_columns"],
                         [name for name in DATASET_FEATURES if name in REMOVED_FEATURES])
        self.assertEqual([entry["feature"] for entry in statistics], list(FEATURES))
        self.assertEqual(summary["valid_unique_vectors"], 2)
        self.assertEqual(summary["duplicate_rows_after_first"], 2)
        self.assertEqual(summary["rows_in_conflicting_vectors"], 2)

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

    def test_supplement_adds_only_chosen_categories_and_deduplicates(self):
        extra = self.root / "fuller_release"
        extra.mkdir()
        web, brute, ddos = self.labels[6], self.labels[7], self.labels[3]
        fresh = lambda seed, label: [*[float(9000 + seed + column) for column in range(len(FEATURES))], label]
        self.write_csv("part-0.csv", [
            fresh(1, ddos),          # row 1: not a chosen category, skipped
            fresh(2, web),           # row 2: new WEB row, kept
            self.source_rows[0],     # row 3: BENIGN, not chosen, skipped
            fresh(3, brute),         # row 4: new BRUTEFORCE row, kept
            self.source_rows[6 * 30 + 5],  # row 5: WEB row already in the main dataset
            fresh(4, "NotALabel"),   # row 6: unknown label, skipped
        ], directory=extra)
        index = self.root / "supplemented.sqlite3"
        summary, _ = scan_dataset(self.raw, index, supplements=[(extra, ("WEB", "BRUTEFORCE"))])
        self.assertEqual(summary["supplements"], [{"directory": str(extra), "categories": ["BRUTEFORCE", "WEB"],
                                                   "rows_added": 3}])
        added = summary["files"][-1]
        self.assertEqual((added["file"], added["rows"], added["rows_scanned"]), ("supplement1/part-0.csv", 3, 6))
        self.assertEqual(summary["rows"], 243 + 3)
        self.assertEqual(summary["unknown_labels"], [])
        connection = sqlite3.connect(index)
        self.addCleanup(connection.close)
        rows = connection.execute(
            "SELECT label, row_number FROM vectors WHERE source = 'supplement1/part-0.csv' ORDER BY row_number"
        ).fetchall()
        self.assertEqual(rows, [(web, 2), (brute, 4)])  # the duplicate WEB row was merged, not added
        count, = connection.execute("SELECT COUNT(*) FROM vectors WHERE NOT conflict").fetchone()
        self.assertEqual(count, 239 + 2)
        with self.assertRaisesRegex(ValueError, "Supplement categories"):
            scan_dataset(self.raw, self.root / "bad.sqlite3", supplements=[(extra, ("BOTNET",))])

    def test_raw_headers_reject_duplicate_required_column(self):
        self.write_csv("broken.csv", [], (*FEATURES, "label", FEATURES[0]))
        with self.assertRaisesRegex(ValueError, "duplicate headers"):
            scan_dataset(self.raw, self.root / "broken.sqlite3")

    def test_capture_group_isolation(self):
        for sessions_per_class in (3, 5):
            with self.subTest(sessions_per_class=sessions_per_class):
                # One session per class per round keeps every group class-pure.
                # Session ids run per class, so every group holds one category.
                targets = np.repeat(np.arange(8), 10 * sessions_per_class)
                groups = np.repeat(np.arange(8 * sessions_per_class), 10)
                split = split_indices(targets, groups)
                memberships = [set(groups[part]) for part in split.values()]
                self.assertEqual(sum(map(len, memberships)), 8 * sessions_per_class)
                self.assertEqual(set.union(*memberships), set(range(8 * sessions_per_class)))
                for name in ("train", "test"):
                    self.assertEqual(set(targets[split[name]]), set(range(8)))

    def test_capture_groups_reject_merged_multi_label_files(self):
        labels = np.array([0, 0, 1, 1])
        sources = np.zeros(4, dtype=int)
        with self.assertRaisesRegex(ValueError, "capture sessions cannot be identified"):
            capture_groups(labels, sources, np.array([0, 0, 2, 2]), np.arange(4))

    def test_single_session_classes_are_divided_into_ordered_blocks(self):
        # Two captures for BENIGN, a single capture for the other categories.
        labels = np.r_[np.zeros(40, dtype=int), np.ones(40, dtype=int), np.full(40, 2, dtype=int)]
        # BENIGN arrives in two files, the other two classes in one each.
        sources = np.r_[np.zeros(20, dtype=int), np.full(20, 1), np.full(40, 2), np.full(40, 3)]
        targets = np.r_[np.zeros(40, dtype=int), np.repeat(np.arange(1, 3), 40)]
        rows = np.tile(np.arange(1, 41), 3)
        groups, report = capture_groups(labels, sources, targets, rows, block_rows=10)
        self.assertEqual(report["single_session_classes"], ["RECON", "DOS"])
        self.assertEqual(np.unique(groups[:40]).size, 2)  # a two-capture class stays whole
        self.assertEqual(np.unique(groups[40:]).size, 8)  # two classes, four ordered blocks each
        # Blocks of one session stay adjacent: block k only holds rows k*10..k*10+9.
        recon_blocks = groups[40:80]
        for block in np.unique(recon_blocks):
            block_rows = np.sort(rows[40:80][recon_blocks == block])
            self.assertEqual(block_rows.size, 10)
            self.assertLessEqual(block_rows.max() - block_rows.min(), 9)

    @unittest.skipUnless(HAS_MATPLOTLIB, "Matplotlib is required for audit graphs.")
    def test_capture_policy_groups_by_source_file_and_reports_isolation(self):
        captures = self.root / "captures"
        captures.mkdir()
        for category, label in enumerate(self.labels):
            # BENIGN gets a second capture; every other class has a single session.
            for capture in range(2 if category == 0 else 1):
                offset = category * 1_000.0 + capture * 500.0
                records = [[*[offset + count + column / 10 for column in range(len(FEATURES))], label]
                           for count in range(40)]
                self.write_csv(f"{label}-{capture}.csv", records, directory=captures)
        run = Run(self.root, "captures")
        audit_dataset(run, dataset_dir=captures)
        split = prepare_data(run, block_rows=10)
        self.assertTrue(split["reportable"])
        self.assertEqual(split["strategy"], "capture-session-isolated split")
        self.assertEqual(split["group_source"], "one source CSV per capture")
        self.assertNotIn("BENIGN", split["single_session_classes"])
        self.assertEqual(sorted(split["single_session_classes"]), sorted(CLASSES[1:]))
        self.assertEqual(split["isolation_check"]["sessions_spanning_partitions"], 0)
        for name in ("train", "test"):
            self.assertTrue(all(split["counts"][name].values()))
        with (run.processed / "split_membership.csv").open(newline="", encoding="utf-8") as stream:
            membership = list(csv.DictReader(stream))
        partitions = {}
        for row in membership:
            partitions.setdefault(row["capture_group"], set()).add(row["partition"])
        self.assertTrue(all(len(parts) == 1 for parts in partitions.values()))

    @unittest.skipUnless(HAS_MATPLOTLIB, "Matplotlib is required for audit graphs.")
    def test_capture_policy_prefers_a_session_identifier_column(self):
        directory = self.root / "sessions"
        directory.mkdir()
        records = []
        for category, label in enumerate(self.labels):
            for count in range(12):
                records.append([*[float(category * 100 + count + column) for column in range(len(FEATURES))],
                                label, f"{label}-session{count // 4}"])
        self.write_csv("sessions.csv", records, columns=(*FEATURES, "label", "session"), directory=directory)
        run = Run(self.root, "columns")
        audit_dataset(run, "session", dataset_dir=directory)
        split = prepare_data(run)
        self.assertTrue(split["reportable"])
        self.assertEqual(split["group_source"], "session identifier column")
        self.assertEqual(split["group_count"], 8 * 3)
        self.assertEqual(split["single_session_classes"], [])
        for name in ("train", "test"):
            self.assertTrue(all(split["counts"][name].values()))

    @unittest.skipUnless(HAS_MATPLOTLIB, "Matplotlib is required for audit graphs.")
    def test_preprocessing_is_grouped_by_vector_and_scaler_is_train_only(self):
        fingerprints = {path: sha256(path) for path in self.raw.iterdir()}
        audit_dataset(self.run)
        split = prepare_data(self.run, policy="row")
        self.assertFalse(split["reportable"])
        self.assertEqual(split["strategy"], "duplicate-aware stratified row split")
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
        # The scaler is fitted on the transformed training rows only, and the saved
        # schema names the transform so inference repeats it.
        self.assertEqual(split["feature_transform"], FEATURE_TRANSFORM)
        self.assertEqual(read_json(self.run.processed / "feature_schema.json")["transform"], FEATURE_TRANSFORM)
        compressed = lambda rows: compress_features(np.asarray(rows, dtype=np.float32), FEATURE_TRANSFORM)
        expected = StandardScaler().fit(compressed(train))
        np.testing.assert_allclose(np.load(self.run.processed / "train_x.npy"),
                                   expected.transform(compressed(train)), atol=1e-5)
        np.testing.assert_allclose(np.load(self.run.processed / "test_x.npy"),
                                   expected.transform(compressed(held_out)), atol=1e-5)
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
        split = prepare_data(run, policy="row")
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
        prepare_data(self.run, policy="row")
        self.run.models.mkdir(parents=True)
        for name in ("autoencoder", "ann"):
            path = self.run.models / f"{name}.keras"
            save_model(name, path)
            files = {path.name: sha256(path)}
            if name == "autoencoder":
                threshold = self.run.models / "threshold.json"
                write_json(threshold, {"value": 1.0, "comparison": ">", "role": "gate",
                                       "decision_rule": "two_stage"})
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
        self.assertIsNotNone(metrics["multiclass"]["roc_auc_ovr_macro"])
        self.assertEqual(metrics["decision_rule"], "two_stage")
        # Every held-out row is normal or an anomaly; an anomaly is an attack or unclassified.
        gate = metrics["gate_diagnostics"]
        matrix = np.array(metrics["multiclass"]["confusion_matrix"])
        self.assertEqual(int(matrix[:, 1:].sum()) + gate["anomalies_classified_benign"], gate["anomalous_rows"])
        attack_rows = int(matrix[1:].sum())
        self.assertEqual(attack_rows - gate["gate_missed_attacks"] + gate["gate_benign_false_alarms"],
                         gate["anomalous_rows"])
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
            # The ANN is saved in its eight-category form; the fixed summing layer keeps its values.
            (deployable_ann(tf, model) if name == "ann" else model).save(path)

        with tf.device("/CPU:0"):
            self.save_fixture_artifacts(save_model, versions())
            x = np.arange(16 * len(FEATURES), dtype=np.float32).reshape(16, -1)
            y = np.tile(np.arange(8, dtype=np.int8), 2)
            ae_x, ae_y = next(iter(model_dataset(tf, {"x": x, "y": y}, True, training=False)))
            np.testing.assert_array_equal(ae_x, x[y == 0])
            np.testing.assert_array_equal(ae_y, ae_x)
            # Class-balanced ANN batches: fixed step count, rows and labels stay paired,
            # and with full balance every class appears although batches are drawn at random.
            balanced = model_dataset(tf, {"x": x, "y": y}, False, training=True, batch_size=64,
                                     class_balance=1.0, steps=3)
            self.assertEqual(int(balanced.cardinality()), 3)
            for ann_x, ann_y in balanced:
                self.assertEqual(ann_x.shape, (64, len(FEATURES)))
                np.testing.assert_array_equal(ann_x[:, 0] / len(FEATURES) % 8, ann_y)
                self.assertEqual(set(np.unique(ann_y)), set(range(8)))
            with self.assertRaises(ValueError):
                model_dataset(tf, {"x": x, "y": y}, True, training=True, class_balance=0.5, steps=3)
            # Rows marked to skip are never drawn (a category held out for the unknown-attack test).
            for _, ann_y in model_dataset(tf, {"x": x, "y": y}, False, training=True, batch_size=64,
                                          class_balance=1.0, steps=3, skip=(y == 5)):
                self.assertNotIn(5, set(np.unique(ann_y)))
            # Autoencoder candidates: the bottleneck width is configurable and the noise layer
            # of a denoising candidate changes nothing at inference time.
            narrow = make_model(tf, "autoencoder", bottleneck=4)
            self.assertEqual([layer.units for layer in narrow.layers], [32, 16, 4, 16, 32, len(FEATURES)])
            denoising = make_model(tf, "autoencoder", bottleneck=8, noise=0.5)
            self.assertEqual(denoising.layers[0].__class__.__name__, "GaussianNoise")
            np.testing.assert_array_equal(denoising(x, training=False).numpy(), denoising(x, training=False).numpy())
            self.assertFalse(np.array_equal(denoising(x, training=True).numpy(), denoising(x, training=False).numpy()))

            # Training targets other than the category codes travel with their rows.
            fine = (np.arange(16) * 2 + 1).astype(np.int32)
            for ann_x, ann_y in model_dataset(tf, {"x": x, "y": y}, False, training=True, batch_size=32,
                                              class_balance=0.5, steps=2, targets=fine):
                np.testing.assert_array_equal(ann_x[:, 0] / len(FEATURES) * 2 + 1, ann_y)

            # The trained network scores the original labels; the saved model sums them into
            # the eight categories with fixed layers and loads without custom code.
            trained = make_model(tf, "ann")
            self.assertEqual(trained.output_shape, (None, len(ann_target_names())))
            saved = self.root / "deployable.keras"
            deployable_ann(tf, trained).save(saved)
            reloaded = tf.keras.models.load_model(saved, compile=False)
            self.assertEqual(reloaded.output_shape, (None, 8))
            label_scores = trained(x, training=False).numpy()
            np.testing.assert_allclose(reloaded(x, training=False).numpy(),
                                       label_scores @ category_membership(), atol=1e-6)
            scores = class_scores(trained, x, batch_size=5)
            self.assertEqual(scores.shape, (16, 8))
            np.testing.assert_allclose(scores.sum(axis=1), 1, atol=1e-5)
            np.testing.assert_allclose(scores, class_scores(reloaded, x), atol=1e-6)

        self.check_evaluation_and_export()


    @unittest.skipUnless(HAS_TENSORFLOW and HAS_MATPLOTLIB, "Requires TensorFlow and Matplotlib.")
    def test_train_calibrate_evaluate_export_and_reload(self):
        """A real (tiny, CPU, three-epoch) run of every stage on the synthetic rows.

        It proves the stages fit together: balanced batches, checkpoint selection on
        validation macro-F1, the frozen autoencoder threshold, evaluation with the
        two-stage rule, export and a reload that reproduces the evaluated categories.
        It says nothing about accuracy on real traffic.
        """
        audit_dataset(self.run)
        prepare_data(self.run, policy="row")
        autoencoder = train_model(self.run, "autoencoder")
        self.assertEqual(autoencoder["monitor"], "val_loss")
        # Every candidate is trained and scored with both anomaly scores; one pair is frozen.
        self.assertEqual([entry["name"] for entry in autoencoder["candidates"]],
                         [name for name, _, _ in AUTOENCODER_CANDIDATES])
        for entry in autoencoder["candidates"]:
            self.assertEqual(set(entry["scores"]), set(AUTOENCODER_SCORES))
            self.assertTrue((self.run.checkpoints / entry["checkpoint"]).is_file())
        selected = autoencoder["selected"]
        self.assertEqual(selected, select_autoencoder(autoencoder["candidates"]))
        frozen = read_json(self.run.models / "threshold.json")
        chosen = next(entry for entry in autoencoder["candidates"] if entry["name"] == selected["name"])
        self.assertEqual(frozen["score"], selected["score"])
        self.assertEqual(frozen["feature_error_scale"], chosen["scores"][selected["score"]]["feature_error_scale"])
        self.assertAlmostEqual(selected["selection"], chosen["scores"][selected["score"]]["mean_auc"])
        # The frozen threshold is stage 1 of the two-stage rule, chosen for balanced accuracy.
        self.assertEqual((frozen["role"], frozen["decision_rule"], frozen["objective"], frozen["selected_point"]),
                         ("gate", "two_stage", "balanced", "balanced"))
        self.assertEqual(frozen["value"], frozen["operating_points"]["balanced"]["value"])
        self.assertEqual(set(frozen["operating_points"]), {"balanced", "f1_max", "target_fpr"})
        self.assertEqual(set(frozen["detected_by_category"]), set(CLASSES[1:]))
        ann = train_model(self.run, "ann")
        self.assertEqual(ann["monitor"], "val_macro_f1")
        self.assertEqual(ann["batch_size"] * ann["steps_per_epoch"] >= 1, True)
        self.assertAlmostEqual(sum(ann["class_sampling_shares"].values()), 1, places=6)
        self.assertEqual((ann["training_targets"], ann["training_target_count"]), ("original_labels", 34))
        self.assertEqual(ann["model"]["config"]["layers"][-1]["config"]["name"], "category")

        history = read_json(self.run.results / "training_history/ann_history.json")
        for key in ("loss", "accuracy", "val_loss", "val_accuracy", "val_macro_f1",
                    "val_benign_false_positive_rate"):
            self.assertEqual(len(history[key]), ann["epochs_completed"], key)
        self.assertEqual(ann["best_epoch"], int(np.argmax(history["val_macro_f1"])) + 1)
        self.assertAlmostEqual(ann["best_validation"]["val_macro_f1"], max(history["val_macro_f1"]), places=5)

        # The highest score names the category; the other candidate rules are recorded for the report.
        decision = ann["decision"]
        self.assertEqual((decision["rule"], decision["selected_point"]), ("argmax", "argmax"))
        self.assertIsNone(decision["attack_threshold"])
        self.assertIn("target_fpr_0.02", decision["operating_points"])

        diagnostics = evaluate_models(self.run)
        self.assertTrue((self.run.results / "graphs/ann_macro_f1.png").is_file())
        ann_metrics = read_json(self.run.results / "metrics/ann_metrics.json")
        self.assertEqual(set(ann_metrics["decision"]["test_operating_points"]), set(decision["operating_points"]))
        metrics = read_json(self.run.results / "metrics/hybrid_metrics.json")
        self.assertEqual(metrics["decision_rule"], "two_stage")
        self.assertEqual(metrics["gate_diagnostics"], diagnostics)
        self.assertEqual(diagnostics["threshold"], frozen["value"])
        self.assertIsNone(diagnostics["ann_attack_threshold"])
        # Attack, unclassified anomaly and normal cover every row of every class.
        outcomes = metrics["outcomes"]
        for shares in outcomes["by_class"].values():
            self.assertAlmostEqual(shares["attack"] + shares["unclassified_anomaly"] + shares["normal"], 1)
        # The two-stage rule can only report an attack on a row the autoencoder called anomalous.
        autoencoder_metrics = read_json(self.run.results / "metrics/autoencoder_metrics.json")
        flagged = np.array(autoencoder_metrics["binary"]["confusion_matrix"])[:, 1]
        reported = np.array(metrics["binary"]["confusion_matrix"])[:, 1]
        self.assertTrue((reported <= flagged).all())
        self.assertEqual(int(flagged.sum()), diagnostics["anomalous_rows"])
        # Every recorded threshold is re-measured on the held-out rows; the frozen one
        # reproduces the reported two-stage result.
        sensitivity = metrics["threshold_sensitivity"]
        self.assertEqual(sensitivity["frozen_point"], "balanced")
        self.assertTrue({"balanced", "f1_max", "target_fpr", "benign_p99"} <= set(sensitivity["points"]))
        self.assertAlmostEqual(sensitivity["points"]["balanced"]["macro_f1"], metrics["multiclass"]["macro_f1"])
        self.assertAlmostEqual(sensitivity["points"]["balanced"]["accuracy"], metrics["multiclass"]["accuracy"])
        with (self.run.results / "predictions/test_predictions.csv").open(newline="", encoding="utf-8") as stream:
            for row in csv.DictReader(stream):
                executed = row["hybrid_ann_executed"] == "True"
                self.assertEqual(executed, row["ae_status"] == "ANOMALY")
                self.assertEqual(executed, row["hybrid_confidence"] != "")
                if not executed:
                    self.assertEqual((row["hybrid_category"], row["hybrid_detection_status"]), ("BENIGN", "Normal"))

        export_models(self.run)  # includes the reload check against the evaluated fixture rows
        predictor = Predictor.from_directory(self.run.models)
        self.assertEqual(predictor.threshold, frozen["value"])
        self.assertIsNone(predictor.attack_threshold)
        self.assertEqual(predictor.classes, CLASSES)
        self.assertEqual(predictor.preprocessor.transform_name, FEATURE_TRANSFORM)
        metadata = read_json(self.run.models / "model_metadata.json")
        self.assertEqual(metadata["model_training_config"]["ann"]["decision"]["rule"], "argmax")
        if frozen["feature_error_scale"] is None:
            self.assertIsNone(predictor.error_scale)
        else:
            np.testing.assert_allclose(predictor.error_scale, frozen["feature_error_scale"])
        self.assertGreater(verify_local(self.run.models, self.run.results), 0)

        # Unknown-attack test: both stages prepared without a category, scored on that category.
        report = unknown_attack_experiment(self.run, families=("MALWARE", "WEB"))
        self.assertEqual(list(report["families"]), ["MALWARE", "WEB"])
        for family, entry in report["families"].items():
            self.assertTrue((self.run.checkpoints / f"best_ann_without_{family}.keras").is_file())
            for key in ("anomaly_rate", "attack_rate", "unclassified_rate", "normal_rate", "ann_alone_attack_rate"):
                self.assertTrue(0 <= entry[key] <= 1, key)
            # An unseen attack is noticed when stage 1 calls it anomalous, named or not.
            self.assertAlmostEqual(entry["anomaly_rate"], entry["attack_rate"] + entry["unclassified_rate"])
            self.assertAlmostEqual(entry["anomaly_rate"] + entry["normal_rate"], 1)
            self.assertLessEqual(entry["attack_rate"], entry["ann_alone_attack_rate"] + 1e-9)
            self.assertLessEqual(entry["benign"]["attack_rate"], entry["benign"]["anomaly_rate"] + 1e-9)
            self.assertLessEqual(sum(entry["assigned"].values()), entry["anomaly_rate"] + 1e-9)
            # The autoencoder was chosen and calibrated without looking at the held-out category.
            choice = select_autoencoder(autoencoder["candidates"], family)
            self.assertEqual({key: entry["autoencoder"][key] for key in choice}, choice)
            self.assertGreaterEqual(entry["autoencoder"]["threshold"], 0)
        self.assertEqual(read_json(self.run.results / "metrics/unknown_attack_detection.json")["families"],
                         report["families"])
        self.assertTrue((self.run.results / "graphs/unknown_attack_detection.png").is_file())
        with self.assertRaisesRegex(FileExistsError, "already completed"):
            unknown_attack_experiment(self.run, families=("MALWARE",))


class AnnTrainingLogicTests(unittest.TestCase):
    def test_class_sampling_shares_follow_the_balance_setting(self):
        labels = np.r_[np.zeros(9000), np.ones(900), np.full(100, 7)].astype(np.int8)
        natural = class_sampling_probabilities(labels, 0)
        np.testing.assert_allclose(natural[[0, 1, 7]], [0.9, 0.09, 0.01])
        equal = class_sampling_probabilities(labels, 1)
        np.testing.assert_allclose(equal[[0, 1, 7]], [1 / 3] * 3)
        root = class_sampling_probabilities(labels, 0.5)
        # Square root: the rare class is drawn far more often than its 1% share,
        # but still less often than the common class.
        self.assertGreater(root[7], 5 * natural[7])
        self.assertLess(root[7], root[1])
        self.assertLess(root[1], root[0])
        self.assertEqual(root[2], 0)  # absent classes are never drawn
        np.testing.assert_allclose(root.sum(), 1)
        with self.assertRaises(ValueError):
            class_sampling_probabilities(labels, 1.5)

    def test_original_labels_map_onto_the_eight_categories(self):
        names = ann_target_names()
        self.assertEqual(len(names), 34)
        membership = category_membership()
        self.assertEqual(membership.shape, (34, 8))
        np.testing.assert_array_equal(membership.sum(axis=1), 1)  # every label has one category
        np.testing.assert_array_equal(membership.sum(axis=0),
                                      [len(LABEL_GROUPS[category]) for category in CLASSES])
        labels = np.array([b"SqlInjection", b"BenignTraffic", b"XSS", b"DDoS-ICMP_Flood"], dtype="S23")
        targets = training_targets({"label": labels, "y": np.array([6, 0, 6, 3], dtype=np.int8)})
        self.assertEqual([names[code] for code in targets],
                         ["SqlInjection", "BenignTraffic", "XSS", "DDoS-ICMP_Flood"])
        # Summing the label probabilities gives the category probability.
        scores = np.zeros((1, 34), dtype=np.float32)
        scores[0, names.index("SqlInjection")], scores[0, names.index("XSS")] = 0.3, 0.2
        scores[0, names.index("BenignTraffic")] = 0.5
        np.testing.assert_allclose(category_scores(scores)[0, [0, 6]], [0.5, 0.5])
        with patch("training.utils.ANN_TARGETS", "categories"):
            self.assertEqual(ann_target_names(), CLASSES)
            np.testing.assert_array_equal(category_membership(), np.eye(8))
            np.testing.assert_array_equal(training_targets({"y": np.array([6, 0], dtype=np.int8)}), [6, 0])
        with patch("training.utils.ANN_TARGETS", "something"), self.assertRaises(ValueError):
            ann_target_names()

    def test_normalized_anomaly_score_puts_features_on_the_same_footing(self):
        original = np.array([[0.0, 0.0], [0.0, 0.0]])
        rebuilt = np.array([[3.0, 0.1], [0.3, 1.0]])  # row 0 misses the noisy feature, row 1 the precise one
        plain = reconstruction_errors(original, rebuilt)
        self.assertGreater(plain[0], plain[1])
        # Feature 0 is always rebuilt roughly on benign traffic (typical squared error 9),
        # feature 1 precisely (0.01): the same deviations now rank the other way round.
        scaled = reconstruction_errors(original, rebuilt, scale=[9.0, 0.01])
        np.testing.assert_allclose(scaled, [(9 / 9 + 0.01 / 0.01) / 2, (0.09 / 9 + 1 / 0.01) / 2])
        self.assertGreater(scaled[1], scaled[0])

        self.assertIsNone(saved_error_scale({}, 2))
        np.testing.assert_array_equal(saved_error_scale({"feature_error_scale": [9.0, 0.01]}, 2), [9.0, 0.01])
        for bad in ([1.0], [1.0, 0.0], [1.0, float("nan")]):
            with self.assertRaises(ValueError):
                saved_error_scale({"feature_error_scale": bad}, 2)

        # The scale is the mean squared benign error per feature, with a floor for
        # features the autoencoder rebuilds perfectly.
        benign = np.array([[1.0, 5.0], [3.0, 5.0]], dtype=np.float32)
        model = lambda values: np.column_stack([np.zeros(len(values)), values[:, 1]])
        np.testing.assert_allclose(feature_error_scale(model, benign, floor=1e-3), [(1 + 9) / 2, 1e-3])

        # The threshold applies to the scaled score: only the second row is an anomaly with it.
        ann = lambda values: np.tile(np.array([[0.93, 0.01, 0.01, 0.01, 0.01, 0.01, 0.01, 0.01]]), (len(values), 1))
        autoencoder = lambda values: rebuilt
        _, anomaly, _, _ = hybrid_outputs(autoencoder, ann, original, 10.0, 8, error_scale=[9.0, 0.01])
        self.assertEqual(anomaly.tolist(), [False, True])
        _, anomaly, _, _ = hybrid_outputs(autoencoder, ann, original, 10.0, 8)
        self.assertEqual(anomaly.tolist(), [False, False])

    def test_autoencoder_selection_averages_over_attack_categories(self):
        # RECON always scores above benign traffic; DOS sits in the middle of the benign range.
        truth = np.r_[np.zeros(1000), np.ones(10), np.full(10, 2)].astype(int)
        errors = np.r_[np.linspace(0, 1, 1000), np.full(10, 5.0), np.full(10, 0.5)]
        separation = separation_by_category(errors, truth)
        self.assertEqual(set(separation), {"RECON", "DOS"})
        self.assertEqual(separation["RECON"], 1.0)
        self.assertAlmostEqual(separation["DOS"], 0.5, places=2)
        with self.assertRaises(ValueError):
            separation_by_category(errors[truth != 0], truth[truth != 0])

        candidates = [
            {"name": "a", "scores": {"mse": {"auc_by_category": {"DDOS": 1.0, "WEB": 0.5, "MALWARE": 0.6}},
                                     "normalized_mse": {"auc_by_category": {"DDOS": 0.8, "WEB": 0.75, "MALWARE": 0.6}}}},
            {"name": "b", "scores": {"mse": {"auc_by_category": {"DDOS": 0.95, "WEB": 0.55, "MALWARE": 1.0}}}},
        ]
        # Averaged over categories: a/mse 0.70, a/normalized 0.717, b/mse 0.833.
        self.assertEqual(select_autoencoder(candidates)["name"], "b")
        # Without MALWARE (held out in the unknown-attack test): 0.75, 0.775, 0.75.
        choice = select_autoencoder(candidates, without="MALWARE")
        self.assertEqual((choice["name"], choice["score"]), ("a", "normalized_mse"))
        self.assertAlmostEqual(choice["selection"], 0.775)
        with self.assertRaises(ValueError):
            select_autoencoder([])

    def test_outcome_table_separates_attack_unclassified_and_normal(self):
        truth = np.array([0, 0, 0, 0, 2, 2, 2, 6])
        anomaly = np.array([False, True, True, False, True, True, False, True])  # stage 1
        final = np.array([0, 0, 2, 0, 2, 0, 0, 0])                               # stage 2 on the anomalies
        table = outcome_table(truth, final, anomaly)
        self.assertEqual(table["by_class"]["BENIGN"],
                         {"rows": 4, "attack": 0.25, "unclassified_anomaly": 0.25, "normal": 0.5})
        dos = table["by_class"]["DOS"]
        self.assertEqual((dos["rows"], dos["attack"], dos["unclassified_anomaly"], dos["normal"]),
                         (3, 1 / 3, 1 / 3, 1 / 3))
        self.assertEqual(table["by_class"]["WEB"]["unclassified_anomaly"], 1.0)
        self.assertEqual(table["benign_not_normal"], 0.5)
        self.assertEqual(table["all_attacks"]["rows"], 4)
        self.assertNotIn("RECON", table["by_class"])

    def test_two_stage_point_reports_what_each_stage_loses(self):
        truth = np.array([0, 0, 0, 0, 2, 2, 2, 2])
        errors = np.array([0.1, 0.2, 0.9, 0.8, 0.9, 0.9, 0.1, 0.9])
        ann = np.array([0, 2, 2, 0, 2, 0, 2, 3])  # the ANN's category for every row
        point = two_stage_point(errors, ann, truth, 0.5)
        self.assertEqual(point["benign_called_anomalous"], 0.5)     # rows 2 and 3
        self.assertEqual(point["benign_reported_as_attack"], 0.25)  # row 2 only; row 1 is normal
        self.assertEqual(point["attacks_called_normal"], 0.25)      # row 6, although the ANN knew it
        self.assertEqual(point["attacks_not_reported"], 0.5)        # rows 5 (ANN says BENIGN) and 6
        self.assertEqual(point["accuracy"], 4 / 8)                  # rows 0, 1, 3 and 4
        # With no row below the threshold the result is the ANN on its own.
        self.assertEqual(two_stage_point(errors, ann, truth, 0.0)["benign_reported_as_attack"], 0.5)

    def test_macro_f1_gives_every_class_the_same_weight(self):
        truth = np.r_[np.zeros(98), [6, 6]].astype(int)
        misses_rare = np.zeros(100, dtype=int)
        scores = f1_by_class(truth, misses_rare)
        self.assertAlmostEqual(scores[0], 2 * 98 / (98 + 100))
        self.assertEqual(scores[6], 0)
        probabilities = np.full((100, 8), 0.01)
        probabilities[:, 0] = 0.93
        report = validation_report(probabilities, truth)
        # Accuracy looks excellent while macro-F1 exposes the missed class.
        self.assertEqual(report["val_accuracy"], 0.98)
        self.assertLess(report["val_macro_f1"], 0.13)
        self.assertEqual(report["val_benign_false_positive_rate"], 0)
        self.assertTrue(np.isfinite(report["val_loss"]))

    def test_alert_threshold_keeps_the_benign_false_positive_rate_inside_the_target(self):
        generator = np.random.default_rng(7)
        benign = generator.beta(1, 12, 5000)
        for target in (0.005, 0.02, 0.05):
            threshold = attack_threshold_for(benign, target)
            rate = (benign > threshold).mean()
            self.assertLessEqual(rate, target)
            self.assertGreater(rate, target - 0.001)
        self.assertEqual((benign > attack_threshold_for(benign, 0.00001)).sum(), 0)

    def test_decision_rule_and_recorded_operating_points(self):
        # Row 0 benign and confident; row 1 benign but borderline; rows 2-3 attacks.
        scores = np.array([
            [0.97, 0.01, 0.01, 0.01, 0, 0, 0, 0],
            [0.40, 0.35, 0.25, 0.00, 0, 0, 0, 0],
            [0.05, 0.15, 0.80, 0.00, 0, 0, 0, 0],
            [0.30, 0.60, 0.10, 0.00, 0, 0, 0, 0],
        ])
        self.assertEqual(decide_categories(scores).tolist(), [0, 0, 2, 1])
        # 1 - P(BENIGN) is 0.03, 0.60, 0.95, 0.70. A low threshold changes nothing: row 1 stays
        # BENIGN because BENIGN is its highest score. The threshold only removes alerts.
        self.assertEqual(decide_categories(scores, 0.0).tolist(), [0, 0, 2, 1])
        self.assertEqual(decide_categories(scores, 0.5).tolist(), [0, 0, 2, 1])
        # Strict comparison: 0.70 is not above 0.70.
        self.assertEqual(decide_categories(scores, 0.7).tolist(), [0, 0, 2, 0])
        self.assertEqual(decide_categories(scores, 0.69).tolist(), [0, 0, 2, 1])
        self.assertEqual(decide_categories(scores, 0.96).tolist(), [0, 0, 0, 0])
        for threshold in (0.0, 0.3, 0.69, 0.9):
            kept = decide_categories(scores, threshold)
            self.assertTrue(((kept == 0) | (kept == decide_categories(scores))).all())

        generator = np.random.default_rng(11)
        truth = np.r_[np.zeros(2000), np.ones(300), np.full(300, 2)].astype(int)
        attack_probability = np.r_[generator.beta(1, 9, 2000), generator.beta(6, 2, 600)]
        table = np.zeros((2600, 8))
        table[:, 0] = 1 - attack_probability
        table[np.arange(2600), np.where(truth == 0, 1, truth)] = attack_probability
        decision = ann_decision(table, truth, rule="target_fpr", target=0.02, candidates=(0.01, 0.05))
        self.assertEqual(decision["rule"], "attack_probability_threshold")
        self.assertEqual(decision["selected_point"], "target_fpr_0.02")
        self.assertEqual(set(decision["operating_points"]),
                         {"argmax", "target_fpr_0.01", "target_fpr_0.02", "target_fpr_0.05"})
        points = decision["operating_points"]
        self.assertLessEqual(points["target_fpr_0.02"]["false_positive_rate"], 0.02)
        # A stricter false-alarm budget cannot miss fewer attacks.
        self.assertGreaterEqual(points["target_fpr_0.01"]["missed_attack_rate"],
                                points["target_fpr_0.05"]["missed_attack_rate"])
        self.assertEqual(decision["attack_threshold"], points["target_fpr_0.02"]["attack_threshold"])
        metadata = {"model_training_config": {"ann": {"decision": decision}}}
        self.assertEqual(saved_attack_threshold(metadata), decision["attack_threshold"])

        plain = ann_decision(table, truth, rule="argmax")
        self.assertIsNone(plain["attack_threshold"])
        self.assertIsNone(saved_attack_threshold({"model_training_config": {"ann": {"decision": plain}}}))
        self.assertIsNone(saved_attack_threshold({}))  # bundles up to final-02
        with self.assertRaises(ValueError):
            saved_attack_threshold({"model_training_config": {"ann": {"decision": {
                "rule": "attack_probability_threshold", "comparison": ">", "attack_threshold": 1.5}}}})
        with self.assertRaises(ValueError):
            ann_decision(table[truth == 0], truth[truth == 0])

    def test_signed_log_transform_is_monotonic_and_defined_everywhere(self):
        values = np.array([[-1e6, -1.0, 0.0, 1.0, 1e9]], dtype=np.float32)
        compressed = compress_features(values, "signed_log1p_standard")
        self.assertTrue(np.isfinite(compressed).all())
        self.assertTrue((np.diff(compressed[0]) > 0).all())
        np.testing.assert_allclose(compressed[0, [1, 2, 3]], [-np.log(2), 0, np.log(2)])
        self.assertIs(compress_features(values, "standard"), values)
        with self.assertRaises(ValueError):
            compress_features(values, "unknown")

    def test_predictor_applies_the_saved_transform_and_alert_threshold(self):
        scaler = StandardScaler().fit(compress_features(np.array([[0.0], [99.0]]), "signed_log1p_standard"))
        processor = Preprocessor(("only",), scaler, "signed_log1p_standard")
        np.testing.assert_allclose(processor.transform({"only": 99.0}), [[1.0]], atol=1e-6)

        def classify(values):
            output = np.zeros((len(values), 8), dtype=np.float32)
            output[:, 0], output[:, 3] = 0.3, 0.7  # DDOS is the top score on every row
            return output

        # The scaled value is about -0.70, so an autoencoder that returns zeros has error 0.49.
        autoencoder = lambda values: np.zeros_like(values)
        normal = Predictor(processor, autoencoder, classify, CLASSES, 1.0).predict({"only": 1.0})
        self.assertEqual((normal["traffic_status"], normal["predicted_category"]), ("NORMAL", "BENIGN"))
        argmax = Predictor(processor, autoencoder, classify, CLASSES, 0.1)
        self.assertEqual(argmax.predict({"only": 1.0})["predicted_category"], "DDOS")
        # An optional attack threshold above 1 - P(BENIGN) = 0.7 leaves the anomaly unnamed.
        cautious = Predictor(processor, autoencoder, classify, CLASSES, 0.1, attack_threshold=0.8)
        result = cautious.predict({"only": 1.0})
        self.assertEqual((result["traffic_status"], result["predicted_category"], result["detection_status"]),
                         ("ANOMALY", "BENIGN", "Unclassified anomaly requiring investigation"))
        self.assertAlmostEqual(result["confidence"], 0.3, places=6)  # probability of the reported category
        with self.assertRaises(ValueError):
            Predictor(processor, autoencoder, classify, CLASSES, 1.0, attack_threshold=2)


class EvaluationTests(unittest.TestCase):
    def test_threshold_objective_and_equality_rule(self):
        threshold = threshold_candidates(np.array([0, 1, 1, 2, 2, 3], dtype=float),
                                         np.array([False, False, False, True, True, True]))
        self.assertGreaterEqual(threshold["value"], 1)
        self.assertLess(threshold["value"], 2)
        self.assertEqual(threshold["f1"], 1)
        self.assertEqual(threshold["false_positive_rate"], 0)
        self.assertEqual(len(threshold["benign_percentiles"]), 5)
        self.assertEqual((threshold["objective"], threshold["selected_point"]), ("balanced", "balanced"))
        self.assertEqual(threshold["balanced_accuracy"], 1)
        self.assertEqual((threshold["role"], threshold["decision_rule"]), ("gate", "two_stage"))
        self.assertEqual(set(threshold["operating_points"]), {"balanced", "f1_max", "target_fpr"})
        by_f1 = threshold_candidates(np.array([0, 1, 1, 2, 2, 3], dtype=float),
                                     np.array([False, False, False, True, True, True]), objective="f1")
        self.assertEqual((by_f1["objective"], by_f1["selected_point"], by_f1["value"]),
                         ("f1", "f1_max", threshold["value"]))

    def test_balanced_threshold_counts_every_attack_category_equally(self):
        # 1,000 benign rows spread over 0..1, 1,000 DDOS rows far above them and
        # 10 WEB rows in the upper part of the benign range.
        errors = np.r_[np.linspace(0, 1, 1000), np.full(1000, 10.0), np.full(10, 0.6)]
        truth = np.r_[np.zeros(1000), np.full(1000, 3), np.full(10, 6)].astype(int)
        # Pooled attack rows: ten WEB rows hardly count, so the threshold clears all benign rows.
        pooled = threshold_candidates(errors, truth != 0)
        self.assertEqual(pooled["value"], 1.0)
        self.assertEqual(pooled["detected_by_category"], {"ATTACK": 1000 / 1010})
        # Per category: missing WEB halves the attack side, so the threshold moves below it
        # and accepts benign false alarms to catch the rare category.
        by_category = threshold_candidates(errors, truth != 0, categories=truth)
        self.assertLess(by_category["value"], 0.6)
        self.assertEqual(by_category["detected_by_category"], {"DDOS": 1.0, "WEB": 1.0})
        self.assertAlmostEqual(by_category["false_positive_rate"], 0.4)
        self.assertAlmostEqual(by_category["balanced_accuracy"], 0.8)
        # The anomaly-F1 choice on the same rows ignores WEB, as it did up to final-02.
        self.assertEqual(by_category["operating_points"]["f1_max"]["detected_by_category"]["WEB"], 0.0)
        with self.assertRaisesRegex(ValueError, "same rows"):
            threshold_candidates(errors, truth != 0, categories=np.zeros_like(truth))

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
        self.assertEqual(tighter["objective"], "balanced")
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

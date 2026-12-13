"""Tests for the limits learned from a network's own normal traffic (no capture, no TensorFlow)."""

import json
import sqlite3
import sys
import tempfile
import unittest
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import Mock

import numpy as np
from sklearn.preprocessing import StandardScaler

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.app import create_app  # noqa: E402
from backend.config import Settings  # noqa: E402
from backend.database import db  # noqa: E402
from backend.detection.live_monitor import LEARNED_LIMIT  # noqa: E402
from backend.detection.local_baseline import (  # noqa: E402
    DEFAULT_SECONDS, MARGIN, MINIMUM_BATCHES, LocalBaseline, conversation_name)
from backend.detection.predictor import Predictor  # noqa: E402
from backend.detection.preprocessing import Preprocessor  # noqa: E402
from backend.routes.auth import reset_login_throttle  # noqa: E402

NAMES = ("flow_duration", "Number", "IAT", "TCP", "Tot sum", "Duration")
CLASSES = ("BENIGN", "RECON", "DOS", "DDOS", "MITM", "MALWARE", "WEB", "BRUTEFORCE")
MODEL = {"run_id": "test-run", "autoencoder": "abc", "threshold": 1.0}
SENSOR, PANEL, GATEWAY, STRANGER = "10.0.0.11", "10.0.0.14", "10.0.0.1", "10.0.0.66"


class FakeClock:
    def __init__(self, now=1_000_000.0):
        self.now = now

    def __call__(self):
        return self.now


class LearningTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / "live_baseline.json"
        self.clock = FakeClock()
        self.baseline = LocalBaseline(self.path, clock=self.clock)

    def learn(self, scores_by_conversation, seconds=60, model=MODEL):
        self.baseline.start(seconds, model, origin="simulated", interface="Loopback")
        for (first, second), scores in scores_by_conversation.items():
            for score in scores:
                self.baseline.observe(first, second, score, model)
        self.clock.now += seconds
        return self.baseline.tick()

    def test_each_conversation_gets_its_own_limit_above_its_normal_scores(self):
        self.assertEqual(self.baseline.status(MODEL)["state"], "none")
        sensor = [3.0 + 0.01 * step for step in range(40)]          # 3.00 ... 3.39
        panel = [1100.0 + step for step in range(40)]               # 1100 ... 1139
        learned = self.learn({(SENSOR, GATEWAY): sensor, (PANEL, GATEWAY): panel})

        self.assertEqual(set(learned["conversations"]), {conversation_name(SENSOR, GATEWAY),
                                                         conversation_name(PANEL, GATEWAY)})
        self.assertAlmostEqual(self.baseline.limit(SENSOR, GATEWAY, MODEL),
                               MARGIN * float(np.percentile(sensor, 99)))
        self.assertAlmostEqual(self.baseline.limit(PANEL, GATEWAY, MODEL),
                               MARGIN * float(np.percentile(panel, 99)))
        # Both directions of a conversation share one limit; another device has none.
        self.assertEqual(self.baseline.limit(GATEWAY, SENSOR, MODEL), self.baseline.limit(SENSOR, GATEWAY, MODEL))
        self.assertIsNone(self.baseline.limit(STRANGER, GATEWAY, MODEL))

        status = self.baseline.status(MODEL)
        self.assertEqual(status["state"], "active")
        self.assertEqual(status["learned"]["origin"], "simulated")
        self.assertEqual([entry["batches"] for entry in status["learned"]["conversations"]], [40, 40])

    def test_a_limit_is_never_below_the_bundle_threshold(self):
        self.learn({(SENSOR, GATEWAY): [0.1] * 30})
        self.assertEqual(self.baseline.limit(SENSOR, GATEWAY, MODEL), MODEL["threshold"])

    def test_too_few_batches_teach_nothing_about_that_conversation(self):
        self.learn({(SENSOR, GATEWAY): [3.0] * 30, (PANEL, GATEWAY): [900.0] * (MINIMUM_BATCHES - 1)})
        self.assertIsNotNone(self.baseline.limit(SENSOR, GATEWAY, MODEL))
        self.assertIsNone(self.baseline.limit(PANEL, GATEWAY, MODEL))
        listed = {entry["name"]: entry for entry in self.baseline.status(MODEL)["learned"]["conversations"]}
        self.assertIsNone(listed[conversation_name(PANEL, GATEWAY)]["limit"])

    def test_scores_after_the_period_are_not_learned_and_silence_still_finishes_it(self):
        self.baseline.start(60, MODEL)
        for _ in range(20):
            self.baseline.observe(SENSOR, GATEWAY, 3.0, MODEL)
        status = self.baseline.status(MODEL)
        self.assertEqual((status["state"], status["learning"]["batches"], status["learning"]["seconds_left"]),
                         ("learning", 20, 60))
        self.assertIsNone(self.baseline.tick())                      # not over yet
        self.clock.now += 61
        self.baseline.observe(SENSOR, GATEWAY, 500.0, MODEL)         # an attack after learning ended
        self.assertEqual(self.baseline.status(MODEL)["state"], "active")
        self.assertAlmostEqual(self.baseline.limit(SENSOR, GATEWAY, MODEL), MARGIN * 3.0)

    def test_limits_survive_a_restart_but_not_another_model(self):
        self.learn({(SENSOR, GATEWAY): [3.0] * 30})
        self.assertTrue(self.path.is_file())
        restarted = LocalBaseline(self.path, clock=self.clock)
        self.assertAlmostEqual(restarted.limit(SENSOR, GATEWAY, MODEL), 4.5)

        other_model = {**MODEL, "autoencoder": "another file"}
        self.assertIsNone(restarted.limit(SENSOR, GATEWAY, other_model))
        self.assertEqual(restarted.status(other_model)["state"], "stale")
        self.assertEqual(restarted.status(None)["state"], "stale")   # no model loaded: nothing is applied

    def test_a_period_that_teaches_nothing_keeps_the_earlier_limits(self):
        self.learn({(SENSOR, GATEWAY): [3.0] * 30})
        self.assertIsNone(self.learn({(SENSOR, GATEWAY): [9.0] * 3}))
        self.assertAlmostEqual(self.baseline.limit(SENSOR, GATEWAY, MODEL), 4.5)
        self.assertIn("Nothing was learned", self.baseline.status(MODEL)["message"])

    def test_cancel_and_forget(self):
        self.learn({(SENSOR, GATEWAY): [3.0] * 30})
        self.baseline.start(60, MODEL)
        with self.assertRaisesRegex(RuntimeError, "already being learned"):
            self.baseline.start(60, MODEL)
        self.assertTrue(self.baseline.cancel())
        self.assertFalse(self.baseline.cancel())
        self.assertAlmostEqual(self.baseline.limit(SENSOR, GATEWAY, MODEL), 4.5)   # earlier limits stay

        self.assertTrue(self.baseline.forget())
        self.assertIsNone(self.baseline.limit(SENSOR, GATEWAY, MODEL))
        self.assertFalse(self.path.exists())
        self.assertEqual(self.baseline.status(MODEL)["state"], "none")

    def test_learning_time_and_saved_file_are_validated(self):
        for seconds in (5, 100_000, "soon"):
            with self.assertRaises(ValueError):
                self.baseline.start(seconds, MODEL)
        self.path.write_text("{not json", encoding="utf-8")
        damaged = LocalBaseline(self.path)
        self.assertEqual(damaged.status(MODEL)["state"], "none")
        self.assertIn("could not be read", damaged.status(MODEL)["message"])


class ThresholdPerRecordTests(unittest.TestCase):
    """The predictor applies the two-stage rule with a threshold given per record."""

    def setUp(self):
        processor = Preprocessor(("first", "second"), StandardScaler().fit([[-1, -1], [1, 1]]))
        self.ann = Mock(side_effect=lambda values: np.tile(
            np.eye(8, dtype=np.float32)[2], (len(values), 1)))       # every anomaly is named DOS
        # The autoencoder stub rebuilds nothing, so the error of a row is the mean of its squares.
        self.predictor = Predictor(processor, Mock(side_effect=np.zeros_like), self.ann, CLASSES, 1.0)
        self.records = [{"first": 2.0, "second": 2.0},               # error 4
                        {"first": 2.0, "second": 2.0},               # error 4
                        {"first": 0.5, "second": 0.5}]               # error 0.25

    def test_a_record_at_or_below_its_own_threshold_is_normal_and_skips_the_ann(self):
        results = self.predictor.predict_batch(self.records, thresholds=[4.0, 3.9, 0.2])
        self.assertEqual([result["traffic_status"] for result in results], ["NORMAL", "ANOMALY", "ANOMALY"])
        self.assertEqual([result["detection_threshold"] for result in results], [4.0, 3.9, 0.2])
        self.assertEqual([result["ann_executed"] for result in results], [False, True, True])
        self.assertEqual(self.ann.call_args.args[0].shape[0], 2)     # the ANN saw the two anomalies only
        self.assertEqual(results[0]["predicted_category"], "BENIGN")
        self.assertIsNone(results[0]["class_probabilities"])

        default = self.predictor.predict_batch(self.records)
        self.assertEqual([result["traffic_status"] for result in default], ["ANOMALY", "ANOMALY", "NORMAL"])
        self.assertEqual({result["detection_threshold"] for result in default}, {1.0})

    def test_thresholds_must_match_the_records(self):
        for thresholds in ([1.0], [1.0, 1.0, -1.0], [1.0, float("nan"), 1.0]):
            with self.assertRaisesRegex(ValueError, "threshold per record"):
                self.predictor.predict_batch(self.records, thresholds=thresholds)


class ScoredBySize:
    """Stands in for the models: the reconstruction error of a window is its bytes / 240."""

    def __init__(self):
        self.preprocessor = Preprocessor(
            NAMES, StandardScaler().fit([[0.0] * len(NAMES), [1.0] * len(NAMES)]))
        self.classes = CLASSES
        self.threshold = 1.0
        self.batch_size = 2

    def predict_batch(self, frame, thresholds=None):
        self.preprocessor.transform(frame)
        thresholds = [self.threshold] * len(frame) if thresholds is None else thresholds
        results = []
        for (_, row), threshold in zip(frame.iterrows(), thresholds):
            error = float(row["Tot sum"]) / 240.0
            anomaly = error > threshold
            results.append({
                "traffic_status": "ANOMALY" if anomaly else "NORMAL",
                "predicted_category": "DOS" if anomaly else "BENIGN",
                "detection_status": "Suspected intrusion" if anomaly else "Normal",
                "reconstruction_error": error, "detection_threshold": float(threshold),
                "ann_executed": anomaly, "confidence": 0.9 if anomaly else None,
                "inference_time_ms": 0.05,
                "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                **{key: row[key] for key in ("source_ip", "destination_ip", "protocol") if key in row},
            })
        return results


def window(source, destination, length=60):
    """Ten packets of one conversation; 60-byte packets score 2.5, 600-byte packets 25."""
    return [{"timestamp": 100.0 + index * 0.01, "source_ip": source if index % 2 == 0 else destination,
             "destination_ip": destination if index % 2 == 0 else source, "protocol_number": 6,
             "protocol": "TCP", "length": length, "header_length": 20, "ttl": 64,
             "src_port": 5000, "dst_port": 80, "flags": {}} for index in range(10)]


class MonitoringTests(unittest.TestCase):
    def setUp(self):
        reset_login_throttle()
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.settings = Settings()
        self.settings.database_path = Path(self.directory.name) / "test.sqlite3"
        self.settings.model_directory = Path(self.directory.name) / "models"
        self.settings.results_directory = Path(self.directory.name) / "results"
        app = create_app(settings=self.settings, predictor=ScoredBySize())
        app.config.update(TESTING=True)
        self.client = app.test_client()
        self.client.post("/api/auth/register", json={"username": "analyst", "password": "strongpass"})
        self.monitor = app.extensions["iiot"]["monitor"]
        self.monitor._origin = "simulated"
        self.monitor._operator_id = db.find_user(self.settings.database_path, "analyst")["id"]
        self.clock = FakeClock()
        self.monitor.baseline = LocalBaseline(self.settings.baseline_path, clock=self.clock)

    def capture(self, source, destination=GATEWAY, length=60):
        """Pass one captured window through the monitor and return how it was stored."""
        self.monitor._handle_window(window(source, destination, length), source, destination)
        self.assertIsNone(self.monitor.status()["last_error"])
        # closing(): sqlite3's own context manager commits but keeps the file open.
        with closing(sqlite3.connect(self.settings.database_path)) as con:
            status, threshold, detail = con.execute(
                "SELECT traffic_status, threshold, detail_json FROM detections ORDER BY id DESC LIMIT 1").fetchone()
        return status, threshold, json.loads(detail)

    def test_learning_needs_a_running_capture(self):
        response = self.client.post("/api/monitoring/baseline/learn", json={"seconds": 60})
        self.assertEqual(response.status_code, 400)
        self.assertIn("Start a capture first", response.get_json()["error"])
        self.assertEqual(self.client.get("/api/monitoring/status").get_json()["baseline"]["state"], "none")

    def test_normal_traffic_is_normal_after_learning_and_an_attack_still_stands_out(self):
        # Before learning the bundle threshold (1.0) flags this network's ordinary windows (2.5).
        self.assertEqual(self.capture(SENSOR)[:2], ("ANOMALY", 1.0))

        self.monitor._status["running"] = True
        response = self.client.post("/api/monitoring/baseline/learn", json={"seconds": 60})
        self.assertEqual(response.status_code, 202)
        self.assertEqual(response.get_json()["state"], "learning")
        for _ in range(MINIMUM_BATCHES + 2):
            self.assertEqual(self.capture(SENSOR)[0], "ANOMALY")     # still the bundle threshold
        self.capture(PANEL)                                          # one batch: too few to learn from
        self.clock.now += 61
        self.monitor.baseline.tick()

        baseline = self.client.get("/api/monitoring/status").get_json()["baseline"]
        self.assertEqual(baseline["state"], "active")
        limits = {entry["name"]: entry["limit"] for entry in baseline["learned"]["conversations"]}
        self.assertEqual(limits, {conversation_name(SENSOR, GATEWAY): MARGIN * 2.5,
                                  conversation_name(PANEL, GATEWAY): None})

        status, threshold, detail = self.capture(SENSOR)             # ordinary traffic of a learned device
        self.assertEqual((status, threshold), ("NORMAL", MARGIN * 2.5))
        self.assertEqual(detail["threshold_source"], LEARNED_LIMIT)
        self.assertEqual(self.capture(SENSOR, length=600)[0], "ANOMALY")   # ten times the bytes: error 25
        # A device that was not learned, or not learned enough, keeps the bundle threshold.
        for device in (STRANGER, PANEL):
            status, threshold, detail = self.capture(device)
            self.assertEqual((status, threshold), ("ANOMALY", 1.0))
            self.assertNotIn("threshold_source", detail)
        devices = {device["address"]: device
                   for device in self.client.get("/api/monitoring/status").get_json()["traffic"]["devices"]}
        self.assertEqual(devices[STRANGER]["last_result"], "attack")

        forgotten = self.client.post("/api/monitoring/baseline/forget").get_json()
        self.assertEqual(forgotten["state"], "none")
        self.assertEqual(self.capture(SENSOR)[:2], ("ANOMALY", 1.0))

    def test_learning_can_be_cancelled(self):
        self.monitor._status["running"] = True
        self.client.post("/api/monitoring/baseline/learn", json={})
        learning = self.client.get("/api/monitoring/status").get_json()["baseline"]
        self.assertEqual((learning["state"], learning["learning"]["seconds"]), ("learning", DEFAULT_SECONDS))
        cancelled = self.client.post("/api/monitoring/baseline/cancel").get_json()
        self.assertEqual(cancelled["state"], "none")
        self.assertEqual(self.client.post("/api/monitoring/baseline/learn", json={"seconds": 1}).status_code, 400)


if __name__ == "__main__":
    unittest.main()

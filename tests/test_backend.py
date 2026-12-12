"""Backend application tests with a stub predictor (no TensorFlow, no real models)."""

import csv
import io
import os
import re
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path

os.environ.setdefault("IIOT_SECRET_KEY", "test-secret-key")

from backend.app import create_app  # noqa: E402
from backend.config import Settings  # noqa: E402
from backend.database import db  # noqa: E402
from backend.detection.feature_extraction import extract_features, to_schema  # noqa: E402
from backend.detection.live_monitor import LiveMonitor  # noqa: E402
from backend.routes.auth import reset_login_throttle  # noqa: E402
from backend.detection.preprocessing import Preprocessor  # noqa: E402
from sklearn.preprocessing import StandardScaler  # noqa: E402

NAMES = ("flow_duration", "Number", "IAT", "TCP", "Tot sum", "Duration")
CLASSES = ("BENIGN", "RECON", "DOS", "DDOS", "MITM", "MALWARE", "WEB", "BRUTEFORCE")


class StubPredictor:
    """Deterministic stand-in for `Predictor` following the same public surface."""

    def __init__(self):
        self.preprocessor = Preprocessor(
            NAMES, StandardScaler().fit([[0.0] * len(NAMES), [1.0] * len(NAMES)]))
        self.classes = CLASSES
        self.threshold = 1.0
        self.batch_size = 2

    def predict_batch(self, frame):
        """Two-stage results: an error above the threshold is an anomaly, which the ANN names DOS."""
        self.preprocessor.transform(frame)  # same schema validation as the real predictor
        results = []
        for _, row in frame.iterrows():
            error = 2.5 if float(row["Number"]) > 10 else 0.2
            anomaly = error > self.threshold
            category = 2 if anomaly else 0
            scores = [0.02] * 8
            scores[category] = 0.86
            results.append({
                "record_id": row.get("record_id"),
                "traffic_status": "ANOMALY" if anomaly else "NORMAL",
                "predicted_category": CLASSES[category],
                "detection_status": "Suspected intrusion" if anomaly else "Normal",
                "reconstruction_error": error,
                "detection_threshold": self.threshold,
                # The ANN runs on anomalies only, so a normal row has no ANN output.
                "ann_executed": anomaly,
                "confidence": 0.86 if anomaly else None,
                "class_probabilities": dict(zip(CLASSES, scores)) if anomaly else None,
                "inference_time_ms": 0.05,
                "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                **{key: row[key] for key in ("source_ip", "destination_ip", "protocol")
                   if key in row and row[key] == row[key]},
            })
        return results


def build_app():
    directory = tempfile.TemporaryDirectory()
    settings = Settings()
    settings.database_path = Path(directory.name) / "test.sqlite3"
    settings.model_directory = Path(directory.name) / "models"
    settings.results_directory = Path(directory.name) / "results"
    settings.max_upload_rows = 1000
    app = create_app(settings=settings, predictor=StubPredictor())
    app.config.update(TESTING=True)
    return app, directory


def csv_bytes(rows, columns=NAMES):
    header = ",".join(columns) + ",source_ip,protocol\n"
    body = "".join(",".join(str(value) for value in row) + ",10.0.0.1,TCP\n" for row in rows)
    return (header + body).encode()


class BackendTests(unittest.TestCase):
    def setUp(self):
        reset_login_throttle()
        self.app, self.directory = build_app()
        self.addCleanup(self.directory.cleanup)
        self.client = self.app.test_client()

    def register(self, username="analyst", password="strongpass"):
        return self.client.post("/api/auth/register",
                                json={"username": username, "password": password})

    def test_pages_and_auth_lifecycle(self):
        self.assertEqual(self.client.get("/login").status_code, 200)
        self.assertEqual(self.client.get("/dashboard").status_code, 302)
        self.assertEqual(self.client.get("/api/dashboard").status_code, 401)

        response = self.register()
        self.assertEqual(response.status_code, 201)
        self.assertEqual(self.register().status_code, 400)
        self.assertEqual(self.client.get("/dashboard").status_code, 200)
        # Attack History was merged into the detection page; the old address redirects.
        self.assertEqual(self.client.get("/detection").status_code, 200)
        merged = self.client.get("/history")
        self.assertEqual(merged.status_code, 302)
        self.assertTrue(merged.headers["Location"].endswith("/detection"))

        self.client.post("/api/auth/logout")
        self.assertEqual(self.client.get("/api/dashboard").status_code, 401)
        self.assertEqual(self.client.post("/api/auth/login",
                                          json={"username": "analyst", "password": "wrong"}).status_code, 401)
        self.assertEqual(self.client.post("/api/auth/login",
                                          json={"username": "analyst", "password": "strongpass"}).status_code, 200)

    def test_repeated_failed_logins_are_throttled(self):
        self.register()
        self.client.post("/api/auth/logout")
        for _ in range(self.app.extensions["iiot"]["settings"].login_max_attempts):
            self.assertEqual(self.client.post(
                "/api/auth/login", json={"username": "analyst", "password": "wrong"}
            ).status_code, 401)

        blocked = self.client.post("/api/auth/login",
                                   json={"username": "analyst", "password": "strongpass"})
        self.assertEqual(blocked.status_code, 429)
        self.assertIn("Retry-After", blocked.headers)
        self.assertFalse(blocked.get_json()["error"].startswith("Invalid"))

        # A successful sign-in is also refused while the lockout is active.
        self.assertEqual(self.client.get("/api/dashboard").status_code, 401)

        # Clearing the counter (as a restart does) restores normal sign-in.
        reset_login_throttle()
        self.assertEqual(self.client.post(
            "/api/auth/login", json={"username": "analyst", "password": "strongpass"}
        ).status_code, 200)

    def test_short_password_and_bad_username_rejected(self):
        self.assertEqual(self.register(username="ab", password="strongpass").status_code, 400)
        self.assertEqual(self.register(username="valid_name", password="short").status_code, 400)

    def test_remember_me_extends_the_session_cookie(self):
        self.register()
        self.client.post("/api/auth/logout")
        plain = self.client.post(
            "/api/auth/login", json={"username": "analyst", "password": "strongpass"})
        self.client.post("/api/auth/logout")
        remembered = self.client.post(
            "/api/auth/login",
            json={"username": "analyst", "password": "strongpass", "remember": True})

        def cookie_lifetime(response):
            cookie = next(part for part in response.headers.getlist("Set-Cookie")
                          if part.startswith("session="))
            stamp = parsedate_to_datetime(re.search(r"Expires=([^;]+)", cookie).group(1))
            if stamp.tzinfo is None:
                stamp = stamp.replace(tzinfo=timezone.utc)
            return stamp - datetime.now(timezone.utc)

        self.assertLess(cookie_lifetime(plain), timedelta(days=1))
        self.assertGreater(cookie_lifetime(remembered), timedelta(days=29))

    def test_upload_predicts_stores_and_exports(self):
        self.register()
        payload = csv_bytes([[1, 5, 0, 1, 9, 64], [1, 20, 0, 1, 9, 64]])
        response = self.client.post(
            "/api/upload",
            data={"file": (io.BytesIO(payload), "sample.csv")},
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 201, response.get_data(as_text=True))
        body = response.get_json()
        self.assertEqual(body["rows"], 2)
        self.assertEqual(body["anomalies"], 1)
        self.assertEqual(body["attacks"], 1)
        self.assertEqual(body["category_counts"], {"BENIGN": 1, "DOS": 1})
        self.assertEqual(body["preview"][1]["predicted_category"], "DOS")
        self.assertEqual(body["preview"][1]["protocol"], "TCP")

        summary = self.client.get("/api/dashboard").get_json()["summary"]
        self.assertEqual((summary["total"], summary["normal"], summary["anomalous"],
                          summary["attacks"], summary["batches"]), (2, 1, 1, 1, 1))

        export = self.client.get(f"/api/batches/{body['batch_id']}/predictions.csv")
        self.assertEqual(export.status_code, 200)
        self.assertIn("predicted_category", export.get_data(as_text=True))
        self.assertEqual(len(self.client.get("/api/detections").get_json()["items"]), 2)

    def test_upload_rejects_bad_files(self):
        self.register()
        missing = self.client.post(
            "/api/upload",
            data={"file": (io.BytesIO(csv_bytes([[1, 5]], columns=("flow_duration", "Number"))), "partial.csv")},
            content_type="multipart/form-data",
        )
        self.assertEqual(missing.status_code, 400)
        self.assertIn("Missing required columns", missing.get_json()["error"])

        empty = self.client.post(
            "/api/upload",
            data={"file": (io.BytesIO(b"flow_duration,Number\n"), "empty.csv")},
            content_type="multipart/form-data",
        )
        self.assertEqual(empty.status_code, 400)

        wrong_type = self.client.post(
            "/api/upload",
            data={"file": (io.BytesIO(b"not csv"), "notes.txt")},
            content_type="multipart/form-data",
        )
        self.assertEqual(wrong_type.status_code, 400)

    def test_history_filters_and_csv_export_headers(self):
        self.register()
        payload = csv_bytes([[1, 20, 0, 1, 9, 64]])
        self.client.post("/api/upload", data={"file": (io.BytesIO(payload), "sample.csv")},
                         content_type="multipart/form-data")
        anomaly = self.client.get("/api/detections?status=ANOMALY").get_json()
        self.assertEqual(anomaly["total"], 1)
        self.assertEqual(self.client.get("/api/detections?status=NORMAL").get_json()["total"], 0)
        export = self.client.get("/api/detections/export.csv?category=DOS")
        self.assertEqual(export.status_code, 200)
        self.assertIn("DOS", export.get_data(as_text=True))
        # Exported times are shown in IST with an explicit offset, like the pages.
        exported = list(csv.DictReader(io.StringIO(export.get_data(as_text=True))))
        self.assertTrue(exported and all(row["detected_at"].endswith("+05:30") for row in exported))

    def test_dashboard_counts_anomaly_outcomes_and_buckets_prediction_hours(self):
        self.register()
        path = self.app.extensions["iiot"]["settings"].database_path
        empty = self.client.get("/api/dashboard").get_json()
        self.assertIsNone(empty["summary"]["anomaly_rate"])
        self.assertEqual(empty["activity"], {"bucket_seconds": 604800, "buckets": []})
        owner = db.find_user(path, "analyst")["id"]
        batch = db.create_batch(path, owner, "csv", "audit.csv")

        def record(gate, category, timestamp):
            return dict(traffic_status=gate, predicted_category=category, detection_status="fixture",
                        reconstruction_error=2.0, detection_threshold=1.0, timestamp=timestamp)

        db.insert_detections(path, batch, [
            record("NORMAL", "BENIGN", "2026-12-05T00:00:00+00:00"),
            record("NORMAL", "BENIGN", "2026-12-06T23:59:59.999999+00:00"),
            record("ANOMALY", "BENIGN", "2026-12-07T00:00:00+00:00"),
            record("ANOMALY", "DOS", "2026-12-07T00:30:00+00:00"),
        ])
        data = self.client.get("/api/dashboard").get_json()
        self.assertEqual(data["summary"]["anomaly_rate"], 0.5)
        self.assertEqual(data["summary"]["unclassified"], 1)
        self.assertEqual(data["attack_categories"], [{"category": "DOS", "count": 1}])
        # All time covers the span of the stored records (48.5 hours here), and the
        # smallest width that keeps the chart readable is one hour: 50 buckets.
        activity = data["activity"]
        self.assertEqual(activity["bucket_seconds"], 3600)
        self.assertEqual(len(activity["buckets"]), 50)
        # Buckets follow IST hours (UTC+05:30): 23:59:59 and 00:00 UTC are 05:29:59
        # and 05:30 IST, both in the 05:00 IST hour that starts at 23:30 UTC.
        self.assertEqual(activity["buckets"][-2], {
            "start": "2026-12-06T23:30:00Z", "normal": 1, "unclassified": 1, "attacks": 0,
        })
        self.assertEqual(activity["buckets"][-1], {
            "start": "2026-12-07T00:30:00Z", "normal": 0, "unclassified": 0, "attacks": 1,
        })
        self.assertEqual(sum(point["normal"] for point in activity["buckets"]), 2)

    def test_dashboard_suspicious_feed_excludes_normal_records_before_limiting(self):
        self.register()
        path = self.app.extensions["iiot"]["settings"].database_path
        owner = db.find_user(path, "analyst")["id"]
        csv_batch = db.create_batch(path, owner, "csv")
        live_batch = db.create_batch(path, owner, "live")

        def record(status, category, timestamp):
            return dict(traffic_status=status, predicted_category=category, detection_status="fixture",
                        reconstruction_error=2.0, detection_threshold=1.0, timestamp=timestamp)

        db.insert_detections(path, csv_batch, [record("ANOMALY", "DOS", "2026-12-07T00:00:00+00:00")])
        db.insert_detections(path, live_batch, [record("ANOMALY", "BENIGN", "2026-12-07T00:01:00+00:00")])
        db.insert_detections(path, csv_batch, [record("NORMAL", "BENIGN", "2026-12-07T00:02:00+00:00")] * 12)

        data = self.client.get("/api/dashboard").get_json()
        self.assertTrue(all(row["traffic_status"] == "NORMAL" for row in data["recent"]))
        self.assertEqual(
            [(row["predicted_category"], row["source_mode"]) for row in data["recent_suspicious"]],
            [("BENIGN", "live"), ("DOS", "csv")],
        )

    def test_monitoring_requires_explicit_authorization(self):
        self.register()
        monitor = self.app.extensions["iiot"]["monitor"]
        self.assertIsInstance(monitor, LiveMonitor)
        response = self.client.post("/api/monitoring/start", json={"interface": "eth0"})
        self.assertEqual(response.status_code, 403)
        self.assertFalse(self.client.get("/api/monitoring/status").get_json()["running"])

        monitor.settings.capture_authorized = True
        self.assertIn("interface", self.client.post(
            "/api/monitoring/start", json={"interface": ""}).get_json()["error"].lower())

    def test_monitoring_rejects_unknown_interface(self):
        """A typo like 'waln0' must fail loudly, not capture zero packets forever."""
        self.register()
        monitor = self.app.extensions["iiot"]["monitor"]
        monitor.settings.capture_authorized = True
        response = self.client.post("/api/monitoring/start", json={"interface": "waln0"})
        self.assertEqual(response.status_code, 400)
        self.assertIn("Unknown network interface", response.get_json()["error"])
        self.assertFalse(self.client.get("/api/monitoring/status").get_json()["running"])

    def test_monitoring_panels_ignore_uploaded_csv_batches(self):
        """Uploaded CSV rows are offline predictions, never captured windows."""
        self.register()
        path = self.app.extensions["iiot"]["settings"].database_path
        owner = db.find_user(path, "analyst")["id"]

        def record(gate, category):
            return dict(traffic_status=gate, predicted_category=category, detection_status="fixture",
                        reconstruction_error=2.0, detection_threshold=1.0, confidence=0.9,
                        timestamp="2026-12-07T00:00:00+00:00")

        csv_batch = db.create_batch(path, owner, "csv", "audit.csv")
        db.insert_detections(path, csv_batch, [record("ANOMALY", "DOS")])
        offline = self.client.get("/api/monitoring/status").get_json()
        self.assertEqual(offline["recent"], [])
        self.assertEqual(offline["stats"], {"window": 0, "anomalies": 0, "attacks": 0})

        live_batch = db.create_batch(path, owner, "live", None)
        db.insert_detections(path, live_batch, [record("ANOMALY", "DOS")])
        captured = self.client.get("/api/monitoring/status").get_json()
        self.assertEqual(len(captured["recent"]), 1)
        self.assertEqual(captured["recent"][0]["predicted_category"], "DOS")
        self.assertEqual(captured["recent"][0]["confidence"], 0.9)
        self.assertEqual(captured["stats"], {"window": 1, "anomalies": 1, "attacks": 1})

    def test_evaluation_reports_missing_outputs_without_inventing_metrics(self):
        self.register()
        body = self.client.get("/api/evaluation").get_json()
        self.assertEqual(body["metrics"], {})
        self.assertTrue(body["missing"])
        self.assertEqual(self.client.get("/api/evaluation/report.csv").status_code, 404)


class FeatureExtractionTests(unittest.TestCase):
    def packets(self):
        base = {"header_length": 20, "ttl": 64, "src_port": 5000, "dst_port": 80,
                "flags": {"fin": False, "syn": True, "rst": False, "psh": False,
                          "ack": False, "ece": False, "cwr": False}}
        return [
            {**base, "timestamp": 100.0, "source_ip": "10.0.0.1", "destination_ip": "10.0.0.2",
             "protocol_number": 6, "protocol": "TCP", "length": 60},
            {**base, "timestamp": 100.5, "source_ip": "10.0.0.2", "destination_ip": "10.0.0.1",
             "protocol_number": 6, "protocol": "TCP", "length": 100, "dst_port": 5000},
            {**base, "timestamp": 101.0, "source_ip": "10.0.0.1", "destination_ip": "10.0.0.2",
             "protocol_number": 6, "protocol": "TCP", "length": 80},
        ]

    def test_window_features_are_finite_and_schema_ordered(self):
        features = extract_features(self.packets())
        self.assertTrue(all(value == value and abs(value) != float("inf")
                            for value in features.values()))
        self.assertEqual(features["Number"], 3)
        self.assertEqual(features["Min"], 60)
        self.assertEqual(features["Max"], 100)
        self.assertAlmostEqual(features["Tot sum"], 240)
        # Six features follow the training data's own representation, established on
        # real dataset rows (docs/live-feature-diagnosis.md): duration in seconds,
        # Srate repeating Rate, Drate 0, LLC equal to IPv, and Magnitue/Radius
        # derived from the mean and spread of all packet lengths.
        self.assertEqual(features["flow_duration"], 1.0)
        self.assertEqual(features["Rate"], 3 / 1.0)
        self.assertEqual(features["Srate"], features["Rate"])
        self.assertEqual(features["Drate"], 0.0)
        self.assertEqual((features["IPv"], features["LLC"]), (1.0, 1.0))
        self.assertAlmostEqual(features["Magnitue"], (2 * features["AVG"]) ** 0.5)
        self.assertAlmostEqual(features["Radius"], 2 ** 0.5 * features["Std"])
        self.assertAlmostEqual(features["IAT"], 500_000)
        self.assertAlmostEqual(features["HTTP"], 2 / 3)
        self.assertEqual(features["TCP"], 1.0)
        self.assertEqual(features["Number"], 3)

        ordered = to_schema(features, NAMES)
        self.assertEqual(tuple(ordered), NAMES)

    def test_missing_schema_feature_is_reported(self):
        with self.assertRaisesRegex(ValueError, "cannot produce required features"):
            to_schema(extract_features(self.packets()), ("Number", "not_a_feature"))
        with self.assertRaises(ValueError):
            extract_features([])


if __name__ == "__main__":
    unittest.main()

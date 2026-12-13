"""Production safeguards: headers, CSRF, sessions, registration, uploads, server checks.

Uses the same stub predictor as `test_backend` (no TensorFlow, no real models).
"""

import base64
from contextlib import closing
import hashlib
import io
import os
import re
import sqlite3
import time
import unittest
from unittest import mock

os.environ.setdefault("IIOT_SECRET_KEY", "test-secret-key")

from itsdangerous.timed import TimestampSigner  # noqa: E402

from backend import serve  # noqa: E402
from backend.config import FRONTEND_DIR, Settings  # noqa: E402
from backend.database import db  # noqa: E402
from backend.detection import live_monitor as live_monitor_module  # noqa: E402
from backend.routes import api as api_module  # noqa: E402
from backend.routes import auth as auth_module  # noqa: E402

try:  # `python -m unittest discover -s tests` puts tests/ itself on sys.path
    from test_backend import NAMES, build_app, csv_bytes
except ImportError:  # `python -m unittest tests.test_production`
    from tests.test_backend import NAMES, build_app, csv_bytes


class ProductionTests(unittest.TestCase):
    def setUp(self):
        auth_module.reset_login_throttle()
        self.app, self.directory = build_app()
        self.addCleanup(self.directory.cleanup)
        self.client = self.app.test_client()
        self.settings = self.app.extensions["iiot"]["settings"]

    def register(self, username="analyst", password="strongpass", **headers):
        return self.client.post("/api/auth/register", headers=headers,
                                json={"username": username, "password": password})

    # ------------------------------------------------------------------ headers
    def test_security_headers_and_csp_hash_match_inline_script(self):
        page = self.client.get("/login")
        self.assertEqual(page.headers["X-Frame-Options"], "DENY")
        self.assertEqual(page.headers["X-Content-Type-Options"], "nosniff")
        policy = page.headers["Content-Security-Policy"]
        self.assertIn("frame-ancestors 'none'", policy)
        self.assertNotIn("unsafe-eval", policy)
        self.assertNotIn("Strict-Transport-Security", page.headers)

        inline = re.search(r"<script>(.*?)</script>",
                           (FRONTEND_DIR / "index.html").read_text(encoding="utf-8"),
                           re.DOTALL).group(1)
        digest = base64.b64encode(hashlib.sha256(inline.encode()).digest()).decode()
        self.assertIn(f"'sha256-{digest}'", policy)

        api = self.client.get("/api/health")
        self.assertEqual(api.headers["Cache-Control"], "no-store")

    # --------------------------------------------------------------------- CSRF
    def test_cross_origin_writes_are_refused(self):
        forged = self.register(Origin="https://evil.example")
        self.assertEqual(forged.status_code, 403)
        self.assertEqual(db.list_users(self.settings.database_path), [])

        by_referer = self.register(Referer="https://evil.example/form.html")
        self.assertEqual(by_referer.status_code, 403)

        same_site = self.register(Origin="http://localhost")
        self.assertEqual(same_site.status_code, 201)
        self.assertEqual(self.client.post("/api/auth/logout",
                                          headers={"Origin": "null"}).status_code, 403)

    # ----------------------------------------------------------------- sessions
    def _signed_cookie(self, data, age_seconds):
        serializer = self.app.session_interface.get_signing_serializer(self.app)
        with mock.patch.object(TimestampSigner, "get_timestamp",
                               return_value=int(time.time()) - age_seconds):
            return serializer.dumps(data)

    def test_server_enforces_each_session_lifetime(self):
        self.register()
        user = {"user_id": 1, "username": "analyst", "_permanent": True}
        nine_hours = 9 * 3600

        self.client.set_cookie("session", self._signed_cookie(user, nine_hours))
        self.assertEqual(self.client.get("/api/auth/session").status_code, 401)

        remembered = {**user, "remember": True}
        self.client.set_cookie("session", self._signed_cookie(remembered, nine_hours))
        self.assertEqual(self.client.get("/api/auth/session").status_code, 200)

        thirty_one_days = 31 * 24 * 3600
        self.client.set_cookie("session", self._signed_cookie(remembered, thirty_one_days))
        self.assertEqual(self.client.get("/api/auth/session").status_code, 401)

    # ------------------------------------------------------------- registration
    def test_registration_can_be_disabled(self):
        self.settings.allow_registration = False
        refused = self.register()
        self.assertEqual(refused.status_code, 403)
        self.assertIn("disabled", refused.get_json()["error"])
        self.assertFalse(self.client.get("/api/health").get_json()["registration_open"])

    def test_manage_cli_creates_an_account_that_can_sign_in(self):
        with mock.patch.dict(os.environ, {"IIOT_DATABASE_PATH": str(self.settings.database_path)}), \
                mock.patch("backend.manage.getpass.getpass", return_value="strongpass"), \
                mock.patch("sys.stdout", new_callable=io.StringIO), \
                mock.patch("sys.stderr", new_callable=io.StringIO):
            from backend import manage
            self.assertEqual(manage.main(["create-user", "operator"]), 0)
            self.assertEqual(manage.main(["create-user", "operator"]), 1)
        signed_in = self.client.post("/api/auth/login",
                                     json={"username": "operator", "password": "strongpass"})
        self.assertEqual(signed_in.status_code, 200)

    def test_health_hides_capture_interface_from_anonymous_clients(self):
        self.settings.capture_interface = "eth9"
        self.assertIsNone(self.client.get("/api/health").get_json()["capture_interface"])
        self.register()
        self.assertEqual(self.client.get("/api/health").get_json()["capture_interface"], "eth9")

    # ----------------------------------------------------------------- throttle
    def test_login_failure_table_stays_bounded(self):
        with mock.patch.object(auth_module, "MAX_TRACKED_KEYS", 50):
            for index in range(500):
                auth_module._record_failure(f"user{index}|10.0.0.1", 5, 60)
            self.assertLessEqual(len(auth_module._FAILURES), 50)

    def test_old_failures_expire_before_a_lockout(self):
        key = "analyst|127.0.0.1"
        with mock.patch.object(auth_module.time, "monotonic", return_value=1000.0):
            for _ in range(4):
                self.assertFalse(auth_module._record_failure(key, 5, 60))
        with mock.patch.object(auth_module.time, "monotonic", return_value=2000.0):
            self.assertFalse(auth_module._record_failure(key, 5, 60))
            self.assertEqual(auth_module._check_throttle(key), 0)

    # ------------------------------------------------------------------ uploads
    def _upload(self, rows):
        return self.client.post("/api/upload", content_type="multipart/form-data",
                                data={"file": (io.BytesIO(csv_bytes(rows)), "traffic.csv")})

    def test_invalid_late_row_leaves_no_partial_batch(self):
        self.register()
        rows = [[1] * len(NAMES) for _ in range(6)]
        rows[5][0] = "oops"
        response = self._upload(rows)
        self.assertEqual(response.status_code, 400)
        self.assertIn("row position 5", response.get_json()["error"])
        summary = db.summary(self.settings.database_path)
        self.assertEqual((summary["batches"], summary["total"]), (0, 0))

    def test_upload_keeps_only_the_preview_in_memory_but_stores_every_row(self):
        self.register()
        rows = [[1] * len(NAMES) for _ in range(5)]
        rows[0][1] = 50  # Number > 10 is an attack for the stub predictor
        with mock.patch.object(api_module, "PREVIEW_ROWS", 2):
            body = self._upload(rows).get_json()
        self.assertEqual((body["rows"], len(body["preview"]), body["preview_truncated"]),
                         (5, 2, True))
        self.assertEqual(body["attacks"], 1)
        self.assertEqual(db.summary(self.settings.database_path)["total"], 5)

    def test_dashboard_cache_refreshes_after_any_write(self):
        self.register()
        self.assertEqual(self.client.get("/api/dashboard").get_json()["summary"]["total"], 0)
        self._upload([[1] * len(NAMES)])
        self.assertEqual(self.client.get("/api/dashboard").get_json()["summary"]["total"], 1)
        # A write that bypasses the service (another process, a script) is seen too.
        path = self.settings.database_path
        batch = db.create_batch(path, 1, "csv", "direct.csv")
        db.insert_detections(path, batch, [dict(
            traffic_status="ANOMALY", predicted_category="DOS", detection_status="fixture",
            reconstruction_error=2.0, detection_threshold=1.0, confidence=0.9)])
        self.assertEqual(self.client.get("/api/dashboard").get_json()["summary"]["total"], 2)
        db.delete_batch(path, batch)
        self.assertEqual(self.client.get("/api/dashboard").get_json()["summary"]["total"], 1)

    def test_summary_counts_normal_anomalous_and_attack_records(self):
        self.register()
        path = self.settings.database_path

        def record(status, category, error, confidence=0.9):
            return dict(traffic_status=status, predicted_category=category, detection_status="fixture",
                        reconstruction_error=error, detection_threshold=1.0, confidence=confidence)

        batch = db.create_batch(path, 1, "csv", "mixed.csv")
        db.insert_detections(path, batch, [
            record("NORMAL", "BENIGN", 0.2, None),  # normal: the ANN did not run
            record("ANOMALY", "DOS", 2.0),          # anomaly the ANN named
            record("ANOMALY", "DDOS", 2.0),         # anomaly the ANN named
            record("ANOMALY", "BENIGN", 2.0),       # anomaly the ANN called BENIGN: unclassified
        ])
        summary = self.client.get("/api/dashboard").get_json()["summary"]
        # Every record is normal or anomalous; an anomaly is an attack or unclassified.
        self.assertEqual((summary["total"], summary["normal"], summary["anomalous"], summary["attacks"],
                          summary["unclassified"], summary["autoencoder_flagged"]), (4, 1, 3, 2, 1, 3))
        self.assertEqual((summary["anomaly_rate"], summary["attack_rate"]), (0.75, 0.5))
        # An error exactly at the threshold is normal (comparison is strictly greater).
        db.insert_detections(path, batch, [record("NORMAL", "BENIGN", 1.0, None)])
        self.assertEqual(self.client.get("/api/dashboard").get_json()["summary"]["autoencoder_flagged"], 3)

    def test_stored_category_names_are_renamed_once(self):
        self.register()
        path = self.settings.database_path
        batch = db.create_batch(path, 1, "csv", "older.csv")
        db.insert_detections(path, batch, [
            dict(traffic_status="ANOMALY", predicted_category=category, detection_status="Suspected intrusion",
                 reconstruction_error=2.0, detection_threshold=1.0, confidence=0.9, actual_class=category,
                 class_probabilities={"BENIGN": 0.1, "SPOOFING": 0.5, "MIRAI": 0.4})
            for category in ("SPOOFING", "MIRAI", "DOS")])
        with closing(sqlite3.connect(path)) as con:
            con.execute("PRAGMA user_version = 0")  # a database written before the rename
        db.init_db(path)
        with closing(sqlite3.connect(path)) as con:
            rows = con.execute("SELECT predicted_category, detail_json FROM detections ORDER BY id").fetchall()
            self.assertEqual(con.execute("PRAGMA user_version").fetchone()[0], 1)
        self.assertEqual([category for category, _ in rows], ["MITM", "MALWARE", "DOS"])
        for category, detail in rows:
            self.assertNotIn("SPOOFING", detail)
            self.assertNotIn("MIRAI", detail)
            self.assertIn(f'"actual_class": "{category}"', detail)
            self.assertIn('"MITM": 0.5', detail)
        self.assertEqual({row["category"] for row in db.category_distribution(path)}, {"MITM", "MALWARE", "DOS"})

    def test_database_uses_write_ahead_logging(self):
        with closing(sqlite3.connect(self.settings.database_path)) as con:
            self.assertEqual(con.execute("PRAGMA journal_mode").fetchone()[0], "wal")

    # ------------------------------------------------------------------- errors
    def test_unexpected_errors_do_not_leak_details(self):
        app, directory = build_app()
        self.addCleanup(directory.cleanup)

        def failing():
            raise RuntimeError("secret internal detail")

        app.add_url_rule("/api/boom", "boom", failing)
        with self.assertLogs(app.logger, level="ERROR"):
            response = app.test_client().get("/api/boom")
        self.assertEqual(response.status_code, 500)
        self.assertNotIn("secret", response.get_data(as_text=True))

    # ------------------------------------------------------------- live monitor
    def test_capture_is_stopped_when_stop_races_start(self):
        stopped = []

        class FakeCapture:
            exception = None
            packets_captured = 0
            windows_emitted = 0

            def __init__(self, *args, **kwargs):
                pass

            def start(self):
                pass

            def stop(self):
                stopped.append(True)

        monitor = live_monitor_module.LiveMonitor(self.app.extensions["iiot"]["service"],
                                                  self.settings)
        monitor._stop.set()  # stop() already ran before the thread built its capture
        with mock.patch.object(live_monitor_module, "PacketCapture", FakeCapture):
            monitor._run("eth0")
        self.assertEqual(stopped, [True])
        self.assertFalse(monitor.status()["running"])

    def test_traffic_charts_freeze_when_a_capture_ends(self):
        class FakeCapture:
            exception = None
            packets_captured = 0
            windows_emitted = 0

            def __init__(self, *args, **kwargs):
                pass

            def start(self):
                pass

            def stop(self):
                pass

        monitor = live_monitor_module.LiveMonitor(self.app.extensions["iiot"]["service"],
                                                  self.settings)
        monitor.stop()                                   # nothing was captured: nothing to freeze
        self.assertIsNone(monitor.traffic()["ended_at"])

        monitor._stop.set()
        with mock.patch.object(live_monitor_module, "PacketCapture", FakeCapture):
            # A thread that outlived its stop request must leave the next capture alone.
            monitor._thread = object()
            monitor._run("eth0")
            self.assertIsNone(monitor.traffic()["ended_at"])
            # The capture's own thread marks the end, whether it was stopped or failed.
            monitor._thread = None
            monitor._run("eth0")
        ended = monitor.traffic()["ended_at"]
        self.assertIsNotNone(ended)
        monitor.stats.end()                              # what stop() adds; the first time stays
        self.assertEqual(monitor.traffic()["ended_at"], ended)
        monitor.stats.reset()                            # what the next start() does
        self.assertIsNone(monitor.traffic()["ended_at"])

    # ------------------------------------------------------------------- server
    def test_startup_warnings_for_network_exposure(self):
        settings = Settings()
        settings.host = "127.0.0.1"
        self.assertEqual(serve.startup_warnings(settings), [])
        settings.host = "0.0.0.0"
        settings.allow_registration = True
        settings.secure_cookies = False
        self.assertEqual(len(serve.startup_warnings(settings)), 2)
        settings.allow_registration = False
        settings.secure_cookies = True
        self.assertEqual(serve.startup_warnings(settings), [])

    def test_invalid_numeric_setting_fails_clearly(self):
        with mock.patch.dict(os.environ, {"IIOT_PORT": "eighty"}):
            with self.assertRaisesRegex(ValueError, "IIOT_PORT must be an integer"):
                Settings()


if __name__ == "__main__":
    unittest.main()

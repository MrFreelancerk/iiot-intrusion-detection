"""Dashboard overview: the source and time scope, device count and attack events.

Uses the same stub predictor as `test_backend` (no TensorFlow, no real models).
Records are written straight to the database with chosen times and addresses.
"""

from contextlib import closing
from datetime import datetime, timedelta, timezone
import os
import sqlite3
import unittest

os.environ.setdefault("IIOT_SECRET_KEY", "test-secret-key")

from backend.database import db  # noqa: E402
from backend.routes.auth import reset_login_throttle  # noqa: E402

try:  # `python -m unittest discover -s tests` puts tests/ itself on sys.path
    from test_backend import build_app
except ImportError:  # `python -m unittest tests.test_dashboard_overview`
    from tests.test_backend import build_app

START = datetime(2026, 12, 7, 10, 0, tzinfo=timezone.utc)


def record(category, moment, source_ip=None, destination_ip=None, status=None):
    """One stored result. BENIGN is normal unless `status` says it was an anomaly."""
    row = dict(traffic_status=status or ("NORMAL" if category == "BENIGN" else "ANOMALY"),
               predicted_category=category, detection_status="fixture",
               reconstruction_error=2.0, detection_threshold=1.0,
               timestamp=moment.isoformat())
    if source_ip:
        row["source_ip"] = source_ip
    if destination_ip:
        row["destination_ip"] = destination_ip
    return row


class DashboardOverviewTests(unittest.TestCase):
    def setUp(self):
        reset_login_throttle()
        self.app, self.directory = build_app()
        self.addCleanup(self.directory.cleanup)
        self.client = self.app.test_client()
        self.path = self.app.extensions["iiot"]["settings"].database_path
        self.client.post("/api/auth/register", json={"username": "analyst", "password": "strongpass"})
        self.owner = db.find_user(self.path, "analyst")["id"]

    def store(self, mode, records, origin=None):
        batch = db.create_batch(self.path, self.owner, mode, origin=origin)
        db.insert_detections(self.path, batch, records)
        return batch

    def dashboard(self, query=""):
        response = self.client.get(f"/api/dashboard{query}")
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        return response.get_json()

    def test_every_figure_follows_the_selected_source(self):
        self.store("csv", [record("BENIGN", START), record("DOS", START),
                           record("BENIGN", START, status="ANOMALY")])
        self.store("live", [record("DDOS", START, "192.168.1.10", "192.168.1.1")], origin="network")
        self.store("live", [record("RECON", START, "127.0.10.11", "127.0.10.1"),
                            record("BENIGN", START, "127.0.10.12", "127.0.10.1")], origin="simulated")

        expected = {
            # source: (total, normal, attacks, unclassified, devices, attack types, suspicious sources)
            "all": (6, 2, 3, 1, 5, {"DOS", "DDOS", "RECON"}, {"csv", "live", "simulated"}),
            "csv": (3, 1, 1, 1, 0, {"DOS"}, {"csv"}),
            "live": (1, 0, 1, 0, 2, {"DDOS"}, {"live"}),
            "simulated": (2, 1, 1, 0, 3, {"RECON"}, {"simulated"}),
        }
        for source, (total, normal, attacks, unclassified, devices, types, modes) in expected.items():
            with self.subTest(source=source):
                data = self.dashboard(f"?source={source}")
                summary = data["summary"]
                self.assertEqual((summary["total"], summary["normal"], summary["attacks"],
                                  summary["unclassified"]), (total, normal, attacks, unclassified))
                self.assertEqual(data["kpis"]["devices"], devices)
                self.assertEqual({row["category"] for row in data["attack_categories"]}, types)
                self.assertEqual({row["source_mode"] for row in data["recent_suspicious"]}, modes)
                self.assertEqual(data["kpis"]["attack_events"], attacks)
                buckets = data["activity"]["buckets"]
                self.assertEqual(sum(sum(bucket[key] for key in ("normal", "unclassified", "attacks"))
                                     for bucket in buckets), total)
                # The per-source counts on the selector always cover every source.
                self.assertEqual(data["kpis"]["records_by_source"],
                                 {"csv": 3, "live": 1, "simulated": 2})
                self.assertEqual(data["scope"], {"source": source, "range": "all", "since": None})
        # No selection is the same as every source and all time.
        self.assertEqual(self.dashboard()["summary"], self.dashboard("?source=all&range=all")["summary"])
        self.assertEqual(self.dashboard("?source=csv")["summary"]["batches"], 1)

    def test_every_figure_follows_the_selected_period(self):
        now = datetime.now(timezone.utc)
        self.store("live", [
            record("DOS", now - timedelta(days=3), "192.168.1.10", "192.168.1.1"),
            record("DDOS", now - timedelta(hours=5), "192.168.1.11", "192.168.1.1"),
            record("BENIGN", now - timedelta(minutes=10), "192.168.1.12", "192.168.1.1"),
        ], origin="network")
        expected = {"1h": (1, 0, 2, 0), "24h": (2, 1, 3, 1), "all": (3, 2, 4, 2)}
        for period, (total, attacks, devices, events) in expected.items():
            with self.subTest(period=period):
                data = self.dashboard(f"?range={period}")
                self.assertEqual((data["summary"]["total"], data["summary"]["attacks"]), (total, attacks))
                self.assertEqual(data["kpis"]["devices"], devices)
                self.assertEqual(data["kpis"]["attack_events"], events)
                self.assertEqual(data["kpis"]["records_by_source"]["live"], total)
                self.assertEqual(len(data["recent_suspicious"]), attacks)
        # A period starts on a whole minute, its length before the request.
        since = datetime.fromisoformat(self.dashboard("?range=24h")["scope"]["since"])
        self.assertEqual((since.second, since.microsecond), (0, 0))
        self.assertLess(abs(now - timedelta(hours=24) - since), timedelta(minutes=2))

    def test_attack_events_group_records_by_device_attack_type_and_time(self):
        gap = db.ATTACK_EVENT_GAP_SECONDS

        def after(seconds):
            return START + timedelta(seconds=seconds)

        device, other = "192.168.1.10", "192.168.1.11"
        self.store("live", [
            # One burst: every record follows the previous one within the gap ...
            record("DOS", after(0), device), record("DOS", after(30), device),
            record("DOS", after(30 + gap), device),
            # ... and a second burst of the same type after a longer silence.
            record("DOS", after(30 + 2 * gap + 1), device),
            # Another attack type from the same device is a different event.
            record("DDOS", after(10), device),
            # The same type from another device is a different event.
            record("DOS", after(5), other),
            # Normal traffic and unclassified anomalies are never attack events.
            record("BENIGN", after(15), device),
            record("BENIGN", after(20), device, status="ANOMALY"),
        ], origin="network")
        # CSV rows carry no address: one event per upload and attack type.
        for _ in range(2):
            self.store("csv", [record("DOS", after(0)), record("DOS", after(0)), record("MITM", after(0))])

        self.assertEqual(db.attack_events(self.path), [
            {"category": "DOS", "count": 5}, {"category": "MITM", "count": 2},
            {"category": "DDOS", "count": 1},
        ])
        self.assertEqual(db.attack_events(self.path, source="csv"), [
            {"category": "DOS", "count": 2}, {"category": "MITM", "count": 2},
        ])
        kpis = self.dashboard()["kpis"]
        self.assertEqual((kpis["attack_events"], kpis["attack_event_gap_seconds"]), (8, gap))
        self.assertEqual(kpis["attack_events_by_type"][0], {"category": "DOS", "count": 5})
        # Eight events from twelve attack records: the two numbers answer different questions.
        self.assertEqual(self.dashboard()["summary"]["attacks"], 12)

    def test_devices_are_local_addresses_and_attack_sources_are_counted_once(self):
        self.store("live", [
            record("DOS", START, "192.168.1.10", "192.168.1.1"),
            record("DOS", START, "192.168.1.10", "192.168.1.1"),
            record("BENIGN", START, "192.168.1.11", "8.8.8.8"),
            # An internet host is not a device, even when its traffic is called an attack.
            record("DDOS", START, "8.8.8.8", "192.168.1.11"),
            # Multicast and broadcast destinations are not devices either.
            record("BENIGN", START, "192.168.1.12", "224.0.0.251"),
            record("BENIGN", START, "192.168.1.13", "255.255.255.255"),
        ], origin="network")
        self.assertEqual(db.device_addresses(self.path)[0], {"address": "192.168.1.1", "attack_source": False})
        kpis = self.dashboard()["kpis"]
        self.assertEqual((kpis["devices"], kpis["attack_source_devices"]), (5, 1))

    def test_activity_buckets_follow_the_selected_range(self):
        now = datetime.now(timezone.utc)
        self.store("live", [
            record("DOS", now - timedelta(minutes=30), "192.168.1.10", "192.168.1.1"),
            record("DOS", now - timedelta(days=2), "192.168.1.10", "192.168.1.1"),
        ], origin="network")

        def records(activity):
            return sum(sum(bucket[key] for key in ("normal", "unclassified", "attacks"))
                       for bucket in activity["buckets"])

        # The last hour is drawn in 5-minute buckets, the last day in hours.
        last_hour = self.dashboard("?range=1h")["activity"]
        self.assertEqual(last_hour["bucket_seconds"], 300)
        self.assertTrue(12 <= len(last_hour["buckets"]) <= 13)
        self.assertEqual(records(last_hour), 1)
        last_day = self.dashboard("?range=24h")["activity"]
        self.assertEqual(last_day["bucket_seconds"], 3600)
        self.assertTrue(24 <= len(last_day["buckets"]) <= 25)
        self.assertEqual(records(last_day), 1)
        # All time covers the span of the stored records; hourly buckets keep the
        # two-day span under the chart's bucket limit.
        everything = self.dashboard("?range=all")["activity"]
        self.assertEqual(everything["bucket_seconds"], 3600)
        self.assertEqual(records(everything), 2)
        # The source selector still limits the same buckets.
        csv_only = self.dashboard("?source=csv&range=1h")["activity"]
        self.assertEqual(csv_only["bucket_seconds"], 300)
        self.assertEqual(records(csv_only), 0)

    def test_affected_devices_are_local_addresses_of_flagged_records(self):
        self.store("live", [
            record("DOS", START, "192.168.1.10", "192.168.1.1"),
            record("DOS", START, "192.168.1.10", "192.168.1.1"),
            # An unclassified anomaly also flags the devices it names.
            record("BENIGN", START, "192.168.1.11", "8.8.8.8", status="ANOMALY"),
            # Normal traffic never flags a device.
            record("BENIGN", START, "192.168.1.12", "192.168.1.1"),
            # An internet host is not a device, even when its traffic is flagged.
            record("DDOS", START, "8.8.8.8", "192.168.1.11"),
            # One record naming the same address twice counts that address once.
            record("DOS", START, "192.168.1.13", "192.168.1.13"),
        ], origin="network")
        kpis = self.dashboard()["kpis"]
        self.assertEqual(kpis["affected_device_count"], 4)
        self.assertEqual(kpis["affected_devices"], [
            {"address": "192.168.1.1", "flagged": 2},
            {"address": "192.168.1.10", "flagged": 2},
            {"address": "192.168.1.11", "flagged": 2},
            {"address": "192.168.1.13", "flagged": 1},
        ])

        # The chart keeps at most ten addresses; the count covers all of them.
        self.store("live", [record("DOS", START, f"192.168.2.{index}", "192.168.1.1")
                            for index in range(1, 13)], origin="network")
        kpis = self.dashboard()["kpis"]
        self.assertEqual(kpis["affected_device_count"], 16)
        self.assertEqual(len(kpis["affected_devices"]), 10)
        self.assertEqual(kpis["affected_devices"][0], {"address": "192.168.1.1", "flagged": 14})

        # Records without addresses (CSV rows) associate no device.
        self.store("csv", [record("DOS", START)])
        self.assertEqual(self.dashboard("?source=csv")["kpis"]["affected_device_count"], 0)

    def test_unknown_scope_is_rejected_and_the_overview_needs_a_session(self):
        for query in ("?source=wifi", "?range=7d", "?source=live&range=yesterday"):
            with self.subTest(query=query):
                response = self.client.get(f"/api/dashboard{query}")
                self.assertEqual(response.status_code, 400)
                self.assertIn("Unknown", response.get_json()["error"])
        self.client.post("/api/auth/logout")
        self.assertEqual(self.client.get("/api/dashboard?source=live").status_code, 401)

    def test_older_databases_gain_the_overview_index(self):
        with closing(sqlite3.connect(self.path)) as con:
            con.execute("DROP INDEX idx_detections_scope")  # a database from before the overview
            con.commit()
        db.init_db(self.path)
        self.store("csv", [record("DOS", START)])
        self.assertEqual(self.dashboard()["kpis"]["attack_events"], 1)


if __name__ == "__main__":
    unittest.main()

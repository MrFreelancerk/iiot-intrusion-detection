"""Per-device capture, traffic counters, origin labelling and the device simulator.

Everything runs on synthetic packet dictionaries or on loopback sockets: no
network interface, no Scapy sniffing and no trained model are needed.
"""

import os
import sqlite3
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path

os.environ.setdefault("IIOT_SECRET_KEY", "test-secret-key")

from sklearn.preprocessing import StandardScaler  # noqa: E402

from backend.app import create_app  # noqa: E402
from backend.config import Settings  # noqa: E402
from backend.database import db  # noqa: E402
from backend.detection.device_stats import BUCKET_SECONDS, DeviceStats, is_local_address  # noqa: E402
from backend.detection.live_monitor import find_interface  # noqa: E402
from backend.detection.packet_capture import PacketCapture  # noqa: E402
from backend.detection.preprocessing import Preprocessor  # noqa: E402
from backend.routes.auth import reset_login_throttle  # noqa: E402
from simulator import SimulatedNetwork, require_loopback  # noqa: E402

NAMES = ("flow_duration", "Number", "IAT", "TCP", "Tot sum", "Duration")
CLASSES = ("BENIGN", "RECON", "DOS", "DDOS", "MITM", "MALWARE", "WEB", "BRUTEFORCE")


def packet(source, destination, timestamp=100.0, protocol="TCP", length=60):
    return {"timestamp": timestamp, "source_ip": source, "destination_ip": destination,
            "protocol_number": 6, "protocol": protocol, "length": length, "header_length": 20,
            "ttl": 64, "src_port": 5000, "dst_port": 80, "flags": {}}


class FakeClock:
    def __init__(self, now=1000.0):
        self.now = now

    def __call__(self):
        return self.now


class StubPredictor:
    """Flags a full 10-packet window as a DOS attack and anything smaller as normal."""

    def __init__(self):
        self.preprocessor = Preprocessor(
            NAMES, StandardScaler().fit([[0.0] * len(NAMES), [1.0] * len(NAMES)]))
        self.classes = CLASSES
        self.threshold = 1.0
        self.batch_size = 2

    def predict_batch(self, frame):
        self.preprocessor.transform(frame)
        results = []
        for _, row in frame.iterrows():
            attack = float(row["Number"]) >= 10
            results.append({
                "traffic_status": "ANOMALY" if attack else "NORMAL",
                "predicted_category": "DOS" if attack else "BENIGN",
                "detection_status": "Suspected intrusion" if attack else "Normal",
                "reconstruction_error": 2.5 if attack else 0.2, "detection_threshold": 1.0,
                "confidence": 0.9, "inference_time_ms": 0.05,
                "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                **{key: row[key] for key in ("source_ip", "destination_ip", "protocol") if key in row},
            })
        return results


class ConversationCaptureTests(unittest.TestCase):
    def capture(self, **options):
        windows = []
        clock = FakeClock()
        capture = PacketCapture("test0", lambda packets, source, destination:
                                windows.append((len(packets), source, destination)),
                                window_packets=4, window_seconds=5.0, clock=clock, **options)
        return capture, windows, clock

    def test_interleaved_devices_get_their_own_windows(self):
        capture, windows, _ = self.capture()
        for index in range(4):
            capture.add_packet(packet("10.0.0.11", "10.0.0.1"))      # sensor -> gateway
            capture.add_packet(packet("10.0.0.12", "10.0.0.1"))      # controller -> gateway
            capture.add_packet(packet("10.0.0.1", "10.0.0.11"))      # gateway answers the sensor
        # Sensor conversation: 8 packets = two windows; controller: 4 packets = one window.
        self.assertEqual(windows, [(4, "10.0.0.11", "10.0.0.1"), (4, "10.0.0.12", "10.0.0.1"),
                                   (4, "10.0.0.11", "10.0.0.1")])
        self.assertEqual((capture.packets_captured, capture.windows_emitted), (12, 3))

    def test_a_reply_is_attributed_to_the_device_that_started_the_conversation(self):
        capture, windows, _ = self.capture()
        capture.add_packet(packet("10.0.0.11", "10.0.0.1"))
        for _ in range(3):
            capture.add_packet(packet("10.0.0.1", "10.0.0.11"))
        self.assertEqual(windows, [(4, "10.0.0.11", "10.0.0.1")])

    def test_a_connection_attempt_names_its_opener_even_when_the_refusal_is_seen_first(self):
        """A port scan must be shown as coming from the scanner, not from its target."""
        capture, windows, _ = self.capture()
        attempt = {**packet("10.0.0.66", "10.0.0.1"), "flags": {"syn": True, "ack": False}}
        refusal = {**packet("10.0.0.1", "10.0.0.66"), "flags": {"rst": True, "ack": True}}
        # A loopback adapter can deliver the refusal before the attempt it answers.
        for record in (refusal, attempt, refusal, attempt):
            capture.add_packet(record)
        self.assertEqual(windows, [(4, "10.0.0.66", "10.0.0.1")])
        # Once the first window is out the name stays, whoever opens a connection later.
        opened_by_target = {**packet("10.0.0.1", "10.0.0.66"), "flags": {"syn": True, "ack": False}}
        for record in (opened_by_target, refusal, refusal, refusal):
            capture.add_packet(record)
        self.assertEqual(windows[-1], (4, "10.0.0.66", "10.0.0.1"))
        # An accepted connection (SYN with ACK) is an answer, not an opener.
        other, windows, _ = self.capture()
        accepted = {**packet("10.0.0.1", "10.0.0.11"), "flags": {"syn": True, "ack": True}}
        for record in (packet("10.0.0.11", "10.0.0.1"), accepted, accepted, accepted):
            other.add_packet(record)
        self.assertEqual(windows, [(4, "10.0.0.11", "10.0.0.1")])

    def test_quiet_devices_are_flushed_after_the_time_limit(self):
        capture, windows, clock = self.capture()
        capture.add_packet(packet("10.0.0.11", "10.0.0.1"))
        capture.add_packet(packet("10.0.0.12", "10.0.0.1"))
        capture.flush_expired()
        self.assertEqual(windows, [])
        clock.now += 5.0
        capture.flush_expired()
        self.assertEqual(sorted(windows), [(1, "10.0.0.11", "10.0.0.1"), (1, "10.0.0.12", "10.0.0.1")])
        capture.flush_expired()                       # nothing is emitted twice
        self.assertEqual(len(windows), 2)

    def test_interface_grouping_keeps_consecutive_windows(self):
        capture, windows, _ = self.capture(grouping="interface")
        for source in ("10.0.0.11", "10.0.0.12", "10.0.0.11", "10.0.0.12", "10.0.0.13"):
            capture.add_packet(packet(source, "10.0.0.1"))
        self.assertEqual(windows, [(4, "10.0.0.11", "10.0.0.1")])
        with self.assertRaises(ValueError):
            PacketCapture("test0", print, grouping="per-planet")

    def test_the_dashboards_own_port_is_left_out_of_the_capture(self):
        self.assertEqual(PacketCapture("test0", print).capture_filter, "ip or arp")
        self.assertEqual(PacketCapture("test0", print, exclude_tcp_port=5001).capture_filter,
                         "(ip or arp) and not (tcp port 5001)")

    def test_conversation_limit_emits_before_forgetting(self):
        capture, windows, clock = self.capture(max_conversations=2)
        for index, source in enumerate(("10.0.0.11", "10.0.0.12", "10.0.0.13")):
            clock.now += 1
            capture.add_packet(packet(source, "10.0.0.1"))
        # The longest-idle conversation was pushed out, and its packet was emitted, not lost.
        self.assertEqual(windows, [(1, "10.0.0.11", "10.0.0.1")])


class DeviceStatsTests(unittest.TestCase):
    def test_counts_packets_results_and_series_per_device(self):
        clock = FakeClock(now=10_000.0)
        stats = DeviceStats(clock=clock)
        for _ in range(6):
            stats.record_packet(packet("192.168.1.11", "192.168.1.1", length=100))
        stats.record_packet(packet("192.168.1.12", "192.168.1.1", protocol="UDP"))
        stats.record_packet(packet("8.8.8.8", "192.168.1.11", protocol="GRE"))
        stats.record_result("192.168.1.11", "192.168.1.1",
                            {"traffic_status": "ANOMALY", "predicted_category": "DOS"})
        stats.record_result("192.168.1.11", "192.168.1.1",
                            {"traffic_status": "ANOMALY", "predicted_category": "BENIGN"})
        stats.record_result("192.168.1.12", "192.168.1.1",
                            {"traffic_status": "NORMAL", "predicted_category": "BENIGN"})

        snapshot = stats.snapshot()
        devices = {device["address"]: device for device in snapshot["devices"]}
        sensor = devices["192.168.1.11"]
        self.assertEqual((sensor["packets"], sensor["bytes"], sensor["batches"]), (6, 600, 2))
        self.assertEqual((sensor["suspected_attacks"], sensor["needs_review"]), (1, 1))
        self.assertEqual(sensor["attack_types"], {"DOS": 1})
        self.assertEqual(devices["192.168.1.1"]["targeted"], 1)        # the attacked gateway
        self.assertEqual(devices["192.168.1.12"]["last_result"], "normal")
        self.assertTrue(sensor["local"] and sensor["active"])
        self.assertFalse(devices["8.8.8.8"]["local"])
        # Local devices are listed before internet hosts.
        self.assertEqual(snapshot["devices"][-1]["address"], "8.8.8.8")

        series = snapshot["packets_per_second_by_device"]
        self.assertEqual(series["192.168.1.11"][-1], 6 / BUCKET_SECONDS)
        self.assertEqual(len(series["192.168.1.11"]), len(snapshot["bucket_starts"]))
        protocols = snapshot["packets_per_second_by_protocol"]
        self.assertEqual(set(protocols), {"TCP", "UDP", "Other"})
        self.assertEqual(protocols["TCP"][-1], 6 / BUCKET_SECONDS)

        clock.now += 60                                 # a minute later the device is idle
        later = stats.snapshot()
        self.assertFalse(later["devices"][0]["active"])
        self.assertEqual(later["packets_per_second_by_device"]["192.168.1.11"][-1], 0)
        stats.reset()
        self.assertEqual(stats.snapshot()["devices"], [])

    def test_only_the_busiest_devices_get_their_own_series(self):
        stats = DeviceStats(clock=FakeClock(now=10_000.0))
        for index in range(8):
            for _ in range(index + 1):
                stats.record_packet(packet(f"10.0.0.{index + 1}", "10.0.0.254"))
        series = stats.snapshot(top_devices=5)["packets_per_second_by_device"]
        self.assertEqual(len(series), 6)
        self.assertIn("Other devices", series)
        self.assertEqual(series["Other devices"][-1], (1 + 2 + 3) / BUCKET_SECONDS)

    def test_a_stopped_capture_keeps_showing_its_own_last_five_minutes(self):
        clock = FakeClock(now=10_000.0)
        stats = DeviceStats(clock=clock)
        for _ in range(8):
            stats.record_packet(packet("192.168.1.11", "192.168.1.1"))
        clock.now += BUCKET_SECONDS                     # the capture ends in the next bucket,
        stats.record_packet(packet("192.168.1.11", "192.168.1.1"))   # which it only half fills
        running = stats.snapshot()
        self.assertIsNone(running["ended_at"])
        self.assertTrue(running["devices"][0]["active"])

        stats.end()
        stopped = stats.snapshot()
        self.assertEqual(stopped["ended_at"], 10_002.0)
        # The window ends with the last bucket that was counted in full.
        self.assertEqual(stopped["bucket_starts"][-1], 10_000)
        self.assertEqual(stopped["packets_per_second_by_device"]["192.168.1.11"][-1], 8 / BUCKET_SECONDS)
        self.assertEqual(stopped["packets_per_second_by_protocol"]["TCP"][-1], 8 / BUCKET_SECONDS)
        self.assertEqual(stopped["devices"][0]["trend"][-1], 8 / BUCKET_SECONDS)
        self.assertEqual(stopped["devices"][0]["packets"], 9)    # totals still count every packet
        self.assertFalse(stopped["devices"][0]["active"])        # nothing is observed any more

        clock.now += 3600                               # an hour later nothing has moved
        stats.end()                                     # a second end keeps the first time
        self.assertEqual(stats.snapshot(), stopped)

        stats.reset()                                   # a new capture follows the clock again
        fresh = stats.snapshot()
        self.assertIsNone(fresh["ended_at"])
        self.assertEqual(fresh["bucket_starts"][-1], 13_602)
        self.assertEqual(fresh["devices"], [])

    def test_local_addresses(self):
        for address in ("192.168.137.20", "10.1.2.3", "127.0.10.11", "169.254.1.1"):
            self.assertTrue(is_local_address(address), address)
        for address in ("8.8.8.8", "255.255.255.255", "224.0.0.251", "not-an-address"):
            self.assertFalse(is_local_address(address), address)


class InterfaceNameTests(unittest.TestCase):
    INTERFACES = [
        {"id": r"\Device\NPF_{7E14E5F7}", "name": "Wi-Fi", "description": "Realtek 8822CE Wireless",
         "address": "10.0.0.5", "loopback": False},
        {"id": r"\Device\NPF_Loopback", "name": "Loopback Pseudo-Interface 1",
         "description": "Software Loopback Interface 1", "address": "127.0.0.1", "loopback": True},
    ]

    def test_friendly_name_id_and_description_all_match(self):
        for typed in ("Wi-Fi", "wi-fi", r"\Device\NPF_{7E14E5F7}", "Realtek 8822CE Wireless"):
            self.assertEqual(find_interface(typed, self.INTERFACES)["name"], "Wi-Fi", typed)
        self.assertTrue(find_interface("Loopback Pseudo-Interface 1", self.INTERFACES)["loopback"])
        self.assertIsNone(find_interface("waln0", self.INTERFACES))


class OriginTests(unittest.TestCase):
    def setUp(self):
        reset_login_throttle()
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.settings = Settings()
        self.settings.database_path = Path(self.directory.name) / "test.sqlite3"
        self.settings.model_directory = Path(self.directory.name) / "models"
        self.settings.results_directory = Path(self.directory.name) / "results"

    def test_existing_database_gains_the_origin_column(self):
        con = sqlite3.connect(self.settings.database_path)
        con.executescript("""
            CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE,
                                password_hash TEXT NOT NULL, created_at TEXT NOT NULL);
            CREATE TABLE batches (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
                                  mode TEXT NOT NULL, filename TEXT, rows INTEGER NOT NULL DEFAULT 0,
                                  duration_ms REAL, created_at TEXT NOT NULL);
            INSERT INTO users (username, password_hash, created_at) VALUES ('old', 'x', 't');
            INSERT INTO batches (user_id, mode, created_at) VALUES (1, 'live', 't');
        """)
        con.commit()
        con.close()
        db.init_db(self.settings.database_path)
        db.init_db(self.settings.database_path)          # running it again changes nothing
        with db.connection(self.settings.database_path) as con:
            self.assertEqual(con.execute("SELECT origin FROM batches").fetchone()["origin"], None)
        self.assertGreater(db.create_batch(self.settings.database_path, 1, "live", origin="simulated"), 1)

    def test_a_simulated_window_is_stored_and_counted_as_simulated(self):
        app = create_app(settings=self.settings, predictor=StubPredictor())
        app.config.update(TESTING=True)
        client = app.test_client()
        client.post("/api/auth/register", json={"username": "analyst", "password": "strongpass"})
        monitor = app.extensions["iiot"]["monitor"]
        monitor._origin = "simulated"
        monitor._operator_id = db.find_user(self.settings.database_path, "analyst")["id"]
        window = [packet("127.0.10.66", "127.0.10.1", timestamp=100.0 + index * 0.01) for index in range(10)]
        monitor._handle_window(window, "127.0.10.66", "127.0.10.1")
        self.assertIsNone(monitor.status()["last_error"])

        status = client.get("/api/monitoring/status").get_json()
        self.assertEqual(status["recent"][0]["origin"], "simulated")
        self.assertEqual(status["recent"][0]["source_ip"], "127.0.10.66")
        devices = {device["address"]: device for device in status["traffic"]["devices"]}
        self.assertEqual(devices["127.0.10.66"]["suspected_attacks"], 1)
        self.assertEqual(devices["127.0.10.1"]["targeted"], 1)
        self.assertEqual(status["simulator"], {"enabled": False})
        suspicious = client.get("/api/dashboard").get_json()["recent_suspicious"]
        self.assertEqual(suspicious[0]["source_mode"], "simulated")


class SimulatorTests(unittest.TestCase):
    def test_only_loopback_addresses_are_accepted(self):
        self.assertEqual(require_loopback("127.0.10.11"), "127.0.10.11")
        for address in ("192.168.1.10", "8.8.8.8", "10.0.0.1", "gateway"):
            with self.assertRaises(ValueError):
                require_loopback(address)

    def test_attacks_are_validated_before_any_traffic_is_sent(self):
        network = SimulatedNetwork()
        with self.assertRaisesRegex(RuntimeError, "Start the simulated devices"):
            network.start_attack("port_scan")
        with self.assertRaisesRegex(ValueError, "Unknown attack"):
            network.start_attack("meteor_strike")
        for options in ({"target": "8.8.8.8"}, {"source": "192.168.1.5"}, {"seconds": 3600},
                        {"source": "127.0.10.1", "target": "127.0.10.1"}):
            with self.assertRaises(ValueError):
                network.start_attack("udp_flood", **options)

    def test_devices_send_traffic_and_an_attack_stops_by_itself(self):
        network = SimulatedNetwork()
        try:
            network.start()
        except RuntimeError as error:                     # another simulator is using the ports
            self.skipTest(str(error))
        self.addCleanup(network.stop)
        with self.assertRaisesRegex(RuntimeError, "already running"):
            network.start()
        network.start_attack("udp_flood", seconds=1)
        self.assertEqual(network.status()["attack"]["resembles"], "DOS")
        time.sleep(1.6)
        status = network.status()
        self.assertIsNone(status["attack"])
        sent = {device["name"]: device["messages_sent"] for device in status["devices"]}
        self.assertGreater(sent["camera"], 3)
        self.assertGreater(sent["compromised-device"], 20)
        self.assertEqual(status["errors"], [])
        self.assertFalse(network.stop()["running"])


class SimulatorApiTests(unittest.TestCase):
    def build(self, simulator_enabled):
        reset_login_throttle()
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        settings = Settings()
        settings.database_path = Path(directory.name) / "test.sqlite3"
        settings.model_directory = Path(directory.name) / "models"
        settings.results_directory = Path(directory.name) / "results"
        settings.simulator_enabled = simulator_enabled
        app = create_app(settings=settings, predictor=StubPredictor())
        app.config.update(TESTING=True)
        return app, app.test_client()

    def test_simulator_and_interface_list_need_a_session_and_the_enable_flag(self):
        _, client = self.build(simulator_enabled=False)
        self.assertEqual(client.get("/api/monitoring/interfaces").status_code, 401)
        self.assertEqual(client.post("/api/simulator/start").status_code, 401)
        client.post("/api/auth/register", json={"username": "analyst", "password": "strongpass"})
        self.assertEqual(client.post("/api/simulator/start").status_code, 403)
        self.assertEqual(client.post("/api/simulator/attack", json={"kind": "port_scan"}).status_code, 403)
        self.assertFalse(client.get("/api/health").get_json()["simulator_enabled"])

    def test_enabled_simulator_is_controlled_through_the_api(self):
        app, client = self.build(simulator_enabled=True)
        client.post("/api/auth/register", json={"username": "analyst", "password": "strongpass"})
        refused = client.post("/api/simulator/attack", json={"kind": "port_scan"})
        self.assertEqual(refused.status_code, 400)        # devices are not running yet
        started = client.post("/api/simulator/start")
        if started.status_code == 400:                    # ports already in use on this machine
            self.skipTest(started.get_json()["error"])
        self.addCleanup(app.extensions["iiot"]["simulator"].stop)
        self.assertTrue(started.get_json()["running"])
        outside = client.post("/api/simulator/attack", json={"kind": "udp_flood", "target": "8.8.8.8"})
        self.assertEqual(outside.status_code, 400)
        attack = client.post("/api/simulator/attack", json={"kind": "port_scan", "seconds": 1})
        self.assertEqual(attack.get_json()["attack"]["label"], "Port scan")
        shown = client.get("/api/monitoring/status").get_json()["simulator"]
        self.assertTrue(shown["enabled"] and shown["running"])
        self.assertIsNone(client.post("/api/simulator/attack/stop").get_json()["attack"])
        self.assertFalse(client.post("/api/simulator/stop").get_json()["running"])


if __name__ == "__main__":
    unittest.main()

"""Tests for the offline PCAP replay parity script (synthetic packets only)."""

import tempfile
import unittest
from pathlib import Path

import pandas as pd

from training.config import DATASET_FEATURES, FEATURES
from training.feature_parity import compare, replay_windows, reproduction_check


def build_pcap(path, count=12):
    """Alternating TCP/UDP packets with known timestamps and flags."""
    from scapy.all import Ether, IP, TCP, UDP, wrpcap

    packets = []
    for index in range(count):
        tcp = index % 2 == 0
        payload = TCP(sport=5000 + index, dport=80 if tcp else 53,
                      flags="S" if tcp else "A") if tcp else \
            UDP(sport=5000 + index, dport=53)
        packet = Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / payload
        packet.time = 100.0 + 0.01 * index
        packets.append(packet)
    wrpcap(str(path), packets)


class ReplayTests(unittest.TestCase):

    def setUp(self):
        self.work = Path(tempfile.mkdtemp(prefix="feature-parity-"))
        self.pcap = self.work / "fixture.pcap"
        build_pcap(self.pcap)
        self.rows, self.counts = replay_windows(self.pcap, window_packets=10)

    def test_replay_groups_consecutive_windows_and_accounts_for_the_remainder(self):
        self.assertEqual(self.counts["packets_read"], 12)
        self.assertEqual(self.counts["packets_used"], 12)
        self.assertEqual(self.counts["packets_discarded"], 0)
        self.assertEqual(self.counts["windows"], 1)
        self.assertEqual(self.counts["packets_in_partial_window"], 2)
        self.assertEqual(self.rows[0]["Number"], 10)

    def test_replay_can_fill_every_feature_the_models_require(self):
        """A live window must be convertible to the feature schema saved with the models."""
        self.assertEqual([name for name in FEATURES if name not in self.rows[0]], [])
        # The extractor still emits every dataset column, so a bundle trained on all 46
        # (the runs up to final-02) keeps working.
        self.assertEqual([name for name in DATASET_FEATURES if name not in self.rows[0]], [])

    def test_unequal_direction_counts_do_not_break_covariance(self):
        from scapy.all import Ether, IP, TCP, wrpcap
        packets = []
        for index in range(10):
            # Nine packets in one direction, one reply: unequal directional counts.
            packet = Ether() / IP(src="10.0.0.1" if index < 9 else "10.0.0.2",
                                  dst="10.0.0.2" if index < 9 else "10.0.0.1") / \
                TCP(sport=1234, dport=80, flags="A") / (b"x" * index)
            packet.time = 200.0 + index
            packets.append(packet)
        path = self.work / "unequal.pcap"
        wrpcap(str(path), packets)
        rows, _ = replay_windows(path, window_packets=10)
        self.assertTrue(all(value == value for value in rows[0].values()))

    def test_compare_marks_matches_units_and_unshared_features(self):
        reference = pd.DataFrame({
            "Number": [10],
            "Tot sum": [100.0],          # live frame lengths differ, so: differs
            "fin_flag_number": [0.0],
            "IAT": [0.001],              # live reports microseconds
            "IGMP": [0.0],               # not produced by the live extractor
        })
        rows = [{**self.rows[0], "IAT": 1000.0, "Tot sum": 100.0}]
        table = {row["feature"]: row for row in compare(reference, rows)}
        self.assertEqual(table["Number"]["verdict"], "match")
        self.assertEqual(table["Tot sum"]["verdict"], "match")
        self.assertEqual(table["IAT"]["verdict"], "unit_scale_x1e+06")
        self.assertEqual(table["IGMP"]["verdict"], "not_in_live_extractor")
        self.assertEqual(table["Weight"]["verdict"], "not_emitted_by_reference")

    def test_reproduction_check_detects_a_different_official_run(self):
        released = pd.DataFrame({"Protocol Type": [6, 17], "Rate": [1.0, 2.0]})
        same = released.copy()
        changed = released.copy()
        changed.loc[1, "Rate"] = 2.5
        self.assertTrue(reproduction_check(released, same)["agrees"])
        self.assertFalse(reproduction_check(released, changed)["agrees"])


if __name__ == "__main__":
    unittest.main()

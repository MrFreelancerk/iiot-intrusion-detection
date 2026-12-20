"""Per-device and per-protocol traffic counters for the current capture.

Everything here is counted from packets that were really captured, held in
memory, and cleared when a new capture starts. Nothing is stored in SQLite, so
restarting the server clears it; the detection records themselves are stored as
before.

While a capture runs, the time series cover the last five minutes up to now.
Once it has ended they stay on the capture's own last five minutes, so the
charts of a stopped capture hold still instead of draining away to nothing.

A "device" is the source address of a packet. Addresses inside the local
network (private, loopback or link-local ranges) are marked `local`; public
addresses are internet hosts the local devices talk to. Broadcast and multicast
addresses are never devices (`backend/detection/addresses.py`).
"""

import threading
import time
from collections import defaultdict

from backend.detection.addresses import is_device_address, peer_kind
from backend.database.db import ISOLATED_STATUS

BUCKET_SECONDS = 2          # width of one point in the time series
HISTORY_SECONDS = 300       # the charts show the last five minutes
ACTIVE_SECONDS = 10         # a device that sent a packet this recently is "active"
TREND_SECONDS = 60          # length of the small per-device trend line
TREND_DEVICES = 24          # device cards drawn at most; keeps the payload small
PROTOCOLS = ("TCP", "UDP", "ICMP", "ARP")   # everything else is counted as "Other"


def is_local_address(address, broadcasts=frozenset()):
    """True for addresses that can belong to a device on the monitored network.

    `broadcasts` are the directed broadcast addresses of the monitored networks
    (192.168.1.255 on a /24, for example); they reach every device and are no device.
    """
    return is_device_address(address, broadcasts)


class DeviceStats:
    def __init__(self, clock=time.time):
        self._clock = clock
        self._lock = threading.Lock()
        self._broadcasts = frozenset()
        self.reset()

    def reset(self, broadcasts=None):
        """Clear the counters for a new capture.

        `broadcasts` are the directed broadcast addresses of the captured networks.
        """
        with self._lock:
            if broadcasts is not None:
                self._broadcasts = frozenset(broadcasts)
            self._devices = {}
            self._device_buckets = defaultdict(lambda: defaultdict(int))
            self._protocol_buckets = defaultdict(lambda: defaultdict(int))
            self._ended_at = None       # set by end(); None while a capture runs

    def end(self):
        """Mark the end of the capture; later snapshots show its last five minutes.

        The first call decides the time. A capture can end in two places, the stop
        request and the capture thread, and the second must not move it.
        """
        with self._lock:
            if self._ended_at is None:
                self._ended_at = self._clock()

    def empty_snapshot(self):
        """A snapshot of no capture at all: what an account sees of another account's capture."""
        return DeviceStats(clock=self._clock).snapshot()

    # ----------------------------------------------------------------- recording
    def _device(self, address, now):
        device = self._devices.get(address)
        if device is None:
            device = {
                "address": address, "local": is_local_address(address, self._broadcasts),
                "first_seen": now, "last_seen": now, "packets": 0, "bytes": 0,
                "batches": 0, "suspected_attacks": 0, "needs_review": 0, "isolated": 0, "targeted": 0,
                "batches_while_learning": 0,
                "attack_types": defaultdict(int), "last_result": None, "last_attack_type": None,
            }
            self._devices[address] = device
        return device

    def record_packet(self, record):
        """Count one captured packet for its source device and its protocol."""
        now = self._clock()
        address = str(record["source_ip"])
        protocol = record.get("protocol")
        protocol = protocol if protocol in PROTOCOLS else "Other"
        bucket = int(now // BUCKET_SECONDS)
        with self._lock:
            # A packet from 0.0.0.0 (a DHCP request) has no sender yet: it counts for the
            # protocol mix only. Group addresses never send.
            if peer_kind(address, self._broadcasts) in ("local", "internet"):
                device = self._device(address, now)
                device["packets"] += 1
                device["bytes"] += int(record.get("length") or 0)
                device["last_seen"] = now
                self._device_buckets[bucket][address] += 1
            self._protocol_buckets[bucket][protocol] += 1
            self._forget_old_buckets(bucket)

    def record_result(self, source_ip, destination_ip, result, while_learning=False):
        """Count one checked batch (window) for the device it was attributed to.

        A batch judged while normal traffic is learned has no verdict yet: it was
        compared with the model's strict default threshold, which flags most real
        traffic. It is counted apart and never as an attack or a target.
        """
        now = self._clock()
        category = result.get("predicted_category")
        flagged = result.get("traffic_status") == "ANOMALY"
        attack = flagged and category != "BENIGN"
        with self._lock:
            # A DHCP request from 0.0.0.0 has no sending device to count it for.
            if peer_kind(str(source_ip), self._broadcasts) not in ("local", "internet"):
                return
            device = self._device(str(source_ip), now)
            if while_learning:
                device["batches_while_learning"] += 1
                device["last_result"] = "learning"
                return
            device["batches"] += 1
            if attack:
                device["suspected_attacks"] += 1
                device["attack_types"][category] += 1
                device["last_attack_type"] = category
                device["last_result"] = "attack"
                # The address on the receiving end, when it is a known local device.
                target = str(destination_ip)
                if target != str(source_ip) and is_local_address(target, self._broadcasts):
                    self._device(target, now)["targeted"] += 1
            elif flagged and result.get("detection_status") == ISOLATED_STATUS:
                # Above its limit, but not part of a sustained run: no attack is reported.
                device["isolated"] += 1
                device["last_result"] = "isolated"
            elif flagged:
                device["needs_review"] += 1
                device["last_result"] = "review"
            else:
                device["last_result"] = "normal"

    def _forget_old_buckets(self, current):
        oldest = current - HISTORY_SECONDS // BUCKET_SECONDS
        for buckets in (self._device_buckets, self._protocol_buckets):
            for bucket in [key for key in buckets if key < oldest]:
                del buckets[bucket]

    # ------------------------------------------------------------------ reading
    def snapshot(self, top_devices=5):
        """Everything the monitoring charts need, as plain JSON-ready values.

        Series are packets per second for the last five minutes, one value per
        two-second bucket, oldest first. Only the busiest devices get their own
        series; the rest are added together as "Other devices".

        "The last five minutes" end now while the capture runs. After `end()` they
        end with the last bucket the capture counted in full, and `ended_at` says
        when it ended. The bucket in which it ended is left out: it holds less
        than two seconds of packets, so it would draw a drop that never happened.
        """
        with self._lock:
            ended_at = self._ended_at
            now = self._clock() if ended_at is None else ended_at
            current = int(now // BUCKET_SECONDS) - (0 if ended_at is None else 1)
            count = HISTORY_SECONDS // BUCKET_SECONDS
            buckets = range(current - count + 1, current + 1)
            devices = [
                {**{key: value for key, value in device.items() if key != "attack_types"},
                 "attack_types": dict(device["attack_types"]),
                 # Nothing is observed after the capture ended, so no device is active.
                 "active": ended_at is None and now - device["last_seen"] <= ACTIVE_SECONDS}
                for device in self._devices.values()
            ]
            window_totals = defaultdict(int)
            for bucket in buckets:
                for address, packets in self._device_buckets.get(bucket, {}).items():
                    window_totals[address] += packets
            ranked = sorted(window_totals, key=lambda address: (-window_totals[address], address))
            named, others = ranked[:top_devices], set(ranked[top_devices:])

            def rate(packets):
                return round(packets / BUCKET_SECONDS, 2)

            device_series = {
                address: [rate(self._device_buckets.get(bucket, {}).get(address, 0)) for bucket in buckets]
                for address in named
            }
            if others:
                device_series["Other devices"] = [
                    rate(sum(packets for address, packets in self._device_buckets.get(bucket, {}).items()
                             if address in others))
                    for bucket in buckets
                ]
            seen_protocols = {name for bucket in buckets for name in self._protocol_buckets.get(bucket, {})}
            protocol_series = {
                name: [rate(self._protocol_buckets.get(bucket, {}).get(name, 0)) for bucket in buckets]
                for name in (*PROTOCOLS, "Other") if name in seen_protocols
            }
            # A short trend for the busiest local devices, for the device cards.
            trend_buckets = list(buckets)[-(TREND_SECONDS // BUCKET_SECONDS):]
            with_trend = sorted((device for device in devices if device["local"]),
                                key=lambda device: -device["packets"])[:TREND_DEVICES]
            for device in with_trend:
                device["trend"] = [rate(self._device_buckets.get(bucket, {}).get(device["address"], 0))
                                   for bucket in trend_buckets]
        devices.sort(key=lambda device: (not device["local"], device["first_seen"], device["address"]))
        return {
            "bucket_seconds": BUCKET_SECONDS,
            "history_seconds": HISTORY_SECONDS,
            # Unix seconds at which the capture ended, or None while it runs.
            "ended_at": ended_at,
            # Start time of every bucket, as Unix seconds, oldest first.
            "bucket_starts": [bucket * BUCKET_SECONDS for bucket in buckets],
            "devices": devices,
            "packets_per_second_by_device": device_series,
            "packets_per_second_by_protocol": protocol_series,
        }

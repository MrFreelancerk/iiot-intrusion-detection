"""Confirmation of suspected attacks in live monitoring.

The first two stages judge one captured batch at a time: the autoencoder says whether
the batch is unusual, the classifier names an attack category. On a real network a small
share of ordinary batches is always unusual, because a learned limit sits just above the
99th percentile of the normal traffic it was learned from: the first packets of a
connection to a server that was never contacted before, a software update, a burst of
name lookups. Counting every such batch as a suspected attack shows dozens of "attacks"
on a network where nothing is attacking.

An attack looks different: a flood, a scan or a brute-force run produces many unusual
batches in a row, and they are most of what the attacking device sends (or most of what
the attacked device receives) while it lasts. A batch above its limit is therefore
reported as a suspected attack only when it is part of such a run:

    within WINDOW_SECONDS, at least MINIMUM_FLAGGED batches from the same sending device
    (or to the same local device) were above their limit, and they are at least
    MINIMUM_SHARE of that device's batches in that time.

Every other batch above its limit is an **isolated anomaly**: it is stored and shown
with the classifier's suggestion, but it is not counted as an attack and raises no alert.
Intrusion detection systems call this alert thresholding (Snort's `detection_filter`,
Suricata's `threshold`: "alert only after N matches from one source within T seconds").

What this costs: the first MINIMUM_FLAGGED - 1 batches of an attack are isolated
anomalies, and an attack that stays slower than MINIMUM_FLAGGED unusual batches per
window, or that is a small part of a busy device's traffic, is never confirmed. Its
batches remain visible as isolated anomalies.

Measured on the project laptop (docs/live-feature-diagnosis.md section 11): 75 minutes of
ordinary Wi-Fi traffic had 104 batches above their limit and none was confirmed. A busy
device never had more than 16% unusual batches in a window, and a quiet one never more
than four unusual batches. The batches of the simulated attacker are confirmed from its
eighth unusual batch on, within about three seconds of the start of an attack (share 100%).

Only live monitoring uses this. A CSV upload has no time order of a capture, so its
records keep the two-stage verdict.
"""

import threading
import time
from collections import deque

from backend.database.db import ISOLATED_STATUS
from backend.detection.addresses import peer_kind

WINDOW_SECONDS = 60      # how far back the batches of a device are counted
MINIMUM_FLAGGED = 8      # unusual batches of one device within the window
MINIMUM_SHARE = 0.5      # ... and their share of all batches of that device in the window
RULE = {"window_seconds": WINDOW_SECONDS, "minimum_flagged": MINIMUM_FLAGGED,
        "minimum_share": MINIMUM_SHARE}


class AttackConfirmation:
    """Remember the recent batches of every device and confirm sustained anomalies."""

    def __init__(self, clock=time.time):
        self._clock = clock
        self._lock = threading.Lock()
        self._broadcasts = frozenset()
        self._recent = {}    # ("source" | "destination", address) -> deque of (time, flagged)

    def reset(self, broadcasts=None):
        """Forget everything (a new capture starts) and take the network's group addresses."""
        with self._lock:
            self._recent = {}
            self._broadcasts = frozenset(broadcasts or ())

    def _count(self, key, now, flagged):
        """Add one batch to a device's window; return (unusual batches, all batches) in it."""
        window = self._recent.setdefault(key, deque())
        window.append((now, bool(flagged)))
        while window and window[0][0] <= now - WINDOW_SECONDS:
            window.popleft()
        return sum(1 for _, unusual in window if unusual), len(window)

    def observe(self, source, destination, flagged):
        """Record one judged batch and say whether its anomaly is part of a sustained run.

        Returns {"confirmed", "basis", "flagged", "batches"}: `basis` is "source" or
        "destination" for a confirmed anomaly, and the two counts are those of the sending
        device within the window (of the receiving device when that confirmed it).
        """
        now = self._clock()
        source, destination = str(source), str(destination)
        with self._lock:
            counts = {"source": self._count(("source", source), now, flagged)}
            # A device that many senders flood is found by what it receives. Only local
            # devices are followed: an internet host has too few batches to judge.
            if destination != source and peer_kind(destination, self._broadcasts) == "local":
                counts["destination"] = self._count(("destination", destination), now, flagged)
            if len(self._recent) > 4096:
                self._forget_silent(now)
        unusual, batches = counts["source"]
        decision = {"confirmed": False, "basis": None, "flagged": unusual, "batches": batches}
        if not flagged:
            return decision
        for basis, (unusual, batches) in counts.items():
            if unusual >= MINIMUM_FLAGGED and unusual >= MINIMUM_SHARE * batches:
                return {"confirmed": True, "basis": basis, "flagged": unusual, "batches": batches}
        return decision

    def _forget_silent(self, now):
        """Drop devices without a batch in the window, so a long capture cannot grow forever."""
        for key in [key for key, window in self._recent.items()
                    if not window or window[-1][0] <= now - WINDOW_SECONDS]:
            del self._recent[key]

    def review(self, results):
        """Apply the rule to freshly predicted live batches, in place, before they are stored.

        An anomaly that is not confirmed keeps its status ANOMALY and its scores, is reported
        as an isolated anomaly without an attack category, and remembers the classifier's
        answer as `candidate_category` and `candidate_confidence`.
        """
        for result in results:
            flagged = result.get("traffic_status") == "ANOMALY"
            decision = self.observe(result.get("source_ip"), result.get("destination_ip"), flagged)
            if not flagged:
                continue
            result["confirmation"] = {**decision, **RULE}
            if decision["confirmed"]:
                continue
            result["candidate_category"] = result.get("predicted_category")
            result["candidate_confidence"] = result.get("confidence")
            result["predicted_category"] = "BENIGN"
            result["confidence"] = None
            result["detection_status"] = ISOLATED_STATUS
        return results

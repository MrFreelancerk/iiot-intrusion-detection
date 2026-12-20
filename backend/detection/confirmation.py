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

A device, or a pair of local devices, that was not there while normal traffic was
learned has no learned limit. Its batches are compared with the model's own threshold,
which calls nearly all real traffic unusual, so "unusual" then only says "not learned".
A phone that joins a hotspot announces itself to about ten discovery addresses, and a
gateway that was quiet while learning answers name lookups all day: neither attacks.
Unusual batches without a learned limit are therefore confirmed only at the volume of a
flood or a sweep: at least MINIMUM_FLAGGED_UNLEARNED of them within the window. Below
that the device is shown as new, with isolated anomalies.

Every other batch above its limit is an **isolated anomaly**: it is stored and shown
with the classifier's suggestion, but it is not counted as an attack and raises no alert.
Intrusion detection systems call this alert thresholding (Snort's `detection_filter`,
Suricata's `threshold`: "alert only after N matches from one source within T seconds").

What this costs: the first MINIMUM_FLAGGED - 1 batches of an attack are isolated
anomalies (the first MINIMUM_FLAGGED_UNLEARNED - 1 when the attacker is a device that
was never learned), and an attack that stays slower than that per window, or that is a
small part of a busy device's traffic, is never confirmed. Its batches remain visible
as isolated anomalies.

Measured on the project laptop (docs/live-feature-diagnosis.md sections 11 and 12):
75 minutes of ordinary Wi-Fi traffic had 104 batches above their limit and none was
confirmed. A busy device never had more than 16% unusual batches in a window, and a quiet
one never more than four unusual batches. The flood of a simulated device that was learned
is confirmed about two seconds after its start; the attacks of the simulated device that
was never learned from its 40th unusual batch on, three to seven seconds after their start.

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
# Unusual batches that no learned limit judged (a new device, a new pair of local devices).
# One conversation that sends a packet now and then yields at most 12 batches a minute
# (a partial batch is closed after 5 seconds), and a device that joins a network talks to
# about ten discovery addresses. A hotspot phone that had no limit yet sent 19 such batches
# in 55 seconds of ordinary use; the simulated port scan sends about 360 a minute and the
# two floods more than 1,000. Five times the ordinary run lies between the two.
MINIMUM_FLAGGED_UNLEARNED = 5 * MINIMUM_FLAGGED
RULE = {"window_seconds": WINDOW_SECONDS, "minimum_flagged": MINIMUM_FLAGGED,
        "minimum_share": MINIMUM_SHARE, "minimum_flagged_unlearned": MINIMUM_FLAGGED_UNLEARNED}


class AttackConfirmation:
    """Remember the recent batches of every device and confirm sustained anomalies."""

    def __init__(self, clock=time.time):
        self._clock = clock
        self._lock = threading.Lock()
        self._broadcasts = frozenset()
        # ("source" | "destination", address) -> deque of (time, flagged, judged by a learned limit)
        self._recent = {}

    def reset(self, broadcasts=None):
        """Forget everything (a new capture starts) and take the network's group addresses."""
        with self._lock:
            self._recent = {}
            self._broadcasts = frozenset(broadcasts or ())

    def _count(self, key, now, flagged, learned):
        """Add one batch to a device's window.

        Returns (unusual batches, all batches, unusual batches judged by a learned limit)
        in the window.
        """
        window = self._recent.setdefault(key, deque())
        window.append((now, bool(flagged), bool(learned)))
        while window and window[0][0] <= now - WINDOW_SECONDS:
            window.popleft()
        return (sum(1 for _, unusual, _ in window if unusual), len(window),
                sum(1 for _, unusual, against_learned in window if unusual and against_learned))

    def observe(self, source, destination, flagged, learned=True):
        """Record one judged batch and say whether its anomaly is part of a sustained run.

        `learned` says whether a learned limit judged the batch; False for a device or a
        pair of local devices that was not there while learning (the model's own threshold
        judged it). Returns {"confirmed", "basis", "flagged", "batches", "learned"}:
        `basis` is "source" or "destination" for a confirmed anomaly, and the two counts
        are those of the sending device within the window (of the receiving device when
        that confirmed it).
        """
        now = self._clock()
        source, destination = str(source), str(destination)
        with self._lock:
            counts = {"source": self._count(("source", source), now, flagged, learned)}
            # A device that many senders flood is found by what it receives. Only local
            # devices are followed: an internet host has too few batches to judge.
            if destination != source and peer_kind(destination, self._broadcasts) == "local":
                counts["destination"] = self._count(("destination", destination), now, flagged, learned)
            if len(self._recent) > 4096:
                self._forget_silent(now)
        unusual, batches, _ = counts["source"]
        decision = {"confirmed": False, "basis": None, "flagged": unusual, "batches": batches,
                    "learned": bool(learned)}
        if not flagged:
            return decision
        for basis, (unusual, batches, against_learned) in counts.items():
            if unusual < MINIMUM_SHARE * batches:
                continue
            # Above a learned limit: a short run is enough. Without one, "unusual" only
            # says "not learned", and the run must have the volume of a flood or a sweep.
            if (learned and against_learned >= MINIMUM_FLAGGED) or unusual >= MINIMUM_FLAGGED_UNLEARNED:
                return {**decision, "confirmed": True, "basis": basis, "flagged": unusual, "batches": batches}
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
            # The monitor notes which learned limit judged a batch; none: the model's threshold.
            decision = self.observe(result.get("source_ip"), result.get("destination_ip"), flagged,
                                    learned=bool(result.get("threshold_basis")))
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

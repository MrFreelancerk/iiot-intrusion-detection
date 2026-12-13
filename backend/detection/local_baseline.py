"""Limits learned from the monitored network's own normal traffic.

The stage-1 threshold of a model bundle is calibrated on the training dataset.
A network whose normal traffic differs from that dataset scores above it all
the time, so every captured batch is reported as an anomaly. This module lets
an operator record a period of traffic that is known to be normal and derives
one limit from it for every conversation (the two devices exchanging packets):

    limit = max(bundle threshold, MARGIN x the PERCENTILE-th percentile of its scores)

From then on a batch of a learned conversation is an anomaly when its
reconstruction error is strictly above that conversation's limit. A
conversation that was not learned keeps the bundle threshold, so a device that
was not there during learning is still judged strictly. A limit is never below
the bundle threshold.

What this does and does not mean:

* "Normal" then means "like this conversation's traffic during the learning
  period". An attack that runs during learning is learned as normal.
* A device whose normal traffic already scores as high as an attack gets a high
  limit, and attacks from that device are missed. The measurement is in
  `docs/live-feature-diagnosis.md` section 8.
* The limits belong to the model that produced the scores. They are ignored as
  soon as another bundle is installed.
* Only live monitoring uses them. CSV uploads, the benchmark results and the
  model files are not touched.

The limits are kept in a small JSON file next to the database.
"""

import json
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

PERCENTILE = 99          # of a conversation's scores during the learning period
MARGIN = 1.5             # head room above that percentile
MINIMUM_BATCHES = 5      # fewer batches than this are too few to learn a limit from
# Three minutes: the simulated devices send 40 to 150 batches each in that time, and a
# conversation that only speaks a few times a minute still reaches the minimum.
DEFAULT_SECONDS = 180
MINIMUM_SECONDS = 30
MAXIMUM_SECONDS = 900
FORMAT_VERSION = 1


def conversation_name(first, second):
    """The two addresses of a conversation in a fixed order, so both directions match."""
    return " <-> ".join(sorted((str(first), str(second))))


class LocalBaseline:
    """Learn, keep and look up the limits of one monitored network."""

    def __init__(self, path=None, clock=time.time):
        self.path = Path(path) if path else None
        self._clock = clock
        self._lock = threading.Lock()
        self._learning = None    # the running learning period, or None
        self._message = None     # how the last learning period ended, for the page
        self._saved = self._read()

    # ---------------------------------------------------------------- learning
    def start(self, seconds, identity, origin=None, interface=None):
        """Begin a learning period. `identity` names the model whose scores are learned."""
        try:
            seconds = float(DEFAULT_SECONDS if seconds is None else seconds)
        except (TypeError, ValueError) as error:
            raise ValueError("The learning time must be a number of seconds.") from error
        if not MINIMUM_SECONDS <= seconds <= MAXIMUM_SECONDS:
            raise ValueError(
                f"The learning time must be between {MINIMUM_SECONDS} and {MAXIMUM_SECONDS} seconds.")
        now = self._clock()
        with self._lock:
            if self._learning is not None:
                raise RuntimeError("Normal traffic is already being learned.")
            self._learning = {"started": now, "ends": now + seconds, "seconds": seconds,
                              "identity": identity, "origin": origin, "interface": interface,
                              "scores": {}}
            self._message = None

    def cancel(self, reason="Learning was cancelled; the earlier limits, if any, still apply."):
        """Stop a running learning period without keeping anything from it."""
        with self._lock:
            if self._learning is None:
                return False
            self._learning = None
            self._message = reason
            return True

    def observe(self, source, destination, score, identity):
        """Record the score of one captured batch while a learning period runs."""
        now = self._clock()
        with self._lock:
            learning = self._learning
            if learning is not None and now < learning["ends"]:
                if learning["identity"] != identity:
                    self._learning = None
                    self._message = "Learning was cancelled because the model bundle changed."
                    return
                learning["scores"].setdefault(conversation_name(source, destination), []).append(float(score))
        self.tick()

    def tick(self):
        """Finish the learning period once its time is up.

        The monitor calls this regularly, so a network that falls silent still
        finishes. Returns the new limits when this call finished the period.
        """
        now = self._clock()
        with self._lock:
            learning = self._learning
            if learning is None or now < learning["ends"]:
                return None
            self._learning = None
            baseline = self._summarise(learning)
            learned = sum(entry["limit"] is not None for entry in baseline["conversations"].values())
            if not learned:
                self._message = ("Nothing was learned: no conversation had at least "
                                 f"{MINIMUM_BATCHES} batches during the learning period. "
                                 "The earlier limits, if any, still apply.")
                return None
            self._saved = baseline
            self._message = None
        self._write(baseline)
        return baseline

    @staticmethod
    def _summarise(learning):
        bundle_threshold = float(learning["identity"]["threshold"])
        conversations = {}
        for name, scores in sorted(learning["scores"].items()):
            values = np.asarray(scores, dtype=np.float64)
            level = float(np.percentile(values, PERCENTILE))
            enough = len(values) >= MINIMUM_BATCHES
            conversations[name] = {
                "batches": int(len(values)),
                "median": float(np.median(values)),
                "percentile": level,
                "highest": float(values.max()),
                # Too few batches: no limit, so the bundle threshold keeps applying.
                "limit": max(bundle_threshold, MARGIN * level) if enough else None,
            }
        return {
            "format_version": FORMAT_VERSION,
            "identity": learning["identity"],
            "learned_at": datetime.fromtimestamp(learning["ends"], timezone.utc).isoformat(timespec="seconds"),
            "seconds": learning["seconds"],
            "origin": learning["origin"],
            "interface": learning["interface"],
            "rule": {"percentile": PERCENTILE, "margin": MARGIN, "minimum_batches": MINIMUM_BATCHES},
            "conversations": conversations,
        }

    # --------------------------------------------------------------------- use
    def limit(self, source, destination, identity):
        """The learned limit of this conversation, or None when the bundle threshold applies."""
        with self._lock:
            saved = self._saved
            if saved is None or saved["identity"] != identity:
                return None
            entry = saved["conversations"].get(conversation_name(source, destination))
            return None if entry is None else entry["limit"]

    def forget(self):
        """Drop the learned limits and any running learning period."""
        with self._lock:
            had = self._saved is not None or self._learning is not None
            self._saved = None
            self._learning = None
            self._message = None
        if self.path is not None:
            self.path.unlink(missing_ok=True)
        return had

    def status(self, identity=None):
        """Everything the monitoring page shows about learning and the learned limits.

        `identity` is the installed model. Limits learned with another model are
        reported as "stale": they are kept on disk but not used.
        """
        now = self._clock()
        with self._lock:
            learning, saved, message = self._learning, self._saved, self._message
            report = {
                "state": "none", "message": message,
                "rule": {"percentile": PERCENTILE, "margin": MARGIN, "minimum_batches": MINIMUM_BATCHES},
                "default_seconds": DEFAULT_SECONDS,
                "bundle_threshold": None if identity is None else identity.get("threshold"),
                "learning": None, "learned": None,
            }
            if saved is not None:
                usable = identity is not None and saved["identity"] == identity
                report["state"] = "active" if usable else "stale"
                report["learned"] = {
                    "learned_at": saved["learned_at"], "seconds": saved["seconds"],
                    "origin": saved["origin"], "interface": saved["interface"],
                    "run_id": saved["identity"].get("run_id"),
                    "conversations": [{"name": name, **entry}
                                      for name, entry in saved["conversations"].items()],
                }
            if learning is not None:
                report["state"] = "learning"
                report["learning"] = {
                    "seconds": learning["seconds"],
                    "seconds_left": max(0, round(learning["ends"] - now)),
                    "batches": sum(len(scores) for scores in learning["scores"].values()),
                    "conversations": len(learning["scores"]),
                }
            return report

    # ------------------------------------------------------------------ storage
    def _read(self):
        if self.path is None or not self.path.is_file():
            return None
        try:
            saved = json.loads(self.path.read_text(encoding="utf-8"))
            usable = (saved["format_version"] == FORMAT_VERSION
                      and isinstance(saved["identity"], dict)
                      and isinstance(saved["conversations"], dict)
                      and all(entry["limit"] is None or float(entry["limit"]) >= 0
                              for entry in saved["conversations"].values()))
        except (OSError, ValueError, KeyError, TypeError):
            usable = False
        if not usable:
            self._message = "The saved limits could not be read and are ignored. Learn normal traffic again."
            return None
        return saved

    def _write(self, baseline):
        if self.path is None:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_name(self.path.name + ".tmp")
        temporary.write_text(json.dumps(baseline, indent=2), encoding="utf-8")
        temporary.replace(self.path)

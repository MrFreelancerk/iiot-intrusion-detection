"""Limits learned from the monitored network's own normal traffic.

The stage-1 threshold of a model bundle is calibrated on the training dataset.
A network whose normal traffic differs from that dataset scores above it all
the time, so every captured batch is reported as an anomaly. This module lets
an operator record a period of traffic that is known to be normal and derives
limits from it:

    limit = max(bundle threshold, MARGIN x the PERCENTILE-th percentile of its scores)

1. **One limit per conversation** (the two addresses exchanging packets).
2. **One limit per device profile**: the pooled scores of all conversations of one
   local device with internet hosts, and of all its conversations with group
   (broadcast or multicast) addresses. A laptop on the internet opens connections
   to new servers all the time, and a device repeats discovery broadcasts; without
   a profile each of these new conversations was judged by the bundle threshold,
   which flags almost all real traffic.

3. **One limit for the network as a whole**: the pooled scores of everything seen
   while learning. It judges what was seen then, but too seldom for a limit of its
   own (fewer than MINIMUM_BATCHES batches): a gateway that answered one name lookup
   during learning is known, not new.

A batch is judged against, in this order: its conversation's limit; the profile
of its local device, when the conversation is between a local device and an
internet host or a group address; the limit of the whole network, when the
conversation or the profile was seen while learning but too seldom; otherwise the
bundle threshold. A conversation between two local devices that was not seen at
all, and every conversation of a device that was not there during learning,
therefore keeps the bundle threshold: on an industrial network a new pair of
talking devices, or a new device, is exactly what should be looked at. That
threshold calls nearly all real traffic unusual, so for such a device "unusual"
only says "not learned"; `confirmation.py` reports it as an attack only at the
volume of a flood or a sweep. A limit is never below the bundle threshold.

What this does and does not mean:

* "Normal" then means "like this conversation's (or this device profile's)
  traffic during the learning period". An attack that runs during learning is
  learned as normal.
* A conversation or profile whose normal traffic already scores as high as an
  attack gets a high limit, and attacks inside it are missed. Such a limit is
  reported as loose: more than LOOSE_FACTOR times the bundle threshold.
* The limits belong to the model that produced the scores. They are ignored as
  soon as another bundle is installed.
* The limits belong to the network they were learned on (its address range). The same
  adapter is on another network at home, on a phone hotspot and at a college; limits
  from another network are not used there. The limits of up to KEPT_NETWORKS other
  captures (other networks, other adapters, the test environment) are kept beside the
  ones in use, so a computer that returns to a learned network does not learn it again.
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

from backend.detection.addresses import peer_kind

PERCENTILE = 99          # of a conversation's scores during the learning period
MARGIN = 1.5             # head room above that percentile
MINIMUM_BATCHES = 5      # fewer batches than this are too few to learn a limit from
# Three minutes: the simulated devices send 40 to 150 batches each in that time, and a
# conversation that only speaks a few times a minute still reaches the minimum.
DEFAULT_SECONDS = 180
MINIMUM_SECONDS = 30
MAXIMUM_SECONDS = 900
# A learning period that a capture cannot do without (nothing learned applies to its
# network) is not given up when too little traffic was seen: it goes on this much longer,
# as often as needed, and keeps what it has seen.
EXTENSION_SECONDS = 30
# A limit above this many times the bundle threshold lets through any attack that looks
# less unusual than the normal traffic it was learned from. A simulated UDP flood
# measured during development scores about 23 times the threshold and the
# port scan and connection flood above 1,000 times, so a limit above 100 times misses at
# least the flood. Reported to the operator; the limit is still used.
LOOSE_FACTOR = 100
FORMAT_VERSION = 2
READABLE_VERSIONS = (1, 2)           # version 1 files hold conversations only
# The file holds the limits in use and those of other captures: {"current", "others"}.
# Files written before that hold one set of limits at the top level.
FILE_VERSION = 3
KEPT_NETWORKS = 8                    # sets of limits kept beside the ones in use
PROFILE_KINDS = ("internet", "group")
OVERALL_NAME = "all learned traffic"


def conversation_name(first, second):
    """The two addresses of a conversation in a fixed order, so both directions match."""
    return " <-> ".join(sorted((str(first), str(second))))


def profile_name(device, kind):
    """The name of one device profile, for example "192.168.1.20 · internet"."""
    return f"{device} · {kind}"


def device_profile(source, destination, broadcasts=frozenset()):
    """(local device, peer kind) of a conversation that a device profile covers, else None.

    Only a conversation between exactly one local device and an internet host or a
    group address has a profile; two local devices, or two internet hosts, have none.
    """
    first, second = peer_kind(source, broadcasts), peer_kind(destination, broadcasts)
    if first == "local" and second in PROFILE_KINDS:
        return str(source), second
    if second == "local" and first in PROFILE_KINDS:
        return str(destination), first
    return None


def learning_seconds(seconds=None):
    """The length of a learning period in seconds; the default for None. Raises ValueError."""
    try:
        seconds = float(DEFAULT_SECONDS if seconds is None else seconds)
    except (TypeError, ValueError) as error:
        raise ValueError("The learning time must be a number of seconds.") from error
    if not MINIMUM_SECONDS <= seconds <= MAXIMUM_SECONDS:
        raise ValueError(
            f"The learning time must be between {MINIMUM_SECONDS} and {MAXIMUM_SECONDS} seconds.")
    return seconds


def _summary(scores, bundle_threshold):
    values = np.asarray(scores, dtype=np.float64)
    level = float(np.percentile(values, PERCENTILE))
    enough = len(values) >= MINIMUM_BATCHES
    return {
        "batches": int(len(values)),
        "median": float(np.median(values)),
        "percentile": level,
        "highest": float(values.max()),
        # Too few batches: no limit, so the next rule decides.
        "limit": max(bundle_threshold, MARGIN * level) if enough else None,
    }


class LocalBaseline:
    """Learn, keep and look up the limits of one monitored network."""

    def __init__(self, path=None, clock=time.time):
        self.path = Path(path) if path else None
        self._clock = clock
        self._lock = threading.Lock()
        self._learning = None    # the running learning period, or None
        self._message = None     # how the last learning period ended, for the page
        self._broadcasts = frozenset()
        self._network = None     # the networks of the captured adapter; None: not known
        # The limits in use (or last used), and those learned on other networks, on other
        # adapters or in the test environment, newest first.
        self._saved, self._others = self._read()

    def use_broadcasts(self, broadcasts):
        """The directed broadcast addresses of the captured networks (group addresses)."""
        with self._lock:
            self._broadcasts = frozenset(broadcasts)

    def use_network(self, network, origin=None, interface=None):
        """The networks (CIDR texts) of the adapter being captured; None when not known.

        With the capture's `origin` and `interface`, limits learned earlier for exactly
        this capture (same source, adapter and network) are put in use again.
        """
        with self._lock:
            self._network = list(network) if network else None
            if interface is None:
                return
            if self._saved is not None and self._learned_for(self._saved, origin, interface):
                return
            for index, other in enumerate(self._others):
                if self._learned_for(other, origin, interface):
                    del self._others[index]
                    if self._saved is not None:
                        self._others.insert(0, self._saved)
                    self._saved = other
                    break
            else:
                return
            saved, others = self._saved, list(self._others)
        self._write(saved, others)

    def _learned_for(self, saved, origin, interface):
        """True when `saved` was learned on this source, adapter and network (lock held)."""
        return (saved.get("origin") == origin and saved.get("interface") == interface
                and self._same_network(saved))

    @staticmethod
    def _capture_of(saved):
        """What a set of limits was learned on: its source, adapter and network."""
        return saved.get("origin"), saved.get("interface"), tuple(saved.get("network") or ())

    def _same_network(self, saved):
        """True when saved limits were learned on the network being captured (lock held).

        Limits saved before networks were recorded name none, so they are not used on a
        known network: nothing says where they were learned.
        """
        return self._network is None or saved.get("network") == self._network

    # ---------------------------------------------------------------- learning
    def start(self, seconds, identity, origin=None, interface=None, until_learned=False):
        """Begin a learning period. `identity` names the model whose scores are learned.

        With `until_learned` a period that saw too little traffic for any limit is not
        given up at its end but goes on (EXTENSION_SECONDS at a time) until it has one.
        """
        seconds = learning_seconds(seconds)
        now = self._clock()
        with self._lock:
            if self._learning is not None:
                raise RuntimeError("Normal traffic is already being learned.")
            self._learning = {"started": now, "ends": now + seconds, "seconds": seconds,
                              "identity": identity, "origin": origin, "interface": interface,
                              "network": self._network, "scores": {}, "profiles": {},
                              "until_learned": bool(until_learned), "extensions": 0}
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
                profile = device_profile(source, destination, self._broadcasts)
                if profile is not None:
                    learning["profiles"].setdefault(profile_name(*profile), []).append(float(score))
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
            baseline = self._summarise(learning)
            learned = sum(entry["limit"] is not None
                          for group in ("conversations", "profiles")
                          for entry in baseline[group].values())
            if not learned and learning["until_learned"]:
                # A quiet network: keep what was seen and listen on.
                learning["ends"] = now + EXTENSION_SECONDS
                learning["seconds"] = learning["ends"] - learning["started"]
                learning["extensions"] += 1
                return None
            self._learning = None
            if not learned:
                self._message = ("Nothing was learned: no conversation had at least "
                                 f"{MINIMUM_BATCHES} batches during the learning period. "
                                 "The earlier limits, if any, still apply.")
                return None
            # The limits this replaces stay for a return, unless they are of this capture.
            earlier = ([] if self._saved is None else [self._saved]) + self._others
            self._others = [other for other in earlier
                            if self._capture_of(other) != self._capture_of(baseline)][:KEPT_NETWORKS]
            self._saved = baseline
            self._message = None
            others = list(self._others)
        self._write(baseline, others)
        return baseline

    @staticmethod
    def _summarise(learning):
        bundle_threshold = float(learning["identity"]["threshold"])
        conversations = {name: _summary(scores, bundle_threshold)
                         for name, scores in sorted(learning["scores"].items())}
        profiles = {}
        for name, scores in sorted(learning["profiles"].items()):
            device, kind = name.rsplit(" · ", 1)
            profiles[name] = {"device": device, "kind": kind, **_summary(scores, bundle_threshold)}
        everything = [score for scores in learning["scores"].values() for score in scores]
        return {
            "format_version": FORMAT_VERSION,
            "identity": learning["identity"],
            "learned_at": datetime.fromtimestamp(learning["ends"], timezone.utc).isoformat(timespec="seconds"),
            "seconds": learning["seconds"],
            "origin": learning["origin"],
            "interface": learning["interface"],
            "network": learning.get("network"),
            "rule": {"percentile": PERCENTILE, "margin": MARGIN, "minimum_batches": MINIMUM_BATCHES},
            "conversations": conversations,
            "profiles": profiles,
            # Everything seen while learning, pooled: the limit of what was seen too seldom.
            "overall": _summary(everything, bundle_threshold) if everything else None,
        }

    # --------------------------------------------------------------------- use
    def decide(self, source, destination, identity):
        """Which learned limit judges a batch of this conversation.

        Returns {"limit", "basis", "name"}: basis "conversation" or "device" with the
        entry's name, "overall" for the limit of the whole network (the conversation or
        its device profile was seen while learning, but too seldom for a limit of its
        own), or a limit of None (not seen while learning: the bundle threshold applies).
        """
        none = {"limit": None, "basis": None, "name": None}
        with self._lock:
            saved, broadcasts = self._saved, self._broadcasts
            if saved is None or saved["identity"] != identity or not self._same_network(saved):
                return none
            name = conversation_name(source, destination)
            entry = saved["conversations"].get(name)
            if entry is not None and entry["limit"] is not None:
                return {"limit": entry["limit"], "basis": "conversation", "name": name}
            seen = entry is not None
            profile = device_profile(source, destination, broadcasts)
            if profile is not None:
                name = profile_name(*profile)
                entry = saved.get("profiles", {}).get(name)
                if entry is not None and entry["limit"] is not None:
                    return {"limit": entry["limit"], "basis": "device", "name": name}
                seen = seen or entry is not None
            overall = saved.get("overall")
            if seen and overall is not None and overall["limit"] is not None:
                return {"limit": overall["limit"], "basis": "overall", "name": OVERALL_NAME}
            return none

    def limit(self, source, destination, identity):
        """The learned limit for this conversation, or None when the bundle threshold applies."""
        return self.decide(source, destination, identity)["limit"]

    def learning_active(self):
        """True while a learning period runs and has not reached its end."""
        now = self._clock()
        with self._lock:
            return self._learning is not None and now < self._learning["ends"]

    def learning_open(self):
        """True while a learning period exists, also one whose end `tick` has yet to handle."""
        with self._lock:
            return self._learning is not None

    def covers(self, identity, interface, origin):
        """True when usable limits were learned with this model on this interface and network."""
        with self._lock:
            saved = self._saved
            return (saved is not None and saved["identity"] == identity
                    and saved.get("interface") == interface and saved.get("origin") == origin
                    and self._same_network(saved))

    def forget(self):
        """Drop the limits in use and any running learning period.

        Limits kept for other networks stay: they were not what the operator looked at.
        """
        with self._lock:
            had = self._saved is not None or self._learning is not None
            self._saved = None
            self._learning = None
            self._message = None
            others = list(self._others)
        if others:
            self._write(None, others)
        elif self.path is not None:
            self.path.unlink(missing_ok=True)
        return had

    def status(self, identity=None):
        """Everything the monitoring page shows about learning and the learned limits.

        `identity` is the installed model. Limits learned with another model, or on
        another network than the one being captured, are reported as "stale" with the
        reason in `stale_reason`: they are kept on disk but not used.
        """
        now = self._clock()
        with self._lock:
            learning, saved, message = self._learning, self._saved, self._message
            report = {
                "state": "none", "message": message,
                # Limits kept for other captures; they come into use on a return.
                "kept": [{"origin": other.get("origin"), "interface": other.get("interface"),
                          "network": other.get("network"), "learned_at": other.get("learned_at")}
                         for other in self._others],
                "rule": {"percentile": PERCENTILE, "margin": MARGIN, "minimum_batches": MINIMUM_BATCHES,
                         "loose_factor": LOOSE_FACTOR},
                "default_seconds": DEFAULT_SECONDS,
                "minimum_seconds": MINIMUM_SECONDS,
                "maximum_seconds": MAXIMUM_SECONDS,
                "bundle_threshold": None if identity is None else identity.get("threshold"),
                "learning": None, "learned": None,
            }
            if saved is not None:
                same_model = identity is not None and saved["identity"] == identity
                usable = same_model and self._same_network(saved)
                report["stale_reason"] = None if usable else ("network" if same_model else "model")
                bundle_threshold = float(saved["identity"]["threshold"])

                def described(name, entry):
                    limit = entry["limit"]
                    factor = None if limit is None or bundle_threshold <= 0 else limit / bundle_threshold
                    return {"name": name, **entry, "times_threshold": factor,
                            "loose": factor is not None and factor > LOOSE_FACTOR}

                report["state"] = "active" if usable else "stale"
                report["learned"] = {
                    "learned_at": saved["learned_at"], "seconds": saved["seconds"],
                    "origin": saved["origin"], "interface": saved["interface"],
                    "network": saved.get("network"),
                    "run_id": saved["identity"].get("run_id"),
                    "conversations": [described(name, entry)
                                      for name, entry in saved["conversations"].items()],
                    "profiles": [described(name, entry)
                                 for name, entry in saved.get("profiles", {}).items()],
                    # None for limits saved before the whole network had one.
                    "overall": (described(OVERALL_NAME, saved["overall"])
                                if saved.get("overall") else None),
                }
            if learning is not None:
                report["state"] = "learning"
                report["learning"] = {
                    "seconds": learning["seconds"],
                    "seconds_left": max(0, round(learning["ends"] - now)),
                    # How often the period was prolonged because the network was too quiet.
                    "extensions": learning["extensions"],
                    "batches": sum(len(scores) for scores in learning["scores"].values()),
                    "conversations": len(learning["scores"]),
                    "devices": len({name.rsplit(" · ", 1)[0] for name in learning["profiles"]}),
                }
            return report

    # ------------------------------------------------------------------ storage
    @staticmethod
    def _usable(saved):
        """One set of limits as read from the file, or None when it cannot be used."""
        try:
            saved.setdefault("profiles", {})
            entries = [*saved["conversations"].values(), *saved["profiles"].values()]
            if saved.get("overall") is not None:
                entries.append(saved["overall"])
            usable = (saved["format_version"] in READABLE_VERSIONS
                      and isinstance(saved["identity"], dict)
                      and isinstance(saved["conversations"], dict)
                      and isinstance(saved["profiles"], dict)
                      and all(entry["limit"] is None or float(entry["limit"]) >= 0 for entry in entries))
        except (ValueError, KeyError, TypeError, AttributeError):
            usable = False
        return saved if usable else None

    def _read(self):
        """(limits in use, limits kept for other captures) from the file."""
        if self.path is None or not self.path.is_file():
            return None, []
        unreadable = "The saved limits could not be read and are ignored. Learn normal traffic again."
        try:
            stored = json.loads(self.path.read_text(encoding="utf-8"))
            if not isinstance(stored, dict):
                raise ValueError("not an object")
        except (OSError, ValueError):
            self._message = unreadable
            return None, []
        if "conversations" in stored:            # a file from before other captures were kept
            saved = self._usable(stored)
            if saved is None:
                self._message = unreadable
            return saved, []
        current, others = stored.get("current"), stored.get("others")
        saved = None if current is None else self._usable(current)
        if current is not None and saved is None:
            self._message = unreadable
        kept = [other for other in (others if isinstance(others, list) else [])
                if self._usable(other) is not None]
        return saved, kept[:KEPT_NETWORKS]

    def _write(self, baseline, others=()):
        if self.path is None:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_name(self.path.name + ".tmp")
        stored = {"format_version": FILE_VERSION, "current": baseline, "others": list(others)}
        temporary.write_text(json.dumps(stored, indent=2), encoding="utf-8")
        temporary.replace(self.path)

"""Background live-monitoring loop: capture -> features -> models -> SQLite.

Live detection is deliberately gated. Both an interface and an explicit
authorization flag must be configured, and the representation is labelled
experimental because feature parity with the training CSVs is unverified.

Captures on a loopback interface can only contain traffic generated on this
computer (the device simulator), so they are recorded with the origin
"simulated" and are never presented as a real network.

A batch is judged against limits learned from the normal traffic of the monitored
network (`local_baseline.py`): a conversation that was learned has its own limit, a
new conversation of a learned device with an internet host or a group address is
judged by that device's profile, and what was seen too seldom while learning by the
limit of the network as a whole. Only a device, or a pair of local devices, that was
not there while learning is judged against the model bundle's own threshold.

Nothing is judged before the network of the capture has been learned. The bundle's
threshold was set on the training dataset; a capture of an office Wi-Fi judged with it
alone reported 80 of 83 batches of ordinary traffic as anomalous in its first minute.
The monitor therefore starts a learning period itself whenever a capture runs without
limits that apply to it: at its start, after the limits were forgotten, after a
learning period was cancelled with nothing to fall back on, and when the captured
adapter joins another network (checked every NETWORK_CHECK_SECONDS). Batches captured
while learning are stored without a verdict. Devices that were not there while
learning keep the bundle threshold; see `local_baseline.py`.

A batch above its limit is reported as a suspected attack only when it is part of a
sustained run of such batches of one device (`confirmation.py`); otherwise it is an
isolated anomaly.

Capture and analysis run in separate threads. The sniffer only sorts packets into
windows and puts every finished window in a queue; one analysis thread takes up to
ANALYSIS_BATCH windows at a time and scores them in one call of the models. A
burst of traffic therefore no longer blocks the sniffer (which then lost packets in
the capture driver), and the models run once per batch of windows instead of once
per window. A queue that is full drops the newest window and counts it, so the page
can say that analysis fell behind.

One capture can listen on several interfaces of real networks at once (Wi-Fi and
Ethernet, say). They are monitored together as one selection: its traffic is learned
together, under the names of all chosen interfaces ("Ethernet + Wi-Fi"), and its
devices, alerts and counters are shown together. Another selection is learned on its
own, like another network. The test environment's loopback interface is captured alone.
"""

import ipaddress
import logging
import queue
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from backend.detection.addresses import interface_networks, local_broadcasts
from backend.detection.confirmation import AttackConfirmation
from backend.detection.device_stats import DeviceStats
from backend.detection.feature_extraction import extract_features, to_schema
from backend.detection.local_baseline import LocalBaseline, learning_seconds
from backend.detection.packet_capture import PacketCapture

# Stored with a detection so the pages can say which threshold judged it.
LEARNED_LIMIT = "limit learned from this network's normal traffic"
DEVICE_LIMITS = {
    "internet": "limit learned from this device's normal internet traffic",
    "group": "limit learned from this device's normal broadcast and multicast traffic",
}
OVERALL_LIMIT = ("limit learned from all normal traffic of this network "
                 "(this conversation was seen too seldom while learning for a limit of its own)")
# The loopback addresses of the simulated devices (simulator/network.py). A capture of the
# test environment analyses these only: other programs of this computer also use the loopback
# adapter, appeared as a device "127.0.0.1" and could be reported as an attack.
SIMULATED_NETWORK = "127.0.10.0/24"
ANALYSIS_BATCH = 64       # windows scored together in one call of the models
ANALYSIS_QUEUE = 5000     # windows waiting at most; more are dropped and counted
# How often a running capture of a real network reads the routing table to notice that
# its adapter joined another network (a laptop carried from a hotspot to an office).
NETWORK_CHECK_SECONDS = 5

audit_log = logging.getLogger("iiot.audit")


def threshold_note(decision):
    """What is stored with a detection about the learned limit that judged it."""
    if decision["basis"] == "conversation":
        return {"threshold_source": LEARNED_LIMIT, "threshold_basis": "conversation"}
    if decision["basis"] == "device":
        kind = decision["name"].rsplit(" · ", 1)[1]
        return {"threshold_source": DEVICE_LIMITS[kind], "threshold_basis": "device",
                "threshold_profile": decision["name"]}
    if decision["basis"] == "overall":
        return {"threshold_source": OVERALL_LIMIT, "threshold_basis": "overall"}
    return {}


def network_addresses(addresses):
    """The addresses that reach a network.

    Link-local addresses do not: Windows gives an adapter that found no network a
    self-assigned 169.254.x.x (and fe80:: for IPv6), as on a laptop's idle Wi-Fi
    Direct adapters. Loopback and unspecified addresses do not either.
    """
    usable = []
    for value in addresses:
        try:
            # An IPv6 link-local address may carry a zone suffix ("fe80::1%13").
            address = ipaddress.ip_address(str(value).split("%", 1)[0])
        except ValueError:
            continue
        if not (address.is_link_local or address.is_loopback or address.is_unspecified):
            usable.append(str(address))
    return usable


def is_connected(flags, addresses):
    """True when an adapter is attached to a network.

    Npcap marks an adapter without a link DISCONNECTED. WAN Miniport adapters (the
    VPN and dial-up plumbing built into Windows) are reported up, but hold no
    address, so a routable address is required as well.
    """
    return "DISCONNECTED" not in str(flags).upper() and bool(network_addresses(addresses))


def list_interfaces():
    """Interfaces Scapy can capture on, with the names a person recognises.

    Scapy identifies a Windows adapter as `\\Device\\NPF_{...}`; its friendly name
    ("Wi-Fi") and description are what the operator knows, so all three are
    returned. On Linux the three are the same ("eth0").

    Every interface is returned, so a capture can still be started on any of them;
    `connected` says whether it is attached to a network (see `selectable_interfaces`).
    """
    try:
        # scapy.all (not scapy.config) so the platform backend loads and
        # `conf.ifaces` actually contains the machine's interfaces.
        from scapy.all import conf
    except ImportError as error:  # scapy is optional at import time
        raise RuntimeError("Scapy is required for live capture.") from error
    interfaces = []
    for key in conf.ifaces:
        interface = conf.ifaces[key]
        name = str(getattr(interface, "name", "") or key)
        description = str(getattr(interface, "description", "") or "")
        address = str(getattr(interface, "ip", "") or "")
        # All IPv4 and IPv6 addresses of the adapter, by family.
        known_addresses = getattr(interface, "ips", None) or {}
        addresses = [value for family in known_addresses.values() for value in family]
        searchable = f"{key} {name} {description}".lower()
        loopback = address.startswith("127.") or name == "lo" or "loopback" in searchable
        interfaces.append({
            "id": str(key), "name": name, "description": description, "address": address,
            "addresses": network_addresses(addresses or [address]),
            "loopback": loopback,
            "connected": not loopback and is_connected(getattr(interface, "flags", ""),
                                                       addresses or [address]),
        })
    # Adapters with an address first: those are the ones that carry traffic.
    return sorted(interfaces, key=lambda item: (not item["address"], item["name"].lower()))


def selectable_interfaces(interfaces, configured=""):
    """The interfaces offered in the monitoring page's picker.

    Adapters attached to a network, and loopback (the test environment captures the
    simulated devices there). Adapters with no network are left out: virtual WAN
    Miniport and disconnected Wi-Fi Direct adapters cannot carry the traffic of the
    monitored network. The interface named in IIOT_CAPTURE_INTERFACE stays listed
    even without an address, for example a mirror port that only receives copies.
    """
    pinned = find_interface(configured, interfaces) if configured else None
    return [item for item in interfaces
            if item["loopback"] or item["connected"] or item is pinned]


def find_interface(requested, interfaces):
    """Match what the operator selected or typed against the available interfaces."""
    wanted = requested.strip().lower()
    for field in ("id", "name", "description"):
        for interface in interfaces:
            if interface[field] and interface[field].lower() == wanted:
                return interface
    return None


class LiveMonitor:
    def __init__(self, service, settings):
        self.service = service
        self.settings = settings
        self.stats = DeviceStats()
        self.baseline = LocalBaseline(getattr(settings, "baseline_path", None))
        self.confirmation = AttackConfirmation()
        self._thread = None
        self._capture = None
        # The analysis of the running capture: its queue, thread and counters, or None.
        # Without one (tests, a stopped capture) a window is analysed at once.
        self._analysis = None
        # Limits learned by other accounts than the current operator (one file each).
        self._baselines = {}
        self._stop = threading.Event()
        self._lock = threading.Lock()
        # Held while a learning period is started for the running capture and while a capture
        # ends, so a batch that is still being analysed cannot start one for a capture that
        # has just stopped. Taken before `_lock`, never after it.
        self._learning_lock = threading.Lock()
        self._operator_id = None
        self._origin = None
        # The length the operator chose for learning periods the monitor starts itself.
        self._learn_seconds = None
        self._status = {
            "running": False,
            "interface": None,
            "interface_id": None,
            "origin": None,
            "packets_captured": 0,
            "windows_processed": 0,
            "last_window_at": None,
            "last_error": None,
            "started_at": None,
            # The address ranges of the captured adapter, e.g. ["192.168.1.0/24"].
            "network": None,
            # Set when the adapter joined another network during this capture.
            "network_changed_at": None,
            # Every captured interface: {"id", "name", "address", "network", "packets"}.
            "interfaces": [],
            # Frames two interfaces both delivered; counted once.
            "duplicate_packets": 0,
        }

    # ------------------------------------------------------------------ status
    def status(self):
        with self._lock:
            status = dict(self._status)
        analysis = self._analysis
        if analysis is not None:
            status.update({
                "windows_analysed": analysis["analysed"],
                "windows_waiting": analysis["queue"].qsize(),
                "windows_skipped": analysis["skipped"],
            })
        else:
            status.update({"windows_analysed": None, "windows_waiting": 0, "windows_skipped": 0})
        return status

    def traffic(self):
        """Per-device and per-protocol counters of the current (or last) capture.

        After a capture has ended the time series stay on its last five minutes.
        """
        return self.stats.snapshot()

    # --------------------------------------------------------------- accounts
    # The capture is one resource of the server: one runs at a time. What it captures
    # belongs to the account that started it (the operator); another account sees only
    # that the capture is in use, never its traffic.
    def owned_by(self, user_id):
        """True when `user_id` started the current (or last) capture, or none was started."""
        return self._operator_id is None or user_id is None or self._operator_id == user_id

    def view(self, user_id):
        """The capture status as one account may see it."""
        status = self.status()
        owned = self.owned_by(user_id)
        status["owned"] = owned
        status["in_use_by_other"] = bool(status["running"] and not owned)
        if not owned:
            status.update({
                "interface": None, "interface_id": None, "origin": None, "network": None,
                "network_changed_at": None, "started_at": None,
                "packets_captured": 0, "windows_processed": 0, "last_window_at": None,
                "last_error": None, "windows_analysed": None, "windows_waiting": 0, "windows_skipped": 0,
                "interfaces": [], "duplicate_packets": 0,
            })
        return status

    def traffic_for(self, user_id):
        """The traffic counters of the capture for its operator; nothing for anyone else."""
        if self.owned_by(user_id):
            return self.traffic()
        return {**self.stats.empty_snapshot()}

    def _baseline_path(self, user_id):
        base = getattr(self.settings, "baseline_path", None)
        if base is None or user_id is None:
            return base
        base = Path(base)
        return base.with_name(f"{base.stem}-account{int(user_id)}{base.suffix}")

    def baseline_for(self, user_id):
        """The limits learned by one account (the operator's are `self.baseline`)."""
        if user_id is None or user_id == self._operator_id:
            return self.baseline
        with self._lock:
            baseline = self._baselines.get(user_id)
            if baseline is None:
                baseline = LocalBaseline(self._baseline_path(user_id))
                self._baselines[user_id] = baseline
            return baseline

    def _become_operator(self, operator_id):
        """Make `operator_id` the operator: the capture uses that account's learned limits."""
        if operator_id is None or operator_id == self._operator_id:
            self._operator_id = operator_id if operator_id is not None else self._operator_id
            return
        with self._lock:
            if self._operator_id is not None:
                self._baselines[self._operator_id] = self.baseline
            baseline = self._baselines.pop(operator_id, None)
        self.baseline = baseline or LocalBaseline(self._baseline_path(operator_id))
        self._operator_id = operator_id

    # ------------------------------------------------- learned normal traffic
    def _model_identity(self):
        """The installed model, or None while no bundle can be loaded."""
        try:
            return self.service.model_identity()
        except Exception:  # an unavailable model is reported by the model status, not here
            return None

    def baseline_status(self, user_id=None):
        """What one account's page shows about learning and its learned limits.

        `required` is True while the operator's capture runs without limits that apply
        to it: the learning period then cannot be skipped, because nothing is judged
        before the captured network has been learned.
        """
        baseline, identity = self.baseline_for(user_id), self._model_identity()
        report = baseline.status(identity)
        with self._lock:
            running, origin, interface = self._status["running"], self._origin, self._status["interface"]
        report["required"] = bool(running and baseline is self.baseline and identity is not None
                                  and not baseline.covers(identity, interface, origin))
        return report

    def _ensure_learned(self, reason=None):
        """Start learning when the running capture has no limits that apply to it.

        Returns True when a learning period was started. Called at the start of a
        capture, in its loop and before batches are judged, so no batch is judged
        with the bundle threshold alone on a network that was never learned.
        """
        with self._learning_lock:
            with self._lock:
                if not self._status["running"]:
                    return False
                origin, interface, network = self._origin, self._status["interface"], self._status["network"]
            # A period whose time is up ends (or goes on, when it has learned nothing) here.
            self.baseline.tick()
            if self.baseline.learning_open():
                return False
            identity = self._model_identity()
            if identity is None or self.baseline.covers(identity, interface, origin):
                return False
            if reason is None:
                before = self.baseline.status(identity)
                reason = {
                    "none": "nothing has been learned yet",
                    "stale": ("the limits were learned on another network"
                              if before.get("stale_reason") == "network"
                              else "the limits were learned with another model"),
                }.get(before["state"], "the limits were learned on another interface")
            try:
                self.baseline.start(self._learn_seconds, identity, origin=origin, interface=interface,
                                    until_learned=True)
            except RuntimeError:  # a period was started on purpose in the meantime
                return False
        audit_log.info("Learning of normal traffic started by itself on %r%s: %s",
                       interface, f" (network {', '.join(network)})" if network else "", reason)
        return True

    def learn_baseline(self, seconds=None, only_if_missing=False):
        """Start learning the normal traffic of the running capture.

        With `only_if_missing`, limits already learned with this model on this
        interface and network are kept and nothing is learned: a capture that is
        started again does not assume that its first minutes are free of attacks.
        On another network (the laptop moved from a hotspot to a college network,
        say) the limits do not apply, so that network is learned. A period that is
        already running (the capture started one itself) is kept.
        """
        with self._lock:
            if not self._status["running"]:
                raise RuntimeError("Start a capture first: normal traffic is learned from captured batches.")
            origin, interface = self._origin, self._status["interface"]
        identity = self.service.model_identity()
        if only_if_missing:
            if self.baseline.covers(identity, interface, origin):
                return {**self.baseline_status(), "reused": True}
            if self.baseline.learning_active():
                return {**self.baseline_status(), "reused": False}
        chosen = learning_seconds(seconds)
        # Without limits to fall back on, the period goes on until it has learned some.
        self.baseline.start(chosen, identity, origin=origin, interface=interface,
                            until_learned=not self.baseline.covers(identity, interface, origin))
        if seconds is not None:
            self._learn_seconds = chosen
        return {**self.baseline_status(), "reused": False}

    def cancel_baseline(self, user_id=None):
        """Drop the running learning period. Earlier limits apply again; without any that
        apply to the running capture, learning starts over."""
        baseline = self.baseline_for(user_id)
        baseline.cancel()
        if baseline is self.baseline:
            self._ensure_learned("learning was cancelled and nothing learned earlier applies")
        return self.baseline_status(user_id)

    def forget_baseline(self, user_id=None):
        """Drop the learned limits. A running capture then learns its network again."""
        baseline = self.baseline_for(user_id)
        baseline.forget()
        if baseline is self.baseline:
            self._ensure_learned("the learned limits were forgotten")
        return self.baseline_status(user_id)

    def start(self, interface=None, operator_id=None, learn_seconds=None, interfaces=None):
        """Start a capture on one interface, or on several (`interfaces`) at once."""
        if not self.settings.capture_authorized:
            raise PermissionError(
                "Live capture is disabled. Set IIOT_CAPTURE_AUTHORIZED=true only on a "
                "network you are authorized to monitor."
            )
        if isinstance(interfaces, str):
            interfaces = [interfaces]
        requested = [str(item).strip() for item in (interfaces or ()) if str(item or "").strip()]
        if not requested:
            requested = [item for item in [(interface or self.settings.capture_interface or "").strip()] if item]
        if not requested:
            raise ValueError("No capture interface configured (IIOT_CAPTURE_INTERFACE).")
        # How long this capture learns when nothing learned applies to its network.
        learn_seconds = None if learn_seconds is None else learning_seconds(learn_seconds)
        available = list_interfaces()
        # Validate here: Scapy checks the interface inside its own sniffer
        # thread, so an unknown name would otherwise fail silently and the
        # UI would show "capturing" forever with zero packets.
        selected = []
        for wanted in requested:
            found = find_interface(wanted, available)
            if found is None:
                names = ", ".join(sorted(item["name"] for item in available))
                raise ValueError(f"Unknown network interface {wanted!r}. Available: {names}")
            if all(found["id"] != item["id"] for item in selected):
                selected.append(found)
        if len(selected) > 1 and any(item["loopback"] for item in selected):
            raise ValueError("The test environment (loopback) is captured on its own. "
                             "Choose the interfaces of real networks only.")
        # A selection has the same name whatever the order it was chosen in: what was
        # learned for "Ethernet + Wi-Fi" is found again.
        selected.sort(key=lambda item: item["name"].lower())
        chosen = selected[0]
        label = " + ".join(item["name"] for item in selected)
        origin = "simulated" if chosen["loopback"] else "network"
        # Which network the adapter is on now. Limits learned on another one are not used
        # here. The test environment is always the same simulated network.
        captured = [{"id": item["id"], "name": item["name"], "address": item["address"], "packets": 0,
                     "network": None if item["loopback"] else (interface_networks(
                         item.get("addresses") or [item["address"]], item["id"]) or None)}
                    for item in selected]
        # Several interfaces: the networks of all of them, each named once.
        network = sorted({block for item in captured for block in item["network"] or ()}) or None
        with self._lock:
            if self._status["running"]:
                raise RuntimeError("Live monitoring is already running.")
            self._stop.clear()
            self._origin = origin
            self._learn_seconds = learn_seconds
            self._status.update({
                "running": True, "interface": label, "interface_id": chosen["id"],
                "interfaces": captured, "duplicate_packets": 0,
                "origin": origin, "network": network, "network_changed_at": None, "packets_captured": 0,
                "windows_processed": 0, "last_window_at": None, "last_error": None,
                "started_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            })
        # The capture judges with the learned limits of the account that starts it.
        self._become_operator(operator_id)
        # Load the model before capture starts so a missing bundle fails fast.
        try:
            self.service.load()
        except Exception:
            with self._lock:
                self._status["running"] = False
            raise
        # Broadcast addresses of the attached networks are group addresses, not devices.
        broadcasts = local_broadcasts(refresh=True)
        self.stats.reset(broadcasts)
        self.baseline.use_broadcasts(broadcasts)
        # Limits learned earlier for this adapter on this network come into use again.
        self.baseline.use_network(network, origin, label)
        self.confirmation.reset(broadcasts)
        # Before the first packet: a network without limits of its own is learned first.
        self._ensure_learned()
        analysis = {"queue": queue.Queue(maxsize=ANALYSIS_QUEUE), "analysed": 0, "skipped": 0,
                    "capture_done": threading.Event(), "discard": threading.Event()}
        analysis["thread"] = threading.Thread(target=self._analyse_loop, args=(analysis,), daemon=True,
                                              name="iiot-live-analysis")
        self._analysis = analysis
        analysis["thread"].start()
        # One interface is passed as before; several as a list.
        target = chosen["id"] if len(selected) == 1 else [item["id"] for item in selected]
        self._thread = threading.Thread(target=self._run, args=(target, analysis), daemon=True,
                                        name="iiot-live-monitor")
        self._thread.start()
        return self.status()

    def stop(self):
        self._stop.set()
        capture = self._capture
        if capture is not None:
            capture.stop()
        thread = self._thread
        if thread is not None:
            thread.join(timeout=5)
            # The capture thread marks the end itself; this covers a thread that
            # did not finish within the timeout. The first of the two times is kept.
            self.stats.end()
        analysis = self._analysis
        if analysis is not None:
            # Windows still waiting are not analysed after a stop; they are counted.
            analysis["discard"].set()
            analysis["capture_done"].set()
            analysis["thread"].join(timeout=5)
        self._thread = None
        self._capture = None
        with self._lock:
            self._status["running"] = False
        return self.status()

    # -------------------------------------------------------------------- loop
    def _run(self, interface, analysis=None):
        capture = None
        try:
            capture = PacketCapture(
                interface,
                self._handle_window,
                window_packets=self.settings.capture_window,
                window_seconds=self.settings.capture_window_seconds,
                grouping=getattr(self.settings, "capture_grouping", "conversation"),
                on_packet=self.stats.record_packet,
                exclude_tcp_port=getattr(self.settings, "port", None),
                only_network=SIMULATED_NETWORK if self._origin == "simulated"
                and getattr(self.settings, "simulator_enabled", False) else None,
            )
            self._capture = capture
            capture.start()
            network_checked = time.monotonic()
            # The sniffing thread does the work; this thread publishes counters,
            # flushes the partial windows of quiet devices and reports it if the
            # sniffer died (Scapy swallows such errors).
            while not self._stop.wait(0.5):
                failure = capture.exception
                if failure is not None:
                    with self._lock:
                        self._status["last_error"] = f"{type(failure).__name__}: {failure}"
                    break
                capture.flush_expired()
                if self._origin == "network" and time.monotonic() - network_checked >= NETWORK_CHECK_SECONDS:
                    network_checked = time.monotonic()
                    self._follow_network(interface)
                # A learning period ends on time even when the network has fallen silent,
                # and one starts when the capture has no limits that apply to it.
                self._ensure_learned()
                with self._lock:
                    self._status["packets_captured"] = capture.packets_captured
                    self._status["windows_processed"] = capture.windows_emitted
                    several = len(capture.interfaces) > 1
                    # A new list each time: a status that was already handed out stays as it was.
                    self._status["interfaces"] = [
                        {**item, "packets": capture.packets_by_interface.get(item["id"], 0)
                         if several else capture.packets_captured}
                        for item in self._status["interfaces"]]
                    self._status["duplicate_packets"] = capture.duplicates_skipped
        except Exception as error:  # keep the reason visible in the UI
            with self._lock:
                self._status["last_error"] = f"{type(error).__name__}: {error}"
        finally:
            # stop() can run before this thread created the capture; stopping it
            # here guarantees no sniffer keeps running after the loop ends.
            if capture is not None:
                try:
                    capture.stop()
                except Exception:  # the sniffer may already be stopped
                    pass
            self._capture = None
            # The analysis thread finishes the windows already captured, then ends.
            if analysis is not None:
                analysis["capture_done"].set()
            # Freeze the traffic charts at this moment, however the capture ended. A thread
            # that outlived its stop request must not freeze the capture started after it.
            with self._learning_lock:
                # Not running first: a window that is still analysed starts no learning now.
                with self._lock:
                    self._status["running"] = False
                if self._thread in (None, threading.current_thread()):
                    self.stats.end()
                    # Half a learning period is not a baseline: nothing is kept from it.
                    self.baseline.cancel("Learning was cancelled because the capture stopped. "
                                         "The earlier limits, if any, still apply.")

    def _follow_network(self, interface):
        """Notice that the captured adapter joined another network, and learn that one.

        What was learned and counted belongs to the network left behind: its limits are
        not used (they are kept for a return), the device counters and the runs of
        anomalous batches start again, and a learning period begins unless this network
        was learned before. An adapter that is on no network right now (between two
        networks) changes nothing. Returns True when the network changed.

        With several captured interfaces the networks of all of them are compared; while
        one that was on a network is on none, nothing changes.
        """
        identifiers = [interface] if isinstance(interface, str) else list(interface)
        attached = {item: interface_networks(interface=item) for item in identifiers}
        with self._lock:
            before = {item["id"]: item["network"] for item in self._status["interfaces"]}
        if any(before.get(item) and not blocks for item, blocks in attached.items()):
            current = []        # an adapter between two networks: wait until it has joined one
        else:
            current = sorted({block for blocks in attached.values() for block in blocks})
        with self._lock:
            known, name = self._status["network"], self._status["interface"]
            if not current or current == known or not self._status["running"]:
                return False
            self._status["network"] = current
            self._status["network_changed_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
            self._status["interfaces"] = [{**item, "network": attached.get(item["id"]) or None}
                                          for item in self._status["interfaces"]]
        broadcasts = local_broadcasts(refresh=True)
        # Scores of two networks in one learning period would describe neither.
        self.baseline.cancel("Learning was cancelled because the adapter joined another network.")
        self.baseline.use_broadcasts(broadcasts)
        self.baseline.use_network(current, self._origin, name)
        self.stats.reset(broadcasts)
        self.confirmation.reset(broadcasts)
        audit_log.info("The captured adapter %r moved from network %s to %s",
                       name, ", ".join(known or ["(unknown)"]), ", ".join(current))
        self._ensure_learned("the adapter joined another network")
        return True

    def _handle_window(self, packets, source_ip, destination_ip):
        """Hand one captured window to the analysis (the sniffer must not wait for the models)."""
        analysis = self._analysis
        if analysis is None or analysis["capture_done"].is_set():
            self._analyse([(packets, source_ip, destination_ip)])
            return
        try:
            analysis["queue"].put_nowait((packets, source_ip, destination_ip))
        except queue.Full:
            analysis["skipped"] += 1

    def _analyse_loop(self, analysis):
        """Score the captured windows in batches until the capture has ended."""
        waiting = analysis["queue"]
        while True:
            try:
                first = waiting.get(timeout=0.5)
            except queue.Empty:
                if analysis["capture_done"].is_set():
                    break
                continue
            if analysis["discard"].is_set():
                analysis["skipped"] += 1 + self._drain(waiting)
                continue
            windows = [first]
            while len(windows) < ANALYSIS_BATCH:
                try:
                    windows.append(waiting.get_nowait())
                except queue.Empty:
                    break
            analysis["analysed"] += self._analyse(windows)

    @staticmethod
    def _drain(waiting):
        dropped = 0
        while True:
            try:
                waiting.get_nowait()
            except queue.Empty:
                return dropped
            dropped += 1

    def _analyse(self, windows):
        """Turn captured windows into detection records, judged in one call of the models.

        Each window is judged against its conversation's learned limit, else its
        device profile's, else the bundle threshold. Returns how many were stored.
        """
        try:
            predictor = self.service.load()
            identity = self.service.model_identity()
            # A capture without limits that apply to it learns first (see the module text).
            self._ensure_learned()
            # Batches judged while normal traffic is learned are no verdicts: they are
            # marked, kept out of the device counters, and the pages show them apart.
            while_learning = self.baseline.learning_active()
            records, limits, notes, endpoints = [], [], [], []
            for packets, source_ip, destination_ip in windows:
                features = to_schema(extract_features(packets), predictor.preprocessor.names)
                decision = self.baseline.decide(source_ip, destination_ip, identity)
                records.append({
                    **features,
                    "source_ip": source_ip,
                    "destination_ip": destination_ip,
                    "protocol": packets[0]["protocol"],
                })
                limits.append(decision["limit"])
                note = threshold_note(decision)
                if while_learning:
                    note["judged_while_learning"] = True
                notes.append(note)
                endpoints.append((source_ip, destination_ip))
            learned = any(limit is not None for limit in limits)
            thresholds = ([predictor.threshold if limit is None else limit for limit in limits]
                          if learned else None)
            summary = self.service.predict_records(records, user_id=self._operator_id,
                                                   mode="live", origin=self._origin,
                                                   thresholds=thresholds,
                                                   annotations=notes if any(notes) else None,
                                                   learning=while_learning,
                                                   # Batches judged while learning are no verdicts.
                                                   review=None if while_learning
                                                   else self.confirmation.review)
            for (source_ip, destination_ip), result in zip(endpoints, summary["detections"]):
                self.stats.record_result(source_ip, destination_ip, result, while_learning=while_learning)
                self.baseline.observe(source_ip, destination_ip,
                                      result["reconstruction_error"], identity)
            with self._lock:
                self._status["last_window_at"] = datetime.now(timezone.utc).isoformat(
                    timespec="seconds")
            return len(records)
        except Exception as error:
            with self._lock:
                self._status["last_error"] = f"{type(error).__name__}: {error}"
            return 0

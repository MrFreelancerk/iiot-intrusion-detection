"""Background live-monitoring loop: capture -> features -> models -> SQLite.

Live detection is deliberately gated. Both an interface and an explicit
authorization flag must be configured, and the representation is labelled
experimental because feature parity with the training CSVs is unverified.

Captures on a loopback interface can only contain traffic generated on this
computer (the device simulator), so they are recorded with the origin
"simulated" and are never presented as a real network.

A batch is judged against the model bundle's own threshold unless the operator
has let the application learn the normal traffic of the monitored network
(`local_baseline.py`). Then a conversation that was learned has its own limit.
"""

import threading
from datetime import datetime, timezone

from backend.detection.device_stats import DeviceStats
from backend.detection.feature_extraction import extract_features, to_schema
from backend.detection.local_baseline import LocalBaseline
from backend.detection.packet_capture import PacketCapture

# Stored with a detection so the pages can say which threshold judged it.
LEARNED_LIMIT = "limit learned from this network's normal traffic"


def list_interfaces():
    """Interfaces Scapy can capture on, with the names a person recognises.

    Scapy identifies a Windows adapter as `\\Device\\NPF_{...}`; its friendly name
    ("Wi-Fi") and description are what the operator knows, so all three are
    returned. On Linux the three are the same ("eth0").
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
        searchable = f"{key} {name} {description}".lower()
        interfaces.append({
            "id": str(key), "name": name, "description": description, "address": address,
            "loopback": address.startswith("127.") or name == "lo" or "loopback" in searchable,
        })
    # Adapters with an address first: those are the ones that carry traffic.
    return sorted(interfaces, key=lambda item: (not item["address"], item["name"].lower()))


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
        self._thread = None
        self._capture = None
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._operator_id = None
        self._origin = None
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
        }

    # ------------------------------------------------------------------ status
    def status(self):
        with self._lock:
            return dict(self._status)

    def traffic(self):
        """Per-device and per-protocol counters of the current (or last) capture.

        After a capture has ended the time series stay on its last five minutes.
        """
        return self.stats.snapshot()

    # ------------------------------------------------- learned normal traffic
    def _model_identity(self):
        """The installed model, or None while no bundle can be loaded."""
        try:
            return self.service.model_identity()
        except Exception:  # an unavailable model is reported by the model status, not here
            return None

    def baseline_status(self):
        return self.baseline.status(self._model_identity())

    def learn_baseline(self, seconds=None):
        """Start learning the normal traffic of the running capture."""
        with self._lock:
            if not self._status["running"]:
                raise RuntimeError("Start a capture first: normal traffic is learned from captured batches.")
            origin, interface = self._origin, self._status["interface"]
        self.baseline.start(seconds, self.service.model_identity(), origin=origin, interface=interface)
        return self.baseline_status()

    def cancel_baseline(self):
        self.baseline.cancel()
        return self.baseline_status()

    def forget_baseline(self):
        self.baseline.forget()
        return self.baseline_status()

    def start(self, interface=None, operator_id=None):
        if not self.settings.capture_authorized:
            raise PermissionError(
                "Live capture is disabled. Set IIOT_CAPTURE_AUTHORIZED=true only on a "
                "network you are authorized to monitor."
            )
        interface = (interface or self.settings.capture_interface).strip()
        if not interface:
            raise ValueError("No capture interface configured (IIOT_CAPTURE_INTERFACE).")
        available = list_interfaces()
        # Validate here: Scapy checks the interface inside its own sniffer
        # thread, so an unknown name would otherwise fail silently and the
        # UI would show "capturing" forever with zero packets.
        chosen = find_interface(interface, available)
        if chosen is None:
            names = ", ".join(sorted(item["name"] for item in available))
            raise ValueError(f"Unknown network interface {interface!r}. Available: {names}")
        origin = "simulated" if chosen["loopback"] else "network"
        with self._lock:
            if self._status["running"]:
                raise RuntimeError("Live monitoring is already running.")
            self._stop.clear()
            self._operator_id = operator_id
            self._origin = origin
            self._status.update({
                "running": True, "interface": chosen["name"], "interface_id": chosen["id"],
                "origin": origin, "packets_captured": 0,
                "windows_processed": 0, "last_window_at": None, "last_error": None,
                "started_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            })
        # Load the model before capture starts so a missing bundle fails fast.
        try:
            self.service.load()
        except Exception:
            with self._lock:
                self._status["running"] = False
            raise
        self.stats.reset()
        self._thread = threading.Thread(target=self._run, args=(chosen["id"],), daemon=True,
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
        self._thread = None
        self._capture = None
        with self._lock:
            self._status["running"] = False
        return self.status()

    # -------------------------------------------------------------------- loop
    def _run(self, interface):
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
            )
            self._capture = capture
            capture.start()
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
                # A learning period ends on time even when the network has fallen silent.
                self.baseline.tick()
                with self._lock:
                    self._status["packets_captured"] = capture.packets_captured
                    self._status["windows_processed"] = capture.windows_emitted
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
            # Freeze the traffic charts at this moment, however the capture ended. A thread
            # that outlived its stop request must not freeze the capture started after it.
            if self._thread in (None, threading.current_thread()):
                self.stats.end()
                # Half a learning period is not a baseline: nothing is kept from it.
                self.baseline.cancel("Learning was cancelled because the capture stopped. "
                                     "The earlier limits, if any, still apply.")
            with self._lock:
                self._status["running"] = False

    def _handle_window(self, packets, source_ip, destination_ip):
        """Turn one captured window into a detection record for its device."""
        try:
            predictor = self.service.load()
            features = to_schema(extract_features(packets), predictor.preprocessor.names)
            record = {
                **features,
                "source_ip": source_ip,
                "destination_ip": destination_ip,
                "protocol": packets[0]["protocol"],
            }
            # A conversation whose normal traffic was learned is judged against its own
            # limit; every other one against the bundle threshold.
            identity = self.service.model_identity()
            limit = self.baseline.limit(source_ip, destination_ip, identity)
            summary = self.service.predict_records([record], user_id=self._operator_id,
                                                   mode="live", origin=self._origin,
                                                   thresholds=None if limit is None else [limit],
                                                   annotations=None if limit is None
                                                   else {"threshold_source": LEARNED_LIMIT})
            for result in summary["detections"]:
                self.stats.record_result(source_ip, destination_ip, result)
                self.baseline.observe(source_ip, destination_ip,
                                      result["reconstruction_error"], identity)
            with self._lock:
                self._status["last_window_at"] = datetime.now(timezone.utc).isoformat(
                    timespec="seconds")
        except Exception as error:
            with self._lock:
                self._status["last_error"] = f"{type(error).__name__}: {error}"

"""Background live-monitoring loop: capture -> features -> models -> SQLite.

Live detection is deliberately gated. Both an interface and an explicit
authorization flag must be configured, and the representation is labelled
experimental because feature parity with the training CSVs is unverified.

Captures on a loopback interface can only contain traffic generated on this
computer (the device simulator), so they are recorded with the origin
"simulated" and are never presented as a real network.
"""

import threading
from datetime import datetime, timezone

from backend.detection.device_stats import DeviceStats
from backend.detection.feature_extraction import extract_features, to_schema
from backend.detection.packet_capture import PacketCapture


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
        """Per-device and per-protocol counters of the current (or last) capture."""
        return self.stats.snapshot()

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
            summary = self.service.predict_records([record], user_id=self._operator_id,
                                                   mode="live", origin=self._origin)
            for result in summary["detections"]:
                self.stats.record_result(source_ip, destination_ip, result)
            with self._lock:
                self._status["last_window_at"] = datetime.now(timezone.utc).isoformat(
                    timespec="seconds")
        except Exception as error:
            with self._lock:
                self._status["last_error"] = f"{type(error).__name__}: {error}"

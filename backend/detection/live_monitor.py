"""Background live-monitoring loop: capture -> features -> models -> SQLite.

Live detection is deliberately gated. Both an interface and an explicit
authorization flag must be configured, and the representation is labelled
experimental because feature parity with the training CSVs is unverified.
"""

import threading
from datetime import datetime, timezone

from backend.detection.feature_extraction import extract_features, to_schema
from backend.detection.packet_capture import PacketCapture


class LiveMonitor:
    def __init__(self, service, settings):
        self.service = service
        self.settings = settings
        self._thread = None
        self._capture = None
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._operator_id = None
        self._status = {
            "running": False,
            "interface": None,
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

    def start(self, interface=None, operator_id=None):
        if not self.settings.capture_authorized:
            raise PermissionError(
                "Live capture is disabled. Set IIOT_CAPTURE_AUTHORIZED=true only on a "
                "network you are authorized to monitor."
            )
        interface = (interface or self.settings.capture_interface).strip()
        if not interface:
            raise ValueError("No capture interface configured (IIOT_CAPTURE_INTERFACE).")
        try:
            # scapy.all (not scapy.config) so the Linux backend loads and
            # `conf.ifaces` actually contains the machine's interfaces.
            from scapy.all import conf
        except ImportError as error:  # scapy is optional at import time
            raise RuntimeError("Scapy is required for live capture.") from error
        available = sorted(str(name) for name in conf.ifaces)
        # Validate here: Scapy checks the interface inside its own sniffer
        # thread, so an unknown name would otherwise fail silently and the
        # UI would show "capturing" forever with zero packets.
        if interface not in available:
            raise ValueError(
                f"Unknown network interface {interface!r}. Available: {', '.join(available)}"
            )
        with self._lock:
            if self._status["running"]:
                raise RuntimeError("Live monitoring is already running.")
            self._stop.clear()
            self._operator_id = operator_id
            self._status.update({
                "running": True, "interface": interface, "packets_captured": 0,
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
        self._thread = threading.Thread(target=self._run, args=(interface,), daemon=True,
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
        try:
            capture = PacketCapture(
                interface,
                self._handle_window,
                window_packets=self.settings.capture_window,
                window_seconds=self.settings.capture_window_seconds,
            )
            self._capture = capture
            capture.start()
            # The sniffing thread does the work; this thread only publishes counters
            # and reports it if the sniffer died (Scapy swallows such errors).
            while not self._stop.wait(0.5):
                failure = capture.exception
                if failure is not None:
                    with self._lock:
                        self._status["last_error"] = f"{type(failure).__name__}: {failure}"
                    break
                with self._lock:
                    self._status["packets_captured"] = capture.packets_captured
                    self._status["windows_processed"] = capture.windows_emitted
        except Exception as error:  # keep the reason visible in the UI
            with self._lock:
                self._status["last_error"] = f"{type(error).__name__}: {error}"
        finally:
            with self._lock:
                self._status["running"] = False

    def _handle_window(self, packets):
        """Turn one captured window into a detection record."""
        try:
            predictor = self.service.load()
            features = to_schema(extract_features(packets), predictor.preprocessor.names)
            record = {
                **features,
                "source_ip": packets[0]["source_ip"],
                "destination_ip": packets[-1]["destination_ip"],
                "protocol": packets[0]["protocol"],
            }
            self.service.predict_records([record], user_id=self._operator_id, mode="live")
            with self._lock:
                self._status["last_window_at"] = datetime.now(timezone.utc).isoformat(
                    timespec="seconds")
        except Exception as error:
            with self._lock:
                self._status["last_error"] = f"{type(error).__name__}: {error}"

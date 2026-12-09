"""Authorized live packet capture in fixed windows.

Scapy is imported lazily so the Flask application starts even when capture
support is not installed. Capture requires root/CAP_NET_RAW and an interface the
operator is authorized to monitor.
"""

import threading
import time

PROTOCOL_NAMES = {1: "ICMP", 6: "TCP", 17: "UDP", 2: "IGMP", 58: "IPv6-ICMP", 0: "ARP"}


def summarise_packet(packet):
    """Convert one Scapy packet into the flat dictionary used by the extractor."""
    from scapy.layers.inet import ICMP, IP, TCP, UDP
    from scapy.layers.l2 import ARP

    timestamp = float(getattr(packet, "time", time.time()))
    length = int(len(packet))
    if ARP in packet:
        return {"timestamp": timestamp, "source_ip": packet[ARP].psrc,
                "destination_ip": packet[ARP].pdst, "protocol_number": 0,
                "protocol": "ARP", "length": length, "header_length": 28, "ttl": 0,
                "src_port": None, "dst_port": None, "flags": {}}
    if IP not in packet:
        return None
    layer = packet[IP]
    record = {
        "timestamp": timestamp,
        "source_ip": layer.src,
        "destination_ip": layer.dst,
        "protocol_number": int(layer.proto),
        "protocol": PROTOCOL_NAMES.get(int(layer.proto), str(layer.proto)),
        "length": length,
        "header_length": int(layer.ihl) * 4 if layer.ihl else 20,
        "ttl": int(layer.ttl),
        "src_port": None,
        "dst_port": None,
        "flags": {},
    }
    if TCP in packet:
        tcp = packet[TCP]
        record["src_port"] = int(tcp.sport)
        record["dst_port"] = int(tcp.dport)
        record["flags"] = {
            "fin": bool(tcp.flags.F), "syn": bool(tcp.flags.S), "rst": bool(tcp.flags.R),
            "psh": bool(tcp.flags.P), "ack": bool(tcp.flags.A), "urg": bool(tcp.flags.U),
            "ece": bool(tcp.flags.E), "cwr": bool(tcp.flags.C),
        }
    elif UDP in packet:
        record["src_port"] = int(packet[UDP].sport)
        record["dst_port"] = int(packet[UDP].dport)
    elif ICMP in packet:
        record["src_port"] = record["dst_port"] = 0
    return record


class PacketCapture:
    """Capture packets and emit non-overlapping windows to a callback."""

    def __init__(self, interface, on_window, window_packets=10, window_seconds=5.0):
        if not interface:
            raise ValueError("A capture interface is required.")
        if window_packets < 1:
            raise ValueError("Capture window must contain at least one packet.")
        self.interface = interface
        self.on_window = on_window
        self.window_packets = int(window_packets)
        self.window_seconds = float(window_seconds)
        self._packets = []
        self._window_started = None
        self._lock = threading.Lock()
        self._sniffer = None
        self.packets_captured = 0
        self.windows_emitted = 0

    @property
    def exception(self):
        """The sniffer thread's exception, if it died (e.g. a socket error)."""
        return getattr(self._sniffer, "exception", None) if self._sniffer is not None else None

    def start(self):
        from scapy.all import AsyncSniffer

        self._sniffer = AsyncSniffer(iface=self.interface, prn=self._handle,
                                     store=False, filter="ip or arp")
        self._sniffer.start()

    def stop(self):
        if self._sniffer is not None:
            self._sniffer.stop()
            self._sniffer = None
        with self._lock:
            self._packets = []
            self._window_started = None

    def _handle(self, packet):
        record = summarise_packet(packet)
        if record is None:
            return
        now = time.monotonic()
        window = None
        with self._lock:
            self.packets_captured += 1
            if self._window_started is None:
                self._window_started = now
            self._packets.append(record)
            full = len(self._packets) >= self.window_packets
            expired = now - self._window_started >= self.window_seconds
            if full or expired:
                window = self._packets
                self._packets = []
                self._window_started = None
                self.windows_emitted += 1
        if window:
            self.on_window(window)

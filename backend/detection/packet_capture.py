"""Authorized live packet capture in fixed windows, grouped per conversation.

Scapy is imported lazily so the Flask application starts even when capture
support is not installed. Capture requires root/CAP_NET_RAW (Linux) or Npcap
(Windows) and an interface the operator is authorized to monitor.

Grouping. Several devices talk at the same time on a real network, so their
packets arrive interleaved. Packets are therefore sorted into conversations
(the two addresses that exchange them) before the fixed 10-packet windows are
formed, and each window is attributed to the device that started the
conversation. A capture that contains a single conversation produces exactly
the windows it produced before. The official CICIoT2023 extractor windows
consecutive packets of one capture file; `grouping="interface"` keeps that
behaviour for parity experiments.

Several interfaces. A capture can listen on more than one interface at once (Wi-Fi and
Ethernet, say). Their packets go into the same conversations, so everything after the
capture works as with one interface. A frame that reaches the computer on two of them
(a broadcast on a network both adapters are attached to) is counted once.
"""

import ipaddress
import threading
import time
from collections import Counter

PROTOCOL_NAMES = {1: "ICMP", 6: "TCP", 17: "UDP", 2: "IGMP", 58: "IPv6-ICMP", 0: "ARP"}
# How long a frame is remembered to recognise its copy on another interface.
DUPLICATE_SECONDS = 1.0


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


GROUPINGS = ("conversation", "interface")


def conversation_key(record):
    """The two addresses of a packet, in a fixed order, so both directions match."""
    return tuple(sorted((str(record["source_ip"]), str(record["destination_ip"]))))


class PacketCapture:
    """Capture packets and emit non-overlapping windows to a callback.

    `interface` is one interface or a list of them.
    `on_window(packets, source_ip, destination_ip)` receives one window. The source
    is the device that sent the first packet of the conversation, the destination
    is the address it was talking to. `on_packet(record)` (optional) sees every
    accepted packet, which is how the per-device traffic counters are fed.
    """

    def __init__(self, interface, on_window, window_packets=10, window_seconds=5.0,
                 grouping="conversation", on_packet=None, max_conversations=512,
                 exclude_tcp_port=None, only_network=None, clock=time.monotonic):
        interfaces = [interface] if isinstance(interface, str) else list(interface or ())
        if not interfaces or not all(interfaces):
            raise ValueError("A capture interface is required.")
        if window_packets < 1:
            raise ValueError("Capture window must contain at least one packet.")
        if grouping not in GROUPINGS:
            raise ValueError(f"Capture grouping must be one of {', '.join(GROUPINGS)}.")
        self.interfaces = [str(item) for item in interfaces]
        # One interface is handed to the sniffer as before; several as a list.
        self.interface = self.interfaces[0] if len(self.interfaces) == 1 else list(self.interfaces)
        self.on_window = on_window
        self.on_packet = on_packet
        self.window_packets = int(window_packets)
        self.window_seconds = float(window_seconds)
        self.grouping = grouping
        self.max_conversations = int(max_conversations)
        # The dashboard's own web traffic (browser <-> this server) is not device
        # traffic; leaving its port out stops the monitor from analysing itself.
        self.capture_filter = ("ip or arp" if not exclude_tcp_port
                               else f"(ip or arp) and not (tcp port {int(exclude_tcp_port)})")
        # The test environment analyses its simulated devices only: other programs of this
        # computer also talk over the loopback adapter, and they are no devices of that network.
        if only_network:
            self.capture_filter = f"({self.capture_filter}) and net {ipaddress.ip_network(only_network)}"
        self._clock = clock
        # key -> {"packets": [...], "started": time of the first buffered packet,
        #         "source": initiator, "destination": peer, "seen": last packet time}
        self._conversations = {}
        self._lock = threading.Lock()
        self._sniffer = None
        self.packets_captured = 0
        self.windows_emitted = 0
        # With several interfaces: packets accepted from each, and the copies left out.
        self.packets_by_interface = Counter()
        self.duplicates_skipped = 0
        self._recent_frames = {}      # frame fingerprint -> (interface, time it was seen)
        self._frames_pruned = 0.0

    @property
    def exception(self):
        """The sniffer thread's exception, if it died (e.g. a socket error)."""
        return getattr(self._sniffer, "exception", None) if self._sniffer is not None else None

    def start(self):
        from scapy.all import AsyncSniffer

        self._sniffer = AsyncSniffer(iface=self.interface, prn=self._handle,
                                     store=False, filter=self.capture_filter)
        self._sniffer.start()

    def stop(self):
        if self._sniffer is not None:
            self._sniffer.stop()
            self._sniffer = None
        with self._lock:
            self._conversations = {}

    def _handle(self, packet):
        seen_on = None
        if len(self.interfaces) > 1:
            seen_on = str(getattr(packet, "sniffed_on", "") or "")
            if self._seen_on_another_interface(packet, seen_on):
                return
        record = summarise_packet(packet)
        if record is not None:
            if seen_on is not None:
                self.packets_by_interface[seen_on] += 1
            self.add_packet(record)

    def _seen_on_another_interface(self, packet, seen_on):
        """True for the copy of a frame that another interface delivered a moment ago.

        Two adapters attached to the same network both receive its broadcasts. The same
        bytes within DUPLICATE_SECONDS on a different interface are that one frame; the
        same bytes on the same interface are a packet that was really sent twice.
        """
        frame = getattr(packet, "original", None) or bytes(packet)
        fingerprint = hash(frame)
        now = self._clock()
        with self._lock:
            if now - self._frames_pruned >= DUPLICATE_SECONDS:
                self._frames_pruned = now
                self._recent_frames = {key: value for key, value in self._recent_frames.items()
                                       if now - value[1] < DUPLICATE_SECONDS}
            earlier = self._recent_frames.get(fingerprint)
            if earlier is not None and earlier[0] != seen_on and now - earlier[1] < DUPLICATE_SECONDS:
                self.duplicates_skipped += 1
                return True
            self._recent_frames[fingerprint] = (seen_on, now)
        return False

    def add_packet(self, record):
        """Add one parsed packet to its conversation; emit the window if it is complete."""
        if self.on_packet is not None:
            self.on_packet(record)
        now = self._clock()
        ready = []
        with self._lock:
            self.packets_captured += 1
            key = conversation_key(record) if self.grouping == "conversation" else "*"
            entry = self._conversations.get(key)
            if entry is None:
                entry = {"packets": [], "started": now, "seen": now, "settled": False,
                         "source": record["source_ip"], "destination": record["destination_ip"]}
                self._conversations[key] = entry
            if not entry["packets"]:
                entry["started"] = now
                if self.grouping == "interface":
                    # Without conversations a window can only be named after its first packet.
                    entry["source"] = record["source_ip"]
                    entry["destination"] = record["destination_ip"]
            # The first packet seen is not always the first one sent: on a loopback adapter
            # the refusal of a connection can be delivered before the attempt it answers, and
            # a port scan was then shown as coming from its target. Until the conversation's
            # first window is complete, the opener of a TCP connection (SYN without ACK)
            # therefore decides who started it.
            flags = record.get("flags") or {}
            if (self.grouping == "conversation" and not entry["settled"]
                    and flags.get("syn") and not flags.get("ack")):
                entry["source"] = record["source_ip"]
                entry["destination"] = record["destination_ip"]
                entry["settled"] = True
            entry["packets"].append(record)
            entry["seen"] = now
            if (len(entry["packets"]) >= self.window_packets
                    or now - entry["started"] >= self.window_seconds):
                ready.append(self._take(entry))
            ready.extend(self._make_room())
        self._emit(ready)

    def flush_expired(self):
        """Emit partial windows older than `window_seconds`.

        A quiet device may never send a tenth packet, so the monitor calls this
        regularly; otherwise its last packets would wait in memory forever.
        """
        now = self._clock()
        ready = []
        with self._lock:
            for entry in self._conversations.values():
                if entry["packets"] and now - entry["started"] >= self.window_seconds:
                    ready.append(self._take(entry))
        self._emit(ready)

    def _take(self, entry):
        """Remove and return the buffered window of one conversation (lock held)."""
        window = (entry["packets"], entry["source"], entry["destination"])
        entry["packets"] = []
        entry["settled"] = True      # later windows keep the device named by the first one
        self.windows_emitted += 1
        return window

    def _make_room(self):
        """Forget the longest-idle conversations beyond the limit (lock held).

        Their buffered packets are emitted first, so nothing is dropped silently.
        """
        ready = []
        while len(self._conversations) > self.max_conversations:
            oldest = min(self._conversations, key=lambda key: self._conversations[key]["seen"])
            entry = self._conversations.pop(oldest)
            if entry["packets"]:
                ready.append(self._take(entry))
        return ready

    def _emit(self, windows):
        for packets, source_ip, destination_ip in windows:
            self.on_window(packets, source_ip, destination_ip)

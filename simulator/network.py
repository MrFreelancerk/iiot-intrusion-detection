"""Simulated IIoT devices that exchange real network packets on this computer.

Each device is a small thread with its own loopback address (127.0.10.x). The
devices talk to a simulated gateway, so a capture on the loopback interface sees
several devices at once without any hardware. The traffic never leaves this
computer: every address is checked to be a loopback address before a socket is
opened, and attack traffic is rate-limited and stops by itself.

This is a test environment for the monitoring pipeline and charts. It does not
show how accurate the trained model is on real IIoT traffic.
"""

import ipaddress
import json
import random
import socket
import threading
import time

GATEWAY = "127.0.10.1"
TELEMETRY_PORT = 18830   # sensor readings over TCP (MQTT-style publish and acknowledge)
CONTROL_PORT = 15020     # controller polling over TCP (Modbus-style request and response)
VIDEO_PORT = 15540       # camera frames over UDP
WEB_PORT = 18080         # operator panel over HTTP

DEVICES = (
    {"name": "gateway", "address": GATEWAY, "role": "Gateway",
     "description": "Receives the data of every device"},
    {"name": "temperature-sensor", "address": "127.0.10.11", "role": "Sensor",
     "description": "Sends one reading per second over TCP"},
    {"name": "plc-controller", "address": "127.0.10.12", "role": "Controller",
     "description": "Exchanges a request and a reply twice per second over TCP"},
    {"name": "camera", "address": "127.0.10.13", "role": "Camera",
     "description": "Streams about ten video frames per second over UDP"},
    {"name": "operator-panel", "address": "127.0.10.14", "role": "Operator panel",
     "description": "Loads a status page every three seconds over HTTP"},
    {"name": "compromised-device", "address": "127.0.10.66", "role": "Attacker",
     "description": "Silent until an attack is started; then it is the default attacker"},
)
DEFAULT_ATTACKER = "127.0.10.66"

# `resembles` names the model class the generated pattern is closest to. It is the
# simulator's own description of what it is doing, not a model prediction.
ATTACKS = {
    "port_scan": {
        "label": "Port scan", "resembles": "RECON",
        "description": "Tries tens of closed TCP ports per second on the target",
    },
    "udp_flood": {
        "label": "UDP flood", "resembles": "DOS",
        "description": "Sends UDP packets to the target as fast as its rate limit allows (at most a few hundred per second)",
    },
    "connection_flood": {
        "label": "Connection flood", "resembles": "DOS",
        "description": "Opens and closes tens of TCP connections per second on the target",
    },
}
DEFAULT_ATTACK_SECONDS = 15
MAX_ATTACK_SECONDS = 60


def require_loopback(address):
    """Refuse every address that is not on this computer's loopback network."""
    try:
        parsed = ipaddress.ip_address(str(address))
    except ValueError as error:
        raise ValueError(f"{address!r} is not an IP address.") from error
    if not parsed.is_loopback:
        raise ValueError(f"The simulator only uses loopback addresses (127.x.x.x), not {address}.")
    return str(parsed)


class SimulatedNetwork:
    """Start, stop and report on the simulated devices and one attack at a time."""

    def __init__(self):
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._attack_stop = threading.Event()
        self._threads = []
        self._attack_thread = None
        self._attack = None
        self._running = False
        self._started_at = None
        self._sent = {device["address"]: 0 for device in DEVICES}
        self._errors = []

    # ------------------------------------------------------------------- control
    def start(self):
        with self._lock:
            if self._running:
                raise RuntimeError("The simulated devices are already running.")
            self._stop = threading.Event()
            self._sent = {device["address"]: 0 for device in DEVICES}
            self._errors = []
            servers = self._open_gateway()
            self._threads = [
                *[threading.Thread(target=self._serve_tcp, args=(server, kind), daemon=True,
                                   name=f"simulator-gateway-{kind}") for kind, server in servers["tcp"]],
                threading.Thread(target=self._serve_udp, args=(servers["udp"],), daemon=True,
                                 name="simulator-gateway-video"),
                threading.Thread(target=self._sensor, daemon=True, name="simulator-sensor"),
                threading.Thread(target=self._controller, daemon=True, name="simulator-controller"),
                threading.Thread(target=self._camera, daemon=True, name="simulator-camera"),
                threading.Thread(target=self._panel, daemon=True, name="simulator-panel"),
            ]
            self._running = True
            self._started_at = time.time()
            for thread in self._threads:
                thread.start()
        return self.status()

    def stop(self):
        self.stop_attack()
        with self._lock:
            self._stop.set()
            threads, self._threads = self._threads, []
            self._running = False
        for thread in threads:
            thread.join(timeout=3)
        return self.status()

    def start_attack(self, kind, source=None, target=None, seconds=DEFAULT_ATTACK_SECONDS):
        if kind not in ATTACKS:
            raise ValueError(f"Unknown attack {kind!r}. Choose one of: {', '.join(ATTACKS)}.")
        source = require_loopback(source or DEFAULT_ATTACKER)
        target = require_loopback(target or GATEWAY)
        if source == target:
            raise ValueError("The attacker and the target must be different devices.")
        try:
            seconds = float(seconds)
        except (TypeError, ValueError) as error:
            raise ValueError("The attack duration must be a number of seconds.") from error
        if not 1 <= seconds <= MAX_ATTACK_SECONDS:
            raise ValueError(f"The attack duration must be between 1 and {MAX_ATTACK_SECONDS} seconds.")
        with self._lock:
            if not self._running:
                raise RuntimeError("Start the simulated devices before starting an attack.")
            if self._attack_thread is not None and self._attack_thread.is_alive():
                raise RuntimeError("An attack is already running. Stop it or wait until it ends.")
            self._attack_stop = threading.Event()
            started = time.time()
            self._attack = {"kind": kind, "label": ATTACKS[kind]["label"],
                            "resembles": ATTACKS[kind]["resembles"], "source": source,
                            "target": target, "started_at": started, "ends_at": started + seconds}
            self._sent.setdefault(source, 0)
            self._attack_thread = threading.Thread(
                target=self._run_attack, args=(kind, source, target, started + seconds,
                                               self._attack_stop),
                daemon=True, name=f"simulator-attack-{kind}")
            self._attack_thread.start()
        return self.status()

    def stop_attack(self):
        with self._lock:
            self._attack_stop.set()
            thread = self._attack_thread
        if thread is not None:
            thread.join(timeout=3)
        with self._lock:
            self._attack = None
            self._attack_thread = None
        return self.status()

    def status(self):
        now = time.time()
        with self._lock:
            attack = self._attack
            if attack is not None and (now >= attack["ends_at"] or self._attack_stop.is_set()):
                attack = None
            return {
                "running": self._running,
                "started_at": self._started_at if self._running else None,
                "devices": [{**device, "messages_sent": self._sent.get(device["address"], 0)}
                            for device in DEVICES],
                "attack": ({**attack, "seconds_left": max(0, round(attack["ends_at"] - now))}
                           if attack else None),
                "attacks": [{"kind": kind, **details} for kind, details in ATTACKS.items()],
                "errors": list(self._errors[-3:]),
            }

    # ------------------------------------------------------------------ plumbing
    def _count(self, address, messages=1):
        with self._lock:
            self._sent[address] = self._sent.get(address, 0) + messages

    def _note(self, message):
        with self._lock:
            if message not in self._errors:
                self._errors.append(message)

    def _pause(self, seconds, stop=None):
        """Sleep, but wake up at once when the simulator (or the attack) stops."""
        return (stop or self._stop).wait(seconds)

    @staticmethod
    def _client(source, kind=socket.SOCK_STREAM, timeout=1.0):
        """A socket that sends from one simulated device's address."""
        client = socket.socket(socket.AF_INET, kind)
        client.settimeout(timeout)
        client.bind((require_loopback(source), 0))
        return client

    def _open_gateway(self):
        opened = []
        try:
            tcp = []
            for kind, port in (("telemetry", TELEMETRY_PORT), ("control", CONTROL_PORT), ("web", WEB_PORT)):
                server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                opened.append(server)
                server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                server.bind((require_loopback(GATEWAY), port))
                server.listen(64)
                server.settimeout(0.5)
                tcp.append((kind, server))
            udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            opened.append(udp)
            udp.bind((GATEWAY, VIDEO_PORT))
            udp.settimeout(0.5)
        except OSError as error:
            for server in opened:
                server.close()
            raise RuntimeError(
                f"The simulated gateway could not open its ports on {GATEWAY}: {error}. "
                "Another program (or another copy of the simulator) may be using them."
            ) from error
        return {"tcp": tcp, "udp": udp}

    # ------------------------------------------------------------------- gateway
    def _serve_tcp(self, server, kind):
        with server:
            while not self._stop.is_set():
                try:
                    connection, _ = server.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                threading.Thread(target=self._answer, args=(connection, kind), daemon=True,
                                 name=f"simulator-gateway-{kind}-connection").start()

    def _answer(self, connection, kind):
        """Reply to one device until it disconnects or the simulator stops."""
        replies = {
            "telemetry": lambda: b'{"ack":true}\n',
            "control": lambda: bytes(random.getrandbits(8) for _ in range(20)),
            "web": lambda: (b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n"
                            + b"<html><body>" + b"status ok " * 60 + b"</body></html>"),
        }
        with connection:
            connection.settimeout(1.0)
            while not self._stop.is_set():
                try:
                    data = connection.recv(2048)
                    if not data:
                        return
                    connection.sendall(replies[kind]())
                    self._count(GATEWAY)
                    if kind == "web":
                        return
                except socket.timeout:
                    continue
                except OSError:
                    return

    def _serve_udp(self, server):
        with server:
            while not self._stop.is_set():
                try:
                    server.recvfrom(4096)
                except socket.timeout:
                    continue
                except OSError:
                    break

    # ------------------------------------------------------------------- devices
    def _conversation(self, source, port, interval, make_message):
        """Keep one TCP connection to the gateway and exchange messages on it."""
        while not self._stop.is_set():
            try:
                with self._client(source) as client:
                    client.connect((GATEWAY, port))
                    while not self._stop.is_set():
                        client.sendall(make_message())
                        self._count(source)
                        client.recv(2048)
                        if self._pause(interval * random.uniform(0.85, 1.15)):
                            return
            except OSError as error:
                self._note(f"{source}: {error}")
                if self._pause(1.0):
                    return

    def _sensor(self):
        def reading():
            value = round(24 + random.uniform(-1.5, 1.5), 2)
            return json.dumps({"device": "temperature-sensor", "celsius": value}).encode() + b"\n"

        self._conversation("127.0.10.11", TELEMETRY_PORT, 1.0, reading)

    def _controller(self):
        self._conversation("127.0.10.12", CONTROL_PORT, 0.5,
                           lambda: bytes(random.getrandbits(8) for _ in range(12)))

    def _camera(self):
        source = "127.0.10.13"
        try:
            with self._client(source, socket.SOCK_DGRAM) as client:
                while not self._stop.is_set():
                    client.sendto(bytes(random.randint(400, 900)), (GATEWAY, VIDEO_PORT))
                    self._count(source)
                    if self._pause(0.1):
                        return
        except OSError as error:
            self._note(f"{source}: {error}")

    def _panel(self):
        source = "127.0.10.14"
        request = b"GET /status HTTP/1.1\r\nHost: gateway\r\nConnection: close\r\n\r\n"
        while not self._stop.is_set():
            try:
                with self._client(source) as client:
                    client.connect((GATEWAY, WEB_PORT))
                    client.sendall(request)
                    self._count(source)
                    while client.recv(2048):
                        pass
            except OSError as error:
                self._note(f"{source}: {error}")
            if self._pause(3.0):
                return

    # ------------------------------------------------------------------- attacks
    def _run_attack(self, kind, source, target, ends_at, stop):
        attack = {"port_scan": self._port_scan, "udp_flood": self._udp_flood,
                  "connection_flood": self._connection_flood}[kind]
        try:
            attack(source, target, ends_at, stop)
        except OSError as error:
            self._note(f"{kind} from {source}: {error}")

    def _attacking(self, ends_at, stop):
        return not (stop.is_set() or self._stop.is_set() or time.time() >= ends_at)

    def _port_scan(self, source, target, ends_at, stop):
        port = 20000
        while self._attacking(ends_at, stop):
            try:
                with self._client(source, timeout=0.02) as probe:
                    probe.connect_ex((target, port))   # closed port: the target answers with a reset
            except OSError:
                pass
            self._count(source)
            port = 20000 + (port - 20000 + 1) % 2000

    def _udp_flood(self, source, target, ends_at, stop):
        payload = bytes(512)
        with self._client(source, socket.SOCK_DGRAM) as client:
            while self._attacking(ends_at, stop):
                for _ in range(6):                      # six packets per short pause: a few hundred per second
                    client.sendto(payload, (target, VIDEO_PORT))
                self._count(source, 6)
                if self._pause(0.02, stop):
                    return

    def _connection_flood(self, source, target, ends_at, stop):
        while self._attacking(ends_at, stop):
            try:
                with self._client(source, timeout=0.2) as client:
                    client.connect((target, TELEMETRY_PORT))
                    client.sendall(b"{}\n")
            except OSError:
                pass
            self._count(source)
            if self._pause(1 / 60, stop):
                return

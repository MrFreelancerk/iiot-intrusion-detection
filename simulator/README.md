# Device simulator (test environment)

Small Python programs that behave like IIoT devices and exchange **real network packets**
between loopback addresses on this computer. They let you develop and demonstrate
multi-device monitoring without any hardware. When real devices are available, capture their
network adapter instead; nothing else changes.

**What it proves:** per-device capture, the device charts and the device cards work end to end.

**What it does not prove:** detection accuracy. The model was trained on traffic from real IoT
devices, and live feature parity is still unverified (`docs/live-monitoring.md`), so the labels
it gives simulated traffic are not evidence about the model. Measured on 2026-12-11 after the
extractor corrections: simulated port scans are labelled RECON and UDP floods MIRAI, but normal
simulated traffic is still never labelled BENIGN (`docs/live-feature-diagnosis.md`).

## Devices

| Name | Address | Traffic |
|---|---|---|
| gateway | 127.0.10.1 | Receives and answers every other device |
| temperature-sensor | 127.0.10.11 | One reading per second over TCP (port 18830) |
| plc-controller | 127.0.10.12 | A request and a reply twice per second over TCP (port 15020) |
| camera | 127.0.10.13 | About ten video frames per second over UDP (port 15540) |
| operator-panel | 127.0.10.14 | Loads a status page every three seconds over HTTP (port 18080) |
| compromised-device | 127.0.10.66 | Silent until an attack is started |

## Attacks

| Button | What the simulator sends | Closest model class |
|---|---|---|
| Port scan | Connection attempts to tens of closed TCP ports per second | RECON |
| UDP flood | UDP packets as fast as the rate limit allows (at most a few hundred per second) | DOS |
| Connection flood | Tens of TCP connections per second, opened and closed | DOS |

"Closest model class" is the simulator's description of what it is doing. It is not a model
prediction and is never stored as one.

## Safety

- Every address is checked to be a loopback address (127.x.x.x) before a socket is opened; any
  other attacker or target is refused. The traffic cannot leave this computer.
- Attacks are rate-limited and stop by themselves (15 seconds by default, 60 at most).
- The simulator is off unless `IIOT_SIMULATOR_ENABLED=true`.
- Captures on a loopback interface are stored with `origin = 'simulated'` and shown with a
  "Simulated devices · test environment" badge. They are never presented as a real network.

## Use it from the monitoring page (Windows PowerShell)

```powershell
$env:IIOT_CAPTURE_AUTHORIZED = "true"     # allows capture; loopback is your own computer
$env:IIOT_SIMULATOR_ENABLED = "true"      # shows the simulator panel
.\.venv-win\Scripts\python -m backend.serve
```

1. Open **Real-Time Monitoring**.
2. In "Simulated devices · test environment", press **Start simulated devices**. The loopback
   interface is selected for you.
3. Press **Start capture**. The device charts and device cards fill within a few seconds.
4. Choose an attacker and a target and press **Port scan**, **UDP flood** or **Connection flood**.

Loopback capture needs Npcap on Windows (verified without administrator rights on the project
laptop on 2026-12-11) or root/`CAP_NET_RAW` on Linux (interface `lo`). macOS only has 127.0.0.1
by default, so the other loopback addresses must be added first (`sudo ifconfig lo0 alias 127.0.10.11`).

## Use it from a terminal

```powershell
.\.venv-win\Scripts\python -m simulator --seconds 120 --attack port_scan --attack-after 20
```

Run it either from the page or from a terminal, not both at once: they would compete for the
gateway's ports.

## Moving to real devices

Connect the devices to a network the laptop can see into (for example Windows Mobile Hotspot,
whose adapter appears as "Local Area Connection* N"), choose that adapter on the monitoring
page and start capture. The capture, the per-device grouping and the charts are the same code.

# Live Monitoring — Feature Extractor and the Parity Gate

**Status:** pipeline implemented and used with the simulated test environment (§6) and on a
real Wi-Fi network (§9); a parity measurement exists on one official PCAP (§4a). Live
detections are labelled "experimental representation" throughout the UI and must not be
presented as verified training-format inference. The sections are dated: later sections
supersede the statements of earlier ones.

## 1. Authorization

`IIOT_CAPTURE_AUTHORIZED=true` must be set by the operator, and only on a network they are
authorized to monitor. Without it, `POST /api/monitoring/start` returns `403` and no sniffing
socket is created. Capture also needs root or `CAP_NET_RAW`. Record in the demonstration notes
which interface was watched and who authorized it.

## 2. Pipeline

```text
Scapy AsyncSniffer (IP or ARP, without the dashboard's own TCP port)
  -> packets sorted by conversation: the two addresses exchanging them (§6)
  -> per conversation: non-overlapping window of 10 packets or 5 seconds (whichever comes first)
  -> extract_features(window)            # 46 values, documented definitions
  -> to_schema(features, model names)    # exact saved feature order; missing name = hard error
  -> Predictor.predict_batch([row])      # same scaler and models as CSV upload
  -> detections table + dashboard polling
```

Direction is defined by the first packet of the window: packets from its source are outbound,
the rest inbound. No feature is zero-filled to hide an unsupported value; if the extractor
cannot produce a name the saved schema requires, the window fails with a visible error.

## 3. Feature mapping and confidence

| Saved feature | Live computation | Confidence |
|---|---|---|
| `flow_duration` | window span in **seconds** (corrected 2026-12-11; the training values are in seconds, §7) | medium: unit established, flow semantics unknown |
| `Header_Length` | mean IPv4 header bytes | medium |
| `Protocol Type` | IP protocol number of the first packet | high |
| `Duration` | mean TTL | high (matches published `Duration` ≈ TTL) |
| `Rate`, `Srate`, `Drate` | packets per second; `Srate` repeats `Rate` and `Drate` is 0, as in every training row examined (corrected 2026-12-11, §7) | medium for the representation; the rate's denominator is not confirmed |
| `*_flag_number` | 1 if any packet in the window has that TCP flag | medium |
| `*_count` | count of packets with that flag | medium |
| `HTTP`, `HTTPS`, `DNS`, `Telnet`, `SMTP`, `SSH`, `IRC`, `DHCP` | fraction of window packets using the service port | low: the released CSVs treat these as protocol indicators, not port fractions |
| `TCP`, `UDP`, `ARP`, `ICMP`, `IPv` | fraction of window packets with that protocol | low |
| `LLC` | same value as `IPv`, as in the training data and the released extractor (corrected 2026-12-11, §7) | high |
| `Tot sum`, `Min`, `Max`, `AVG`, `Std` | frame-length statistics | medium |
| `Tot size` | mean frame length (duplicates `AVG`) | low |
| `IAT` | mean inter-packet interval in microseconds | **low: the released CSVs appear to store absolute capture time here** |
| `Number` | packets in the window | high |
| `Magnitue`, `Radius` | sqrt(2·AVG) and sqrt(2)·Std, relations that hold in the real training rows (corrected 2026-12-11, §7) | medium |
| `Covariance`, `Variance`, `Weight` | directional length statistics as documented | low: the training definitions cannot be reconstructed (§7) |
| `urg_count` | count of packets with TCP URG | medium (dataset column is not part of the official 39-column output) |

The `IAT` row is the most dangerous. If the training CSVs really contain absolute capture
timestamps, every live value will look like a wild anomaly. Resolve this **before** claiming
live accuracy. If the project owner approves dropping `IAT`, remove it from the training
schema and retrain both models; do not mask it at inference.

## 4. Required parity experiment

1. Take one official CICIoT2023 PCAP part and its distributed CSV counterpart.
2. Run the official extractor (Supplementary Materials: `Generating_dataset.py` with
   `Feature_extraction.py`) on the PCAP to produce reference rows.
3. Replay the same PCAP through `PacketCapture` (offline file replay is acceptable) so this
   module sees identical packets.
4. Align on `Number`/window boundaries and compare each of the 46 features: count exact
   matches, mean absolute difference and direction of bias per feature.
5. Freeze the features whose difference is negligible; for the rest, document a unit or
   definition correction, or obtain approval to exclude them and retrain.
6. Record the result and reference it from the final report.

## 4a. Measured result — Tier 0 (2026-12-08)

Inputs (not committed; fetched from the official UNB distribution):

- `Recon-PingSweep.pcap` — 7,853,566 bytes, SHA-256
  `1aaf410fcc6dbfefa48b680b401344f0fa7b6e04c2acc9af427b5b7728b0ee89`.
- `Recon-PingSweep.pcap.csv` — the released CSV for that PCAP, 2,262 rows, SHA-256
  `e786539fdf48b954d76128facd82f064e82b9d11855fabee56ead7b8ae827f81`.
- `Supplementary Materials/pcap2csv/Feature_extraction.py` — the official extractor.

Reproduction first: running the official extractor on the PCAP reproduced the released CSV
row for row with a maximum absolute difference of `9.3e-10` and identical `Protocol Type`
values. The comparison below is therefore against a trusted reference, not against a stale
CSV.

Alignment: 22,943 packets → 324 non-IPv4/ARP frames discarded by both paths → 22,619 packets →
2,261 full 10-packet windows. The released CSV has 2,262 rows; its last row has 9 packets and
was excluded. The comparison was made with a development script on the development computer;
the script and its output files are not part of the delivered package.

Of the 39 columns the released extractor emits, **26 match within 1e-9** (`Rate`, the four
counts, the service and protocol fractions, `Tot sum`, `Min`, `Max`, `AVG`, `Tot size`,
`Number`, and mean TTL as `Duration`). Twelve differ; `IGMP` is not in the training schema.
The full per-feature table and the input hashes were kept with that script.

| Feature | Reference mean | Live mean | Measured reason |
|---|---|---|---|
| `Header_Length` | 22.09 | 21.01 | Reference uses the per-packet TCP/IP header length but 8 for UDP and 0 for ICMP/ARP; live uses the IPv4 header length for every packet. Only 3.1% exact. |
| `Protocol Type` | 6.55 | 7.33 | Reference summarises the window's protocol mode; live uses the first packet. 77.6% exact. |
| `fin/syn/rst/psh/ack_flag_number` | 0.041/0.045/0.002/0.170/0.628 | 0.304/0.308/0.017/0.713/0.934 | Reference averages a 0/1 flag value per packet (a fraction); live emits 1 if any packet in the window has the flag. |
| `IRC` | 0 | 0.040 | The released extractor maps `IRC` to port **21** (FTP); live uses 6667. |
| `LLC` | 0.874 | 0 | The released `L1.LLC()` returns 1 for every IP packet (a bug: it tests `type(bool)`), so its column equals `IPv`. The training statistics also show `LLC == IPv` exactly, so that column carries no LLC signal in either representation. |
| `Std` | 303.20 | 287.64 | Reference uses the sample standard deviation (`ddof=1`); live uses the population value. Ratio is exactly √(9/10). |
| `IAT` | 0.4007 (s) | 10,621 (µs) | Unit mismatch (seconds vs microseconds), plus a boundary: the reference's first packet in each window carries the gap since the previous window; live only averages the nine intra-window intervals. Per-window medians are 0.0083 s vs 0.0106 s; rare long gaps (max 882 s) move the reference mean to 0.40 s. |
| `Variance` | 274,181 | 102,594 | Reference emits the sample variance of frame lengths; live emits the ratio of directional variances. The training column (mean 0.096, max 1.0) matches neither. |

Eight training columns are not emitted by the released extractor at all: `flow_duration`,
`Srate`, `Drate`, `urg_count`, `Magnitue`, `Radius`, `Covariance` and `Weight`. The training
CSVs are the paper's 46-column representation, while the distributed extractor emits 39
columns; the generator for the 46-column variant is not included in the supplementary
materials. Those columns can therefore not be validated against this extractor, and the model's
`Srate` column is suspicious (training statistics make it identical to `Rate`).

Two live-pipeline defects were found and fixed while running the experiment:

- `urg_count` was never produced, so `to_schema` rejected **every** live window with
  "cannot produce required features". URG is now summarised and counted.
- `Covariance` called `np.cov`, which raises on unequal directional sample counts (the common
  case). It now uses the reference's positional formula over the shorter direction.

`Magnitue` was also corrected from `hypot(mean_out, mean_in)` to the paper's
`sqrt(mean_out + mean_in)`, and the directional `Variance` ratio was flipped to
incoming/outgoing to match the paper and the reference source. The remaining differences above
are **not** corrected: they need either the 46-column generator or approval to change the live
representation, and `IAT` in particular needs an explicit decision before any live value can be
trusted. The training `IAT` mean (8.3e7 in the feature statistics of the notebook's dataset audit) matches
neither seconds nor microseconds from this capture, so it remains unresolved.

Until a capture whose CSV was produced by the same generator as the training rows is compared
successfully, the monitoring page keeps its experimental warning and the demonstration
must say: "the models were trained on CICIoT2023 feature rows; live capture is a best-effort
reproduction whose parity is still being validated."

## 5. What is verified now

- Windowed capture, extraction and schema ordering run without a live interface using
  synthetic packet dictionaries (unit tests).
- The capture start endpoint refuses to run unless explicitly authorized.
- Feature values are finite for ordinary TCP and unequal-direction windows, and the extractor
  emits every one of the 46 schema names (unit tests).
- Offline replay of one official PCAP agrees with the official extractor on 26 of its 39
  columns; the 12 differences and their causes are listed in §4a.
- The official extractor reproduces the released CSV for that PCAP to `9.3e-10`, so the
  comparison baseline is trustworthy.

Not verified: real capture on an interface, true model inference on captured windows, and
agreement with the generator that produced the 46-column training CSVs (including `IAT`).

## 6. Per-device capture and the simulated test environment (2026-12-11)

### 6.1 Conversations, devices and windows

Several devices talk at once on a real network, so their packets arrive interleaved. Before
windows are formed, `PacketCapture` sorts packets by **conversation** (the two addresses that
exchange them). Each conversation fills its own 10-packet window, and the window is attributed
to the device that sent the conversation's first packet (`source_ip`); the other address is
`destination_ip`. Since 2026-12-13 the opener of a TCP connection takes precedence over the
first packet seen (§8). A quiet conversation is flushed after 5 seconds by the monitor loop. At most
512 conversations are tracked; the longest-idle one is emitted and forgotten beyond that.

This is a decision for **device attribution**, not a parity fix:

- `extract_features` is unchanged, and a capture with a single conversation produces exactly
  the same windows as before.
- The official CICIoT2023 extractor windows *consecutive* packets of one capture file (§4a).
  When several devices talk at once, per-conversation windows therefore contain different
  packets than consecutive windows would. `IIOT_CAPTURE_GROUPING=interface` restores
  consecutive windows (a window is then named after its first packet).
- Live feature parity is still unverified. In the first loopback run every batch, including
  normal simulated sensor traffic, was labelled as a suspected attack with reconstruction
  errors far above the cutoff, which is the behaviour §3 predicts for `IAT`.

### 6.2 Device counters

`backend/detection/device_stats.py` counts every captured packet per source address and per
protocol in two-second buckets for the last five minutes, and every checked batch per device
(batches, suspected attacks by attack type, needs review, times targeted). The counters are in
memory, are cleared when a capture starts, and are returned as `traffic` by
`GET /api/monitoring/status`. An address is a **local device** when it is in a private,
loopback or link-local range; other addresses are internet hosts. When a capture ends, however
it ends, `LiveMonitor` calls `DeviceStats.end()`: `traffic.ended_at` then holds the time, the
series stay on that capture's own last five minutes instead of following the clock, and no
device is reported active.

### 6.3 Interfaces on Windows

Scapy names a Windows adapter `\Device\NPF_{GUID}`; "Wi-Fi" is its friendly name.
`GET /api/monitoring/interfaces` lists id, name, description and address, the monitoring page
shows them in a picker, and `LiveMonitor.start` accepts any of the three. Verified on the
project laptop (Windows, Npcap, Scapy 2.8.0): seven adapters listed, loopback capture works
without administrator rights.

The picker lists only adapters attached to a network, plus loopback for the test environment
(`selectable_interfaces` in `backend/detection/live_monitor.py`). An adapter counts as
connected when Npcap does not flag it `DISCONNECTED` and it holds a routable address, i.e. not
a self-assigned 169.254.x.x or fe80:: address. On the project laptop this hides the three WAN
Miniport adapters (built-in VPN and dial-up plumbing, no address) and the two disconnected
Wi-Fi Direct virtual adapters, leaving "Wi-Fi". The interface named in `IIOT_CAPTURE_INTERFACE`
stays listed even without an address (a mirror port, for example), and `LiveMonitor.start`
still accepts every adapter. The response's `hidden` field counts the adapters left out.

### 6.4 Simulated devices

`simulator/` runs five simulated devices and a simulated attacker
on loopback addresses 127.0.10.x, with three rate-limited attacks. A capture on a loopback
interface is stored with `batches.origin = 'simulated'`, the monitoring page shows
"Simulated devices · test environment", and the dashboard lists such records as
"Simulated devices (test)". Simulated traffic tests the pipeline and the charts only.

Measured on 2026-12-11 (project laptop, pinned environment, real `final-02` bundle): simulator
started from the page, loopback capture for about 75 seconds including a port scan and a UDP
flood: 3,296 packets, 337 batches, 8 local addresses, no capture or processing error, no
browser console error from the application.

### 6.5 Still unverified

- Capture of real devices (Wi-Fi hotspot or another shared network) on Windows. Since done on
  a real Wi-Fi network on 2026-12-18 (§9).
- Whether packets are dropped at high rates: capture, inference and the simulator share one
  Python process, and the simulator's send rate fell well below its limit during capture.
- Everything in §5 about live accuracy.

## 7. Live-feature diagnosis and corrections (2026-12-11)

Full report: `docs/live-feature-diagnosis.md`.

- **Six definitions corrected** against the training data itself (the scaler statistics and
  the 31 real rows of `reload_fixture.json`): `LLC`, `Srate`, `Drate`, `flow_duration`,
  `Magnitue`, `Radius`. For normal simulated traffic the mean squared distance from the
  training distribution fell from 36.9 million to 663 and the median reconstruction error from
  445,072 to 39.8. Simulated port scans are now labelled RECON (50 of 50) and UDP floods MIRAI
  (143 of 143).
- **Still out of distribution:** `IAT`, `ack_count`, `syn_count`, `fin_count`, `urg_count`,
  `rst_count`, `Header_Length`, `Number`, `Weight`, `Variance`, `Covariance`. Normal traffic
  is still never labelled BENIGN and every error is still above the cutoff.
- **`IAT` follows the class in the training data** (about 166 million for benign and recon
  rows, about 83 million for DDoS, DoS and Mirai, a few milliseconds for spoofing, web and
  brute force) and the model uses it: changing only `IAT` changes 9 to 12 of 31 real-row
  predictions and turns a simulated port scan or UDP flood into BENIGN. The §3 warning about
  `IAT` is therefore confirmed, and stronger than stated there.
- **The released extractor is not the generator of the training CSVs.** `Std` uses the
  population formula in the training data (sample formula in the released extractor), and the
  flag and protocol columns are 0/1 in the training data (fractions in the released
  extractor). A match in §4a therefore shows agreement with the released extractor, not with
  the training data.
- **Done since:** both models were retrained on the 25 columns that can be reproduced live
  (run `final-03`, installed on 2026-12-13; `docs/model-development.md` §5).
- The parity table of §4a predates the corrections and was not measured again (the official
  PCAP is not on the Windows computer).

## 8. Limits learned from the monitored network's normal traffic (2026-12-13)

Measurements: `docs/live-feature-diagnosis.md` §8 and §9. API and page:
`docs/web-application.md` §15.

- **Why.** The stage-1 threshold of a bundle is calibrated on the dataset's validation rows.
  With `final-03` (threshold 0.712) the normal traffic of the simulated devices scores 3 to
  1,600 times that value, each device at its own level, so every live batch was an anomaly.
- **Rule.** During a learning period (180 seconds by default) the reconstruction error of
  every captured batch is recorded for its conversation. A conversation with at least five
  batches then has the limit `max(bundle threshold, 1.5 × the 99th percentile of its errors)`.
  A batch of a learned conversation is an anomaly when its error is strictly above that limit;
  a batch of any other conversation is judged against the bundle threshold.
- **Where it sits in §2.** After the features are extracted and scored. The features, the
  scaler and both models are untouched, and the ANN still names every anomaly. A learned limit
  can raise the stage-1 threshold of one conversation and can never lower it.
  `LiveMonitor._handle_window` looks the limit up, `Predictor.predict_batch` takes one
  threshold per record, and the stored detection carries the limit that judged it.
- **How long it lasts.** The limits are saved in `live_baseline.json` beside the database and
  belong to the model bundle that produced the errors: another bundle makes them unused. They
  are replaced only when a later learning period ends with at least one conversation of five
  batches. A learning period is dropped when the capture stops.
- **Attribution of a conversation (changes §6.1).** On the loopback adapter the refusal of a
  connection can be delivered before the attempt it answers. The first packet seen then named
  the target as the sender, and a port scan was charged to the gateway. Until the first window
  of a conversation is complete, a packet that opens a TCP connection (SYN without ACK) now
  names the sender. Conversations without such a packet are attributed as before.
- **Measured.** One run of the application with its simulated devices: none of 49 batches
  called normal before learning, 590 of 594 normal-traffic batches of the four devices after
  it, and all 513 batches from the attacker's address flagged.
- **Not verified, and known limits.**
  - An attack that runs during the learning period is learned as normal.
  - A conversation whose normal traffic already scores like an attack gets a limit that hides
    attacks inside it: 1,757 for the simulated operator panel.
  - The capture does not keep up with a flood on the project computer, which answers the
    second point of §6.5: in that run batches were stored up to about 35 seconds late, 37
    batches of a ten-second UDP flood from the camera's address were analysed, and none of a
    connection flood from it. In a second run a fifteen-second UDP flood was still being
    analysed 69 seconds after it ended, the connection flood after it was not analysed, and
    batches were then stored only every 6 to 17 seconds. Inference runs on the capture
    thread, one batch at a time; whether that alone explains it was not investigated.
  - Nothing here was measured on IIoT hardware.

## 9. A real network: group addresses, device profiles and batched analysis (2026-12-18)

- **Addresses** (`backend/detection/addresses.py`). An address is `local` (a device),
  `internet` or `group`. Group addresses are multicast, 255.255.255.255 and the directed
  broadcast of every IPv4 network the computer is attached to, read from Scapy's routing table at
  every capture start (172.19.147.255 on the owner's /24 hotspot). They are never counted as a
  device or a target. A packet from 0.0.0.0 (DHCP) counts for the protocol mix only. Records of a
  network the computer is no longer attached to are classified without its mask.
- **Device profiles** (`backend/detection/local_baseline.py`). See `docs/web-application.md`
  §17 for the rule and `docs/live-feature-diagnosis.md` §10 for the measurements. The saved file
  is format 2 (`profiles` added); format 1 files are still read.
- **Analysis thread** (`backend/detection/live_monitor.py`). The sniffer queues finished windows
  (at most 5,000); one thread scores up to 64 per call of the models and stores them as one
  batch row. A full queue drops the newest window, a stop discards the windows still waiting;
  both are counted in `windows_skipped`. The rate at which this computer falls behind was not
  measured.
- **Batches judged while learning** carry `judged_while_learning` in `detail_json` and are not
  counted by the device counters.

## 10. Confirmation of suspected attacks (2026-12-20)

- **Why.** A learned limit is 1.5 times the 99th percentile of the errors seen while learning, so
  a small share of ordinary batches is above it by construction: 104 of 14,409 batches (0.7%) in
  the Wi-Fi capture of §9, all without an attack. Each was shown and alerted as a suspected attack.
- **Rule** (`backend/detection/confirmation.py`). After the two models, every judged batch is
  counted for its sending device and, when the receiving address is a local device, for that
  device too. A batch above its limit is a suspected attack only when at least 8 batches of that
  device were above their limits within 60 seconds and they are at least half of the device's
  batches in that time. Otherwise it is an isolated anomaly: status ANOMALY, no attack category,
  the classifier's answer kept as `candidate_category` and `candidate_confidence`, and the counts
  of the decision under `confirmation`. Batches judged while learning are not counted.
- **Where it runs.** `LiveMonitor._analyse` passes `AttackConfirmation.review` to the prediction
  service, which calls it for every chunk of results before they are stored. The counters are
  reset at every capture start. CSV uploads do not use it.
- **What it costs.** The first seven anomalous batches of an attack are isolated anomalies. An
  attack with fewer than 8 anomalous batches a minute, or one that is less than half of a busy
  device's traffic, is never confirmed and stays visible as isolated anomalies only. A flagged
  batch of another device to a device under attack can be confirmed with the attack.
- **Measured.** `docs/live-feature-diagnosis.md` §11.

## 11. A capture on any network: learn first, one set of limits per network, new devices (2026-12-20)

A capture started without limits for its network (through the API, after "Forget", after a
learning period that ended empty, or on a laptop that had moved to another network) was judged
with the bundle threshold alone and reported nearly every batch of ordinary traffic as a
suspected attack. `docs/live-feature-diagnosis.md` §12 has the measurements. Five rules now
hold for every capture.

- **Nothing is judged before the network has been learned.** `LiveMonitor._ensure_learned`
  starts a learning period whenever the running capture has no limits that apply to it: at its
  start (`POST /api/monitoring/start`, optional `learn_seconds`), before every batch of windows
  is judged, after "Forget", and after "Cancel learning" when nothing learned earlier applies.
  Such a period does not end empty: on a quiet network it goes on, 30 seconds at a time, until
  one conversation or device profile has the five batches a limit needs
  (`LocalBaseline.start(until_learned=True)`). Batches captured meanwhile are stored without a
  verdict, as before. The page no longer starts the period; it sends the chosen length with the
  start and hides "Cancel learning" while learning cannot be skipped (`baseline.required`).
- **Limits belong to one network.** A set of limits records the address ranges of the adapter
  it was learned on (`network`, for example `["192.168.1.0/24"]`, read from the routing table,
  `addresses.interface_networks`). `LocalBaseline.decide` and `covers` use it only on that
  network; elsewhere it is reported as `stale` with `stale_reason: "network"`. Limits saved
  before this record no network and are learned once more.
- **The limits of other networks are kept.** The file of an account
  (`live_baseline-account<id>.json`) holds the limits in use and up to eight others
  (`current`, `others`): other networks, other adapters and the test environment. A capture
  takes the set learned for its source, adapter and network into use
  (`LocalBaseline.use_network`), so a laptop that returns to a learned network, or switches
  between the test environment and a real network, does not learn again. "Forget" drops the set
  in use only. Files of the earlier format (one set) are read.
- **A network change during a capture is followed.** Every five seconds the monitor reads the
  networks of the captured adapter (`LiveMonitor._follow_network`). When they differ, the
  limits of the new network come into use or it is learned, a running learning period is
  dropped, and the device counters and the runs of the confirmation rule start again. An adapter
  that is on no network for a moment changes nothing. The status reports `network` and
  `network_changed_at`, and the page says what happened.
- **Seen too seldom is not new; new is not an attack.** A conversation or device profile that
  was seen while learning, but with fewer than five batches, is judged by the limit of the whole
  network (`overall`: 1.5 times the 99th percentile of every score of the learning period;
  `threshold_basis: "overall"`). Only a device, or a pair of local devices, that was not seen at
  all keeps the bundle threshold. That threshold calls nearly all real traffic unusual, so for
  such a device "unusual" only says "not learned". The confirmation rule of §10 therefore
  confirms batches that no learned limit judged only from 40 of them within 60 seconds
  (`MINIMUM_FLAGGED_UNLEARNED`, five times the ordinary run), the volume of a flood or a sweep.
  Below that they are isolated anomalies and the device card says "New since learning · not
  learned". A card of a device that was seen too seldom says so as well.

**Sources are shown apart.** `GET /api/monitoring/status` returns the results of one source:
real networks (`source=network`) or the test environment (`source=simulated`); the running
capture of the account decides, else the source chosen on the page. A simulated attack is no
longer counted in the figures of a real network, and the line above the figures names the
source.

**What a capture on a laptop contains.** A computer that is one station of a Wi-Fi network or
of a phone hotspot receives the frames addressed to it and the broadcast and multicast frames
of the other stations. It does not receive what the other stations exchange with the access
point. The page therefore shows the laptop with nearly all batches, the internet hosts it
talks to, and the other devices with their discovery traffic only. An attack between two other
devices, or from another device to the internet, is not in the capture. Monitoring a whole
network needs the capturing computer on the path of the traffic: as the gateway (for example
the computer that provides the hotspot), or on a mirror port of the switch. Neither was set up
in this project.

**What it costs.** An attack by a device that was never learned is confirmed from its 40th
anomalous batch instead of its 8th (about seven seconds for the simulated port scan, about three
for the floods), and one that stays below 40 anomalous batches a minute is shown as isolated
anomalies of a new device only. An attack inside a conversation that was seen too seldom is
compared with the limit of the whole network, which is as loose as the loudest normal traffic
of that network. Two networks with the same address range (many home routers use
`192.168.1.0/24`) cannot be told apart and share one set of limits.

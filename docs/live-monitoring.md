# Live Monitoring — Feature Extractor and the Parity Gate

**Status:** pipeline implemented; a first parity measurement exists on one official PCAP
(§4a), but live capture on an interface is still unexercised. Live detections are labelled
"experimental representation" throughout the UI and must not be presented as verified
training-format inference.

## 1. Authorization

`IIOT_CAPTURE_AUTHORIZED=true` must be set by the operator, and only on a network they are
authorized to monitor. Without it, `POST /api/monitoring/start` returns `403` and no sniffing
socket is created. Capture also needs root or `CAP_NET_RAW`. Record in the demonstration notes
which interface was watched and who authorized it.

## 2. Pipeline

```text
Scapy AsyncSniffer (IP or ARP)
  -> non-overlapping window of 10 packets or 5 seconds (whichever comes first)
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
| `flow_duration` | window span in microseconds | medium |
| `Header_Length` | mean IPv4 header bytes | medium |
| `Protocol Type` | IP protocol number of the first packet | high |
| `Duration` | mean TTL | high (matches published `Duration` ≈ TTL) |
| `Rate`, `Srate`, `Drate` | packets (total / outbound / inbound) per second | low: unit and denominator are not confirmed |
| `*_flag_number` | 1 if any packet in the window has that TCP flag | medium |
| `*_count` | count of packets with that flag | medium |
| `HTTP`, `HTTPS`, `DNS`, `Telnet`, `SMTP`, `SSH`, `IRC`, `DHCP` | fraction of window packets using the service port | low: the released CSVs treat these as protocol indicators, not port fractions |
| `TCP`, `UDP`, `ARP`, `ICMP`, `IPv` | fraction of window packets with that protocol | low |
| `LLC` | always `0.0` | low: LLC frames are not decoded |
| `Tot sum`, `Min`, `Max`, `AVG`, `Std` | frame-length statistics | medium |
| `Tot size` | mean frame length (duplicates `AVG`) | low |
| `IAT` | mean inter-packet interval in microseconds | **low: the released CSVs appear to store absolute capture time here** |
| `Number` | packets in the window | high |
| `Magnitue`, `Radius`, `Covariance`, `Variance`, `Weight` | directional length statistics as documented | low |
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
6. Record the result in `results/dataset/feature_parity.csv` and reference it from the final
   report.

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
was excluded. Reproduction command:

```bash
# the two inputs above, plus the official extractor run on the PCAP
.venv/bin/python -m training.feature_parity \
  --pcap Recon-PingSweep.pcap \
  --reference Recon-PingSweep.pcap.csv \
  --official-run official_reproduction.csv
```

Of the 39 columns the released extractor emits, **26 match within 1e-9** (`Rate`, the four
counts, the service and protocol fractions, `Tot sum`, `Min`, `Max`, `AVG`, `Tot size`,
`Number`, and mean TTL as `Duration`). Twelve differ; `IGMP` is not in the training schema.
The full per-feature table is `results/dataset/feature_parity.csv`; inputs, hashes and counts
are in `results/dataset/feature_parity.json`.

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
trusted. The training `IAT` mean (8.3e7 in `results/dataset/feature_statistics.csv`) matches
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

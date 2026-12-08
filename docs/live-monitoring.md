# Live Monitoring — Feature Extractor and the Parity Gate

**Status:** pipeline implemented; **feature parity unverified**. Live detections are labelled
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

Until step 5 passes, the monitoring page keeps its experimental warning and the demonstration
must say: "the models were trained on CICIoT2023 feature rows; live capture is a best-effort
reproduction whose parity is still being validated."

## 5. What is verified now

- Windowed capture, extraction and schema ordering run without a live interface using
  synthetic packet dictionaries (unit tests).
- The capture start endpoint refuses to run unless explicitly authorized.
- Feature values are finite for ordinary TCP windows and the extractor refuses to emit an
  incomplete schema.

Not verified: real capture on an interface, true model inference on captured windows, and
agreement with the official extractor.

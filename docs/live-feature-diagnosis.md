# Live-feature diagnosis (2026-12-11)

**Question.** Why does every live batch look like an attack, and what would make live labels
meaningful?

**Short answer.** Two separate causes.

1. Six features were computed differently from how the training data represents them. They are
   now corrected. The anomaly score of normal simulated traffic fell from about 445,000 to
   about 40, and simulated port scans are now labelled RECON.
2. The `IAT` column of the training data is not a traffic measurement for most classes. Its
   values follow the class, and the model uses them. Normal traffic cannot be recognised live,
   and the reported accuracy partly reflects this column, until the model is retrained without
   it. **This needs a decision and a training run; it cannot be fixed in the extractor.**

Everything below is measured and reproducible:

```powershell
.\.venv-win\Scripts\python -m training.live_feature_diagnosis
```

Output: `results/dataset/live_feature_diagnosis.json`. Run `final-02`, advisory cutoff 0.566.

*Note added later on 2026-12-11.* These measurements were taken while the ANN classified every
record. The application has since returned to the two-stage rule
(`specs/model-development.md` §19): a batch is passed to the ANN only when its reconstruction
error is above the stage-1 threshold, 0.1184 for `final-02`, and a batch below it is reported
BENIGN. The script has not been re-run under that rule, and the class it prints as SPOOFING and
MIRAI is now named MITM and MALWARE. Every median error in §4 is far above 0.1184, so the
finding stands: normal simulated traffic is still called anomalous. The feature findings (§2,
§3) and the proposal (§5) do not depend on the decision rule.

## 1. Method

- **Live data.** The loopback device simulator (`simulator/`) for 30 s of normal traffic, then
  a port scan, a UDP flood and a connection flood of 8 s each. Packets were grouped per
  conversation into 10-packet windows, as the application does: 540 full windows
  (140 normal, 50 port scan, 143 UDP flood, 207 connection flood). "Normal" and the attack
  names are the simulator's own description of what it sent.
- **Training reference.** The scaler stored with the model (mean and standard deviation of
  each feature over the 3,900,788 training rows) and the 31 real held-out rows in
  `backend/models/reload_fixture.json` (DDoS 14, DoS 8, benign 3, Mirai 2, one each of
  spoofing, recon, web, brute force).
- **Distance.** For each feature, z = (live value − training mean) / training standard
  deviation. Normal data has |z| of about 1; the autoencoder's error is roughly the mean of z²
  over the features it cannot reconstruct.

No model was trained and no threshold was changed.

## 2. Features that were computed differently from the training data

Normal simulated traffic, the eight largest contributors before the correction:

| Feature | Training mean ± std | Live value before | \|z\| before | Live value now | \|z\| now |
|---|---|---|---|---|---|
| `Drate` | 0.000003 ± 0.0016 | 2.09 | 1,269 | 0 | 0.002 |
| `flow_duration` | 7.6 ± 306 | 1,014,000 | 3,310 | 1.01 | 0.02 |
| `LLC` | 0.9998 ± 0.012 | 0 | 80 | 1 | 0.01 |
| `Variance` | 0.13 ± 0.26 | 0.065 (median; some windows far higher) | 0.5 | unchanged | 0.5 |
| `ack_count` | 0.06 ± 0.24 | 9 | 38 | unchanged | 38 |
| `Weight` | 141.5 ± 24.6 | 25 | 4.7 | unchanged | 4.7 |
| `IAT` | 83,188,305 ± 19,882,973 | 112,628 | 4.2 | unchanged | 4.2 |
| `Duration` (TTL) | 67.2 ± 16.3 | 128 | 3.7 | unchanged | 3.7 |

Mean z² over all 46 features: **36,884,952 before, 663 now** (the remainder is mostly the rare
large `Variance` values and `ack_count`).

### 2.1 Corrected (each proven on the training data itself)

| Feature | Evidence in the real rows and training statistics | Live definition now |
|---|---|---|
| `LLC` | equal to `IPv` in all 31 rows; identical mean and std in training | same value as `IPv` |
| `Srate` | equal to `Rate` in all 31 rows; identical statistics in training | same value as `Rate` |
| `Drate` | 0 in all 31 rows; training mean 0.000003 | 0 |
| `flow_duration` | training mean 7.6, maximum 99,436: seconds, not microseconds | window span in seconds |
| `Magnitue` | Magnitue² / (2·AVG) between 0.93 and 1.00 in all rows (median 1.000) | sqrt(2 · AVG) |
| `Radius` | Radius² / (2·Std²) between 1.000 and 1.006 in rows with varied sizes | sqrt(2) · Std |

`Srate` = `Rate` and `Drate` = 0 reproduce a quirk of the dataset's generator (it never fills
the destination rate). The live extractor has to represent traffic the way the training data
does, quirks included; the alternative is to remove such columns from the model (§5).

### 2.2 Not changed, because the training definition cannot be reconstructed

| Feature | What the training data shows | Why it cannot be reproduced |
|---|---|---|
| `IAT` | see §3 | encodes the capture, not the traffic |
| `ack_count`, `syn_count`, `fin_count` | means 0.06, 0.40, 0.07; `ack_count` has the same statistics as `rst_flag_number` | not packet counts per window; definition unknown |
| `urg_count`, `rst_count` | 103–225 and 998–2,508 in the benign rows | cumulative counters of the generator |
| `Header_Length` | mean 104,226, maximum 9.9 million | cumulative per flow |
| `Number`, `Weight` | only the pairs (5.5, 38.5), (9.5, 141.55), (13.5, 244.6) occur in the real rows | internal counters of the generator |
| `Variance` | always between 0 and 1 | live ratio is unbounded; formula unknown |
| `Covariance` | 1.0 to 12.8 times Std² | formula unknown |

`Std` was **not** changed although the released extractor uses the sample formula (n − 1): the
real rows satisfy Radius² = 2·Std², which only holds for the population formula the live
extractor already uses. This shows that the released extractor used in the earlier parity
experiment (`docs/live-monitoring.md` §4a) is not the program that generated the training CSVs.
Likewise the protocol and flag columns are averaged fractions in the released extractor but
0/1 values in the training data (their standard deviations equal sqrt(p·(1 − p)) to four
digits).

## 3. `IAT` follows the class, and the model uses it

`IAT` in the 31 real rows:

| Class | Rows | IAT |
|---|---|---|
| BENIGN | 3 | 166,522,384 – 166,525,376 |
| RECON | 1 | 166,848,416 |
| DDOS | 14 | 83,098,376 – 83,370,904 |
| MIRAI | 2 | 83,573,784 – 83,784,784 |
| DOS | 8 | 82,947,240 – 83,016,000 |
| SPOOFING, WEB, BRUTEFORCE | 3 | 0.0065 – 0.0081 |

Only the last group holds plausible inter-arrival times (a few milliseconds, in seconds). The
other values are about one tenth and one twentieth of a 2022 Unix timestamp (1.66 billion).
That is consistent with an average over 10 or 20 packets in which one packet's "previous
time" was 0, although the generator's code is not available to confirm it. Whatever the
cause, these values depend on how and when each scenario was processed, not on its traffic. Within a class the range is
narrow, and DoS, DDoS and Mirai do not overlap. Training mean 83.2 million and maximum
167.6 million agree with this picture.

**Test 1, real rows, only `IAT` changed** (29 of 31 correct when unchanged; the web and brute-force rows are labelled RECON):

| `IAT` set to | Correct | What changed |
|---|---|---|
| 166,500,000 (benign value) | 19 | all 8 DoS rows became DDoS and 1 DDoS row became DoS; the spoofing, web and brute-force rows became BENIGN |
| 83,000,000 (DDoS/DoS/Mirai value) | 22 | the spoofing, web and brute-force rows became BENIGN; 5 DDoS rows became DoS and 1 DoS row became DDoS |
| 0 (spoofing/web/brute-force value) | 20 | 4 DDoS rows became DoS and 4 DoS rows became DDoS; the recon row became BENIGN |

**Test 2, simulated traffic, only `IAT` changed** (corrected extractor):

| Traffic | Live `IAT` (≈ 0.1 s) | `IAT` = 166,500,000 |
|---|---|---|
| Port scan (50 windows) | RECON 50 | **BENIGN 50** |
| UDP flood (143) | MIRAI 143 | **BENIGN 143** |
| Normal (140) | SPOOFING 67, MIRAI 53, DDOS 20 | DDOS 67, BENIGN 53, SPOOFING 11, RECON 9 |

Giving a port scan or a flood the benign rows' `IAT` makes the model call it BENIGN. Live
traffic always has a small `IAT`, which is the value of the spoofing, web and brute-force rows;
that is why normal traffic is labelled SPOOFING.

**Limits of this evidence.** 31 rows and simulated traffic. The class pattern should be
confirmed on the full dataset with one cell on Kaggle (it reads two columns):

```python
import glob
import pandas as pd

data = pd.concat(pd.read_csv(path, usecols=["IAT", "label"]) for path in glob.glob("/kaggle/input/ciciot2023/*.csv"))
bands = pd.cut(data["IAT"], [-1, 1e3, 1.2e8, 2e8], labels=["real gap (< 1000)", "about 83 million", "about 166 million"])
print(pd.crosstab(data["label"], bands, normalize="index").round(3))
```

If each label sits almost entirely in one band, `IAT` is a shortcut to the label.

## 4. What the installed model does now

Median reconstruction error and labels, 540 simulated windows:

| Traffic | Before (error; labels) | Now (error; labels) |
|---|---|---|
| Normal (140) | 445,072; SPOOFING 65, DDOS 48, RECON 27 | 39.8; SPOOFING 67, MIRAI 53, DDOS 20 |
| Port scan (50) | 11,985,687; DDOS 50 | 12.6; **RECON 50** |
| UDP flood (143) | 471; SPOOFING 143 | 1.4; **MIRAI 143** |
| Connection flood (207) | 135,723,368; DDOS 207 | 34.6; RECON 119, DDOS 88 |

- The port scan is recognised as RECON, and the UDP flood as MIRAI (the dataset's UDP-flood
  class, `Mirai-udpplain`). These are the first live labels that match what was sent.
- Normal traffic is still never labelled BENIGN, and every error is still above the 0.566
  cutoff. The remaining distance comes from the features in §2.2 and from `IAT`.
- The simulator runs on Windows, whose packets carry TTL 128; the dataset's devices mostly use
  64. `Duration` therefore sits 3.7 standard deviations away for any Windows sender.

## 5. Proposal: retrain on the features that can be reproduced live

A decision for the project owner. It changes the confirmed 46-feature contract
(`specs/architecture.md` §9), so nothing has been changed in `training/`.

**Keep 25 of the 46 columns** (no new or invented features):

| Group | Columns |
|---|---|
| Protocol indicators (11) | `HTTP`, `HTTPS`, `DNS`, `SMTP`, `SSH`, `TCP`, `UDP`, `DHCP`, `ARP`, `ICMP`, `IPv` |
| TCP flags (5) | `fin_flag_number`, `syn_flag_number`, `rst_flag_number`, `psh_flag_number`, `ack_flag_number` |
| Packet sizes (6) | `Tot sum`, `Min`, `Max`, `AVG`, `Std`, `Tot size` |
| Other (3) | `Rate`, `Duration`, `Protocol Type` |

**Remove 21:**

| Columns | Reason |
|---|---|
| `IAT` | follows the class (§3) |
| `Header_Length`, `flow_duration`, `ack_count`, `syn_count`, `fin_count`, `urg_count`, `rst_count`, `Number`, `Weight`, `Variance`, `Covariance` | generator internals; cannot be reproduced from live packets (§2.2) |
| `Srate`, `LLC`, `Magnitue`, `Radius` | copies or simple functions of kept columns (`Rate`, `IPv`, `AVG`, `Std`) |
| `Drate`, `Telnet`, `IRC`, `ece_flag_number`, `cwr_flag_number` | constant, or constant in practice, in the training data |

**What to expect.**

- Reported accuracy will probably fall, most for DoS versus DDoS and for spoofing, web and
  brute force versus benign, because those separations currently lean on `IAT`. How far is
  unknown until the run is done; it must be measured, not estimated.
- The result is defensible: the features mean the same thing in training and in live capture,
  and the accuracy no longer depends on when a capture was recorded.
- Two definitions still need care in the retrained model: the flag columns are 0/1 in the
  training data (the live extractor produces 0/1 with "any packet has the flag"), and
  `Duration` depends on the sender's operating system.

**Acceptance check after retraining.** Run `python -m training.live_feature_diagnosis` again.
Normal simulated traffic should sit within a few standard deviations on every feature, be
labelled BENIGN in most windows, and the port scan should still be labelled RECON.

**If the 46-feature model is kept instead,** the report must state that `IAT` carries class
information unrelated to traffic, and live monitoring stays a demonstration of the pipeline
without meaningful labels.

## 6. Not verified

- The parity table `results/dataset/feature_parity.csv` was measured with the previous
  definitions and has not been regenerated (the official PCAP is not on this computer). `LLC`
  is expected to match there now; the other corrected columns are not produced by the released
  extractor.
- The `IAT` pattern on the full 7.8 million rows (§3, Kaggle cell).
- Real IIoT devices. Simulated loopback traffic has no Ethernet header and Windows TTLs.
- Any accuracy figure for the proposed 25-feature model.

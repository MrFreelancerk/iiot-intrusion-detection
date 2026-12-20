# Live-feature diagnosis (2026-12-11)

*A dated investigation record: each section states what was known on its date, and later
sections supersede earlier ones. The current state is in §9 and §10: the models were retrained
on the 25 columns that can be reproduced live (run `final-03`), and live monitoring judges each
device against limits learned from the monitored network's own normal traffic.*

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

Everything below was measured on the project computer with a diagnosis script used during
development (it is not part of the delivered package). Run `final-02`, advisory cutoff 0.566.

*Note added later on 2026-12-11.* These measurements were taken while the ANN classified every
record. The application has since returned to the two-stage rule: a batch is passed to the ANN only when its reconstruction
error is above the stage-1 threshold, 0.1184 for `final-02`, and a batch below it is reported
BENIGN. The script has not been re-run under that rule, and the class it prints as SPOOFING and
MIRAI is now named MITM and MALWARE. Every median error in §4 is far above 0.1184, so the
finding stands: normal simulated traffic is still called anomalous. The feature findings (§2,
§3) and the proposal (§5) do not depend on the decision rule.

*Note added on 2026-12-12.* The project owner approved the proposal of §5. The
training notebook now trains on the 25 columns, and the script works with a bundle of either width: for a bundle without `IAT` it skips the
`IAT` experiments of §3 and prints, for each kind of simulated traffic, the share of windows
called normal. Sections 1 to 6 describe `final-02`; the first measurement of the model trained
on the 25 columns is in §7 (not passed). One number was added from the stored measurement without
a new capture: over the 25 kept columns the mean z² of normal simulated traffic is 1.6, against
663 over all 46 (largest remaining contributors: `Duration` 13.9, `psh_flag_number` 8.0,
`ack_flag_number` 4.6, all measured against statistics of a training set that is 97% attacks).

*Note added on 2026-12-13.* `final-03` alone does not call live traffic normal (§7). Limits
learned from the monitored network's own normal traffic do (§8), and the application now learns
them (§9).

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

A decision for the project owner. It changes the confirmed 46-feature contract, so nothing
was changed in the training code when this was written. **Approved on 2026-12-12,
implemented in the notebook (`REMOVED_FEATURES`) and trained as run `final-03` (§7).**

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

**Acceptance check after retraining.** Measure again with the diagnosis script.
Normal simulated traffic should sit within a few standard deviations on every feature, be
labelled BENIGN in most windows, and the port scan should still be labelled RECON.

**If the 46-feature model is kept instead,** the report must state that `IAT` carries class
information unrelated to traffic, and live monitoring stays a demonstration of the pipeline
without meaningful labels.

## 6. Not verified

- The parity table of `docs/live-monitoring.md` §4a was measured with the previous
  definitions and has not been regenerated (the official PCAP is not on this computer). `LLC`
  is expected to match there now; the other corrected columns are not produced by the released
  extractor.
- The `IAT` pattern on the full 7.8 million rows (§3, Kaggle cell).
- Real IIoT devices. Simulated loopback traffic has no Ethernet header and Windows TTLs.
- Any accuracy figure for the proposed 25-feature model.

## 7. Run `final-03`: first acceptance measurement (2026-12-13)

**Result: not passed.** The models trained on the 25 columns call none of the normal simulated
windows normal. They are far closer than `final-02` was, and the remaining causes are measured
below. The simulated attacks have not been measured yet.

**What was installed.** `ciciot2023_artifacts_final-03 (2).zip`, exported on Kaggle on
2026-12-12: 25 features, no `IAT`, two-stage rule, autoencoder `bottleneck-8` with the
normalized anomaly score, threshold 0.7122 (highest balanced accuracy on validation rows).
Its 31 stored rows were reproduced on the project computer. The `final-02` bundle is no longer
part of the package.

**Method.** The application's own simulated devices were already running, so the script could
not start a second set. Their traffic was captured on the loopback adapter for 45 seconds
without starting any attack: 1,291 packets, 127 windows, of which 108 were full 10-packet
windows between simulated devices, all from the four normal devices. They were scored with the
diagnosis script (output: `docs/academic-report/evidence/live_feature_diagnosis_final-03_normal_only.json`).
This is the "normal" part of
the acceptance check of §5 only.

| Device | Windows | Median error | Times the threshold | Called normal |
|---|---|---|---|---|
| camera (UDP) | 39 | 2.06 | 2.9 | 0 |
| temperature-sensor (TCP) | 18 | 3.43 | 4.8 | 0 |
| plc-controller (TCP) | 35 | 7.10 | 10 | 0 |
| operator-panel (HTTP) | 16 | 1,170 | 1,640 | 0 |
| all | 108 | 3.56 | 5.0 | **0 (0.0%)** |

For comparison, the median error of normal windows was 39.8 against a threshold of 0.1184 for
`final-02`, 336 times the threshold. The ANN named the 108 windows DDOS (69) and MALWARE (39).

**Where the windows sit.** In the units the models receive (after the feature transform), the
mean z² of these windows over the 25 features is 2.1, so as a whole they are inside the training
distribution. The largest single distances are `Duration` (z 4.3; Windows sends TTL 128),
`psh_flag_number` (3.6) and `ack_flag_number` (2.7). The bundle records the anomaly score of
the dataset's own benign validation rows: 17.6% of them are above the threshold, the 95th
percentile is 2.06 and the 97.5th is 3.83. Normal simulated traffic therefore scores like the
most unusual 3% of the dataset's benign traffic. An earlier version of the script compared
untransformed live values with the transformed training statistics and printed a meaningless
distance for this bundle; that is corrected and tested.

**Measured causes.**

1. *Flag columns.* The live extractor sets a flag column to 1 when any packet of the window has
   the flag. Under that rule `psh_flag_number` is 1 in 64% of the normal windows and
   `fin_flag_number` and `syn_flag_number` in 15%. In the 31 real rows stored with the bundle,
   `psh_flag_number` is 0 in every row, including the five TCP rows of benign, brute-force, MITM
   and web traffic that carry data, and `fin_flag_number` is 0 in every row. The training data
   therefore does not use the "any packet" rule. The operator panel opens a new HTTP connection
   for every request, so almost every one of its windows holds a SYN and a FIN; those two
   columns alone give it an error above 900.
2. *Frame length on loopback.* A loopback frame has a 4-byte header where Ethernet has 14, so
   the smallest TCP packet is 44 bytes here and 54 in the dataset. `Min` is the largest
   contributor for the sensor and the PLC.
3. *The score is strict by design.* The normalized score divides each feature's squared error
   by its typical error on benign training rows, with a floor of 0.001. A feature the
   autoencoder rebuilds almost exactly, such as a flag that is nearly always 0 in benign rows,
   then counts up to a thousand times more. This is what separates the attack categories
   best on the dataset, and it is also why a small mismatch costs so much live.
4. *The simulator is not the dataset's benign traffic.* The two real benign rows are HTTPS with
   mean packet sizes of 373 and 757 bytes and about 60 packets per second; the simulated
   devices send packets of about 89 bytes at about 10 per second on other ports.

**Diagnostic only: two other readings of the columns.** The saved windows were rescored with
the flag column taken from the majority of the window's packets (or from its last packet) and
with 10 bytes added to every frame length. Nothing was changed in the application.

| Flag rule | Frame length | Called normal | Median error | camera | sensor | PLC | panel |
|---|---|---|---|---|---|---|---|
| any packet (current) | as captured (current) | 0.0% | 3.56 | 2.06 | 3.43 | 7.10 | 1,170 |
| any packet | +10 bytes | 0.0% | 2.78 | 2.10 | 2.32 | 4.51 | 1,174 |
| last packet | as captured | 0.0% | 1.60 | 2.06 | 1.28 | 1.60 | 3.55 |
| majority | as captured | 0.0% | 1.60 | 2.06 | 1.28 | 1.60 | 1.11 |
| majority | +10 bytes | 17.6% | 1.02 | 2.10 | 0.65 | 1.02 | 0.71 |

Both readings together bring three of the four devices to within 1.5 times the threshold and
make every sensor window normal, but the camera stays at 2.9 times and most windows are still
anomalous. Changing the extractor is therefore worth doing and is not enough on its own.

**Limits.** 45 seconds of one capture; normal traffic only; simulated loopback traffic on
Windows. No attack window was scored with `final-03`, so it is not yet known whether attacks
score above normal traffic, which decides whether any threshold can separate them here.

**Open decisions for the project owner** (nothing below has been changed):

1. Measure the simulated attacks with `final-03`: stop the application's simulated devices, run
   the diagnosis script, and compare the errors of normal and attack
   windows.
2. Change the live flag columns from "any packet" to the rule the training rows support, and
   decide whether a loopback frame should be counted with an Ethernet header's length.
3. If attacks score clearly above normal traffic: calibrate the stage-1 threshold on a recorded
   period of the monitored network's own normal traffic instead of on the dataset's validation
   rows. This is how an anomaly detector is normally fitted to a site; it would change the
   frozen-threshold rule of the model design and has to be stated in the report.

*Later on 2026-12-13:* decisions 1 and 2 are answered by the measurement in §8, and decision 3
became the proposal at the end of §8, with one limit per device instead of one for the network.

## 8. Attacks measured with `final-03`, and limits learned from local normal traffic (2026-12-13)

**Result.** With `final-03`, the simulated attacks score far above the normal traffic of three
of the four devices. No single threshold separates them, because the operator panel's normal
traffic scores like an attack. A separate limit for each device, learned from a short recording
of its own normal traffic, calls 98% to 100% of later normal windows normal and still flags the
attacks of three of the four devices. **This is a measurement and a proposal; the application
was unchanged when it was taken.** The step was built later the same day and is measured in §9.

**Method.** The application's simulated devices were running on 127.0.10.x, so a second copy of
the same simulator was run on 127.0.20.x and only that block was captured. Five recordings, each
with 40 to 60 seconds of normal traffic and then a port scan, a UDP flood and a connection flood
of 10 seconds each. The windows were built as the application builds them, including the partial
windows it flushes after five seconds, and scored with the installed `final-03` bundle and the
application's current feature definitions. The attacking device was the simulated attacker (A
and B), the camera (C), the operator panel (D) and the PLC (E). The
recordings, the three small scripts and their output were kept on the development computer;
the package holds no packet data.

**Scores in recording A** (bundle threshold 0.712):

| Traffic | Windows | Median score | Lowest to highest |
|---|---|---|---|
| camera, normal | 79 | 2.02 | 1.49 to 2.79 |
| temperature-sensor, normal | 39 | 3.53 | 3.29 to 3.58 |
| plc-controller, normal | 78 | 7.04 | 6.81 to 13.4 |
| operator-panel, normal | 36 | 1,170 | 969 to 1,171 |
| UDP flood | 152 | 16.2 | 15.6 to 1,320 |
| port scan | 76 | 1,010 | 1,010 to 1,950 |
| connection flood | 200 | 1,860 | 812 to 1,900 |

The operator panel opens a new HTTP connection for every request. A window of ten of its
packets holds a SYN and a FIN, exactly like a window of a connection flood; what differs is
how many such windows arrive per second, which no feature of a single window describes.

**Limits learned from recording A, applied to recordings they had not seen.** The limit of a
device is 1.5 times the 99th percentile of its normal scores in A, and never below the bundle
threshold: camera 4.07, sensor 5.37, PLC 12.8, panel 1,757. A device without a learned limit,
such as the simulated attacker, keeps the bundle threshold.

| Recording | Attacking device | Normal windows called normal | Connection flood flagged | Port scan flagged | UDP flood flagged |
|---|---|---|---|---|---|
| B | simulated attacker | 99.6% of 228 | 100% of 129 | 100% of 64 | 100% of 156 |
| C | camera | 98.8% of 168 | 100% of 284 | 100% of 73 | 84.9% of 199 |
| D | operator panel | 98.3% of 175 | 73.9% of 46 | 8.2% of 73 | 0% of 170 |
| E | PLC | 99.4% of 171 | 100% of 287 | 100% of 74 | 100% of 194 |

With the bundle threshold alone, every one of the 742 normal windows of B to E is flagged and
so is every attack window, which tells the two apart in no way.

**The flag columns stay as they are.** With the "majority" reading of §7 the normal windows pass
as well (99% to 100%), but a connection flood from the camera is flagged in 31% of its windows
and one from the PLC in none: the flags of the attack packets are what the model sees. The
"any packet" rule is therefore kept, and open decision 2 of §7 is closed for now.

**Limits of this evidence.**

- Simulated loopback traffic on one Windows computer; attacks of 10 seconds; the limits come
  from one recording of 95 seconds.
- An attack from the operator panel is mostly not flagged, because the panel's normal traffic
  already scores as high as the attacks. A device whose normal traffic consists of short
  connections is a blind spot of this method.
- The category the ANN gives is approximate: it names the connection flood DDOS, the UDP flood
  MALWARE (the dataset's Mirai UDP flood) and the port scan DOS, not RECON.
- A limit learned while an attack is running would hide that attack. The learning period has to
  be traffic that is known to be normal.

**Proposal for the project owner (not implemented).** Add a "learn normal traffic" step to live
monitoring: during a capture the operator starts a learning period of a few minutes; the
application records the score of every window per conversation and afterwards uses the learned
limit for that conversation, and the bundle threshold for every conversation it has not learned.
The step is optional, the bundle threshold stays the default, CSV uploads are not affected, and
the page says which limit judged a window. It changes the rule that the stage-1 threshold comes
only from the dataset's validation rows, so the report
must state that live traffic is judged against limits calibrated on the monitored network's own
normal traffic and that this was tested on the simulator only.

## 9. The learned limits in the application: acceptance run (2026-12-13)

**Result.** The step proposed in §8 was built the same day (`docs/web-application.md` §15). With `final-03` and limits learned in 180 seconds, the
application called 590 of the 594 normal-traffic batches of the four simulated devices normal
(99.3%) and flagged all 513 batches that came from the simulated attacker's address. Before
learning it had called none of 49 batches normal.

**Method.** The application itself was started on a spare port with an empty temporary
database, the installed `final-03` bundle and the simulator enabled. The simulated devices, the
loopback capture, the learning period (default length) and the simulated attacks were started
through the JSON API, as the monitoring page does it. Every figure is a count of detections the
application stored; nothing was scored outside it. One run, about eight minutes, and a second
one through the page itself (below). Output:
`docs/academic-report/evidence/local_baseline_acceptance_final-03.json`. The stored rows of both runs and
the two scripts that drove them were kept on the development computer, outside the package.

**Limits it learned** (bundle threshold 0.712):

| Conversation | Batches | Median error | 99th percentile | Limit |
|---|---|---|---|---|
| camera and gateway | 154 | 1.97 | 3.05 | 4.58 |
| temperature-sensor and gateway | 71 | 3.54 | 3.58 | 5.37 |
| plc-controller and gateway | 139 | 6.81 | 7.11 | 10.66 |
| operator-panel and gateway | 65 | 1,170 | 1,171 | 1,757 |
| other programs of the computer (127.0.0.1) | 87 | 21.7 | 1,338 | 2,007 |
| a multicast name lookup of the computer | 2 | 1,462 | 1,498 | none: fewer than five batches |

They agree with the limits of §8, which came from a different recording (camera 4.07, sensor
5.37, PLC 12.8, panel 1,757).

**What the application stored.**

| Period | Conversation | Batches | Called normal | Flagged |
|---|---|---|---|---|
| Before learning, 20 s | all | 49 | 0 | 49 |
| During learning, 180 s | all | 520 | 1 | 519 |
| After learning, 4.5 min | plc-controller | 187 | 187 | 0 |
| | operator-panel | 93 | 93 | 0 |
| | temperature-sensor | 99 | 95 | 4 |
| | camera | 239 | 215 | 24 |
| | simulated attacker | 513 | 0 | 513 |
| | other programs of the computer | 161 | 161 | 0 |
| | multicast name lookup, not learned | 2 | 0 | 2 |

- *Normal traffic.* The 24 flagged camera batches are a UDP flood that was sent from the
  camera's own address: they were stored between 09:52:35 and 09:52:39 IST with errors up to
  16.5, the score of that flood in §8, against the camera's limit of 4.58. Without them, 590 of
  594 batches of the four devices were called normal. The four exceptions are sensor batches
  with errors of 8.6 to 32.8 against a limit of 5.37, three of them while a flood was running.
  Before the first attack 111 of 111 batches were called normal, and from 09:54:00 to the end
  151 of 152.
- *Attacks.* The attacker's address sent two port scans, a UDP flood and a connection flood.
  It was not there during learning, so its batches were judged against the bundle threshold,
  and all 513 were flagged. The ANN named them DOS (234), DDOS (159), MALWARE (118) and
  RECON (2); the names are approximate, as in §8.

**Second run, through the page.** The controls of the monitoring page were rearranged while the
first run was going on, so the run was repeated with the page as it then was. The page was
opened in headless Edge and operated through its own buttons: Test environment, Start test,
Port scan, UDP flood, Connection flood, Stop test. The page reported no script error and no
failed request.

| Step | What the page showed | What the application stored |
|---|---|---|
| Start test | "Learning normal traffic" one second after the press, with a countdown; attack buttons locked | 445 batches until learning ended, none called normal |
| Learning over, 183 s after the press | "Monitoring · test environment"; attack buttons unlocked | limits: camera 5.07, sensor 5.36, PLC 10.67, panel 1,757 |
| 50 s later | 59 normal and 1 suspected attack in the last 60 batches | 119 of 121 batches of the four devices called normal |
| Port scan, 15 s | 42 normal and 18 suspected attacks seven seconds in | 87 batches from the attacker's address, all flagged; 116 of 116 batches of the four devices called normal |
| UDP flood, 15 s | 33 normal and 27 suspected attacks seven seconds in | 123 batches from the attacker's address, all flagged, the last one 69 s after the flood ended |
| Connection flood, 15 s | 13 normal and 47 suspected attacks seven seconds in, 46 of them still batches of the UDP flood | one batch of this flood |
| Stop test | "Stop test" took 21 s to take effect | 69 batches in the 117 s after the connection flood |

The two batches not called normal in the third row were stored in the second in which learning
ended and were still judged against the bundle threshold. The one suspected attack the page
showed there is a multicast name lookup of the computer, which was not learned. Pictures from
this run:
`docs/screenshots/monitoring-learning-desktop.png`,
`docs/screenshots/monitoring-learned-normal-desktop.png`,
`docs/screenshots/monitoring-learned-attack-desktop.png` (the port scan)
and `docs/screenshots/monitoring-learned-limits-desktop.png`.

**The project owner's own capture on Wi-Fi, the same morning.** From 09:52:42 to 09:56:45 IST
the owner captured the computer's Wi-Fi adapter with the application, and the page started a
learning period. Read afterwards from the application's database: before the learning period
ended, 58 of 935 batches had been called normal (6.2%); in the 64 seconds after it, 307 of 313
(98.1%). Nine of the sixteen pairs of addresses seen during learning had at least five batches
and received a limit: 5.6, 5.8, 6.8, 359, 359, 363, 1,339, 1,445 and 38,953. Of the six batches
still flagged, two were above a learned limit and four belonged to pairs without one, seen
fewer than five times during learning or not at all: a server, a broadcast and two multicast
lookups. No attack was run on that network. Addresses are not recorded here.

**Limits of this evidence.**

- One run with simulated loopback traffic and attacks of 10 seconds, on one Windows computer.
- The capture did not keep up with the floods. Batches were stored up to about 35 seconds
  after their packets were sent; of the UDP flood sent from the camera's address only 37
  batches were analysed, and of the connection flood sent from it none. Two other copies of
  the application were running on the computer during the first run. In the second run, with
  no other copy running, the UDP flood was still being analysed 69 seconds after it ended, the
  connection flood that followed was not analysed, and afterwards the application stored
  batches only every 6 to 17 seconds until it was stopped. From the start of the UDP flood to
  the end of that run, eight of the 88 batches of the four devices were flagged. The computer
  was in use for other things, and the cause was not investigated. The share of each attack
  type that is flagged was therefore not measured in the application; §8 measured it on
  recordings.
- The operator panel's limit (1,757) and that of the computer's own 127.0.0.1 traffic (2,007)
  are above the score of every simulated attack. An attack inside those conversations would
  mostly pass, as recording D of §8 showed. On the Wi-Fi capture six of nine limits were above
  350.
- The Wi-Fi figures cover one minute, 288 of the 313 batches came from one pair of addresses,
  and that network is one laptop on the internet, not an IIoT network. By the rule, a server
  contacted for the first time after learning has no limit and is judged by the bundle
  threshold, which had flagged 94% of the batches before learning ended.
- "Normal" means "like the traffic of that conversation during learning". Whatever ran during
  the learning period, an attack included, is normal afterwards.

## 10. Device profiles on a real Wi-Fi network (2026-12-18)

**Result.** On the project laptop's Wi-Fi (a phone hotspot, one laptop browsing the web, no
attack), conversations that began after learning were all flagged under the rule of §9, because
they kept the bundle threshold. With one limit per device profile
98% to 99% of the batches after learning were called normal. No attack was run on this network,
so nothing here says how well attacks are found on it.

**Replay of the owner's capture.** The owner's own capture of 22:25 to 22:34 IST (180 s of
learning), read from the application's database and judged again with the new rule outside the
application: of the 889 batches after learning, the rule of §9 called 799 normal (89.9%); all 86
batches of conversations that began after learning were flagged. With device profiles, the
laptop's internet profile learned 306.6 from 617 batches (median 2.4, 99th percentile 204.5) and
882 of the 889 batches are normal (99.2%); 83 of the 86 new-conversation batches pass.

**In the application.** A second copy of the application on a spare port with an empty
database, the installed `final-03` bundle, the laptop's Wi-Fi, operated through the monitoring
page in headless Edge, learning time set to 60 s (the default is 180 s). Two runs:

| Run | Learned | After learning | Called normal | Flagged |
|---|---|---|---|---|
| 1 | 3 conversations, internet profile 1,420.7 (159 batches) | last 60 batches, 90 s after learning | 58 | 2 |
| 2, after "Learn again" | 4 conversations, internet profile 273.8 (310 batches) | all 351 batches stored after learning | 344 (98.0%) | 7 |
| 2 | | last 60 batches at the end | 60 | 0 |

Of the 7 batches flagged in run 2, 6 were judged by the internet profile: the first batches of
connections to servers the laptop had not reached while learning, with errors of 343 to 1,064
against 273.8. The seventh was an mDNS lookup (224.0.0.251) judged by the bundle threshold,
because the laptop's broadcast/multicast profile had fewer than five batches. Restarting the
capture kept the limits of run 1 without learning (`only_if_missing`); 724 of 724 windows were
analysed in run 2 and none was dropped.

**Limits of this evidence.**

- One laptop, about four minutes of monitoring in total, learning periods of 60 s. A profile
  learned from one minute varied from 274 to 1,421 between the two runs; the default of three
  minutes gave 306.6.
- Every device profile learned here is loose (more than 100 times the bundle threshold), as is
  the conversation between the laptop and the phone (about 45,000 to 48,000; its windows mix ARP
  and DNS). An attack inside that traffic that scores lower is missed.
- The batches that open a connection to a new server score like the floods of §8: one window
  of ten packets cannot tell one new connection from many. The remaining flags on normal web
  traffic come from these windows. Reducing them needs the feature work of §7 and §8, not a
  threshold.

## 11. Isolated anomalies and confirmed attacks (2026-12-20)

**Question.** A client captured a network on which nothing was attacking, and the monitoring page
showed "77 suspected attacks" (8.2% of 934 batches in fifteen minutes). Why, and what should be
reported instead?

**Cause.** Nothing was wrong with the scores. A learned limit is 1.5 times the 99th percentile of
the errors seen while learning (§8, §10), so a small share of ordinary batches is above its limit
by construction, and every such batch with an attack category was counted and alerted as a
suspected attack. In that screenshot most of the red bars also lie in the minutes before the grey
learning period: limits learned earlier, on other or on little traffic, leave more of the later
traffic above them, which is what "Learn again" is for.

**Measured on the owner's Wi-Fi capture of §10** (2026-12-18, 22:25 to 23:41 IST, 180 s of
learning, no attack). Judged again with the current limits, 104 of the 14,409 batches after
learning are above their limit: 0.7%, about one a minute, 101 of them from the laptop itself.
Counted per device and minute, the laptop never had more than 16% anomalous batches at a time
when it had at least three (4 of 25), and no other address had more than three anomalous batches.

**Rule** (`backend/detection/confirmation.py`, `docs/live-monitoring.md` §10). A batch above its
limit is a suspected attack only when at least 8 batches of the same device were above their
limits within 60 seconds and they are at least 50% of that device's batches in that
time; otherwise it is an isolated anomaly. Applied to the capture above, none of the 104 batches
is confirmed.

**Acceptance run in the application** (2026-12-20, model `final-03`, simulated devices, the
application running on the Python 3.12 that `run.ps1` downloads; record:
`docs/academic-report/evidence/attack_confirmation_acceptance_final-03.json`). Limits were learned
for 120 seconds; the figures are counts of the detections the application stored.

| Phase | Normal | Isolated anomalies | Suspected attacks | An attack batch was reported after |
|---|---|---|---|---|
| 135 s of normal traffic after learning | 329 | 1 | 0 | |
| Port scan, 30 s | 111 | 7 | 172 | 1.9 s |
| UDP flood, 30 s | 151 | 0 | 512 | 1.7 s |
| Connection flood, 30 s | 146 | 0 | 728 | 3.2 s |

Of the 1,419 batches of the simulated attacker, 1,412 were reported as suspected attacks and
7 as isolated anomalies (the first seven of the first attack). No batch of the four normal
devices was reported as an attack at any time. The times in the last column were read by asking
the application once a second, so they are accurate to about a second.

**Also changed.** A capture of the test environment now analyses only the simulated devices
(127.0.10.0/24). In an earlier run of this test another program of the laptop, talking to
itself over 127.0.0.1 after learning had ended, appeared as a device and was reported as an
attack; it is no device of the simulated network.

**Not verified, and known limits.**

- No attack was run on a real network. That the rule keeps real attacks is shown for the three
  simulated attacks only; all three produce hundreds of batches in 30 seconds.
- The first seven anomalous batches of an attack are isolated anomalies. An attack with fewer
  than eight anomalous batches a minute, or one that is less than half of a busy device's
  traffic, is not confirmed.
- A device or a pair of local devices that was not there while learning is judged by the strict
  default threshold (§10), so its ordinary traffic can be a sustained run and be reported until
  the network is learned again. (Changed on the same day: §12.)
- The client's own capture was not available; its 77 batches were not judged again.

Pictures: `docs/screenshots/monitoring-no-attack-desktop.png` (no attack) and
`docs/screenshots/monitoring-confirmed-attack-desktop.png` (the acceptance run).

## 12. A laptop on a hotspot, on another network, with new devices (2026-12-20)

**Question.** "My laptop is on my phone's hotspot with six other devices. What does the page
show?" Asked more generally: what does live monitoring report in every situation a laptop can be
in, when nothing is attacking? Four situations still produced suspected attacks without an
attack. All figures below are counts of stored detections on the project laptop, on the Wi-Fi of
a phone hotspot (network 172.19.147.0/24: the laptop and the phone); record:
`docs/academic-report/evidence/live_monitoring_scenarios_acceptance_final-03.json`.

**1. A capture without limits for its network.** Limits were stored per adapter ("Wi-Fi"), not
per network, and only the page started a learning period. A capture on another network than the
one learned, or one started without the page, after "Forget" or after a learning period that
ended empty, was judged with the model's own threshold. Measured: 915 batches of ordinary
traffic in three and a half minutes gave 868 suspected attacks, 25 unclassified anomalies,
14 isolated anomalies and 8 normal batches. This is the picture of the client's screenshot in §11.
*Now* the capture learns first, by itself, and limits belong to one network
(`docs/live-monitoring.md` §11). The same start request: 185 batches without a verdict while
learning, then 432 batches with 421 normal, 11 isolated anomalies and no suspected attack.

**2. A device that was quiet while learning.** After a learning period of 30 seconds the
conversation between the laptop and the phone that provides the hotspot had one batch, too few
for a limit, and was judged with the model's own threshold: all 19 of its batches in the next
55 seconds were above it (name lookups and address lookups, errors from 1.6 to 15,428 against a
threshold of 0.71), 12 of them were reported as suspected attacks (RECON and WEB) and 7 as
isolated anomalies. *Now* what was seen while learning, but too seldom, is judged by the limit of
the whole network. In a repetition (30 seconds of learning, two batches of that conversation,
limit of the network 359.6) the 25 batches with the phone in the next two minutes were 19
normal and 6 isolated anomalies; the capture as a whole had 557 normal batches, 15 isolated
anomalies and no suspected attack. The page's shortest learning period is three minutes; the
30 seconds were chosen through the API to provoke the case.

**3. A device that joins after learning.** It has no limit at all, so the model's own threshold
judges it, and that threshold is exceeded by nearly everything (situation 1). Under the rule of
§11 eight such batches within a minute made it a suspected attacker; a device that joins a
network sends about that many while it announces itself. *Now* batches that no learned limit
judged are confirmed only from 40 within 60 seconds. This situation could not be measured: no
further device was available. The number is set between the 19 batches in 55 seconds of the
phone above and the simulated attacks below (360 to more than 1,000 a minute).

**4. Test environment and real network in one view.** The figures of the monitoring page
counted every live batch of the account. After a demonstration of the test environment the
"Real network" view showed the 239 batches of a simulated flood as suspected attacks. *Now*
the two sources are shown apart; of those 239 batches none is counted on the real network.

**Acceptance run after the changes** (model `final-03`). Test environment: limits learned for
120 seconds, each attack 30 seconds with 75 seconds between them.

| Phase | Normal | Isolated anomalies | Suspected attacks | An attack batch was reported after |
|---|---|---|---|---|
| 135 s of normal traffic after learning | 333 | 0 | 0 | |
| Port scan by the device that was never learned | 92 | 39 | 146 | 7.3 s |
| UDP flood by that device | 92 | 39 | 413 | 3.3 s |
| Connection flood by that device | 89 | 39 | 600 | 2.7 s |
| UDP flood by the temperature sensor, a learned device | 81 | 21 | 491 | 2.1 s |

The first 39 anomalous batches of each attack of the never-learned device are isolated
anomalies; of its 1,276 batches, 1,159 were reported as suspected attacks. The flood of the
learned sensor is found by its own limit (the reconstruction errors of its batches during the
flood were 8 to 220, its limit is 5.36), so the ordinary run of eight applies; the 21 isolated
anomalies are the batches before the flood was half of what the sensor had sent in that minute. No batch of the other three devices
was reported as an attack or as an anomaly.

Real Wi-Fi, the page's default of 180 seconds of learning (started by the capture itself), then
300 seconds: 1,385 normal batches, 6 isolated anomalies, no suspected attack; 2 local
addresses and 11 internet hosts were observed. Limits: 8 conversations, the laptop's internet
profile, 6 conversations seen too seldom. The laptop was in ordinary use during the run.

**The answer to the question.** A laptop that is one station of a hotspot captures its own
traffic and what the other stations send to everybody. With the laptop, the phone and six other
devices the page therefore shows up to eight local addresses and the internet hosts the laptop
talks to; nearly all batches are the laptop's; the other devices appear with their discovery
traffic. Devices that were there while learning are judged by their own limits or by the limit
of the network; a device that joins later is marked "New since learning" and its batches are
isolated anomalies. A suspected attack is shown when a device sustains anomalous traffic that
the laptop can see: a flood or a scan against the laptop, or a sweep of the network. What the
other devices exchange with the internet or with each other is not in the capture.

**Not verified, and known limits.**

- No second device besides the phone was on the network, and none joined during a capture. The
  behaviour for such devices follows from the rules and from the checks of the code with
  prepared scores; it was not observed.
- The Wi-Fi did not change networks during a capture. That path was checked by replacing the
  function that reads the networks of the adapter.
- No attack was run on a real network. The laptop was not the gateway of a network and had no
  mirror port, so monitoring of all traffic of a network was not tried.
- An attack by a never-learned device that stays below 40 anomalous batches a minute is shown
  as isolated anomalies of a new device and is not confirmed.
- Two networks with the same address range share one set of limits.
- The limit of the whole network is as loose as the loudest normal traffic seen while learning
  (8,549 in the 180-second run above); an attack inside a conversation that was seen too seldom
  is only found above it.

Picture: `docs/screenshots/monitoring-hotspot-device-cards.png` (the laptop and the hotspot
phone after situation 2).

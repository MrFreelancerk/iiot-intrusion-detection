# Chapter 24. Advantages, Limitations and Future Scope

## 24.1 Advantages of the implemented system

The following advantages are properties of the delivered system that were verified in this document.

1. **A complete path from data to operation.** The project covers the audit of the dataset, training, evaluation, export, local installation, file analysis, live capture, storage, alerts and investigation in one coherent system, and every step was executed.
2. **One decision for both inputs.** Uploaded files and captured windows pass through the same validation, the same scaling and the same two-stage rule (Chapter 12).
3. **An explicit outcome for disagreement.** When the autoencoder flags a record and the classifier calls it benign, the record is kept as an unclassified anomaly. On the test partition this concerned 3,777 records: 777 attacks that the classifier alone would have called benign, and 3,000 benign records that the first stage had flagged and that are thereby not reported as attacks.
4. **Fewer false attack reports than a classifier alone.** 6.65 per cent of the benign test records against 16.62 per cent (Section 19.4).
5. **Adaptation to the monitored network.** After a learning period of three minutes, 221 of 223 windows of normal simulated traffic were judged normal in the documented run, and all 90 windows of a device that had not been present during learning were flagged (Section 14.6).
6. **Inference on an ordinary processor.** About 15 ms for one record on a laptop with two cores, without a graphics processor (Section 19.10).
7. **Verifiable model files.** Every file of the bundle is protected by a checksum, development runs are refused, and the installed bundle reproduced its 31 stored records locally (Section 21.5).
8. **Evidence for every detection.** Each stored record carries its reconstruction error, the threshold that judged it, the origin of that threshold and the eight class probabilities, and the detection page shows them.
9. **A demonstration without hardware.** The test environment produces genuine packets from simulated devices and attacks on one computer (Chapter 14).
10. **No invented values.** Missing results are reported as missing, live predictions are labelled experimental, and simulated traffic is never counted as live capture.
11. **Tested logic.** 139 automated tests cover the rules that decide about the integrity of the results (Chapter 21).

## 24.2 Limitations

The limitations of the system are listed in Table 24.1, each with the evidence on which it rests.

**Table 24.1** Limitations of the system and the evidence for them

| Area | Limitation | Evidence |
|---|---|---|
| Dataset coverage | The training traffic comes from a laboratory of IoT devices, not from an industrial network, and the project uses a sample of the dataset prepared by a third party | Sections 8.1 and 8.2 |
| Dataset coverage | The categories WEB and BRUTEFORCE have about 4,000 and 2,000 records after cleaning | Table 8.3 |
| Evaluation | The division into partitions is row-level; records of one capture session can be in training and test partitions. The results are marked as not reportable for unseen sessions | Section 9.4 |
| Evaluation | One run with one random seed; no confidence intervals; no other method was run on the same data | Section 19.12 |
| Model generalisation | The autoencoder flags 17.87 per cent of benign test records and releases between 41 and 54 per cent of the records of RECON, MITM, WEB and BRUTEFORCE as normal | Table 12.4 |
| Model generalisation | DOS and DDOS are confused with each other; these confusions are 84.8 per cent of all errors over eight categories | Section 19.6 |
| Model generalisation | With the threshold of the bundle, none of 108 windows of normal simulated traffic was judged normal | Table 13.6 |
| Feature extraction compatibility | Seven of the 25 model features are computed differently from the published dataset files; the comparison covers one capture file and predates later corrections of the extractor | Section 13.9 |
| Learned limits | An attack that is active during learning is learned as normal; a device with very high ordinary errors receives a limit that can hide attacks; limits are not renewed automatically when the traffic changes | Section 13.10 |
| Network visibility | Only IPv4 and ARP packets that pass an adapter of the monitoring computer are seen. IPv6 traffic is not analysed. Payloads and industrial protocols are not inspected | Sections 13.5 and 14.1 |
| Classification confidence | The probabilities are not calibrated. Category names for captured traffic are approximate: 88 of 90 windows of a simulated port scan were named DOS | Sections 11.9 and 14.7 |
| Hardware performance | Under flooding load the capture falls behind; in the acceptance run windows of a flood were still being stored 69 seconds after it had ended, and stopping took 21 seconds | Section 14.7 |
| Deployment environment | One process on one computer with a file database; plain HTTP unless a proxy is added; no user roles; counters per device are lost at a restart | Sections 15.3 and 15.5 |
| Alert management | Alerts exist in the browser only; there is no acknowledgement, no status, no external notification, and alerts are raised during the learning period | Chapter 18 |
| Interface | The About page is displayed without navigation. The scripts of the pages have no automated tests | Sections 15.2 and 21.8 |
| Validation | No capture in an authorised IIoT test network with physical devices was carried out | Section 14.8 |
| Trust in the bundle | Loading a bundle can execute code, so a bundle must come from the project's own training run | Section 15.6 |

Two of these limitations decide how the results may be presented. The benchmark results are development results on a dataset and must be described as such. The live monitoring is a working pipeline whose normal or anomalous decision adapted well in the tests, and whose category names and behaviour on real industrial traffic are unverified.

## 24.3 Future scope

The following enhancements are realistic continuations of the work. None of them is implemented.

1. **Validation in an authorised IIoT test network.** A small isolated network with real devices, for example a programmable controller, a sensor gateway and a camera, benign operation and replayed attack traffic. This is the open requirement of the client document and the most valuable next step.
2. **One extractor for training and live use.** The remaining mismatch between dataset features and live features can be removed at its root by computing the training features from the published packet files with the project's own extractor, instead of using the published CSV files. The models would then learn exactly the representation that the capture produces.
3. **Capture-isolated evaluation.** Using the original files of the dataset, one per capture, so that whole sessions are kept out of training, and repeating the training with several random seeds to state the variation of the results.
4. **Better recognition of the four weak categories.** More records for the rare categories, which the notebook already supports through an optional supplementary dataset folder, and features over longer windows or whole connections.
5. **Calibration of the confidence.** A calibration step on the validation partition and a graph of confidence against accuracy.
6. **Explanation of anomalies.** Showing on the detection page which features contributed most to a reconstruction error, as in Tables 10.6 and 10.7.
7. **Alert management on the server.** A table of alerts with acknowledgement, status and comments, notification by e-mail or to another system, and suppression of alerts during learning.
8. **Replay of recorded traffic.** Loading a packet file into the live path for repeatable demonstrations and regression tests.
9. **Renewal of learned limits.** Displaying the age of the limits, warning when the share of flagged traffic rises slowly, and learning again with the approval of the operator.
10. **Capacity.** A faster capture path, for example a separate capture process, sampling under load and support for IPv6.
11. **Deployment.** User roles, HTTPS by default, an audit trail in the database, and automated tests of the pages in a browser.
12. **Industrial protocols.** Features that describe protocol behaviour of Modbus/TCP, MQTT or OPC UA, once traffic of such devices is available.

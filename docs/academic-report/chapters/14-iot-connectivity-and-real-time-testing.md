# Chapter 14. IoT Connectivity and Real Time Testing

## 14.1 What the application can connect to

The application does not connect to devices in the sense of opening a session with each of them. It listens. It captures the packets that pass a network adapter of the computer on which it runs, and it treats every local address that appears in these packets as a device. There is no device registry, no pairing step and no connector for a particular industrial protocol. A device does not have to be configured, and it does not notice that it is being monitored.

Table 14.1 states precisely which sources of traffic exist in the delivered application and how far each was tested.

**Table 14.1** Sources of traffic and their status

| Source | How it reaches the application | Status |
|---|---|---|
| Physical devices on a network | Their IPv4 and ARP packets must pass an adapter of the monitoring computer: traffic to and from that computer, broadcasts, or all traffic when the computer is the gateway or receives a mirror port of a switch | Implemented. Tested only with the traffic of the project computer itself on a wireless network. Not tested with industrial devices |
| Simulated devices of the test environment | Python threads with their own loopback addresses exchange real TCP, UDP and HTTP packets, which are captured on the loopback adapter | Implemented and tested |
| Simulated attacks | Started from the monitoring page; a simulated compromised device sends attack-like traffic to a simulated device on loopback addresses | Implemented and tested |
| Recorded traffic replay | Not part of the application. A research script used during development replays a packet file through the feature extractor to compare feature values; it produces no predictions | Proposed as an enhancement |
| Uploaded CSV files | Rows of feature values are analysed offline | Implemented and tested; never presented as live capture |

On a typical wireless network an adapter receives only the traffic of its own computer and broadcast or multicast packets of other devices. To monitor the conversations between other devices, the monitoring computer must be placed where their traffic passes, for example as their gateway, or it must receive a copy of the traffic from a switch. This is a property of networks and not of the application, but it decides what a demonstration can show.

## 14.2 The test environment

Because no industrial devices were available, the project contains a test environment in the folder `simulator`. It is enabled with the setting `IIOT_SIMULATOR_ENABLED=true` and is started from the monitoring page. Figure 14.1 shows its structure.

![Figure 14.1 Architecture of the test environment](../diagrams/png/21-test-environment-architecture.png)

Each simulated device is a thread of the application with its own loopback address. The devices communicate with a simulated gateway through ordinary sockets of the operating system. Every address is checked to be a loopback address before a socket is opened, so the traffic cannot leave the computer.

Table 14.2 lists the simulated devices, and Table 14.3 describes the three attacks that the test environment can generate.

**Table 14.2** Simulated devices of the test environment

| Device | Address | Behaviour | Transport |
|---|---|---|---|
| gateway | 127.0.10.1 | Accepts and answers the messages of every device | TCP ports 18830, 15020 and 18080; UDP port 15540 |
| temperature-sensor | 127.0.10.11 | Keeps one connection open and sends one reading of about 24 degrees per second as a short JSON text | TCP, port 18830 |
| plc-controller | 127.0.10.12 | Keeps one connection open and exchanges a request of 12 bytes and a reply twice per second | TCP, port 15020 |
| camera | 127.0.10.13 | Sends about ten datagrams of 400 to 900 bytes per second | UDP, port 15540 |
| operator-panel | 127.0.10.14 | Opens a new connection every three seconds and requests a status page | HTTP over TCP, port 18080 |
| compromised-device | 127.0.10.66 | Silent until an attack is started | Depends on the attack |

**Table 14.3** Simulated attacks

| Attack | What the simulator sends | Pattern it resembles according to the simulator |
|---|---|---|
| Port scan | Connection attempts to closed TCP ports of the target, one port after another, tens per second | RECON |
| UDP flood | Datagrams of 512 bytes to the target, at most a few hundred per second | DOS |
| Connection flood | Opens a TCP connection to the target, sends one short message and closes it, about 60 times per second | DOS |

An attack lasts 15 seconds unless another duration up to 60 seconds is requested, and it stops by itself. The attacker and the target can be chosen among the simulated devices. The column on the right is the description that the simulator gives of its own traffic. It is not a prediction of the model and it is not a label from the dataset.

## 14.3 Simulated readings and genuine packets

The test environment must be described with care, because two different things are simulated to different degrees.

The **content** is simulated. The temperature readings are random numbers around 24 degrees, the controller messages are random bytes, and the camera frames are empty blocks of data. The devices do not speak real industrial protocols. The comments of the source code call the sensor traffic "MQTT-style" and the controller traffic "Modbus-style", which describes the rhythm of the exchange and not the protocol.

The **packets** are genuine. They are created by the network stack of the operating system, carry real TCP, UDP and IP headers, and are captured through the capture driver with exactly the same code that captures a physical adapter. The feature extraction, the two models, the learned limits, the storage and the pages are the same as for a real network.

The test environment therefore demonstrates that the complete live path works. It does not show how accurate the models are on the traffic of real IIoT devices, and the source code of the simulator says so in its first lines.

## 14.4 Procedure for a monitoring session

For a real network the operator proceeds as follows.

1. Start the server with capture authorised (Section 22.7) on a computer through which the traffic of interest passes.
2. Open the page Real-Time Monitoring and keep the source "Real network".
3. Choose the network interface from the list and press "Start capture".
4. Leave the network in its ordinary state during the learning period of three minutes.
5. Watch the page. After the learning period each window is judged against the limit of its pair of devices.
6. Press "Stop capture" to end the session.

For the test environment the steps are simpler, because the application chooses the loopback adapter itself.

1. Start the server with the simulator enabled; the start scripts `run.ps1` and `run.sh` set this by default.
2. Open the page Real-Time Monitoring and choose the source "Test environment".
3. Press "Start test". The simulated devices start, the capture starts on the loopback adapter and the learning period begins.
4. After the learning period, choose an attacker and a target and press one of the attack buttons.
5. Press "Stop test".

![Figure 14.2 Live card of the monitoring page with the test environment chosen](../figures/screenshots/18-monitoring-test-environment-chosen.png)

## 14.5 Handling of several devices and protocols

Several devices are handled by the grouping into conversations of Section 13.6: every pair of addresses fills its own windows, and every window is attributed to the device that started the conversation. The class `DeviceStats` in `backend/detection/device_stats.py` counts for every local address the packets it sent, the windows that were checked, the suspected attacks, the unclassified anomalies and the number of times it was the target of a flagged window. These counters are kept in memory for the current capture and are lost when the server restarts; the stored detections remain.

Protocols are not handled by separate code paths. A window of UDP camera traffic and a window of HTTP traffic pass through the same extractor, and the protocol shows only in the feature values. For the charts of the monitoring page the packets are counted as TCP, UDP, ICMP, ARP or other. Simulated devices are shown with their names; other addresses are shown as addresses.

## 14.6 The documented run of the test environment

For this document the test environment was run once from start to stop on 13 December 2026 between 14:00 and 14:05 IST, through the buttons of the monitoring page in a browser, on a frozen copy of the application with a copy of the project database. The figures of this section and of Chapters 16 to 18 were taken during this run. The numbers in Table 14.4 were counted afterwards from the detections that the application stored; the file `evidence/test-environment-run-2026-12-13.json` holds the details.

**Table 14.4** Timeline and stored results of the documented run

| Time (IST) | Event | Windows stored | Judged normal | Flagged |
|---|---|---|---|---|
| 14:00:35 | "Start test" pressed; the page showed "Learning normal traffic" half a second later | | | |
| 14:00:36 to 14:03:35 | Learning period of 180 seconds; every window still judged against the threshold of the bundle | 490 | 0 | 490 |
| 14:03:35 | Learning ended; five pairs received a limit (Table 13.7) | | | |
| 14:03:35 to 14:04:32 | Normal traffic of the four simulated devices | 141 | 139 | 2 |
| 14:04:32 | "Port scan" pressed: compromised-device against gateway for 15 seconds | | | |
| 14:04:32 to 14:05:05 | Four simulated devices during and after the scan | 82 | 82 | 0 |
| 14:04:33 to 14:05:02 | Windows from the address of the compromised device | 90 | 0 | 90 |
| 14:05:05 | "Stop test" pressed; 8,352 packets had been captured | | | |

The run stored 842 windows in total; the rows of Table 14.4 leave out 39 windows of other programs of the computer. Immediately before the stop the counters of the server showed 8,352 captured packets and 839 processed windows; three more windows were stored after that reading. The two flagged windows after the end of learning were stored in the very second in which learning ended and were still judged against the threshold of the bundle. The browser reported no script error and no failed request during the run.

![Figure 14.3 Monitoring page during the learning period, upper part](../figures/screenshots/19-monitoring-learning-upper.png)

Figure 14.3 shows the page 25 seconds into the learning period. The live card counts down the remaining time and locks the attack buttons. Every window is still flagged, because the limits do not exist yet, and the page marks the anomaly rate and the number of suspected attacks as pending. The classifier named the flagged windows of the learning period DDOS (324), MALWARE (159), MITM (4) and RECON (3). These names belong to normal simulated traffic and are therefore wrong; they illustrate why the threshold of the bundle alone is not usable for captured traffic.

![Figure 14.4 Monitoring page 54 seconds after the end of learning, upper part](../figures/screenshots/21-monitoring-normal-upper.png)

Figure 14.4 shows the page after learning. The live card reads "Monitoring" with five learned pairs, and the latest 60 windows are all judged normal.

![Figure 14.5 Monitoring page during the simulated port scan, upper part](../figures/screenshots/23-monitoring-attack-upper.png)

![Figure 14.6 Monitoring page during the simulated port scan, lower part with the device cards](../figures/screenshots/24-monitoring-attack-lower.png)

Figures 14.5 and 14.6 show the page during the port scan. A note under the live card names the attacker, the target and the remaining time. The traffic breakdown shows red segments for suspected attacks, the chart of packets per device shows the sudden rise of the packets sent by the gateway, which answers every probe, and a ninth device card, compromised-device, has appeared with the status "Suspected attack".

## 14.7 What the run shows and what it does not show

The run supports four statements.

1. The live path works from the button to the stored record: capture, windows, features, two-stage decision, storage and display.
2. After the learning period the normal traffic of the simulated devices was judged normal: 221 of 223 windows, and all of them once the limits were in force.
3. The traffic of a device that was not present during learning was flagged without exception: 90 of 90 windows, with reconstruction errors between 1,010 and 1,962 against the threshold 0.7122.
4. The other devices were not affected by the attack: their 82 windows during and after the scan were judged normal.

It also shows two weaknesses.

1. **The category names are approximate.** The classifier named 88 of the 90 scan windows DOS, one DDOS and one RECON, with confidences between 91.7 and 100 per cent. The simulator describes this traffic as resembling RECON. The classifier was trained on the port scans of the dataset, which were produced by other tools on other devices, and it sees a burst of short connection attempts as a flood. The detection that something is wrong was reliable in this run; the name of the attack was not.
2. **The capture falls behind under load.** The scan ended at 14:04:47, and windows from the attacker were still being stored at 14:05:02. The earlier acceptance run recorded the same effect more strongly for the flooding attacks: windows of a UDP flood were still being stored 69 seconds after the flood had ended, and stopping the test took 21 seconds.

The run does not show anything about real IIoT devices, real attack tools or a network with many devices, and one run is not a statistical evaluation.

## 14.8 Capture on a real adapter

The only capture on a physical adapter that is recorded in the project is the one that the project owner made on the wireless adapter of the project computer on the morning of 13 December 2026 (Section 13.10). It contained the traffic of that computer with servers on the internet and with multicast addresses of the local network. Before the learning period ended, 58 of 935 windows had been judged normal; in the 64 seconds after it, 307 of 313. No attack was carried out on that network, so this capture says nothing about detection.

The demonstration that the client document asks for, a capture in an authorised IIoT test network with benign and replayed attack traffic, has not been carried out. It is listed as an open requirement in the requirement traceability matrix (`docs/requirements-traceability.md`) and as the first recommendation of Chapter 23.

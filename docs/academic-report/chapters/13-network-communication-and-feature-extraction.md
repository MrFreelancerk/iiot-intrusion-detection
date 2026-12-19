# Chapter 13. Network Communication and Feature Extraction

## 13.1 Purpose of this chapter

The models of this project never see a packet. They see 25 numbers that summarise a small group of packets. To understand what these numbers mean, and where their limits lie, a few fundamentals of network communication are needed. The first sections explain them briefly; the later sections describe how the application captures packets and converts them into feature records, and how well the result agrees with the training data.

## 13.2 Addresses, ports and network interfaces

An **IP address** identifies a device in a network, for example 192.168.1.20. Version 4 addresses consist of four numbers from 0 to 255. Addresses that begin with 127 are loopback addresses: they never leave the computer and are used when programs on the same machine talk to each other.

A **port** is a number from 0 to 65,535 that identifies a program or service on a device. A web server usually listens on port 80 or 443, a name server on port 53. A connection is described by the source address and port and the destination address and port.

A **network interface** is the connection of a computer to a network: a wireless adapter, an Ethernet adapter or the loopback adapter. A capture always takes place on one chosen interface, and only packets that pass this interface can be seen.

## 13.3 Packets, headers, payloads and protocols

Data travel through a network in small units called **packets**. A packet has **headers**, which carry the control information, and a **payload**, which carries the content. The headers are nested. The IP header holds the source and destination address, a protocol number that says what follows, and the time-to-live value, a counter that every router lowers by one. The next header belongs to the transport protocol.

1. **TCP**, the Transmission Control Protocol, has the protocol number 6. It sets up a connection, numbers the data and repeats lost parts. Its header carries the two ports and flags that control the connection: SYN opens it, ACK acknowledges data, PSH asks for immediate delivery, FIN closes it and RST aborts it.
2. **UDP**, the User Datagram Protocol, has the protocol number 17. It sends single messages without a connection and without repetition. It is used where speed matters more than completeness, for example for video and for name lookups.
3. **ICMP**, protocol number 1, carries control messages such as the echo request of the ping command.
4. **ARP**, the Address Resolution Protocol, finds the hardware address that belongs to an IP address in the local network. It is not carried inside IP.
5. **HTTP**, the Hypertext Transfer Protocol, is an application protocol that runs on top of TCP. A client sends a request and the server answers with a response. HTTPS is the encrypted form.

The application reads only header fields and the length of each packet. It never reads or stores a payload.

## 13.4 Sensor measurements and network traffic characteristics

The two kinds of data must be kept apart. A sensor measurement is what a device reports about the physical world: a temperature of 71.3 degrees, a valve position, a video frame. It is the payload of a packet. A network traffic characteristic describes how the device communicates: how many packets it sends per second, how large they are, which protocol and which flags they use.

This project analyses traffic characteristics only. An attacker who floods a gateway, scans its ports or redirects traffic changes the traffic characteristics, and this is what the models can notice. A device that sends a false temperature in an otherwise normal packet does not change them and cannot be detected by this system. The simulated temperature sensor of Chapter 14 illustrates the point: its readings are random numbers, and what the detector analyses is the rhythm and size of its packets.

## 13.5 Packet capture in the application

Packets are captured with the Python library Scapy [38]. The class `PacketCapture` in `backend/detection/packet_capture.py` starts an `AsyncSniffer`, which receives packets in a background thread and calls a function for each of them. Scapy is imported only when a capture starts, so the application also starts on a computer without capture support.

Table 13.1 summarises the configuration of the capture.

**Table 13.1** Capture configuration of the application

| Aspect | Implementation |
|---|---|
| Capture library | Scapy 2.8.0, class `AsyncSniffer` |
| Driver | Npcap on Windows [39]; libpcap on Linux |
| Permission | Linux: root or the capability CAP_NET_RAW. Windows: Npcap installed; an administrator terminal if the adapter is not visible otherwise |
| Authorisation | The server must be started with `IIOT_CAPTURE_AUTHORIZED=true`; otherwise a start request is refused with status 403 |
| Interfaces | Every interface that Scapy lists: identifier, friendly name, description and address. The page offers them in a selection list |
| Capture filter | `ip or arp`, without TCP packets of the port of the application itself, so that the dashboard does not analyse its own web traffic |
| Packets used | IPv4 and ARP. IPv6 packets are not analysed |
| Window | 10 packets (`IIOT_CAPTURE_WINDOW`) or 5 seconds (`IIOT_CAPTURE_WINDOW_SECONDS`), whichever comes first |
| Grouping | Per pair of addresses (`IIOT_CAPTURE_GROUPING=conversation`); the alternative `interface` windows consecutive packets regardless of their addresses |
| Stored data | Feature values and addresses of each window. Packets are not stored |

An interface is treated as a loopback interface when its address begins with 127 or its name or description says so. Windows captured on a loopback interface are stored with the origin `simulated`, all others with the origin `network`. The dashboard keeps the two apart.

## 13.6 From packets to windows

The function `summarise_packet` reduces every captured packet to a small record: capture time, source and destination address, protocol number and name, total length, header length, time to live, ports and TCP flags. An ARP packet receives the protocol number 0.

On a real network several devices communicate at the same time and their packets arrive mixed. A window of ten consecutive packets would therefore blend unrelated devices. The application sorts the packets into **conversations** first. A conversation is identified by its two addresses in a fixed order, so both directions belong to the same conversation. Each conversation fills its own window. Figure 7.7 in Chapter 7 shows the procedure.

A window is closed and passed on when it holds ten packets or when five seconds have passed since its first packet. A background loop additionally closes the partial windows of quiet devices every half second once they are five seconds old. Without this rule the last packets of a device that sends rarely would wait in memory indefinitely. At most 512 conversations are kept; beyond that, the one that has been silent longest is closed and forgotten.

Every window is attributed to a source device and a destination device. The source is the device that started the conversation: the sender of the first packet, or, if a TCP connection attempt (SYN without ACK) is seen in the first window, the sender of that attempt. The second rule was added because a loopback adapter can deliver the refusal of a connection before the attempt it answers.

In the terms of this document a **window** is this group of at most ten packets. The monitoring page calls it a packet batch. One window produces exactly one feature record and one stored detection.

## 13.7 Feature definitions of the live extractor

The function `extract_features` in `backend/detection/feature_extraction.py` computes all 46 dataset columns for a window. Table 13.2 gives the computation of the 25 columns that the installed models read. The order of the features is not taken from this table but from the feature schema of the bundle: the function `to_schema` arranges the values in the saved order and stops with an error if a name is missing.

**Table 13.2** Computation of the 25 model features from one window

| Feature | Computation in the live extractor | Unit |
|---|---|---|
| `Protocol Type` | IP protocol number of the first packet of the window; 0 for ARP | protocol number |
| `Duration` | Mean of the time-to-live fields of the packets; 0 for ARP packets | hops |
| `Rate` | Number of packets divided by the time between the first and the last packet; 0 when that time is 0 | packets per second |
| `fin_flag_number`, `syn_flag_number`, `rst_flag_number`, `psh_flag_number`, `ack_flag_number` | 1 when at least one packet of the window carries the TCP flag, otherwise 0 | 0 or 1 |
| `HTTP`, `HTTPS`, `DNS`, `SMTP`, `SSH` | Share of packets whose source or destination port is 80, 443, 53, 25 or 22 | share, 0 to 1 |
| `DHCP` | Share of packets whose source or destination port is 67 or 68 | share, 0 to 1 |
| `TCP`, `UDP`, `ICMP` | Share of packets with the IP protocol number 6, 17 or 1 | share, 0 to 1 |
| `ARP` | Share of ARP packets | share, 0 to 1 |
| `IPv` | Share of packets that are not ARP | share, 0 to 1 |
| `Tot sum` | Sum of the packet lengths | bytes |
| `Min`, `Max` | Smallest and largest packet length | bytes |
| `AVG` | Mean packet length | bytes |
| `Std` | Population standard deviation of the packet lengths | bytes |
| `Tot size` | Mean packet length, the same value as `AVG` | bytes |

Some quantities that are often named in connection with traffic analysis deserve a remark, because the extractor computes them but the installed models do not read all of them.

1. **Packet count.** The column `Number` is the number of packets of the window. It is 10 for every full window and was removed as a model input.
2. **Packet size.** The length of each packet in bytes, including its headers, is the basis of `Tot sum`, `Min`, `Max`, `AVG`, `Std` and `Tot size`, which the models read.
3. **Communication duration.** The column `flow_duration` is the time between the first and the last packet of the window in seconds. It was removed as a model input; the models read the related quantity `Rate`.
4. **Traffic rate.** `Rate` is the number of packets divided by that time span, as equation 13.1 states.
5. **Interarrival time.** The column `IAT` is computed as the mean time between consecutive packets in microseconds. In the training data this column follows the class label (Section 8.6), so it was removed as a model input.
6. **Protocol indicators.** The columns named after protocols state which share of the packets of the window uses the protocol or its well-known port.

$$ \text{Rate} = \frac{n}{t_n - t_1} \tag{13.1} $$

In equation 13.1, $n$ is the number of packets of the window and $t_1$ and $t_n$ are the capture times of its first and last packet in seconds.

## 13.8 Worked example: from ten packets to feature values

The following example is illustrative: the ten packets were written by hand for this document. The feature values, however, were computed from them with the function `extract_features` of the application, so the example shows exactly what the application would compute. A sensor with the address 192.168.1.20 opens a TCP connection to a gateway with the address 192.168.1.1 on port 8883, sends two readings and closes the connection.

Table 13.3 lists the ten packets of this window, and Table 13.4 gives the feature values that the application computes from them.

**Table 13.3** The ten packets of the illustrative window

| Packet | Time in seconds | Direction | TCP flags | Length in bytes | Time to live |
|---|---|---|---|---|---|
| 1 | 0.00 | sensor to gateway | SYN | 66 | 64 |
| 2 | 0.01 | gateway to sensor | SYN, ACK | 66 | 64 |
| 3 | 0.02 | sensor to gateway | ACK | 54 | 64 |
| 4 | 0.10 | sensor to gateway | ACK, PSH | 120 | 64 |
| 5 | 0.11 | gateway to sensor | ACK | 54 | 64 |
| 6 | 0.50 | sensor to gateway | ACK, PSH | 120 | 64 |
| 7 | 0.51 | gateway to sensor | ACK | 54 | 64 |
| 8 | 0.88 | sensor to gateway | ACK, FIN | 54 | 64 |
| 9 | 0.89 | gateway to sensor | ACK, FIN | 54 | 64 |
| 10 | 0.90 | sensor to gateway | ACK | 54 | 64 |

**Table 13.4** Feature values computed by the application for the illustrative window

| Feature | Computation | Value |
|---|---|---|
| `Protocol Type` | Protocol number of the first packet | 6 (TCP) |
| `Duration` | Mean time to live of the ten packets | 64 |
| `Rate` | 10 packets divided by 0.90 seconds | 11.11 packets per second |
| `fin_flag_number`, `syn_flag_number`, `psh_flag_number`, `ack_flag_number` | At least one packet carries the flag | 1 each |
| `rst_flag_number` | No packet carries the flag | 0 |
| `TCP` | Share of TCP packets | 1 |
| `UDP`, `ICMP`, `ARP` | Share of packets of these protocols | 0 each |
| `IPv` | Share of packets that are not ARP | 1 |
| `HTTP`, `HTTPS`, `DNS`, `SMTP`, `SSH`, `DHCP` | Share of packets on the well-known port; port 8883 is none of them | 0 each |
| `Tot sum` | 66 + 66 + 54 + 120 + 54 + 120 + 54 + 54 + 54 + 54 | 696 bytes |
| `Min` | Smallest packet length | 54 bytes |
| `Max` | Largest packet length | 120 bytes |
| `AVG` and `Tot size` | 696 divided by 10 | 69.6 bytes |
| `Std` | Population standard deviation of the ten lengths: the square root of 656.64 | 25.62 bytes |

The window is attributed to the sensor as the source and the gateway as the destination, because the sensor sent the connection attempt. The record of 25 values then passes through the transformation and the scaler of Chapter 9 and through the two models.

## 13.9 Does live feature extraction match the training representation?

This question decides whether predictions for captured traffic are meaningful, and the project investigated it by measurement. The answer is: partly. The differences are documented here without softening.

### 13.9.1 Comparison with the published extractor on one capture file

A research script used during development, which is not part of the delivered package, reads a packet file of the dataset, replays every IPv4 and ARP packet through `summarise_packet`, forms windows of ten consecutive packets, runs `extract_features` and compares the result window by window with the CSV file that the dataset authors published for the same packet file. The recorded run used the file `Recon-PingSweep.pcap` with 22,943 packets, of which 22,619 were used, and compared 2,261 windows. A value counts as matching when it agrees within a tolerance of one part in a billion. The result was recorded on the development computer.

Of the 39 columns of the published file, 26 matched, 12 differed and one has no counterpart in the live extractor. For the 25 model features the result is: 18 match and 7 differ. Table 13.5 lists the seven.

**Table 13.5** Model features that differ between the live extractor and the published file

| Feature | Mean in the published file | Mean of the live extractor | Windows with equal values in per cent | Cause |
|---|---|---|---|---|
| `Protocol Type` | 6.5515 | 7.3295 | 77.6 | The extractor uses the first packet; the published value behaves as an average over the window |
| `fin_flag_number` | 0.0410 | 0.3043 | 69.6 | Any-packet rule against a share of packets |
| `syn_flag_number` | 0.0448 | 0.3078 | 69.2 | Any-packet rule against a share of packets |
| `rst_flag_number` | 0.0024 | 0.0168 | 98.3 | Any-packet rule against a share of packets |
| `psh_flag_number` | 0.1699 | 0.7134 | 28.7 | Any-packet rule against a share of packets |
| `ack_flag_number` | 0.6281 | 0.9337 | 24.2 | Any-packet rule against a share of packets |
| `Std` | 303.2044 | 287.6449 | 3.2 | Population formula against sample formula; the ratio 0.9487 is the square root of 0.9 |

Two remarks limit this evidence. The comparison covers one capture file of one attack type. The stored result was produced with an earlier version of the extractor: it still shows the column `LLC` as 0, whereas the present code sets it equal to `IPv`. The comparison should be repeated with the present code before the report is finalised (Part C of the viva guide, `Viva-Guide.pdf`). The text at the top of `feature_extraction.py` still states that the comparison is open, which contradicts the stored result file.

### 13.9.2 Effect on captured traffic with the threshold of the bundle

The practical test was carried out on 13 December 2026 with the installed bundle and is recorded in `docs/live-feature-diagnosis.md` and `evidence/live_feature_diagnosis_final-03_normal_only.json`. The normal traffic of the four simulated devices was captured for 45 seconds, which gave 108 full windows. Table 13.6 shows the result.

**Table 13.6** Normal simulated traffic judged with the threshold of the bundle (0.7122)

| Device | Windows | Median reconstruction error | Multiple of the threshold | Windows judged normal |
|---|---|---|---|---|
| camera (UDP) | 39 | 2.06 | 2.9 | 0 |
| temperature-sensor (TCP) | 18 | 3.43 | 4.8 | 0 |
| plc-controller (TCP) | 35 | 7.10 | 10 | 0 |
| operator-panel (HTTP) | 16 | 1,170 | 1,640 | 0 |
| All four devices | 108 | 3.56 | 5.0 | 0 |

Not one normal window was judged normal. The classifier named the 108 windows DDOS (69) and MALWARE (39). Four causes were measured.

1. **Flag columns.** The extractor sets a flag column to 1 when any packet of the window carries the flag. In the dataset records the flag columns do not follow this rule. The operator panel opens a new HTTP connection for every request, so nearly every one of its windows contains a SYN and a FIN, and these two columns alone raise its error above 900.
2. **Frame length on the loopback adapter.** A loopback frame has a header of 4 bytes where an Ethernet frame has 14. The smallest TCP packet is therefore 44 bytes in the test environment and 54 bytes in the dataset, which shifts the feature `Min`.
3. **Strictness of the normalised error.** A feature that the autoencoder rebuilds almost exactly in benign dataset records counts up to a thousand times more when it deviates (Section 10.6). This property separates the attack categories of the dataset best and makes small mismatches expensive.
4. **Different normal traffic.** The benign records of the dataset are, for example, HTTPS traffic with mean packet sizes of several hundred bytes at about 60 packets per second. The simulated devices send packets of about 89 bytes at about 10 packets per second. Even with identical feature definitions this traffic is not the traffic the autoencoder learned.

For comparison, with the earlier bundle that read all 46 columns the median error of normal windows was 336 times its threshold. The reduction to 25 reproducible columns brought the factor down to 5, which is a large improvement and still not sufficient.

### 13.9.3 Conclusion on compatibility

The names and the order of the features are identical in training and in live monitoring, and the preprocessing is the same code. The values of 18 of the 25 features were reproduced exactly on the examined capture file. Seven features are computed differently, and the normal traffic of a local network differs from the benign traffic of the dataset. Predictions for captured traffic are therefore an experimental representation, and the monitoring page labels them as experimental live predictions. The application does not claim that live traffic is in the verified training format.

## 13.10 Limits learned from the monitored network

Because the threshold of the bundle did not fit captured traffic, the application was extended so that it can learn what is normal for the network it monitors. The module `backend/detection/local_baseline.py` implements the method, and Figure 13.1 shows it.

![Figure 13.1 Learning of limits for normal traffic](../diagrams/png/22-learned-limits-workflow.png)

When a capture is started from the monitoring page, a learning period of 180 seconds begins; periods from 30 to 900 seconds are accepted. During this time every window is still judged and stored as before, and its reconstruction error is recorded under its pair of addresses. When the period ends, every pair with at least five windows receives a limit

$$ \ell = \max\left( \tau ,\; 1.5 \cdot q_{99} \right) \tag{13.2} $$

where $\tau$ is the threshold of the bundle and $q_{99}$ the 99th percentile of the errors of the pair during learning. From then on a window of a learned pair is an anomaly when its error is strictly above the limit of its pair. A pair that was not learned, for example because a device was not present, keeps the threshold of the bundle and is therefore judged strictly. A limit is never below the threshold of the bundle. The limits are stored in the file `live_baseline.json` next to the database together with the identity of the model, and they are ignored as soon as another bundle is installed. Only live monitoring uses them; file analysis and the benchmark results are not affected.

**Table 13.7** Limits learned in the documented run of the test environment (13 December 2026, 14:00 to 14:03 IST)

| Pair of devices | Windows during learning | Median error | 99th percentile | Learned limit |
|---|---|---|---|---|
| other programs of the computer (127.0.0.1) | 55 | 3.085 | 926.030 | 1389.045 |
| gateway and temperature-sensor | 70 | 3.433 | 3.576 | 5.363 |
| gateway and plc-controller | 141 | 7.104 | 7.106 | 10.659 |
| gateway and camera | 159 | 1.945 | 3.261 | 4.891 |
| gateway and operator-panel | 64 | 1170.109 | 1171.202 | 1756.804 |

Three further pairs, traffic of the computer itself to a broadcast address and to two multicast addresses, were seen only once each and received no limit. For the pair of gateway and camera, 1.5 times 3.261 gives the limit 4.891.

![Figure 13.2 Panel "Learned limits" of the monitoring page after the documented run](../figures/screenshots/28-monitoring-learned-limits.png)

Figure 13.2 shows how the page presents the same limits. The effect was measured in an acceptance run that is recorded in `evidence/local_baseline_acceptance_final-03.json`: after learning, the application judged 590 of 594 windows of normal traffic of the four simulated devices as normal and flagged all 513 windows that came from the address of the simulated attacker. Before learning it had judged none of 49 windows as normal. In a capture on the wireless adapter of the project computer, 307 of 313 windows were judged normal in the 64 seconds after learning; no attack was run on that network. The run made for this document confirmed the behaviour (Section 14.7).

The method has consequences that the page states as well.

1. "Normal" now means "like the traffic of this pair during the learning period". An attack that is running during learning is learned as normal.
2. A device whose ordinary traffic already receives very high errors gets a high limit. The operator panel has the limit 1,756.8, so an attack from this device with a lower error would be missed.
3. The learned limits replace the threshold only. The classifier is unchanged, and its category names for captured traffic remain approximate (Section 14.7).
4. The method was tested with simulated devices and on one wireless network. It was not tested with industrial devices.

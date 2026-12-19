# Dataset Feature Dictionary

The 46 numerical columns of CICIoT2023 and the 25 that the installed models read. Chapter, section, table and figure numbers such as Section 8.6 refer to the project report, `docs/academic-report/Academic-Project-Reference.pdf`.

## 1. Reading the dictionary

Table 1 lists the 46 numerical columns of the dataset in the order of the CSV files. All columns are numbers and are read by the project as 32-bit floating point values; the target is the text column `label` with 34 values (Table 8.2). The table has the following columns.

1. **Description** is the short description published by the authors of the dataset [1], as stored in the configuration cell of the training notebook and in the feature schema of the model bundle.
2. **Unit** is given where the project verified it or where it follows from the audited values. "Not verified" means that the project could not establish the unit. The ranges of the removed columns were not audited.
3. **Purpose** states in one phrase what the column tells a detector. These phrases are explanations written for this document and are not taken from the dataset paper.
4. **Use** states whether the installed bundle `final-03` reads the column, with its position in the input vector, or the recorded reason for its removal.

Section 8.6 lists the columns whose actual values differ from what their names suggest, and Section 13.7 gives the exact computation of the 25 model inputs in the live extractor.

## 2. Dictionary

**Table 1** Feature dictionary of the 46 dataset columns

| No. | Column | Description published with the dataset | Unit | Purpose for detection | Use in the installed models |
|---|---|---|---|---|---|
| 1 | `flow_duration` | Packet flow duration | seconds, by observation | Length of the window in time | Removed: not reproducible from a packet window |
| 2 | `Header_Length` | Header length | not verified | Size of the packet headers | Removed: not reproducible from a packet window |
| 3 | `Protocol Type` | Numeric protocol code | protocol number | Which transport protocol dominates the window | Model input 1 |
| 4 | `Duration` | IP time to live | hops (time to live) | Distance and operating system of the sender; verified to be the time-to-live field | Model input 2 |
| 5 | `Rate` | Flow packet rate | packets per second | Intensity of the traffic; floods have very high rates | Model input 3 |
| 6 | `Srate` | Outbound packet rate | packets per second | Intensity in the outbound direction | Removed: repeats Rate |
| 7 | `Drate` | Inbound packet rate | packets per second | Intensity in the inbound direction | Removed: nearly constant in the training data |
| 8 | `fin_flag_number` | TCP FIN flag value | 0 to 1 | Closing of connections | Model input 4 |
| 9 | `syn_flag_number` | TCP SYN flag value | 0 to 1 | Opening of connections; scans and SYN floods raise it | Model input 5 |
| 10 | `rst_flag_number` | TCP RST flag value | 0 to 1 | Refused or aborted connections; scans raise it | Model input 6 |
| 11 | `psh_flag_number` | TCP PSH flag value | 0 to 1 | Delivery of application data | Model input 7 |
| 12 | `ack_flag_number` | TCP ACK flag value | 0 to 1 | Acknowledged, established traffic | Model input 8 |
| 13 | `ece_flag_number` | TCP ECE flag value | 0 to 1 | Congestion notification | Removed: nearly constant in the training data |
| 14 | `cwr_flag_number` | TCP CWR flag value | 0 to 1 | Congestion notification | Removed: nearly constant in the training data |
| 15 | `ack_count` | Count of packets with TCP ACK set | packets | Number of acknowledging packets | Removed: not reproducible from a packet window |
| 16 | `syn_count` | Count of packets with TCP SYN set | packets | Number of connection attempts | Removed: not reproducible from a packet window |
| 17 | `fin_count` | Count of packets with TCP FIN set | packets | Number of closing packets | Removed: not reproducible from a packet window |
| 18 | `urg_count` | Count of packets with TCP URG set | packets | Number of urgent packets | Removed: not reproducible from a packet window |
| 19 | `rst_count` | Count of packets with TCP RST set | packets | Number of reset packets | Removed: not reproducible from a packet window |
| 20 | `HTTP` | Indicator for HTTP | 0 to 1 | Web traffic on port 80 | Model input 9 |
| 21 | `HTTPS` | Indicator for HTTPS | 0 to 1 | Encrypted web traffic on port 443 | Model input 10 |
| 22 | `DNS` | Indicator for DNS | 0 to 1 | Name lookups on port 53 | Model input 11 |
| 23 | `Telnet` | Indicator for Telnet | 0 to 1 | Remote terminal on port 23 | Removed: constant in the training data |
| 24 | `SMTP` | Indicator for SMTP | 0 to 1 | Mail transfer on port 25 | Model input 12 |
| 25 | `SSH` | Indicator for SSH | 0 to 1 | Secure shell on port 22 | Model input 13 |
| 26 | `IRC` | Indicator for IRC | 0 to 1 | Chat protocol on port 6667 | Removed: constant in the training data |
| 27 | `TCP` | Indicator for TCP | 0 to 1 | Share of TCP traffic | Model input 14 |
| 28 | `UDP` | Indicator for UDP | 0 to 1 | Share of UDP traffic | Model input 15 |
| 29 | `DHCP` | Indicator for DHCP | 0 to 1 | Address assignment on ports 67 and 68 | Model input 16 |
| 30 | `ARP` | Indicator for ARP | 0 to 1 | Address resolution; spoofing raises it | Model input 17 |
| 31 | `ICMP` | Indicator for ICMP | 0 to 1 | Control messages; ping floods raise it | Model input 18 |
| 32 | `IPv` | Indicator for IPv | 0 to 1 | Share of IP packets | Model input 19 |
| 33 | `LLC` | Indicator for LLC | 0 to 1 | Link layer indicator | Removed: repeats IPv |
| 34 | `Tot sum` | Sum of flow packet lengths | bytes | Volume of the window | Model input 20 |
| 35 | `Min` | Minimum flow packet length | bytes | Smallest packet | Model input 21 |
| 36 | `Max` | Maximum flow packet length | bytes | Largest packet | Model input 22 |
| 37 | `AVG` | Mean flow packet length | bytes | Typical packet size | Model input 23 |
| 38 | `Std` | Standard deviation of flow packet lengths | bytes | Variation of the packet size; floods of identical packets give 0 | Model input 24 |
| 39 | `Tot size` | Packet length | bytes | Packet length; equals the mean length in the live extractor | Model input 25 |
| 40 | `IAT` | Elapsed time since previous packet | not verified | Time between packets | Removed: follows the class label instead of the traffic |
| 41 | `Number` | Flow packet count | packets | Number of packets of the window | Removed: not reproducible from a packet window |
| 42 | `Magnitue` | Square root of summed directional mean packet lengths | derived from bytes | Combined mean packet size of both directions | Removed: function of AVG |
| 43 | `Radius` | Square root of summed directional packet-length variances | derived from bytes | Combined variation of packet size of both directions | Removed: function of Std |
| 44 | `Covariance` | Covariance of directional packet lengths | derived from bytes | Joint variation of the packet sizes of both directions | Removed: not reproducible from a packet window |
| 45 | `Variance` | Ratio of directional packet-length variances | ratio | Ratio of the variations of the two directions | Removed: not reproducible from a packet window |
| 46 | `Weight` | Product of incoming and outgoing packet counts | packets squared | Product of the packet counts of both directions | Removed: not reproducible from a packet window |

## 3. Model input vector

The installed models receive the following 25 columns in exactly this order, which is stored in `feature_schema.json`: `Protocol Type`, `Duration`, `Rate`, `fin_flag_number`, `syn_flag_number`, `rst_flag_number`, `psh_flag_number`, `ack_flag_number`, `HTTP`, `HTTPS`, `DNS`, `SMTP`, `SSH`, `TCP`, `UDP`, `DHCP`, `ARP`, `ICMP`, `IPv`, `Tot sum`, `Min`, `Max`, `AVG`, `Std`, `Tot size`.

An uploaded CSV file must contain these 25 column names. It may contain the other 21 columns of the dataset and a label column; they are ignored. The optional columns `source_ip`, `destination_ip` and `protocol` are stored with the predictions when they are present.

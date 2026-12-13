# Chapter 17. Dashboard Analytics and Visualization

## 17.1 Two kinds of numbers

The application shows two kinds of numbers, and they must not be confused.

**Model evaluation metrics** state how often the models were right. They can only be computed where the true label of every record is known, which is the case for the held-out test records of the dataset. They are fixed for a given model bundle and are shown on the page Model Evaluation (Chapter 19).

**Operational monitoring statistics** count what the detector said about the records it has analysed: how many it judged normal, how many it flagged and which categories it named. For captured traffic nobody knows the true label, so these counts say nothing about correctness. They change with every new record and are shown on the dashboard and on the monitoring page.

A dashboard that reports "97 per cent anomalies" therefore does not report an accuracy of 97 per cent, nor that 97 per cent of the traffic was malicious. It reports that the detector flagged 97 per cent of the stored records. The source code of the dashboard states this separation in its first comment, and no evaluation metric appears on the dashboard.

## 17.2 Terms used on the pages

The operational pages count several different things, and the terms for them are easily confused. Table 17.1 defines the terms as this document uses them.

**Table 17.1** Terms of the operational pages

| Term | Meaning in this application |
|---|---|
| Captured packet | One IPv4 or ARP packet received from the capture driver. Packets are counted and summarised but not stored |
| Window, or packet batch | Up to ten packets of one pair of addresses, or fewer when five seconds have passed. The unit that is judged in live monitoring |
| Network flow | All packets of one connection. The application does not reconstruct flows. Its windows are per pair of addresses, not per connection, and one long connection yields many windows |
| Analysed record | One feature record that passed through the two-stage rule: one window, or one row of an uploaded file |
| Detection | The stored result of one analysed record. Every analysed record is stored as a detection, the normal ones included |
| Flagged record, or anomaly | A detection with the traffic status ANOMALY: a suspected attack or an unclassified anomaly |
| Suspected attack | A flagged record to which the classifier assigned an attack category |
| Unclassified anomaly | A flagged record that the classifier assigned to BENIGN |
| Attack event | A group of suspected attacks of the same category from the same source in which consecutive records are at most 60 seconds apart |
| Security alert | A message in the browser that summarises the new anomalies of one poll (Chapter 18). Alerts are not stored on the server |

The counts therefore form a chain: many packets give fewer windows, every window gives one detection, some detections are flagged, the flagged ones are grouped into fewer attack events, and the alerts summarise what is new. In the documented run, 8,352 packets had been captured when the test was stopped, 842 windows were stored, and the 90 flagged windows of the port scan reached the operator as a series of summarising alerts.

## 17.3 Scope of the dashboard

Every figure of the dashboard refers to the same selection of records, which the operator sets with two controls: the source (all sources, CSV upload, live capture, simulated) and the period (last hour, last 24 hours, all time). Captures of the loopback test environment count as "simulated" and never as "live capture". A line under the heading repeats the selection in words, for example "Showing simulated devices (test), all time". The request `GET /api/dashboard` delivers all figures for one selection in one answer, and the page repeats it every 5 seconds.

![Figure 17.1 Dashboard restricted to the simulated source, upper part](../figures/screenshots/05-dashboard-simulated-upper.png)

![Figure 17.2 Dashboard restricted to the simulated source, lower part](../figures/screenshots/06-dashboard-simulated-lower.png)

Figures 17.1 and 17.2 show the dashboard for the source "Simulated" over all time, after the documented run. The examples in the following sections are read from these two figures.

## 17.4 Key figures of the dashboard

**Table 17.2** The six key figures of the dashboard

| Card | Purpose | Calculation | Source fields | Unit |
|---|---|---|---|---|
| Devices observed | Size of the monitored network as far as it is visible | Number of different local addresses that occur as source or destination of a record. Local means private, loopback or link-local; multicast and broadcast addresses and internet hosts are not counted | `source_ip`, `destination_ip` | Devices |
| Records analyzed | Amount of work done by the detector | Number of detections in the selection; the second line gives the normal and the flagged part | `traffic_status` | Records |
| Detected attack events | Number of separate attack episodes, so that one long attack is not counted hundreds of times | Suspected attacks are ordered by time; a record starts a new event when no record of the same category from the same source lies within the preceding 60 seconds. For file rows without a source address the batch takes the place of the source | `traffic_status`, `predicted_category`, `source_ip`, `detected_at` | Events |
| Unclassified anomalies | Records that need a human decision | Number of detections with status ANOMALY and category BENIGN | `traffic_status`, `predicted_category` | Records |
| Affected devices | Devices that appear in flagged traffic | Number of local addresses that occur as source or destination of at least one flagged record | `traffic_status`, `source_ip`, `destination_ip` | Devices |
| Anomaly rate | Share of the analysed records that were flagged | Equation 17.1 | `traffic_status` | Per cent |

$$ \text{anomaly~rate} = \frac{\text{flagged~records}}{\text{records~analysed}} \times 100 \tag{17.1} $$

The second line of the first card states how many of the observed devices were the source of at least one suspected attack. The second line of the third card states from how many attack records the events were formed.

In Figure 17.1 the selection holds 11,210 records, of which 259 are normal and 10,951 flagged, which gives the anomaly rate of 97.69 per cent. The 10,877 attack records form 172 attack events, 74 records are unclassified anomalies, and 15 local addresses were observed, all of which occur in flagged traffic.

These particular numbers need the right interpretation. The simulated records were collected over several days of development. Most of them were stored before the learned limits existed or during learning periods, when every window of normal simulated traffic was flagged (Section 13.9). The high rate describes the history of the test database, not the state of a network. For a demonstration the database should be empty at the start, or the period "Last hour" should be selected. The card "Affected devices" likewise states an association only: a device that was the target of an attack is as much "affected" as its source, and the title of the neighbouring chart says "Association only".

## 17.5 Charts and lists of the dashboard

Table 17.3 describes the six charts and lists of the dashboard with their axes, their data and their use.

**Table 17.3** Charts and lists of the dashboard

| Element | Chart type | Horizontal axis | Vertical axis | Data and aggregation | Use |
|---|---|---|---|---|---|
| Network activity over time | Line with filled area | Time in IST, in buckets | Records analysed per bucket | All detections of the selection, counted per bucket. Bucket width: 5 minutes for the last hour, 1 hour for the last 24 hours; for all time the smallest of 5 minutes, 1 hour, 1 day and 1 week that needs at most 60 buckets | Shows when the detector was busy |
| Detection outcomes | Horizontal bars with three tiles | Number of records | Normal, unclassified anomaly, attack | The three outcomes are mutually exclusive and add up to all records. The tiles repeat count and share | Shows the composition of the selection |
| Suspicious activity trend | Stacked bars | Time in IST, same buckets as above | Flagged records per bucket | Classified attacks and unclassified anomalies, stacked | Shows when flagged records occurred |
| Detected attack categories | Horizontal bars | Number of records | Category | Suspected attacks counted per predicted category, largest first | Shows which categories the classifier named |
| Most affected devices | Horizontal bars | Number of flagged records | Local address | The ten local addresses that occur most often in flagged records, as source or as destination | Points to the devices to look at first |
| Recent detection alerts | List | | | The ten newest flagged records of the selection, with a filter for all, attacks or unclassified. Each entry shows the category, the addresses, the protocol, the confidence, the kind of source, the batch and the time | Entry point to the investigation; "View all detections" opens the detection page |

The time on the horizontal axes is the processing time, the moment at which the detector analysed the record. For a captured window this is within seconds of the traffic. For an uploaded file it is the time of the upload, not the time at which the traffic of the file was recorded.

In Figure 17.1 the activity chart uses buckets of one hour and shows the test sessions of 11 to 13 December as separate peaks; the largest one, about 7,000 records, belongs to the morning of 13 December. The outcome chart shows 259 normal records (2.3 per cent), 74 unclassified anomalies (0.7 per cent) and 10,877 attacks (97.0 per cent). In Figure 17.2 the category chart is led by MITM (4,765 records), MALWARE (3,381) and DDOS (1,986). These are the names that the classifier gave to simulated traffic, most of it normal, which again shows that its category names for captured traffic are approximate. The chart of affected devices is led by the gateway 127.0.10.1, because every simulated conversation involves it. The alert list shows the windows of the port scan of the documented run with the source 127.0.10.66.

## 17.6 Key figures and charts of the monitoring page

The monitoring page describes one capture and the most recent windows. Its figures have a short horizon by design: they answer the question "what is happening now".

Table 17.4 explains how each of the six key figures is calculated.

**Table 17.4** The six key figures of the monitoring page

| Figure | Calculation | Unit | Shown when no capture runs |
|---|---|---|---|
| Capture rate | Packets of all devices in the most recent complete two-second interval, divided by two | Packets per second | A dash with "Waiting for capture" or "Capture stopped" |
| Packets | Packets captured since the start of the capture; second line: windows built | Packets | The last value, or a dash before the first capture |
| Observed IPs | Number of different addresses recorded in the capture as senders of packets or as targets of suspected attacks; second line: how many are local | Addresses | The last value, or a dash |
| Analyzed | Number of the most recent live detections that are considered, at most 60; second line: normal and anomalous among them | Windows | Counts of the last stored live windows |
| Anomaly rate | Anomalous windows divided by analysed windows | Per cent | As above |
| Suspected attacks | Windows among them to which the classifier assigned an attack category | Windows | As above |

During the learning period the last two figures show a dash with the remarks "Pending, limits being learned" and "Held until learning ends", because every window is still judged against the threshold of the bundle and the numbers would mislead (Figure 14.3).

The charts and lists of the monitoring page are described in Table 17.5.

**Table 17.5** Charts and lists of the monitoring page

| Element | Chart type | Horizontal axis | Vertical axis | Data | Use |
|---|---|---|---|---|---|
| Traffic breakdown over time | Stacked bars | Processing time in IST, in buckets whose width adapts to the data | Windows per bucket | The latest 60 live detections by outcome: normal, unclassified anomaly, suspected attack | The main live chart: a red segment is a suspected attack |
| Latest packet batches | Table | | | The twelve newest windows with time, result and category | Reading single results |
| Packets per second by device | Lines | Time in IST, last 5 minutes in two-second steps | Packets per second | Packets sent by each of the five busiest devices; the others are added together | A device that suddenly sends much more stands out |
| Protocol mix over time | Stacked areas | As above | Packets per second | Packets counted as TCP, UDP, ICMP, ARP or other | A change of colour is a change in the kind of traffic |
| Suspected attacks per device | Horizontal stacked bars | Number of windows | Device | Suspected attacks since the start of the capture by sending device, coloured by category | Shows which device the flagged traffic came from |
| Attack types detected | Ring chart with a list | | | Suspected attacks among the latest 60 windows by category, as share and count | Shows what the classifier named |
| Devices in this capture | Cards, at most 24 | | | Per local device: packets sent, windows checked, suspected attacks, unclassified anomalies, times targeted, a small line of the last minute, the last result and the time of the last packet | One place to see the state of every device |
| Learned limits | Table in a panel | | | Per pair of devices: windows learned from, usual error, limit | Shows why a window was judged normal |
| How unusual each batch looks | Points | Processing time in IST | Reconstruction error divided by the threshold, on a compressed scale | The latest 60 windows; the dashed line marks 1, where error and threshold are equal | Shows how far each window is from its limit |

![Figure 17.3 Device charts and device cards of the monitoring page after learning](../figures/screenshots/22-monitoring-normal-lower.png)

Figure 17.3 shows the lower part of the monitoring page 54 seconds after the end of learning. The chart on the left counts the suspected attacks per device since the start of the capture; all of them date from the learning period. The ring chart on the right is empty, because none of the latest 60 windows is a suspected attack. The device cards of the four simulated devices show the status "Normal". The card of the wireless address of the project computer still shows the status "Suspected attack": its three windows of broadcast and multicast lookups were captured in the first seconds, before any limit existed, and the classifier named them MITM.

![Figure 17.4 Reconstruction error of the latest 60 windows relative to their thresholds](../figures/screenshots/29-monitoring-reconstruction-error-chart.png)

Figure 17.4 shows the panel "How unusual each batch looks" after the documented run. Each point is one window. The green circles are normal windows and lie below the dashed line at 1; the red squares are windows of the port scan and lie about a thousand times above their threshold. The display can be switched between the ratio and the raw error. This chart corresponds to the detection event timeline that the client document asks for (Section 20.5).

## 17.7 Behaviour without capture, without data and in case of errors

Table 17.6 states what the dashboard and the monitoring page show when no capture runs, when no data exist and when an error occurs.

**Table 17.6** Behaviour of the dashboard and the monitoring page in special situations

| Situation | Dashboard | Monitoring page |
|---|---|---|
| No capture is running | The status line shows "Capture: Stopped". All figures keep showing the stored records | The live card shows "Ready to start" or, after a capture, "Stopped" with the time. The capture rate shows a dash |
| No capture since the server started | Not affected | A notice "No capture to chart yet" replaces the charts per device, because their counters exist in memory only |
| A capture was stopped | Not affected | The charts per device stay on the last five minutes of that capture until the next start |
| No records in the selection | Charts show texts such as "No analyzed records in this selection" and "No flagged records in this selection" in place of empty axes | "No live batches yet" and "No suspected attacks in this capture" |
| Model bundle missing or damaged | The status line shows "Model bundle missing", and a notice explains that upload and monitoring are disabled and offers "Retry loading" | A start request is answered with an error message |
| A refresh request fails | The last valid figures stay on screen and the update badge reads "refresh failed" with the time of the last successful update | The message of the server is shown in the live card |
| The capture fails while running | The status line follows the state reported by the server | The card shows "Monitoring with errors" or "Stopped with an error" and the cause, for example a missing permission |
| Capture not authorised on the server | Not affected | Starting is disabled and the reason is shown |

In no situation does a page replace missing data by sample values. A test of the project checks that the evaluation interface reports missing result files instead of inventing metrics, and the pages follow the same rule.

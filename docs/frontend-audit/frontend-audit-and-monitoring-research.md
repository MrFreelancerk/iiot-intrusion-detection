# Frontend audit, chart research and Windows live-capture plan

Date: 2026-12-11 · Scope: research and audit only, no code changed.

## How this audit was done

- Read every page (`frontend/*.html`), every script (`frontend/assets/js/*.js`), the stylesheet,
  the capture backend (`backend/detection/packet_capture.py`, `live_monitor.py`,
  `feature_extraction.py`) and the existing design notes (`docs/security-monitoring-design.md`,
  `docs/dashboard-data-audit.md`, `docs/live-monitoring.md`).
- Ran the app on this Windows PC against a **copy** of `backend/database/iiot.sqlite3`
  (32,198 stored detections: 155 CSV rows and 32,043 live windows captured on Arch `wlan0`,
  8–10 Dec), signed in with a throw-away account and captured every page in headless Edge at
  1440 px (dark theme), plus light theme and 390 px phone width for the chart pages. The copy
  and the temporary account were deleted afterwards. Screenshots are in `screenshots/`;
  per-page chart, heading and API measurements are in `page-probe.json`.
- No console errors or failed scripts on any page.
- The yellow banner "Model inference is unavailable … No module named 'numpy._core'" in the
  screenshots comes from the audit environment (system Python 3.11 with numpy 1.25 cannot
  unpickle the bundle's `scaler.joblib`, saved with numpy 2.x). It is **not** a bug in the app,
  but it shows that the app prints raw exception text to users (finding G6), and it confirms
  that Windows needs the pinned virtual environment (§4).

Severity: **High** = misleads a reviewer or breaks a demo; **Medium** = clear quality problem;
**Low** = polish.

---

## 1. Findings that affect every page

| # | Severity | Finding | Evidence | Recommendation |
|---|---|---|---|---|
| G1 | High | **UI text still describes the old hard-gate rule.** Since 2026-12-10 the ANN decides every row (`ann_primary`) and the autoencoder is advisory, but the pages say otherwise: "Points above the cutoff line were flagged as anomalies", "Autoencoder kept the record below or at the cutoff", "Each difference exceeded the model's cutoff", "Anomalies assigned an attack category", "Normal: at or below threshold", About: "The ANN scores only anomalies". | `dashboard.html`, `dashboard.js` (`renderOutcomes`, `explainPrediction`), `upload.html` result cards, `detection.html` legend, `about.html`, `monitoring.js` ("Above 1× was flagged") | One wording pass across all pages: *Normal = ANN says BENIGN and AE score below advisory cutoff; Predicted attack = ANN assigns an attack class (AE score shown as evidence only); Unclassified anomaly = ANN says BENIGN but AE score is above the advisory cutoff.* |
| G2 | High | **Mixed time zones and date formats on one screen.** Top-bar clock is local 12 h ("11:40:34 AM"); dashboard badge is local ("10/12/2026, 10:56:38 PM"); suspicious panel is UTC ("10 Dec 2026, 5:26:38 pm UTC"); tables are local and ambiguous ("10/12/2026" = 10 Dec or 12 Oct?); chart axes are UTC. A reviewer sees 10:56 PM and 5:26 PM for the same event. | screenshots `dashboard-expanded-desktop.png`, `detection-desktop.png` | Pick one: local time with an explicit label ("IST, UTC+05:30") is easier for an Indian review panel. Use one unambiguous format everywhere: `10 Dec 2026, 22:56:38`. |
| G3 | High | **Locale bug in number formatting.** `Intl.NumberFormat(undefined, {notation:'compact'})` follows the browser locale; on this en-IN PC the live-error axis reads "10K×, 10Cr×, 1LCr×, 100LCr×" and the reading says "25.6L× the cutoff". Tables group digits the Indian way ("5,54,787") while the matplotlib PNGs print "551706". | `monitoring-expanded-desktop.png`, `evaluation-desktop.png` | Pass an explicit locale (`'en-US'` or `'en-IN'`, chosen once) to every `Intl` formatter and `toLocaleString`; use scientific notation (1.4 × 10⁶) for reconstruction errors. |
| G4 | Medium | **Category colours disagree between badges and charts, and collide with outcome colours.** Badges: DOS/DDOS/MIRAI red, SPOOFING/WEB/BRUTEFORCE amber, RECON blue (`categoryClass`). Charts: MIRAI purple, DDOS orange, and SPOOFING uses the same amber as "Unclassified anomaly" and the cutoff line. | `common.js` `categoryClass` vs `CHART_PALETTES` | One colour per class, used by badges and charts. Keep the three outcome colours (normal / unclassified / attack) out of the class palette. Use a colour-blind-safe set and add shapes or patterns so red/green is never the only cue. |
| G5 | Medium | **Charts are destroyed and rebuilt on every poll** (dashboard every 5 s, monitoring every 2 s, detection table every 6 s). Causes flicker, closes tooltips under the mouse and wastes CPU on long sessions. | `destroyChart(...)` then `new Chart(...)` in every draw function | Create each chart once; on each poll replace `chart.data` and call `chart.update('none')` (Chart.js "Updating charts" guide). |
| G6 | Medium | **Raw exceptions shown to users** ("ModuleNotFoundError: No module named 'numpy._core'"). | `dashboard-expanded-desktop.png`, `upload-desktop.png` | Show a plain sentence ("The trained model could not be loaded on this computer") with the technical text in a collapsible "Details". |
| G7 | Medium | **Chart headings name the metric but not the scope.** No chart states its data source (CSV, live or both), time range or "last updated". Several axes have no title: monitoring timeline (both axes), packets-per-second (both axes), processing history (x). No chart uses the Chart.js `title`/`subtitle` plugins; headings live in the card `<h2>` only. | `page-probe.json` → `charts[].x_axis/y_axis` | Adopt the title + subtitle rules in §3.1 for every chart. |
| G8 | Medium | **First load waits on TensorFlow.** The first `/api/health` call took 7.4 s; the dashboard showed "—" and "Waiting for results" for more than 9 s with no loading indicator. | `dashboard-desktop.png`, `page-probe.json` | Load the model once at server start (or in a background thread) and show skeleton/loading states, so stored results appear immediately. |
| G9 | Low | Phone width: the sidebar becomes a 370 px block above the content with no collapse; pages are 3,500–4,600 px tall; tables scroll sideways. No horizontal page overflow. | `dashboard-phone.png`, `monitoring-phone.png`, `history-phone.png` | Acceptable for a desktop demo. If needed, a collapsible top nav. |
| G10 | Low | Accessibility: 44 `<th>` cells lack `scope` (detection, history, upload, evaluation, about); the evaluation model `<select>` has no label. Canvases do have `role="img"` and `aria-label`, and live regions are used. | `page-probe.json` | Add `scope="col"` and a label. Offer each chart's numbers as a small table toggle. |
| G11 | Low | Notifications live in the browser's `localStorage`: each browser has its own list, "Mark all read" only zeroes the count, and nothing is stored server-side. | `common.js` | Fine for a demo; a server-side alert list is part of §3.4. |

---

## 2. Page-by-page audit

### 2.1 Login (`index.html`)

![Login](screenshots/login-desktop.png)

Works: clean centred card, show/hide password, "keep me signed in", generic error message, theme toggle.

| Severity | Issue | Recommendation |
|---|---|---|
| Low | The full project title never appears; reviewers see "IIoT Intrusion Detection". | Show "Deep Learning-Based Anomaly Detection and Intrusion Identification in IIoT Networks" as the subtitle. |
| Low | "Create one" is shown even when `IIOT_ALLOW_REGISTRATION=false`, which then fails. | Hide the link when registration is closed (`/api/health` can report it). |

### 2.2 Register (`register.html`)

Works: confirmation field, username rules in the placeholder, salted-hash note.

| Severity | Issue | Recommendation |
|---|---|---|
| Low | Same registration-closed problem as login. | As above. |
| Low | Rules are only in placeholders, which disappear while typing. | Short helper text under each field. |

### 2.3 Dashboard (`dashboard.html`)

![Dashboard, top](screenshots/dashboard-expanded-desktop.png)

Works: four KPI cards, empty states, accessible labels, grouped "Recent suspicious activity".

| Severity | Issue | Recommendation |
|---|---|---|
| High | **The first numbers a reviewer sees are "Anomaly rate 99.9 %" and "Predicted attacks 32,173"**: CSV uploads and two-day-old live capture mixed, all time, with no scope. On a home network this reads as "the model calls everything an attack". | Add a scope bar (Source: All / Live / CSV · Range: 15 min / 1 h / 24 h / All · Updated hh:mm:ss) that every card and chart follows. |
| High | **"Reconstruction error vs cutoff"** has a log axis from 10⁰ to 10¹³ with the cutoff (0.566) as a flat line on the floor. The x-axis is record index, not time. Under `ann_primary` this score does not decide anything. | Move it off the overview into the detection detail / evaluation as "model evidence". Replace it with "Detection outcomes over time" (§3.2). |
| High | **"Reconstruction error by captured source"** (the multi-series chart): each source has gaps (`spanGaps:false`), so the "lines" break into isolated dots. The axis says "processing order" but shows clock times (all within 10 s). Apart from 10.103.29.62 (this laptop), the default series are public internet addresses (142.250.x = Google, 67.159.x …), not IIoT devices, and 12 address chips are shown. | Rebuild as "Detections per device over time" on a real time axis with per-device buckets, top 5 devices + "Other", stable colour per device (§3.3). Separate local devices from internet peers. |
| Medium | "Detection outcomes" doughnut is a single 99.9 % slice, with its legend repeated by the list beside it. | Replace with a 100 % stacked bar or just the counts; the trend chart carries the story. |
| Medium | "Predicted attack categories" uses a linear axis, so DOS, BRUTEFORCE and MIRAI are zero-width bars next to DDOS (about 30,000). No value labels. The note says "after the autoencoder flagged them" (outdated). | Ranked bars with count and % labels at the bar end; optional log-scale toggle; dynamic one-line takeaway (§3.1). |
| Medium | "View prediction processing history" chart is hidden in a collapsed section. It ends at the *latest prediction*, not now, and has no x-axis title. | Promote it (it is the outcome trend) and anchor it to the current time. |
| Low | "Recent suspicious activity" lists ten identical "DDOS · Suspected intrusion · 1 record" groups. | Group by device + category + minute, with a count. |
| Low | "System status" card is two-thirds empty; "Classification threshold" is really the *advisory autoencoder* threshold. | Rename to "Advisory anomaly cutoff"; add run ID, decision rule, capture interface and last packet time. |

### 2.4 Real-Time Monitoring (`monitoring.html`)

![Monitoring](screenshots/monitoring-expanded-desktop.png)

Works: clear capture status badge, authorization message, experimental-prediction notice, device chips, three outcome colours, relative/raw error toggle.

| Severity | Issue | Recommendation |
|---|---|---|
| High | **Interface is free text with "e.g. eth0".** On Windows, Npcap interfaces are `\Device\NPF_{GUID}` with friendly names like "Wi-Fi". `live_monitor.py` checks the typed name against `conf.ifaces` keys, which on Windows are probably the NPF names, so typing "Wi-Fi" would probably be rejected (verify, §4). | Dropdown filled by a new `/api/monitoring/interfaces` endpoint (friendly name, description, IPv4, MAC). |
| High | **"Device" = source IP of the first packet in a 10-packet window that mixes every host on the interface.** Rows show source = destination (10.103.29.62 → 10.103.29.62). 180 "devices" were recorded on Arch, almost all internet servers. | Per-device / per-conversation windows (§3.4, matching the CICIoT2023 method). |
| High | When idle, the page still shows "Recent batches flagged 60 of 60 · 60 predicted attacks" from a capture two days ago, without saying when it happened. | Label as "Last capture · 10 Dec 2026 22:56 · 60 windows" or clear the panels when no capture session is active. |
| Medium | "Traffic checks over time" covers "the last 60 batches" (here 6 seconds), not a rolling clock window; both axes untitled; the bucket size changes by itself (1 s here). | Fixed rolling window (last 5 min), fixed bucket (10 s), axis titles ("Windows checked", time with time zone). |
| Medium | "Packets per second" is sampled by the browser, lost on reload, and a large empty card while idle; axes untitled. | Server-side per-second counters (overall and per device), returned with the status poll. |
| Medium | Protocol and device lists use the *first packet's* protocol/address only, so they are not packet counts. | Count every packet by protocol and by device. |
| Medium | Evidence chart: compact-notation locale bug ("100LCr×"), text "Above 1× was flagged" is false under `ann_primary`, and the tooltip only works for the first device series (`filter: datasetIndex === 0`). | Fix wording and formatter; allow tooltips on all device series. |
| Low | "Latest packet batches" table has no device column; timestamps wrap to two lines. | Add device and category; one-line time. |

### 2.5 Attack Detection (`detection.html`)

![Detection](screenshots/detection-selected-desktop.png)

Works: status/category filters, pagination with totals, per-row class-probability bars in the detail panel.

| Severity | Issue | Recommendation |
|---|---|---|
| Medium | 11-column table overflows at 1440 px (Protocol column cut off). The "Selected detection" panel sits **below** the 25-row table, about 1,300 px down, so clicking a row shows nothing visible. | Side drawer or two-column layout (table left, detail right); drop the "Threshold" column (it is the same value on every row). |
| Medium | No *source mode* (CSV vs live) column or filter, no device/IP search, no time range. The page subtitle says CSV and live must never be confused, but the table does not show which is which. | Add a "Source" badge column and filter, an IP search and a range filter. |
| Medium | "How to read this page" legend describes the old gate ("Normal: below threshold"). | Rewrite per G1. |
| Low | "Export CSV" ignores the active filters (History's export does respect them). | Reuse History's `syncExportLink`. |
| Low | Auto-refresh every 6 s re-renders the table and drops the selected-row highlight. | Keep the selection across refreshes or pause refresh while a row is selected. |

### 2.6 Attack History (`history.html`)

![History](screenshots/history-desktop.png)

Works: filtered CSV export, record count, pagination.

| Severity | Issue | Recommendation |
|---|---|---|
| Medium | Almost a copy of Attack Detection (same 11 columns, same data). Filters need "Apply" here but apply instantly on Detection. | Either merge into one "Detections" page with a drawer, or make History an **alert log**: attacks only, grouped by device/session, with first/last seen and count. |
| Low | 50 rows per page makes a 3,000 px page; no date range, source or IP filters. | Same filters as Detection; 25 rows. |

### 2.7 Dataset Upload (`upload.html`)

![Upload](screenshots/upload-desktop.png)

Works: drag-and-drop zone, extension check, server time and round trip shown, predictions CSV download, clear "offline prediction" badge.

| Severity | Issue | Recommendation |
|---|---|---|
| Medium | No list or template of the 46 required columns, only a count. A reviewer cannot prepare a valid file. | "Download a sample CSV" (a few real held-out rows) and an expandable list of the 46 names. |
| Medium | Result cards say "Normal: at or below threshold", "Anomalous: above threshold" (outdated, G1). | Rename to the three `ann_primary` outcomes. |
| Medium | Results are a table only: no category chart, and **a labelled CICIoT2023 CSV is not scored**. The predictor already passes an `actual_class` column through, but the upload route does not map the dataset's `label` column. | Strong demo opportunity: when a `label` column is present, show accuracy, a confusion matrix and per-class recall for that upload, clearly marked "offline, labelled CSV". |

### 2.8 Model Evaluation (`evaluation.html`)

![Evaluation](screenshots/evaluation-desktop.png)

Works: everything is read from saved results; downloadable report; class-wise table with model selector; provenance section.

| Severity | Issue | Recommendation |
|---|---|---|
| High | "Held-out performance" shows **binary** (attack vs benign) metrics under the header "Accuracy" (ANN 0.9925), while the README and report quote 8-class accuracy 0.9835. "ANN classifier" and "Hybrid pipeline" rows are identical, and the "Autoencoder (binary)" row (accuracy 0.61) has no explanation. | Two clearly titled tables: "Binary detection (attack vs benign)" and "8-class identification". One sentence explaining that Hybrid = ANN under `ann_primary`, and what the autoencoder row measures. |
| High | **The page never mentions the row-level split (`reportable: false`)**, the most important caveat for these numbers. Provenance shows only five fields (dataset release, source, development, exported time, run ID). | Show split policy, test rows, decision rule, both thresholds and the limitation sentence from `model_metadata.json`. |
| Medium | 16 matplotlib PNGs with white backgrounds inside the dark UI. Captions are filenames ("Ann Accuracy", "Threshold"), with no description of what each graph shows; text inside thumbnails is unreadable. `local_cpu_inference_time.png` (8 Dec) predates the installed `final-02` run. | Group them (Data · Training · Classification · Anomaly score · Speed), give each a title and a one-line "what this shows". Consider drawing training curves and the confusion matrix natively from `results/training_history/*.json` and `hybrid_metrics.json` so they match the theme. Regenerate stale graphs. |
| Medium | Class-wise table is plain numbers; the weak classes (WEB F1 0.23, BRUTEFORCE 0.30, RECON 0.69) do not stand out. | Inline bars or a sorted per-class F1 chart with support labels. |
| Low | The alert text says "Run notebook 05" (there is now one notebook). | Update text. |

### 2.9 About (`about.html`)

![About](screenshots/about-desktop.png)

| Severity | Issue | Recommendation |
|---|---|---|
| High | Describes the old pipeline: "ANN scores only anomalies", "Anomaly rule: error > threshold", limitation "Threshold optimises anomaly F1". | Rewrite for `ann_primary` with a small flow diagram (packets/CSV → 46 features → scaler → ANN class + AE advisory score → outcome). |
| Medium | Run instructions are Linux-only (`.venv/bin/python`, `export`). | Add PowerShell commands (§4). |
| Low | Class mapping is abbreviated ("…"); no dataset size, team, guide or institution. | Full 34-label mapping (collapsible), dataset statistics and project credits. |

---

## 3. Research: dashboard charts and real-time monitoring

### 3.1 Rules for chart titles and text

Sources: UK ONS data-visualisation service manual (chart text), state dashboard style guides,
Storytelling-with-Data practice, Chart.js documentation.

1. **Title = what the chart shows, in plain words**, e.g. "Detection outcomes over time". On a
   live dashboard the data changes, so keep the title descriptive and put the *takeaway* in a
   one-line dynamic subtitle generated from the data, e.g. "DDoS is 94 % of 32,173 predicted
   attacks".
2. **Subtitle = measure, unit, scope, range and time zone, always in the same order**:
   "Windows per 10 s · Live capture · last 5 min · IST (UTC+05:30) · updated 14:02:31".
3. **Axis titles only where the unit is not already in the title or subtitle**; never leave a
   count axis unlabelled. Keep text horizontal. Say "log scale" when a log axis is used.
4. **Label directly** (value labels at bar ends, series names at line ends) where possible;
   legend order must match the visual order.
5. **Multi-series limit: about 5 lines.** Beyond that, show "Top 5 + Other" or switch to
   **small multiples** (one mini chart per device), which avoid over-plotting and dual axes.
6. **Colour has one meaning across the whole app**: outcome colours (normal / unclassified /
   attack), a separate categorical palette for attack classes, and stable per-device colours
   (same device = same colour on every chart). Use a colour-blind-safe palette and add marker
   shapes.
7. **State the empty, loading and stale states** ("No live capture in the last 5 min", "Data
   from 10 Dec 22:56, capture idle").
8. Give every chart a "View as table" toggle (accessibility, and reviewers like exact numbers).

### 3.2 What security-monitoring dashboards show

Elastic Security, Security Onion, Splunk ES network dashboards and Stamus/Suricata Kibana
dashboards repeat the same core panels:

- alerts or events over time, stacked by severity or category;
- top source and destination hosts ("top talkers");
- protocol distribution and top destination ports;
- per-host alert counts and a host/device inventory;
- a recent-alerts table that links to the detail of each event.

### 3.3 Proposed chart inventory (multi-series where useful)

**Dashboard (overview, all sources, with the scope bar):**

| Title | Subtitle template | Chart | Series |
|---|---|---|---|
| Detection outcomes over time | Records per 5 min · {source} · {range} · {tz} | stacked columns | Normal / Unclassified anomaly / Predicted attack |
| Attack categories over time | Predicted attacks per 5 min · {source} · {range} | stacked area or multi-line | one series per attack class (7) |
| Predicted attack categories | {takeaway} · counts and % of predicted attacks | ranked horizontal bars with labels | 1 |
| Top devices by predicted attacks | Live capture · top 10 local devices · {range} | stacked horizontal bars | one segment per attack class |
| Latest alerts | Last 10 predicted attacks or unclassified anomalies · {source} | table | — |

**Real-Time Monitoring (live only, rolling window, updates every 1–2 s):**

| Title | Subtitle template | Chart | Series |
|---|---|---|---|
| Packets per second by device | Last 5 min · 2 s resolution · top 5 devices + Other | multi-series line | one line per device |
| Detection outcomes per 10 s | Windows checked · last 5 min | stacked columns | 3 outcomes |
| Protocol mix | Packets per second by protocol · last 5 min | stacked area | TCP / UDP / ICMP / ARP / Other |
| Device activity | One card per device | small multiples (sparkline + status + last category) | per device |
| Device inventory | Local devices seen this session | table: IP, MAC, first/last seen, packets, windows, attacks, last class, status | — |
| Live alert feed | Newest first | list | — |

**Model Evaluation:** binary and 8-class tables; per-class F1 bars (sorted, support labelled,
classes below 0.5 highlighted); row-normalised confusion matrix as a coloured HTML table;
training/validation curves drawn from the saved history JSON; the autoencoder
reconstruction-error charts moved here as "Advisory anomaly score" evidence.

The existing `docs/security-monitoring-design.md` already covers some of this (outcome
stack, category bars, packet-rate chart). It was written before `ann_primary` (it still says
categories are counted "only where AE flagged"). Its alert lifecycle (alert queue,
append-only actions, roles) is more than a final-year project needs: keep its P0 charts and
leave phase 3 out unless the client asks for it.

### 3.4 Real-time monitoring and multi-device detection

**How CICIoT2023 built its rows (corrected 2026-12-11).** An earlier version of this
paragraph said the dataset averages packets "exchanged between two hosts" and called the
interface-wide windows a likely cause of the huge live errors. That came from a secondary
source and was wrong for this project: the parity experiment in `docs/live-monitoring.md` §4a
ran the official extractor, which windows **consecutive packets of one capture file** (10 per
row), and the project's extractor already did the same. The live reconstruction errors of
10⁶–10¹³ against a 0.566 cutoff are explained by the feature mismatches recorded there, above
all `IAT` (the training CSVs appear to hold absolute capture time), plus `Header_Length` and
the flag columns. Grouping packets per device was added on 2026-12-11 for **device
attribution**; it is not a parity fix, and the first simulated run confirmed that every batch
is still labelled a suspected attack.

**Recommended live design (for the next implementation step):**

1. **Per-conversation windows (built 2026-12-11).** Packets are buffered per pair of
   addresses; a window is emitted at 10 packets or after 5 seconds and attributed to the device
   that started the conversation (`docs/live-monitoring.md` §6).
2. **Device registry.** A device is a local (private-address) host identified by MAC + IP.
   Internet endpoints are grouped as "Internet peers", not devices. Track first seen, last
   seen, packets, bytes, windows and attacks; persist them in a `devices` table.
3. **Server-side counters.** Per-second packet counts per device and per protocol in a
   ring buffer (last 5–10 min), returned by the status endpoint, so charts survive a page
   reload.
4. **Capture sessions.** Store start, stop and interface for each session so the page can say
   "Last capture 10 Dec 22:56–23:10" instead of showing stale numbers as current.
5. **Transport: keep HTTP polling.** Poll every 1–2 s with incremental responses
   (`?since_id=`). Server-Sent Events work in Flask, but each open SSE client holds one
   Waitress worker thread (default 4 threads), which a multi-tab demo can exhaust. Polling
   matches the recorded architecture decision and is easier to explain.
6. **Chart updates in place.** Create charts once; on each poll shift old points out of the
   fixed 5-minute window and call `chart.update('none')`. Keep the current linear
   millisecond x-axis (a Chart.js time axis needs an extra date-adapter file). Don't add
   `chartjs-plugin-streaming`; a manual sliding window is enough and adds no dependency.
7. **Heartbeat.** Show "Capturing on Wi-Fi · 00:12:31 · last packet 1 s ago", and warn if
   no packet arrives for 10 s.

---

## 4. Windows live-capture plan

### 4.1 What this PC has now

| Item | State |
|---|---|
| Npcap | installed (`C:\Windows\System32\Npcap`) |
| Network adapters | one: "Wi-Fi" (Realtek 8822CE 802.11ac) |
| Python | 3.11.4 only. The system Python has Flask 3.1.0, numpy 1.25 and TF 2.16, which **cannot** load the bundle (numpy 2.x pickle). `.venv-win` exists but is empty. |
| Scapy, Waitress | not installed |

### 4.2 What Wi-Fi capture can see (same on Arch and Windows)

In normal (managed) mode, a Wi-Fi adapter only delivers **this laptop's own traffic plus
broadcast/multicast**. That was also true on Arch `wlan0`: the database shows 180 "sources",
almost all internet servers talking to the laptop (10.103.29.62). Npcap can do monitor mode
only with raw 802.11 support on a capable adapter, and the frames would then be encrypted
802.11, not usable IP traffic. So **moving to Windows does not lose multi-device
capability**; it was never there with plain `wlan0`. Multi-device needs a network where the
laptop is in the traffic path.

### 4.3 Options for a multi-device demo on Windows

| Option | How | Multi-device | Attacks can be demonstrated safely | Effort / risk |
|---|---|---|---|---|
| A. Own Wi-Fi traffic | Capture on "Wi-Fi" | No (one host + internet peers) | No | Lowest; same as the Arch demo |
| **B. Laptop as Mobile Hotspot** | Turn on Windows Mobile Hotspot; connect phones, ESP32/NodeMCU or a Raspberry Pi running small "sensor" scripts (MQTT/HTTP). Capture on the hotspot adapter ("Local Area Connection* N", subnet 192.168.137.x). | **Yes, real devices** | Yes, on your own hotspot (e.g. `nmap` scan from a second laptop or phone) | Medium. Npcap issue #713 reports missing client-to-client UDP on Windows 11 hotspots, so test this first. |
| **C. Virtual IIoT lab** | VirtualBox or Hyper-V host-only network with 2–4 small Linux VMs (simulated sensors) and one attacker VM. Capture on the host-only adapter. | **Yes, simulated devices** | Yes, fully isolated, so authorized by construction | Medium; needs RAM and set-up time; very reproducible for viva. |
| D. Loopback simulators | Python device scripts on 127.0.0.x, captured with the Npcap loopback adapter | Weak (no MACs, not a real network) | Limited | Low effort, low realism |
| E. PCAP replay (new, separately labelled mode) | Feed official CICIoT2023 PCAPs through the same extractor | Devices from the dataset | Yes, with ground truth | Medium; must be labelled "Replay", never "Live" |

**Recommendation:** B (or C if no spare devices) for the multi-device live demo, plus E to
prove attack detection with known labels. Keep A as the fallback. All of them still depend on
the feature-parity fix: until it lands, every live window on any OS will look like DDoS.

### 4.4 Windows set-up steps (when we start)

1. Install Python 3.12 (the pinned stack targets 3.12/3.13; 3.11 is unverified). Recreate
   `.venv-win` and run `.\.venv-win\Scripts\python -m pip install -r backend\requirements.txt`.
   Run the unit tests.
2. Confirm Npcap options (admin-only mode on or off). Run the server from an
   **Administrator** PowerShell if admin-only mode is on.
3. List adapters: `.\.venv-win\Scripts\python -c "from scapy.all import conf; print(conf.ifaces)"`.
4. Start with `$env:IIOT_CAPTURE_AUTHORIZED="true"` and `$env:IIOT_CAPTURE_INTERFACE="Wi-Fi"` (or the hotspot / host-only adapter).
5. Code changes this will need (not done yet):
   - interface check in `live_monitor.py` that accepts the friendly name / description,
     not only `\Device\NPF_{…}` (verify the current behaviour first);
   - `/api/monitoring/interfaces` + dropdown on the monitoring page;
   - a clear "run as Administrator / Npcap" message when the sniffer fails to open;
   - PowerShell instructions on the About page and in the docs.
6. Acceptance checks: capture starts on Wi-Fi with no typed GUID; packets per second matches
   a Wireshark capture on the same adapter for 60 s; with the hotspot on, each connected
   device appears once with the right MAC/IP; stopping capture leaves no running sniffer.

---

## 5. Decisions needed from you / the client

1. Multi-device setup: hotspot with real devices (which ones do you have: phones, ESP32,
   Raspberry Pi?) or a VirtualBox lab?
2. ~~Time display: local IST or UTC everywhere?~~ **Decided 2026-12-11: IST everywhere** (G2 fixed; see `docs/web-application.md` §10).
3. ~~Merge Attack Detection and Attack History, or turn History into an alert log?~~ **Decided 2026-12-11: merged** into `/detection` (`docs/web-application.md` §11).
4. ~~Move reconstruction-error charts off the dashboard into detection evidence and evaluation?~~ **Decided 2026-12-11: moved** (`docs/web-application.md` §11).
5. Add a labelled-CSV scoring view to Upload (accuracy + confusion matrix for that file)?
6. Install Python 3.12 on this PC for the Windows environment?

## Sources

- Neto et al., "CICIoT2023: A Real-Time Dataset and Benchmark for Large-Scale Attacks in IoT Environment", *Sensors* 23(13):5941, 2023 — https://www.mdpi.com/1424-8220/23/13/5941
- Npcap Reference Guide (admin-only mode, 802.11 / monitor mode) — https://npcap.com/guide/index.html
- Scapy troubleshooting and interface configuration — https://scapy.readthedocs.io/en/stable/troubleshooting.html
- Ask Wireshark, capturing Windows Mobile Hotspot clients — https://ask.wireshark.org/question/21995/
- Npcap issue #713, Windows 11 hotspot local UDP — https://github.com/nmap/npcap/issues/713
- Wireshark wiki, loopback capture — https://wiki.wireshark.org/CaptureSetup/Loopback
- ONS data-visualisation service manual, chart text — https://service-manual.ons.gov.uk/data-visualisation/guidance/chart-text
- Chart.js, updating charts — https://www.chartjs.org/docs/latest/developers/updates.html
- Chart.js, data decimation — https://www.chartjs.org/docs/latest/configuration/decimation.html
- Elastic Security overview dashboard — https://www.elastic.co/docs/solutions/security/dashboards/overview-dashboard
- Security Onion dashboards — https://docs.securityonion.net/en/2.4/dashboards.html
- Splunk ES network dashboards — https://help.splunk.com/en/splunk-enterprise-security-8/user-guide/8.2/analytics/network-dashboards
- Stamus Networks Kibana dashboards reference — https://docs.stamus-networks.com/42.0.0/stamus-security-platform/kibana-dashboards-details.html

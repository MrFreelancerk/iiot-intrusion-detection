# Deep Learning-Based Anomaly Detection and Intrusion Identification in IIoT Networks

Intrusion detection for IIoT traffic using CICIoT2023, with a two-stage deep-learning model:

1. **Stage 1, autoencoder** trained on benign traffic only. A record whose reconstruction error
   is above the frozen threshold is an **anomaly**; every other record is **normal** and is
   reported BENIGN.
2. **Stage 2, ANN classifier.** Only anomalies are passed to it. It names the attack category
   (RECON, DOS, DDOS, MITM, MALWARE, WEB or BRUTEFORCE) and gives its probability as the
   confidence. An anomaly it calls BENIGN is shown as an unclassified anomaly.

This is the architecture of the client's requirement document (decision rule `two_stage`,
restored 2026-12-11). What it costs and gains against running the ANN on every record is
measured in `docs/model-development.md`, "Decision rule and operating point".

A Flask + SQLite backend serves a plain HTML/CSS/JavaScript dashboard for CSV upload,
live monitoring (authorized interfaces only), evaluation graphs, detection history and alerts.

## Quick start

```bash
python3 -m venv .venv
.venv/bin/pip install -r backend/requirements.txt
.venv/bin/python -m backend.serve        # production server, http://127.0.0.1:5001
.venv/bin/python -m backend.app          # or the Flask development server
```

Windows (PowerShell, Python 3.11 to 3.13):

```powershell
python -m venv .venv-win
.\.venv-win\Scripts\python -m pip install -r backend\requirements.txt
.\.venv-win\Scripts\python -m backend.serve
```

A virtual environment only runs on the operating system that created it, so the Linux
`.venv`/`.venv313` folders do not work on Windows. Live capture on Windows additionally needs
Npcap and an administrator terminal (`docs/web-application.md`, "Cross-platform operation").
For a shared deployment (HTTPS proxy, closed registration, accounts, logging, backups) follow
`docs/deployment.md`.

### One-command start

`run.sh` (Linux) and `run.ps1` (Windows) create the virtual environment on first run,
enable authorized capture and the loopback device simulator, then start the server on
`http://127.0.0.1:5001`:

```bash
./run.sh
IIOT_HOST=0.0.0.0 ./run.sh          # reachable from other computers on the LAN
```

```powershell
.\run.ps1
.\run.ps1 -BindAddress 0.0.0.0      # reachable from other computers on the LAN
.\run.ps1 -InterfaceName "\Device\NPF_Loopback"
```

The scripts only fill in settings that are not already set, so the usual `IIOT_*`
variables still win. Live capture still needs root/`CAP_NET_RAW` on Linux or Npcap on
Windows, and stays limited to networks you are authorized to monitor.

Install the exported run, then start the app:

```bash
.venv/bin/python -m backend.artifacts --bundle path/to/ciciot2023_artifacts_final-01.zip
```

Register an account, then either upload a CICIoT2023-format CSV or start monitoring on an
authorized interface. The importer verifies the bundle checksums, writes the model files to
`backend/models/` and the metrics and graphs to `results/`, and refuses development runs. The
app reports missing artifacts instead of inventing results.

```bash
# live capture, authorized test network only
export IIOT_CAPTURE_INTERFACE=eth0
export IIOT_CAPTURE_AUTHORIZED=true
export IIOT_SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
```

## Try multi-device monitoring without hardware

```powershell
$env:IIOT_CAPTURE_AUTHORIZED = "true"
$env:IIOT_SIMULATOR_ENABLED = "true"
.\.venv-win\Scripts\python -m backend.serve
```

Open Real-Time Monitoring, press **Start simulated devices**, then **Start capture**. Five
simulated devices and an attacker exchange real packets on loopback addresses only; the page
labels the capture "Simulated devices · test environment". This tests the capture and the
device charts, not the model's accuracy. See `simulator/README.md`.

## Repository layout

```text
frontend/     HTML pages, one stylesheet, vanilla JS, bundled Chart.js
backend/      Flask app, routes, SQLite layer, detection service, capture, extractor
simulator/    Loopback-only simulated IIoT devices for testing multi-device monitoring
training/     Colab/Kaggle notebooks, shared config and utilities
results/      Real metrics, graphs, predictions and dataset outputs
tests/        Synthetic unit tests (no training, no real dataset)
docs/         Setup, application notes and live-monitoring limitations
specs/        Approved requirements, architecture and model specification
```

## Status (honest summary)

| Area | State |
|---|---|
| Offline model pipeline code | complete; `final-02` trained on Kaggle (ANN 50 epochs, autoencoder 150) |
| Model artifacts | `final-02` installed in `backend/models/` (gitignored); checksums and CPU reload verified |
| Held-out results (`final-02`, 835,884 test rows) | ANN accuracy 0.9835, macro-F1 0.729; attack recall 0.9956 at a 10.2% benign false-alarm rate. Row-level split without session isolation (`reportable: false`): development metrics, not deployment accuracy |
| Flask backend, auth, SQLite, APIs | implemented, unit-tested |
| Production serving | Waitress entry point, security headers, cross-site write check, per-session lifetimes, audit log, closed-registration option (`docs/deployment.md`) |
| Frontend pages and charts | implemented; desktop rendering checked in headless Chrome |
| CSV upload prediction | verified with the real bundle on a CICIoT2023 sample |
| Live capture | implemented and authorization-gated; parity measured on one official PCAP (26/39 released columns match; 12 differ), live interface still unverified |
| Evaluation page | reads the real `results/` outputs |

Feature contract: the CICIoT2023 files hold **46** numerical columns (confirmed by the project
owner on 2026-12-08), and no feature is invented. The models of run `final-02` read all 46.
From run `final-03`, installed on 2026-12-13, the models read the **25** columns a window of
captured packets can reproduce (approved on 2026-12-12; `specs/architecture.md` §18), because
with all 46 no live window was ever recognised as normal. With `final-03` normal simulated
traffic is five times above the detection threshold instead of 336 times, but still not
recognised as normal (`docs/live-feature-diagnosis.md` §7).
Since 2026-12-13 live monitoring therefore learns the normal traffic of the monitored network:
for the first three minutes of a capture it records how each pair of devices scores, and
afterwards it judges each pair against its own limit (`specs/architecture.md` §20). In one run
with the simulated devices 590 of 594 normal batches were then shown as normal and all 513
batches of the simulated attacker were flagged (`docs/live-feature-diagnosis.md` §9). An attack
that runs during those three minutes is learned as normal, and this was not tested on IIoT
hardware.
The first paired PCAP/CSV comparison is recorded in `docs/live-monitoring.md` §4a: 26 of the
39 released columns match, and `IAT`, `Header_Length`, the flag columns, `LLC` and others still
differ. Live capture remains experimental until those differences are resolved against the
generator that produced the training CSVs.

## Tests

```bash
.venv/bin/python -m unittest discover -s tests -v
```

See `docs/web-application.md` for endpoints and demo steps, and `docs/live-monitoring.md` for
the feature-parity gate.

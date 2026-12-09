# Deep Learning-Based Anomaly Detection and Intrusion Identification in IIoT Networks

Two-stage intrusion detection for IIoT traffic using CICIoT2023:

1. **Autoencoder** trained on benign traffic — reconstruction error above a frozen threshold
   marks a window as anomalous.
2. **ANN** classifier — invoked only for anomalous windows to propose one of eight categories.

A Flask + SQLite backend serves a plain HTML/CSS/JavaScript dashboard for CSV upload,
live monitoring (authorized interfaces only), evaluation graphs, detection history and alerts.

## Quick start

```bash
python3 -m venv .venv
.venv/bin/pip install -r backend/requirements.txt
.venv/bin/python -m backend.app          # http://127.0.0.1:5001
```

On Windows use `.venv\Scripts\python` instead of `.venv/bin/python` (Python 3.12/3.13; live
capture additionally needs Npcap and an administrator terminal — see
`docs/web-application.md`, "Cross-platform operation").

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

## Repository layout

```text
frontend/     HTML pages, one stylesheet, vanilla JS, bundled Chart.js
backend/      Flask app, routes, SQLite layer, detection service, capture, extractor
training/     Colab/Kaggle notebooks, shared config and utilities
results/      Real metrics, graphs, predictions and dataset outputs
tests/        Synthetic unit tests (no training, no real dataset)
docs/         Setup, application notes and live-monitoring limitations
specs/        Approved requirements, architecture and model specification
```

## Status (honest summary)

| Area | State |
|---|---|
| Offline model pipeline code | complete; `final-01` trained on Kaggle (50 epochs) |
| Model artifacts | `final-01` installed locally in `backend/models/` (gitignored); CPU reload verified |
| Flask backend, auth, SQLite, APIs | implemented, unit-tested |
| Frontend pages and charts | implemented; not yet inspected in a browser |
| CSV upload prediction | verified with the real `final-01` bundle on a CICIoT2023 sample |
| Live capture | implemented and authorization-gated; parity measured on one official PCAP (26/39 released columns match; 12 differ), live interface still unverified |
| Evaluation page | ready; needs real `results/` outputs |

Feature contract: **46** CICIoT2023 numerical features, confirmed by the project owner on
2026-12-08. The pipeline uses the original dataset columns without inventing additional features.
The first paired PCAP/CSV comparison is recorded in `docs/live-monitoring.md` §4a: 26 of the
39 released columns match, and `IAT`, `Header_Length`, the flag columns, `LLC` and others still
differ. Live capture remains experimental until those differences are resolved against the
generator that produced the training CSVs.

## Tests

```bash
.venv/bin/python -m unittest tests.test_backend -v
```

See `docs/web-application.md` for endpoints and demo steps, and `docs/live-monitoring.md` for
the feature-parity gate.

# IIoT Intrusion Detection

A web application that detects anomalies and intrusions in IIoT network traffic with a two-stage
deep-learning model trained on the CICIoT2023 dataset:

1. An **autoencoder**, trained on normal traffic only, scores how unusual a batch of traffic is.
   Above its detection threshold the batch is an **anomaly**; otherwise it is **normal**.
2. An **ANN classifier** names the attack type of each anomaly: RECON, DOS, DDOS, MITM, MALWARE,
   WEB or BRUTEFORCE. An anomaly it cannot name is shown as **unclassified**.

It analyses CICIoT2023-format CSV files and live traffic captured on a network interface, and
shows the results on a dashboard. It runs on one computer (Windows or Linux) and is used in a
web browser.

## Requirements

* Windows 10/11 or Linux, 64-bit, about 2 GB of free disk space (mostly TensorFlow).
* Python 3.11, 3.12 or 3.13 from <https://www.python.org/downloads/> (on Windows tick
  "Add python.exe to PATH" during installation).
* For live capture on Windows: Npcap from <https://npcap.com>, installed with
  "Support loopback traffic" ticked. Administrator rights are not needed unless Npcap was
  installed with "Restrict Npcap driver's access to Administrators only". On Linux: run as root
  or give Python `CAP_NET_RAW`. The start scripts check this and say what is missing.

## The trained model

The model is delivered separately from the application, as one file named like
`ciciot2023_artifacts_final-03.zip`. Copy that file, unchanged, into this folder (next to
`run.ps1`). This copy already has model `final-03` installed. The next start checks its fingerprints and installs it: the model into
`backend/models/` and its evaluation results into `results/`. Later starts see that it is
installed and skip it. To update the model, put the new zip in this folder and start again;
the newest zip is used. A damaged or wrong file is refused and, if a model is installed
already, that model stays in use.

## Start

Windows (PowerShell, in this folder):

```powershell
.\run.ps1
```

Linux:

```bash
./run.sh
```

The first start creates a virtual environment and installs the packages of
`backend/requirements.txt`, which takes several minutes, and then installs the model zip. Without
a model zip in the folder it stops and says where to put it. The zip can also be given directly:
`.\run.ps1 -Bundle C:\path\to\ciciot2023_artifacts_final-03.zip` (Linux:
`IIOT_BUNDLE=/path/to/bundle.zip ./run.sh`). Later starts take about half a minute
while the model loads. Then open <http://localhost:5001>, register an account and sign in.

If PowerShell refuses to run the script, start it once with
`powershell -ExecutionPolicy Bypass -File .\run.ps1`. Stop the server with Ctrl+C.

## Using the application

| Page | What it does |
|---|---|
| Dashboard | Results of all your CSV uploads and captures: KPIs, traffic over time, attack types, devices. Choose the source and the period: hour, day, week, month or all time. |
| Real-Time Monitoring | Captures a network interface and checks the traffic as it arrives. Results for the last 15 minutes, hour, day, week or month. |
| Detection & History | Every analysed batch with the model's evidence; filter and export to CSV. |
| Dataset Upload | Analyse a CICIoT2023-format CSV file. |
| Model Evaluation | The model's measured accuracy, confusion matrices and graphs. |

**Live monitoring.** Choose the interface (for example "Wi-Fi") and press **Start capture**.
The first capture on an interface first *learns the network's normal traffic* (3 minutes by
default; 5, 10 or 15 can be chosen under **Learn for**) and then checks every batch against what
it learned. Start learning only while the network is known to be free of attacks: anything
running meanwhile is learned as normal. Use **Learn again** after the network has changed.

**Test environment.** Without IIoT hardware, choose **Test environment** and press
**Start test**: simulated devices on this computer's loopback addresses exchange traffic, and
attacks can be started from the page. This shows how the monitor works; it says nothing about
the accuracy on a real network.

**Accounts.** Each account has its own workspace: its dashboard, history, alerts and learned
normal traffic cover only the files it uploaded and the captures it started. The server runs
one capture at a time; while one account captures, the others see "In use by another account".

## Settings

`run.ps1` and `run.sh` enable live capture and the test environment and listen on
`127.0.0.1:5001`. Every setting can be changed with an environment variable before starting:

| Variable | Default | Meaning |
|---|---|---|
| `IIOT_HOST` / `IIOT_PORT` | `127.0.0.1` / `5001` | Address and port of the web server. `0.0.0.0` makes it reachable from the local network. |
| `IIOT_CAPTURE_AUTHORIZED` | `true` in the scripts | Allows live capture. Capture only networks you are authorized to monitor. |
| `IIOT_CAPTURE_INTERFACE` | none | Interface preselected on the monitoring page. |
| `IIOT_SIMULATOR_ENABLED` | `true` in the scripts | Offers the test environment. |
| `IIOT_ALLOW_REGISTRATION` | `true` | Set to `false` to close self-registration and create accounts with the commands below. |
| `IIOT_SECRET_KEY` | generated on first start | Key that signs the sign-in cookies. |
| `IIOT_DATABASE_PATH` | `backend/database/iiot.sqlite3` | Where results and accounts are stored. |
| `IIOT_LOG_FILE` | none (console) | Also write the log, including the audit log, to this file. |
| `IIOT_SECURE_COOKIES` | `false` | Set to `true` when users reach the app over HTTPS. |

## Administration

Run these in this folder with the virtual environment's Python (`.\.venv-win\Scripts\python` on
Windows, `.venv/bin/python` on Linux):

```text
python -m backend.manage create-user NAME       create an account (password asked)
python -m backend.manage set-password NAME      change a password
python -m backend.manage list-users             list the accounts
python -m backend.artifacts --setup            install the newest model zip in this folder
```

All data lives in `backend/database/`. To back it up, stop the server and copy that folder.

## Documentation

Everything about the project is in `docs/`:

| Document | What it covers |
|---|---|
| `docs/academic-report/` | The full project report (`Academic-Project-Reference.pdf`, `.docx` and `.md`), its chapters, diagrams and figures |
| `docs/academic-report/Viva-Guide.pdf` | The viva guide: demonstration sequence, 91 questions with answers, and what to settle before the submission and the viva |
| `docs/requirements-traceability.md` | Every client requirement with its implementation, evidence and status |
| `docs/feature-dictionary.md` | The 46 dataset columns and the 25 the models read |
| `docs/api-reference.md` | The JSON interface of the web application |
| `docs/model-development.md` | How the two models were trained on CICIoT2023 and how they were evaluated |
| `docs/web-application.md` | How the web application works, page by page, and its JSON API |
| `docs/live-monitoring.md` | How live capture turns packets into model inputs, and what is and is not verified |
| `docs/live-feature-diagnosis.md` | Measurements of live traffic against the models, including the learned normal traffic |
| `docs/deployment.md` | Running the application as a service: accounts, HTTPS, logging and backups |
| `docs/screenshots/` | Pictures of the monitoring page and a new account's pages, referred to by the documents above |

The training notebook is `training/notebooks/CICIoT2023_Colab_Training.ipynb`. It runs on Kaggle or
Google Colab and produces the `ciciot2023_artifacts_<run>.zip` bundle that `run.ps1` installs. Its text
cells explain every step in plain words (what happens, why, what to check in the output) and end with
the questions reviewers ask most often, with short answers and the limitations to report.

## Known limitations

* Live predictions are experimental. The model was trained on the CICIoT2023 laboratory
  dataset; on a real network it relies on the normal traffic it learned there. On a laptop
  browsing the web, about 2% of normal batches were still flagged after learning, mostly the
  first packets of connections to websites it had not seen before.
* A learned threshold marked **loose** belongs to traffic that already looked unusual while
  learning; an attack inside that traffic that looks less unusual can be missed.
* The model's accuracy figures come from the dataset's own test split and are not a
  measurement on your network.
* One capture runs at a time per server.

# IIoT Intrusion Detection

A web application that detects anomalies and intrusions in IIoT network traffic with a two-stage
deep-learning model trained on the CICIoT2023 dataset:

1. An **autoencoder**, trained on normal traffic only, scores how unusual a batch of traffic is.
   Above its detection threshold the batch is an **anomaly**; otherwise it is **normal**.
2. An **ANN classifier** names the attack type of each anomaly: RECON, DOS, DDOS, MITM, MALWARE,
   WEB or BRUTEFORCE. An anomaly it cannot name is shown as **unclassified**.
3. In live monitoring a **confirmation** step follows: an anomaly is reported as a suspected
   attack only when it is part of a sustained run of anomalies of one device. A single unusual
   batch is an **isolated anomaly**: it is shown, but it is not an attack and raises no alert.

It analyses CICIoT2023-format CSV files and live traffic captured on a network interface, and
shows the results on a dashboard. It runs on one computer (Windows or Linux) and is used in a
web browser.

## Requirements

* Windows 10/11 or Linux, 64-bit, about 2 GB of free disk space (mostly TensorFlow).
* Python 3.11, 3.12 or 3.13, 64-bit. The packages (TensorFlow among them) have no build for
  Python 3.14 or newer. **On Windows you do not have to install it:** the start script uses a
  suitable Python when one is installed, whatever version `python` is on the computer, and
  otherwise downloads the official Python 3.12 into the folder `.python` here, for this
  application only (14 MB, no installer, no administrator rights). A newer Python can stay
  installed. On Linux install one, for example `sudo apt install python3.12 python3.12-venv`.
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

Windows: double-click **`run.bat`**. It prepares everything on the first start and opens the
application in the browser when it is ready. From PowerShell, in this folder, the same is:

```powershell
.\run.ps1
```

Linux:

```bash
./run.sh
```

The first start creates a virtual environment and installs the packages of
`backend/requirements.txt` (a download of about 600 MB, several minutes), and then installs the
model zip. An environment that an earlier attempt left unfinished, or that was made with an
unsupported Python, is repaired automatically. Without
a model zip in the folder it stops and says where to put it. The zip can also be given directly:
`.\run.ps1 -Bundle C:\path\to\ciciot2023_artifacts_final-03.zip` (Linux:
`IIOT_BUNDLE=/path/to/bundle.zip ./run.sh`). Later starts take about half a minute
while the model loads. Then open <http://localhost:5001>, register an account and sign in.

If PowerShell refuses to run the script, use `run.bat`, or start it with
`powershell -ExecutionPolicy Bypass -File .\run.ps1`. Stop the server with Ctrl+C. Starting
again while it runs only opens the browser.

## Using the application

| Page | What it does |
|---|---|
| Dashboard | Results of all your CSV uploads and captures: KPIs, traffic over time, outcomes and attack types, records by verdict and protocol, how unusual the traffic was, the busiest connections and the devices on the network, each with its finding in one sentence. Every panel has content on a network without an attack. Choose the source and the period: hour, day, week, month or all time. |
| Real-Time Monitoring | Captures a network interface and checks the traffic as it arrives. Results for the last 15 minutes, hour, day, week or month. |
| Detection & History | Every analysed batch with the model's evidence; filter and export to CSV. |
| Dataset Upload | Analyse a CICIoT2023-format CSV file. |
| Model Evaluation | The model's measured accuracy, confusion matrices and graphs, each with the time the training notebook exported it, from the installed model bundle. |
| Email Alerts | Suspected attacks found by live monitoring sent to up to five addresses as an email with KPI cards (attack type, attack batches, start, duration). Sent through the free Brevo email API (no mail server needed) or any SMTP account (Gmail with an app password). Test button and the list of sent emails. |

**Live monitoring.** Choose the interface (for example "Wi-Fi") and press **Start capture**.
The first capture on a network first *learns the network's normal traffic* (3 minutes by
default; 5, 10 or 15 can be chosen under **Learn for**) and then checks every batch against what
it learned. Nothing is judged before that: the model's own threshold was set on the training
dataset and calls nearly all traffic of a real network unusual. Start learning only while the
network is known to be free of attacks: anything running meanwhile is learned as normal.

What was learned belongs to one network (its address range, for example `192.168.1.0/24`).
On another network the same laptop learns again by itself: at the next start, or during a
capture when the Wi-Fi joins another network. The limits of the last networks are kept, so
returning to a learned network needs no new learning. Two networks that use the same address
range cannot be told apart; press **Learn again** there, and whenever the devices or the use
of a network have changed.

**What a laptop can see.** A laptop that is one of several devices on a Wi-Fi network or a
phone hotspot captures its own traffic and what the other devices send to everybody (name and
service discovery, address lookups), not what they exchange with the internet or with each
other. The page then lists the other devices with a few batches each. To monitor all traffic of
a network, the capturing computer must be the gateway of that network or be connected to a
mirror port of its switch.

**New devices.** A device that joins after learning is marked **New since learning** on its
card. There is nothing to compare its traffic with, so its batches count as unusual, but being
new is not an attack: it is reported as a suspected attacker only when it sends at least 40
unusual batches within a minute, as a flood or a scan does. If the device belongs to the
network, press **Learn again** to include it.

**Isolated anomalies and suspected attacks.** On every real network a small share of ordinary
batches looks unusual: the first packets of a connection to a new server, an update, a burst of
name lookups. The page counts them as **isolated anomalies**. A **suspected attack** is reported,
and an alert raised, only for a sustained run: at least 8 anomalous batches from one device (or
to one local device) within 60 seconds that are at least half of that device's batches. A
quiet network therefore shows some isolated anomalies and 0 suspected attacks.

**Test environment.** Without IIoT hardware, choose **Test environment** and press
**Start test**: simulated devices on this computer's loopback addresses exchange traffic, and
attacks can be started from the page. This shows how the monitor works; it says nothing about
the accuracy on a real network. The results of the test environment and of real networks are
shown apart: a simulated attack is never counted on the "Real network" view.

**Email alerts.** On the **Email Alerts** page, enter the recipients and how the emails are sent,
press **Save and send a test email**, then switch alerts on. No mail server of your own is needed:
the default sending service is the Brevo email API, free for 300 emails a day. Create a free
account at brevo.com, add and confirm the sender address under **Senders**, generate an API key
under **SMTP & API**, **API keys** (it starts with `xkeysib-`) and paste it on the page (field **Brevo API key**, see `docs/screenshots/brevo-api-key-where.png`; there is no `.env` file, the key is stored encrypted per account). Without a
domain of your own, Brevo sends a Gmail or other free sender address under one of its own addresses
and the first alerts may land in spam; if the test reports an unrecognised IP address, allow the
computer through the link in the message. An SMTP account remains available instead (Gmail with an
app password delivers best from a Gmail address).

Each email opens with KPI cards (attack type, attack batches, when it started, how long it has gone
on) and a card per attack, coloured by its state, with a button to Detection & History; a plain-text
version is included for mail programs that show no HTML. A long attack is not one email per batch:
one email when it starts (30 seconds after its first suspected attack batch, so devices that start
together share one email), nothing while it continues apart from an optional reminder (hourly by
default), and one email when it stops (15 minutes without suspected attack traffic, or when the
capture is stopped). At most 6 emails an hour; whatever has to wait is combined into the next email.
Isolated anomalies, the learning period and uploaded files are never emailed; the test environment
only when you tick it. A message the sending service does not accept is tried again after 1, 5 and
15 minutes. On Windows the API key and the mail password are stored encrypted for the Windows account
that runs the server (DPAPI); on Linux they are stored as entered in the database.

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
| `IIOT_PUBLIC_URL` | `http://localhost:<port>` | Address the links in alert emails point to. Set it when the app is reached under another name. |
| `IIOT_ALERT_GATHER_SECONDS` / `IIOT_ALERT_QUIET_SECONDS` / `IIOT_ALERT_MAX_PER_HOUR` | `30` / `900` / `6` | Grouping of alert emails: wait after an attack starts, quiet time after which it has ended, emails per hour at most. |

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
| `docs/academic-report/Viva-Guide.pdf` | The viva guide: demonstration sequence, 101 questions with answers, and what to settle before the submission and the viva |
| `docs/requirements-traceability.md` | Every client requirement with its implementation, evidence and status |
| `docs/feature-dictionary.md` | The 46 dataset columns and the 25 the models read |
| `docs/api-reference.md` | The JSON interface of the web application |
| `docs/model-development.md` | How the two models were trained on CICIoT2023 and how they were evaluated |
| `docs/web-application.md` | How the web application works, page by page, and its JSON API |
| `docs/live-monitoring.md` | How live capture turns packets into model inputs, and what is and is not verified |
| `docs/live-feature-diagnosis.md` | Measurements of live traffic against the models, including the learned normal traffic |
| `docs/deployment.md` | Running the application as a service: accounts, HTTPS, logging and backups |
| `docs/screenshots/` | Pictures of the monitoring page and a new account's pages, referred to by the documents above |

There are two training notebooks in `training/notebooks/`, with the same steps and the same code:
`CICIoT2023_Colab_Training.ipynb` trains on the 7.85-million-row sample (run `final-03`, the installed
model) and `CICIoT2023_Colab_Training_Full_46M.ipynb` trains on the complete dataset of 46.7 million
rows (run `final-04`). Both run on Kaggle or Google Colab and produce the
`ciciot2023_artifacts_<run>.zip` bundle that `run.ps1` installs. Their text cells explain every step in
plain words for students (what the step does, why, what the output shows, what to remember) and end
with the questions that are asked most often, with short answers and the limitations to report.

## Known limitations

* Live predictions are experimental. The model was trained on the CICIoT2023 laboratory
  dataset; on a real network it relies on the normal traffic it learned there. On a laptop
  browsing the web, under 1% of normal batches were still above their limit after learning,
  mostly the first packets of connections to websites it had not seen before. They are shown
  as isolated anomalies; judged with the confirmation rule, a 75-minute capture of such
  traffic contained no suspected attack.
* An attack by a learned device is confirmed after its eighth anomalous batch (about two
  seconds for the simulated flood), an attack by a device that was never learned after its
  40th (three seconds for the simulated floods, seven for the port scan). A slower attack, or
  one that is a small part of a busy device's traffic, stays visible as isolated anomalies only.
* A capture on a laptop that is one of several devices on a Wi-Fi network or a hotspot does not
  contain the traffic between the other devices and the internet. Only a capture from the
  gateway of the network or from a mirror port does; neither was tried in this project.
* What was learned is kept per network address range. Two networks with the same range share
  it; press **Learn again** on the second one.
* Not tested: a further device joining a real network during a capture, a change of network
  during a capture (checked with a simulated change only), and an attack on a real network.
* A learned threshold marked **loose** belongs to traffic that already looked unusual while
  learning; an attack inside that traffic that looks less unusual can be missed.
* The model's accuracy figures come from the dataset's own test split and are not a
  measurement on your network.
* One capture runs at a time per server.

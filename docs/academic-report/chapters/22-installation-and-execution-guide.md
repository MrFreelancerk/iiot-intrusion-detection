# Chapter 22. Installation and Execution Guide

## 22.1 Overview

Four things are needed to run the application: the project folder, a Python environment with the required packages, the trained model bundle, and, for live monitoring on Windows, the capture driver Npcap. The guide was written from the files of the project and from the start of the application that was carried out for this document on a Windows 11 laptop. The steps for Linux are taken from the script `run.sh` and from the project documentation; they were not executed for this document.

The pages need no installation of their own. There is no separate frontend server and no build step: the Flask application delivers the HTML, CSS and JavaScript files, and the chart library and the fonts are part of the project folder.

## 22.2 Prerequisites

Table 22.1 lists what must be available before the installation begins.

**Table 22.1** Prerequisites

| Item | Requirement | Remark |
|---|---|---|
| Operating system | Windows 10 or 11, or Linux | The documented start used Windows 11 |
| Python | Version 3.11, 3.12 or 3.13, 64-bit | The documented environment uses 3.11.4. The packages have no build for Python 3.14 or newer. On Windows the start script uses a suitable version even when a newer one is the default, and downloads Python 3.12 into the project folder when none is installed |
| Disk space | About 2 GB for the Python environment | The environment of the project laptop occupies 1.93 GB, most of it TensorFlow |
| Memory | Not measured | The project laptop has 5.9 GB and runs the application |
| Internet access | For the installation of the packages only | The running application needs none |
| Npcap | Windows only, for live monitoring and the test environment | Available from the Npcap website [39]; the installer of Wireshark also offers it |
| Capture permission | Linux only: root or the capability CAP_NET_RAW | Not needed for file analysis |
| Web browser | A current browser | Edge and Chrome were used |
| Model bundle | The archive written by the training notebook | See Section 22.5 |

## 22.3 Obtaining the project

Copy the delivered project folder to the computer, or unpack the delivered archive. The trained model is delivered separately as the archive `ciciot2023_artifacts_final-03.zip` (Section 22.5). The project folder contains no database and no learned limits, so the application starts with an empty history, which is the desired state for a demonstration.

The source code is also kept in a Git repository:

```
git clone https://github.com/MrFreelancerk/iiot-intrusion-detection.git
cd iiot-intrusion-detection
```

The binary model files are excluded from version control, so a clone needs the model archive as well.

## 22.4 Installing the dependencies

The simplest way is the start script of Section 22.7. It chooses a supported Python, creates the environment on first use, completes an installation that did not finish and replaces an environment that was made with an unsupported Python. The manual steps are the following; they need a Python of Table 22.1.

On Windows, in PowerShell, from the project folder:

```
python -m venv .venv-win
.\.venv-win\Scripts\python -m pip install --upgrade pip
.\.venv-win\Scripts\python -m pip install -r backend\requirements.txt
```

On Linux:

```
python3 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -r backend/requirements.txt
```

The installation downloads TensorFlow and takes several minutes. A virtual environment works only on the operating system that created it; an environment copied from Linux to Windows, or the reverse, must be created again.

## 22.5 Setting up the model artifacts

The folder `backend/models` must contain the nine files of one bundle: `autoencoder.keras`, `ann.keras`, `scaler.joblib`, `feature_schema.json`, `class_mapping.json`, `threshold.json`, `model_metadata.json`, `reload_fixture.json` and `manifest.json`. They are installed from the archive that the training notebook wrote.

Place the archive `ciciot2023_artifacts_final-03.zip`, unchanged, in the project folder next to `run.ps1`. At every start the start script installs the newest `ciciot*.zip` it finds there, unless exactly that model is installed already, and it keeps the installed model when an archive is damaged. An archive in another folder can be named directly with `.\run.ps1 -Bundle C:\path\to\ciciot2023_artifacts_final-03.zip` (Linux: `IIOT_BUNDLE=/path/to/archive.zip ./run.sh`). The installation can also be run by hand:

```
.\.venv-win\Scripts\python -m backend.artifacts --bundle C:\path\to\ciciot2023_artifacts_final-03.zip
```

The command accepts the archive or the unpacked folder. It verifies the checksum of every file, copies the nine model files to `backend/models` and the result files to `results`, and prints what it installed. For the run `final-03` it also prints a warning that the division of the data was row-level and that the metrics are for development only; this warning is expected (Section 9.4). A run that was made with the setting `DEVELOPMENT = True` is refused unless the option `--allow-development` is given, and such a run must never be used for a report.

At every start the server verifies the installed bundle and reports it in its log (Section 22.7).

## 22.6 Database initialisation and first account

No step is needed. At its first start the application creates the database file `backend/database/iiot.sqlite3` with its tables and indexes, and it upgrades a database of an earlier version automatically. The first account is created on the page "Create account". When self-registration is switched off, accounts are created from the command line:

```
.\.venv-win\Scripts\python -m backend.manage create-user analyst
.\.venv-win\Scripts\python -m backend.manage list-users
.\.venv-win\Scripts\python -m backend.manage set-password analyst
```

Every account has its own workspace: a new account starts with an empty dashboard and an empty monitoring page. To start a demonstration with an empty history for every account, stop the server and move the database file and, if present, the files `live_baseline-account*.json` beside it (the learned limits of each account) to another place. They are created again when needed.

## 22.7 Starting the application

The start scripts set the two settings that live monitoring needs, create the environment if it is missing, install the model archive (Section 22.5), check the capture driver and start the server.

On Windows, double-click `run.bat`. It starts the script below and opens the application in the browser as soon as the server answers. The same from a terminal:

```
powershell -ExecutionPolicy Bypass -File .\run.ps1
```

On Linux:

```
./run.sh
```

The server can also be started directly. The settings are environment variables and must be set in the same terminal before the server is started. The syntax depends on the terminal.

In PowerShell:

```
$env:IIOT_CAPTURE_AUTHORIZED = "true"
$env:IIOT_SIMULATOR_ENABLED = "true"
.\.venv-win\Scripts\python -m backend.serve
```

In the Windows Command Prompt:

```
set IIOT_CAPTURE_AUTHORIZED=true
set IIOT_SIMULATOR_ENABLED=true
.venv-win\Scripts\python -m backend.serve
```

In a Linux shell:

```
export IIOT_CAPTURE_AUTHORIZED=true
export IIOT_SIMULATOR_ENABLED=true
.venv/bin/python -m backend.serve
```

A successful start ends with lines of the following kind:

```
INFO iiot.serve: Model bundle verified: 25 features, 8 classes, detection threshold 0.7122
INFO iiot.serve: Serving on http://127.0.0.1:5001 with 8 threads
INFO waitress: Serving on http://127.0.0.1:5001
```

The start takes between half a minute and a minute on the project laptop, because TensorFlow is loaded and the bundle is verified. The number 0.7122 in the first line is the detection threshold of the installed bundle (Section 10.7). Messages of TensorFlow about oneDNN operations and about missing graphics processor support on Windows are information, not errors.

Open `http://localhost:5001` in the browser, create an account and sign in. The server is stopped with Ctrl+C in its terminal. The setting `IIOT_CAPTURE_AUTHORIZED=true` must only be used on a network that the operator is authorised to monitor.

## 22.8 Requirements of live monitoring

File analysis, the evaluation page, the history and the dashboard work without any capture support. Live monitoring needs the following.

1. **Windows.** Npcap must be installed. On the project laptop the loopback capture of the test environment worked without administrator rights. If an adapter is not listed on the monitoring page, start the terminal as administrator.
2. **Linux.** The server process needs root rights or the capability CAP_NET_RAW. Without it the application starts, and starting a capture reports "Operation not permitted".
3. **Authorisation.** The setting `IIOT_CAPTURE_AUTHORIZED=true`.
4. **Test environment.** The setting `IIOT_SIMULATOR_ENABLED=true`. The page then offers the source "Test environment".

## 22.9 Training the models in a cloud notebook

The models are not trained locally. The notebook `training/notebooks/CICIoT2023_Colab_Training.ipynb` is self-contained and runs on Google Colab and on Kaggle.

1. Open the notebook in Google Colab, or upload it to Kaggle as a new notebook.
2. Choose a runtime with a graphics processor. Training also runs on a processor alone, more slowly.
3. Make the dataset available. The first cell downloads the copy `himadri07/ciciot2023` with the package `kagglehub`. On Kaggle the dataset can be added as an input of the notebook instead.
4. In the settings cell, keep `DEVELOPMENT = False` for a real run and choose a new `RUN_ID` whenever data or settings are changed. `DEVELOPMENT = True` runs a short check of the workflow whose numbers are not results.
5. Run all cells. The notebook audits the data, prepares the partitions, trains four autoencoder candidates and the classifier, evaluates on the test partition, exports the bundle, checks the reload and runs the unknown-attack test. Each stage writes a completion marker, so a repeated run in the same session continues after the last finished stage.
6. The last cell collects the models and results in one archive named `ciciot2023_artifacts_<run id>.zip` and offers it for download. On Kaggle the archive is written to the output folder of the session. Download it before the session ends, because the cloud storage of the session is deleted.
7. Place the archive in the project folder as described in Section 22.5 and restart the application.

The total duration of a complete run was not recorded in the project. In the log of a Colab run by the project owner one autoencoder epoch took 3 to 6 seconds, and four candidates of 150 epochs each are trained.

## 22.10 Automated tests

The automated test suite of Chapter 21 belongs to the development repository and is not part of the delivered package. On the project laptop its 139 tests took about five and a half minutes and ended with "Ran 139 tests" and "OK".

## 22.11 Common problems and their remedies

Table 22.2 lists common problems with their causes and remedies.

**Table 22.2** Troubleshooting

| Symptom | Cause | Remedy |
|---|---|---|
| "The filename, directory name, or volume label syntax is incorrect" after typing a line that begins with `$env:` | A PowerShell command was typed in the Command Prompt | Use the `set` syntax of Section 22.7, or use PowerShell |
| "running scripts is disabled on this system" when starting `run.ps1` | Execution policy of PowerShell | Use `run.bat`, or start it with `powershell -ExecutionPolicy Bypass -File .\run.ps1` |
| The installation of TensorFlow or pandas fails | The environment was created by hand with an unsupported Python (3.14 or newer) or a 32-bit Python | Start with `run.bat` or `run.ps1`: the script replaces the environment and uses, or downloads, a supported Python |
| "Model bundle unavailable; uploads and monitoring will return 503" in the log, or the dashboard notice "Model inference is unavailable" | Files of the bundle are missing or a checksum does not match | Install the bundle (Section 22.5), then press "Retry loading" or restart |
| The server does not start because the port is in use | Another instance is still running | Stop it, or set `IIOT_PORT` to another port |
| "Live capture is disabled. Set IIOT_CAPTURE_AUTHORIZED=true ..." | The server was started without the authorisation setting | Set the variable in the same terminal and restart the server |
| The monitoring page lists no interfaces, or reports that Scapy is required | Npcap or the Python packages are missing | Install Npcap; install the requirements |
| "PermissionError: Operation not permitted" when a capture starts on Linux | Missing capture permission | Run with root rights or grant CAP_NET_RAW |
| The source "Test environment" is not offered | The simulator is not enabled | Set `IIOT_SIMULATOR_ENABLED=true` and restart |
| The monitoring page shows "Learning normal traffic" and no verdicts | The capture is on a network that has not been learned with the installed bundle: a first capture, another network, forgotten limits or a new bundle. Nothing is judged before that | Wait for the end of learning while the network is in its ordinary state. On a quiet network learning goes on until enough traffic was seen |
| The monitoring page shows isolated anomalies on a quiet network | A small share of ordinary batches is above its learned limit by design | Nothing: they are no attacks. A suspected attack is reported only for a sustained run of anomalies of one device |
| Normal traffic is flagged again after some time | The traffic of the network has changed since learning | Press "Learn again" while the network is in its ordinary state |
| A device card says "New since learning" and shows isolated anomalies | The device joined after normal traffic was learned, so there is nothing to compare its traffic with | Nothing, or "Learn again" if the device belongs to the network. It is reported as a suspected attacker only from 40 anomalous batches within a minute |
| Learning starts again although the network was learned before | The computer is on another network (another address range), or the Wi-Fi changed networks during the capture | Nothing: limits belong to one network, and those of the earlier networks are kept for a return |
| The page lists other devices of the Wi-Fi with only a few batches | A computer that is one station of a wireless network receives its own traffic and what the others send to everybody | Capture on the gateway of the network or on a mirror port to see all traffic; this was not tried in the project |
| "Missing required columns" after an upload | The file does not use the 25 exact feature names | Use a file in the format of the dataset; the sample file of the evidence folder shows the columns |
| The evaluation page shows no results | The result files are not installed | Install the archive of the training run, which contains them |
| The About page shows no navigation | Known defect of the page (Section 15.2) | Use the back button of the browser |
| The dashboard shows a very high anomaly rate before any demonstration | Old test records in the database | Start with an empty database (Section 22.6) or select the period "Hour" |

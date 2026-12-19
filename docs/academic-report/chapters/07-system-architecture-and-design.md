# Chapter 7. System Architecture and Design

## 7.1 Design principles

The architecture follows three rules of the project constitution. The system stays simple: one Python process, one database file and pages without a build step. Training and use are separated: the models are trained once in a cloud notebook, and the application only loads the exported files. One code path performs every prediction, whether the record comes from an uploaded file or from captured packets.

All diagrams of this chapter were drawn from the source code of the documented copy of the project. Their sources are stored in `diagrams/src` as Mermaid text files, and the rendered pictures in `diagrams/png` and `diagrams/svg`. The diagrams contain no component that does not exist in the code.

## 7.2 Overall system architecture

![Figure 7.1 Overall system architecture](../diagrams/png/01-system-architecture.png)

Figure 7.1 shows the parts of the running system. The operator works in a web browser. The browser requests pages and data from one Python process, which is the Flask application served by Waitress. Inside this process four groups of code cooperate. The routes answer requests. The detection service owns the single loaded model bundle and performs every prediction. The live monitor captures packets, forms windows, extracts features and passes the resulting records to the detection service. The optional simulator creates the devices of the test environment.

The process reads and writes four kinds of local files: the SQLite database, the model bundle, the results folder with metrics and graphs, and a small file with the learned limits. Packets reach the live monitor through the capture driver of the operating system. The training notebook stands outside the running system. Its only connection is the archive that is installed once.

Table 7.1 lists the components of the architecture with their responsibilities and source files.

**Table 7.1** Components of the architecture and their source files

| Component | Responsibility | Source files |
|---|---|---|
| Pages | Structure, style and behaviour of the eight pages | `frontend/*.html`, `frontend/assets/css/styles.css`, `frontend/assets/js/*.js` |
| Application factory | Creates the Flask application, registers routes, security headers and error handlers | `backend/app.py` |
| Web server | Starts Waitress with the configured address, port and threads | `backend/serve.py` |
| Settings | Reads all settings from environment variables | `backend/config.py` |
| Routes | Pages, authentication and the JSON interface | `backend/routes/pages.py`, `backend/routes/auth.py`, `backend/routes/api.py` |
| Security | Session lifetime, Content Security Policy, cross-site write check, logging | `backend/security.py` |
| Detection service | Loads the bundle once, predicts batches, stores results, reads evaluation files | `backend/detection/service.py` |
| Predictor and preprocessing | Verification of the bundle, feature validation, scaling and the two-stage rule | `backend/detection/predictor.py`, `backend/detection/preprocessing.py` |
| Live monitor | Capture thread, windows, feature extraction, counters per device | `backend/detection/live_monitor.py`, `packet_capture.py`, `feature_extraction.py`, `device_stats.py` |
| Learned limits | Learning period and limits per pair of devices | `backend/detection/local_baseline.py` |
| Database | Schema and every query | `backend/database/db.py` |
| Bundle installation | Verifies and installs an exported archive | `backend/artifacts.py` |
| Account management | Command line creation of users and password changes | `backend/manage.py` |
| Simulator | Simulated devices and attacks on loopback addresses | `simulator/network.py` |
| Training | Notebook, configuration and shared training code | `training/notebooks/CICIoT2023_Colab_Training.ipynb`, `training/config.py`, `training/utils.py` |

## 7.3 Complete project workflow

![Figure 7.2 Complete project workflow from the dataset to the application](../diagrams/png/02-project-workflow.png)

Figure 7.2 follows the project from the dataset to the pages. The upper half takes place in the cloud notebook: audit of the CSV files, cleaning and division into partitions, preparation of the 25 features, training of the autoencoder candidates, calibration of the threshold, training of the classifier, evaluation on the held-out records and export. The lower half takes place on the project computer: installation of the bundle, start of the application, the two ways of producing predictions and their storage in the database, from which the dashboard, the history, the alerts and the exports are built.

## 7.4 Model training workflow

![Figure 7.3 Model training workflow of the notebook](../diagrams/png/03-model-training-workflow.png)

Figure 7.3 shows the twelve numbered sections of the training notebook. Each section is a stage that writes a completion file, so that a repeated run in the same session skips finished stages. Sections 8 and 9 are independent of each other and both depend on the prepared arrays of section 7. The evaluation of section 10 scores three systems on identical records: the autoencoder alone, the classifier alone and the two-stage system. The export of section 11 reloads the bundle through the inference code and compares the predictions of 31 held-out records with the stored expectations. Section 11b trains additional classifiers for the unknown-attack test and does not change the exported bundle.

## 7.5 Hybrid intrusion detection workflow

![Figure 7.4 Two-stage (hybrid) detection workflow for one record](../diagrams/png/04-hybrid-detection-workflow.png)

Figure 7.4 is the central diagram of the project. One record of 25 values is validated, transformed and passed to the autoencoder. The reconstruction error is compared with the threshold. A record at or below the threshold ends as NORMAL with the category BENIGN, and the classifier is not run. A record above the threshold is passed to the classifier, which either names an attack category or returns BENIGN. In the second case the record remains an anomaly without a named attack. All three outcomes are stored. Chapter 12 explains the rule in detail.

## 7.6 Offline CSV prediction workflow

![Figure 7.5 Offline prediction workflow for an uploaded CSV file](../diagrams/png/05-offline-csv-workflow.png)

Figure 7.5 shows what happens after the operator chooses a file. The server first checks the file name, the size limit of 64 MB and the limit of 200,000 rows. It then validates every required column of the whole file before any prediction is stored, so that an invalid late row cannot leave half a batch in the database. The rows are predicted in chunks of 2,048. If storing fails, the batch and its detections are deleted. The answer contains the counts per outcome and category and a preview of the first 100 rows; all rows are available as a CSV download and on the detection page.

## 7.7 Real-time network monitoring workflow

![Figure 7.6 Real-time monitoring workflow](../diagrams/png/06-realtime-monitoring-workflow.png)

Figure 7.6 shows the live path. A start request is accepted only when capture is authorised by the setting of the server and the interface exists. The page then starts a learning period of 180 seconds. Packets are grouped into windows per pair of addresses, each window is converted into one record, and the record is judged against the learned limit of its pair or, where none exists, against the threshold of the bundle. Every result is stored with the mode `live` and the origin `network` or `simulated`. The page asks the server for the status every two seconds.

## 7.8 Network packet capture workflow

![Figure 7.7 Packet capture and window formation](../diagrams/png/07-packet-capture-workflow.png)

Figure 7.7 details how windows are formed. Only ARP and IPv4 packets are used. Each packet is reduced to a small dictionary of header fields. The two addresses of the packet, in a fixed order, form the key of a conversation, so that both directions fall into the same buffer. A window is emitted when its buffer holds ten packets or when five seconds have passed since its first packet. Two further rules keep the memory bounded and the display current: partial windows of quiet devices are flushed every half second once they are older than five seconds, and above 512 conversations the one that has been idle longest is emitted and forgotten.

## 7.9 Feature extraction workflow

![Figure 7.8 Feature extraction from one packet window](../diagrams/png/08-feature-extraction-workflow.png)

Figure 7.8 groups the feature computations. The extractor computes all 46 columns of the dataset from one window. The function `to_schema` then selects the 25 columns of the installed bundle in the saved order and raises an error if a required name is missing. The selected values pass through the same transformation and scaler as the rows of an uploaded file. Chapter 13 gives the formula of each feature and reports where the computed values differ from the dataset.

## 7.10 Autoencoder architecture

![Figure 7.9 Architecture of the installed autoencoder and its use at inference](../diagrams/png/09-autoencoder-architecture.png)

Figure 7.9 shows the autoencoder of the installed bundle. The encoder reduces the 25 input values in three dense layers of 32, 16 and 8 neurons. The decoder mirrors it with 16 and 32 neurons and an output layer of 25 neurons without activation function. The lower part of the figure shows the use at inference: the reconstruction error is compared with the threshold 0.7122. Chapter 10 describes the model.

## 7.11 ANN architecture

![Figure 7.10 Architecture of the installed classifier](../diagrams/png/10-ann-architecture.png)

Figure 7.10 shows the classifier. The trained part has three hidden layers of 256, 128 and 64 neurons with two dropout layers and a softmax output over the 34 original labels of the dataset. Two fixed layers follow. The layer `category_sum` adds the probabilities of the labels that belong to the same category, and a clipping layer keeps the eight sums between 0 and 1. The application therefore receives eight category probabilities. Chapter 11 describes the model.

## 7.12 Security alert generation workflow

![Figure 7.11 Generation of alerts in the browser](../diagrams/png/11-alert-generation-workflow.png)

Figure 7.11 shows how a stored anomaly becomes an alert. The server does not push messages. The open page asks the server at a fixed interval, remembers the highest record number it has seen and treats anomalous records with a higher number as new. For these it builds a summary and shows it in three places: a banner with a Dismiss button, a short toast message and an entry in the notification list of the bell symbol. The first request after a page is opened only sets the starting point and produces no alert. Chapter 18 describes the alert experience and its limits.

## 7.13 User authentication workflow

![Figure 7.12 Authentication sequence](../diagrams/png/12-authentication-workflow.png)

Figure 7.12 shows the sign-in sequence. A page request without a session is redirected to the sign-in page. The sign-in request is first checked against the lockout counter, which is kept per user name and client address. A wrong user name and a wrong password produce the same message, so the answer does not reveal which accounts exist. After five failures the pair is locked for 60 seconds. A successful sign-in clears the old session and returns a signed session cookie that is valid for eight hours, or for 30 days when the operator ticks the option to stay signed in.

## 7.14 Use case diagram

![Figure 7.13 Use case diagram](../diagrams/png/13-use-case-diagram.png)

Figure 7.13 lists what the two kinds of users can do. The application has no roles: every registered user is an operator with the same rights. The administrator is the person with access to the command line of the server. Reloading the bundle is the one use case that both can perform.

Table 7.2 lists the use cases with the actor and the entry point of each.

**Table 7.2** Use cases, actors and entry points

| Use case | Actor | Entry point |
|---|---|---|
| Register and sign in | Operator | Pages `/register` and `/login` |
| View the detection dashboard | Operator | Page `/dashboard` |
| Upload a CSV file and download the predictions | Operator | Page `/upload` |
| Start and stop live capture | Operator | Page `/monitoring`, source "Real network" |
| Run the test environment and start a simulated attack | Operator | Page `/monitoring`, source "Test environment" |
| Cancel learning or forget learned limits | Operator | Page `/monitoring`, live card and panel "Learned limits" |
| Receive anomaly alerts | Operator | Banner, toast and bell on the dashboard and monitoring pages |
| Inspect and filter stored detections | Operator | Page `/detection` |
| View model evaluation results and graphs | Operator | Page `/evaluation` |
| Install a model bundle | Administrator | `python -m backend.artifacts` |
| Create accounts when registration is closed | Administrator | `python -m backend.manage create-user` |
| Reload the model bundle after a failed load | Operator or administrator | Button "Retry loading" in the dashboard notice that appears when no bundle is loaded; request `POST /api/model/reload` |

## 7.15 Activity diagram

![Figure 7.14 Activity diagram of a monitoring session](../diagrams/png/14-activity-diagram.png)

Figure 7.14 shows the activities of one monitoring session from sign-in to the review of the results. The two sources differ only in the first step: for a real network the operator chooses an interface, for the test environment the application chooses the loopback adapter. Both continue with the learning period and with monitoring.

## 7.16 Sequence diagram

![Figure 7.15 Sequence diagram of live monitoring](../diagrams/png/15-sequence-diagram.png)

Figure 7.15 shows the messages between the page, the routes, the live monitor, the predictor and the database during a monitoring session. Two loops run independently. The capture thread produces one detection for every completed window. The page reads the status every two seconds. Starting and stopping return quickly because the capture runs in its own thread.

## 7.17 Data flow diagrams

![Figure 7.16 Level 0 data flow diagram](../diagrams/png/16-dfd-level-0.png)

Figure 7.16 is the context diagram. Three external entities exchange data with the system: the operator, the monitored network or the simulated devices, and the training environment.

![Figure 7.17 Level 1 data flow diagram](../diagrams/png/17-dfd-level-1.png)

Figure 7.17 divides the system into seven processes and six data stores. Processes 2 and 3 both deliver feature records to process 4, the two-stage detection, which is the reason why file analysis and live monitoring produce results of the same form. Process 5 receives the reconstruction errors of live records during the learning period and returns limits to process 4.

## 7.18 Entity relationship diagram

![Figure 7.18 Entity relationship diagram](../diagrams/png/18-er-diagram.png)

Figure 7.18 shows the three entities of the database. A user creates many batches. A batch contains many detections. A batch is one uploaded file or, in live monitoring, one captured window. Alerts, devices and model versions are not entities of the database: alerts exist only in the browser, devices are derived from the addresses of the detections, and the model identity is part of the bundle.

## 7.19 Database relationship diagram

![Figure 7.19 Database tables, columns and relationships](../diagrams/png/19-database-relationship-diagram.png)

Figure 7.19 gives the tables with their column types and constraints as they are created in `backend/database/db.py`. Deleting a batch deletes its detections through the cascade rule. The column `detail_json` of a detection holds the complete prediction, including the eight class probabilities, so that the selected record view can show them later. Section 15.4 explains the important fields.

## 7.20 Application deployment architecture

![Figure 7.20 Deployment architecture](../diagrams/png/20-deployment-architecture.png)

Figure 7.20 shows the deployment that was used: everything runs on one computer. Waitress listens on the address 127.0.0.1 and port 5001 with eight threads, so the application is reachable only from the same computer unless the address is changed. TensorFlow runs inside the same process on the processor. The capture thread and the threads of the simulator also belong to this process. The cloud environment is drawn with a dotted line because it is not needed while the application runs. The settings for operation behind a reverse proxy exist (`IIOT_TRUSTED_PROXIES`, `IIOT_SECURE_COOKIES`), but no such deployment was set up or tested for this project.

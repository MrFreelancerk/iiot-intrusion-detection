# Chapter 6. Requirement Analysis

## 6.1 Sources of the requirements

The requirements were taken from four sources inside the project folder. The client's requirement document, which has twelve sections, is not stored in the repository; its content is recorded section by section in `docs/client-requirements-review.md`, dated 11 December 2026. The project constitution in `specs/constitution.md` and the working rules in `AGENTS.md` add requirements on simplicity, scientific integrity, hardware and security. The architecture specification in `specs/architecture.md` records the decisions taken during development. The files `specs/requirements.md`, `specs/plan.md` and `specs/tasks.md` exist but are empty, so no separate requirement specification could be consulted. Appendix C traces every client requirement to its implementation and evidence.

The status words used in this chapter have fixed meanings. **Implemented** means that the code exists. **Tested** means that an automated test or a recorded run of the application exists. **Partly** means that the function works with a stated gap. **Not done** means that the requirement is open.

## 6.2 Functional requirements

Table 6.1 lists the eighteen functional requirements, the status of each in the current implementation and the place in this document where it is described.

**Table 6.1** Functional requirements and their status

| ID | Requirement | Status | Described in |
|---|---|---|---|
| FR-01 | Register an account and sign in with a user name and password; sign out | Implemented and tested | Sections 15.5 and 16.2 |
| FR-02 | Prepare the CICIoT2023 data: audit, cleaning, division into partitions, scaling | Implemented and tested | Chapters 8 and 9 |
| FR-03 | Train an autoencoder on benign records and fix a detection threshold on validation data | Implemented and tested | Chapter 10 |
| FR-04 | Train an eight-class classifier and report a confidence from its output probabilities | Implemented and tested | Chapter 11 |
| FR-05 | Apply the two-stage rule: only anomalous records reach the classifier | Implemented and tested | Chapter 12 |
| FR-06 | Export both models with preprocessing as one verifiable bundle and load it on a local processor | Implemented and tested | Sections 15.6 and 22.5 |
| FR-07 | Upload a CSV file, validate it, predict every row, store and export the results | Implemented and tested | Sections 15.7 and 16.5 |
| FR-08 | Capture packets on an authorised interface and analyse them continuously without file uploads | Implemented and tested with simulated devices and on one wireless network; not tested on industrial hardware | Chapters 13 and 14 |
| FR-09 | Convert captured packets into records with the feature names and order used in training | Partly: names and order agree; seven of the 25 values are computed differently from the dataset | Section 13.9 |
| FR-10 | Show for every record the status, category, reconstruction error, threshold, confidence, time, addresses and protocol | Implemented and tested | Sections 12.4 and 16.4 |
| FR-11 | Dashboard with totals, category distribution, activity over time and recent alerts | Implemented and tested | Chapter 17 |
| FR-12 | Detection history with filters, selected record view and CSV export | Implemented and tested; detection and history share one page | Section 16.4 |
| FR-13 | Alerts when new anomalies are stored | Implemented in the browser; no acknowledgement or resolution workflow | Chapter 18 |
| FR-14 | Model evaluation page with metrics, class-wise results, graphs and downloads | Implemented and tested | Section 16.7 |
| FR-15 | Test environment with simulated devices and simulated attacks on loopback addresses | Implemented and tested | Chapter 14 |
| FR-16 | Learn limits of normal traffic for the monitored network | Implemented and tested; added during development, not part of the client document | Section 13.10 |
| FR-17 | Fifteen evaluation and monitoring graphs | Implemented; graphs 13 and 14 exist as live charts | Chapter 20 |
| FR-18 | Demonstration on an authorised IIoT test network with benign and replayed attack traffic | Not done | Section 24.2 |

## 6.3 Nonfunctional requirements

The ten nonfunctional requirements follow in Table 6.2, each with the way in which the implementation meets it and the evidence for this.

**Table 6.2** Nonfunctional requirements and how they are met

| ID | Requirement | How it is met | Evidence |
|---|---|---|---|
| NFR-01 | Inference on an ordinary processor without a graphics processor | Both models are small dense networks; the predictor forces execution on the processor | Median 14.6 ms per record for the two stages on the project laptop (Section 19.10) |
| NFR-02 | Identical preprocessing in training, file analysis and live monitoring | One feature schema and one fitted scaler are stored in the bundle and used by one predictor | `backend/detection/preprocessing.py`; test `test_preprocessing_is_grouped_by_vector_and_scaler_is_train_only` |
| NFR-03 | Integrity of the model files | A manifest holds a SHA-256 checksum of every file; a mismatch stops loading and installation | Test `test_checksum_mismatch_stops_installation` |
| NFR-04 | Secure handling of accounts | Salted password hashes, signed session cookie, lockout after repeated failures, generic failure message | `backend/routes/auth.py`; tests in `tests/test_backend.py` and `tests/test_production.py` |
| NFR-05 | Protection of the browser interface | Content Security Policy and further response headers; cross-site write requests are refused | `backend/security.py`; tests `test_security_headers_and_csp_hash_match_inline_script`, `test_cross_origin_writes_are_refused` |
| NFR-06 | Capture only with explicit authorisation | Capture starts only when `IIOT_CAPTURE_AUTHORIZED=true`; otherwise the server answers with status 403 | Test `test_monitoring_requires_explicit_authorization` |
| NFR-07 | No invented values | Missing models or results are reported as missing; live predictions are labelled experimental | Test `test_evaluation_reports_missing_outputs_without_inventing_metrics` |
| NFR-08 | Operation on Windows and Linux | Start scripts `run.ps1` and `run.sh`; pure Python web server | Executed on Windows 11 for this document; the Linux path was not executed for this document |
| NFR-09 | Maintainability | Small modules, no build step for the pages, 139 automated tests | Chapter 21 |
| NFR-10 | Consistent display of time | All pages, charts and exports show Indian Standard Time; storage uses UTC | `DISPLAY_TIMEZONE` in `backend/config.py` |

## 6.4 Hardware requirements

The project does not define a minimum configuration by measurement. Table 6.3 therefore lists the machine on which the application was developed and executed for this document, which is a configuration that is known to work, and the cloud machine that trained the installed models.

**Table 6.3** Hardware used in the project

| Purpose | Hardware | Source of the information |
|---|---|---|
| Development, local inference and live capture | Laptop with AMD Ryzen 3 3250U processor, 2 cores and 4 threads, 5.9 GB of usable memory, no graphics processor used | Read from the operating system on 13 December 2026 |
| Training of the installed bundle `final-03` | Kaggle notebook session with two graphics processors visible | `model_metadata.json` of the bundle |
| Cloud latency measurement | Intel Xeon processor at 2.00 GHz in the notebook session | `results/metrics/colab_latency.json` |
| Network adapter for live capture | Wireless adapter of the laptop and its loopback adapter | Interface list of the monitoring page |
| Industrial devices | None. No programmable controller, sensor or gateway hardware was connected | Section 14.1 |

Memory use of the running server and the smallest sufficient configuration were not measured. Both are listed in Appendix D as open points.

## 6.5 Software requirements

**Table 6.4** Software required to run the application

| Software | Version used | Role |
|---|---|---|
| Operating system | Windows 11 Home, build 26200 on the project laptop; Linux is supported by `run.sh` | Hosts the server and the capture library |
| Python | 3.11.4 in the local environment; the start script accepts 3.11 to 3.13 | Language of the backend, the simulator and the training code |
| TensorFlow and Keras | 2.21.0 and 3.15.1 | Loading and running the two models [31], [32] |
| NumPy, pandas, scikit-learn, joblib | 2.4.6, 2.2.3, 1.6.1, 1.6.0 | Arrays, CSV reading, the fitted scaler and its file format [33], [34], [35] |
| Flask | 3.1.3 | Web framework: pages and JSON interface [36] |
| Waitress | 3.0.2 | Production web server for Windows and Linux [37] |
| Scapy | 2.8.0 | Packet capture and decoding [38] |
| Npcap | Installed on the project laptop | Capture driver that Scapy needs on Windows [39] |
| SQLite | Part of the Python standard library | Storage of users, batches and detections [40] |
| Chart.js | 4.4.7, stored in `frontend/assets/vendor` | Charts in the browser, no internet connection needed [41] |
| Web browser | Microsoft Edge and Google Chrome were used | Displays the pages |

The versions of the Python packages are pinned in `backend/requirements.txt`. The training notebook adds Matplotlib for the graphs.

## 6.6 Development, training and execution environments

The project uses three environments, one for development, one for training and one for execution. Table 6.5 compares them.

**Table 6.5** The three environments of the project

| Aspect | Development environment | Training environment | Execution environment |
|---|---|---|---|
| Machine | Project laptop | Cloud notebook session | Project laptop or any computer that meets Table 6.4 |
| Purpose | Writing and testing the application | Dataset audit, preprocessing, training, evaluation, export | Running the web application and inference |
| Python | 3.11.4 | 3.13.16 | 3.11 to 3.13 |
| TensorFlow and Keras | 2.21.0 and 3.15.1 | 2.21.0 and 3.13.2 | 2.21.0 and 3.15.1 |
| Data | 31 held-out records stored with the bundle; captured and simulated traffic | The complete dataset subset of 7,845,673 records | Uploaded files and captured traffic |
| Output | Source code, tests, documentation | Model bundle and result files as one archive | Stored detections in the SQLite database |

The versions of the training environment were read from the metadata of the bundle. The bundle was reloaded on the laptop and reproduced the stored results of its 31 fixture records on 13 December 2026, which shows that the difference between Keras 3.13.2 and 3.15.1 did not change the predictions of these records.

## 6.7 Why training takes place in a cloud notebook

The constitution of the project prescribes that expensive training is performed in Google Colab and that the local laptop is used for development and inference only. The reasons are visible in the numbers of this chapter. The dataset subset has 7.8 million records in files of 2.3 GB, and the laptop has two processor cores and less than 6 GB of memory. One autoencoder candidate needs 150 passes over the benign training records, four candidates are trained, and the classifier is trained for up to 80 passes of 2,000 steps. A cloud notebook session provides a graphics processor and more memory, and both services that were used offer such sessions free of charge within usage limits.

The training code is one self-contained notebook, `training/notebooks/CICIoT2023_Colab_Training.ipynb`. It runs on Google Colab and on Kaggle and does not import anything from the project folders. The metadata of the installed bundle `final-03` records a Kaggle input directory, so the installed models are the product of a Kaggle session of this notebook. The project owner also ran the same notebook on Google Colab; the log of that run is not stored in the repository. Students who name Google Colab as the training platform in their report should keep the output of their own run as evidence (Appendix D).

The final application does not depend on a running notebook. The notebook writes an archive that contains the models and the result files, and the command `python -m backend.artifacts` installs it locally after verifying every checksum.

## 6.8 Feasibility of inference on a local processor

Local inference is feasible, and this was measured. The autoencoder has 3,009 parameters and the classifier 50,290; their files are 77 KB and 233 KB in size. On the project laptop the median time for one record was 7.4 ms for the autoencoder, 7.8 ms for the classifier and 14.6 ms for both stages. A batch of 31 records took 15.1 ms for both stages, which is 0.49 ms per record. An uploaded file of 31 records was processed by the server in 0.47 seconds including validation and storage. During the documented run of the test environment the server analysed 839 windows from 8,352 captured packets in about four and a half minutes.

One limit was observed. During simulated flooding attacks the capture did not keep up with the packet rate, and windows were stored many seconds late (Section 14.7). The application is therefore suitable for small networks and demonstrations, not for high traffic volumes.

## 6.9 Feasibility study

### 6.9.1 Technical feasibility

Every component is built from established open source software, and the complete path from the dataset to live monitoring was executed. The models train in a free cloud session and run on a laptop. The main technical risk identified at the start, the agreement between live features and training features, was examined by measurement. It could be reduced but not removed, and it is documented as the principal limitation of the system (Sections 13.9 and 24.2).

### 6.9.2 Operational feasibility

An operator needs a browser and no knowledge of machine learning to use the pages. Starting a capture is one button, and the test environment allows a complete demonstration on one computer. On Windows the capture driver Npcap must be installed once. Live capture needs the explicit authorisation setting, which protects against accidental monitoring of a network for which no permission exists.

### 6.9.3 Economic feasibility

No software licence was purchased. Python, TensorFlow, Flask, Waitress, Scapy, SQLite and Chart.js are open source, and the dataset is offered for download by its authors [2]. Training used cloud notebook sessions of services that offer free sessions within usage limits. The hardware is one existing laptop. Two points need attention before institutional use: the licence terms of Npcap and the terms under which the dataset copy on Kaggle was shared. Both are listed in Appendix D.

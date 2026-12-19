# Client Requirement Traceability Matrix

Every requirement of the client's document with its implementation, evidence and status, as established for the project report on 13 December 2026. Chapter, section, table and figure numbers such as Section 8.6 refer to the project report, `docs/academic-report/Academic-Project-Reference.pdf`.

## 1. Basis of the matrix

The requirement document of the client is not stored in the repository. The matrix is therefore based on the review in which the project team recorded the twelve sections of that document on 11 December 2026, and its numbering follows the sections of the client document as that review gives them. The status of each requirement was established anew for this document from the source code, the installed bundle `final-03`, the automated tests and the documented run; it replaces the statuses of the earlier review.

The status words are: **Met**, the requirement is implemented and evidence of its working exists; **Partly**, it works with the stated gap; **Deviation**, the implementation differs from the wording of the requirement; **Corrected**, the requirement was changed in agreement with the client; **Not met**, the requirement is open.

## 2. Matrix

**Table 1** Traceability of the client requirements

| Section | Client requirement | Implementation | Verification evidence | Status |
|---|---|---|---|---|
| 2.1 | CICIoT2023 is used for training and evaluation | Training notebook and its configuration cell | Dataset files with checksums in `model_metadata.json`; Tables 8.1 and 8.6 | Met |
| 2.2 | Cleaning and preprocessing of the data | `prepare_data` in the training notebook; `backend/detection/preprocessing.py` | Audit result (Table 8.6); automated tests (Chapter 21) | Met |
| 2.3 | "71 numerical features" | The dataset has 46 numerical columns; the models read 25 | Audit of the files. The requirements review records that the client agreed on 11 December 2026 that 71 was a mistake; that correspondence is not in the repository | Corrected |
| 2.4 | Feature scaling | `compress_features`, `scale_features`; `scaler.joblib` | Table 9.4; `test_signed_log_transform_is_monotonic_and_defined_everywhere` | Met |
| 2.5 | Handling of class imbalance | `class_sampling_probabilities` in the training notebook | Table 9.5; `test_class_sampling_shares_follow_the_balance_setting` | Met |
| 2.6 | Same feature names and order in training and testing | `feature_schema.json`; `align_features` | `test_reordered_features_ignore_metadata_and_labels` | Met |
| 3.1 | Stage 1: autoencoder trained on benign traffic; reconstruction error against an optimised threshold gives normal or anomaly | Notebook section 8; `reconstruction_errors`; `threshold.json` | Chapter 10; automated tests (Chapter 21) | Met |
| 3.2 | Stage 2: only anomalous traffic is passed to the ANN, which names the category | `hybrid_outputs` in `backend/detection/predictor.py` | `test_only_anomalous_rows_are_classified`; reproduction of the 31 stored records (Section 21.5) | Met |
| 3.3 | Confidence from the actual output probabilities of the model | `predict_batch` | Class probabilities stored with every detection; Figure 16.6 | Met |
| 3.4 | Classes BENIGN, RECON, DOS, DDOS, MITM, MALWARE, WEB, BRUTEFORCE | `class_mapping.json` | Table 8.2. MITM is the spoofing group and MALWARE the Mirai group of the dataset | Met |
| 4.1 | Capture from an authorised network or simulator | `packet_capture.py`, `live_monitor.py`, `simulator/network.py` | Documented run of the test environment; one capture on a wireless adapter | Partly: no IIoT test network |
| 4.2 | Extraction of flow features | `feature_extraction.py` | `test_window_features_are_finite_and_schema_ordered`; comparison of Section 13.9 | Partly: windows per pair of addresses; 7 of 25 values differ from the dataset |
| 4.3 | Same feature format as in training | `to_schema` | Section 13.9 | Partly: same names and order, values partly different |
| 4.4 | Same preprocessing and scaling | One `Predictor` for files and capture | Chapter 12 | Met |
| 4.5 to 4.8 | Autoencoder, threshold, ANN for anomalies, category | `hybrid_outputs` with one threshold per record; `local_baseline.py` | Documented run; automated tests (Chapter 21) | Met; the live threshold is a learned limit, an addition to the client document |
| 4.9 | Immediate display of results | Monitoring page, refresh every 2 seconds | Figures 14.3 to 14.6 | Met |
| 4.10 | Storage in attack logs | Table `detections`; Detection and History page | 842 windows stored in the documented run; Figure 16.7 | Met |
| 4.11 | Continuous monitoring without CSV uploads | Capture thread of `LiveMonitor` | Documented run | Met |
| 4.12 | Demonstration with benign and simulated attack traffic | Test environment with learned limits | 221 of 223 normal windows judged normal; 90 of 90 attacker windows flagged (Table 14.4) | Met in the test environment; category names approximate |
| 5.1 | Flask backend; HTML, CSS and JavaScript frontend | `backend`, `frontend` | Chapter 15 | Met |
| 5.2 | Pages: login, registration, dashboard, upload, evaluation, monitoring, about, logout | `frontend/*.html`; `backend/routes/pages.py` | Figures 16.1 to 16.16 | Met; the About page lacks the navigation (defect) |
| 5.3 | "Attack Detection" and "Attack History" as two pages | One page `detection.html`; `/history` redirects to it | Figure 16.5 | Deviation: merged; to be confirmed with the client |
| 5.4 | Dashboard: total records, normal, anomalous, detected attacks | Cards and outcome chart of the dashboard | Figure 17.1 | Met in a different arrangement |
| 5.5 | Dashboard: category distribution, live detection status, recent attack alerts | Dashboard charts, status line and alert list | Figures 17.1 and 17.2 | Met |
| 5.6 | Dashboard: model performance metrics | Shown on the page Model Evaluation, not on the dashboard | Figure 16.13. The requirements review of 11 December records them on the dashboard; the documented copy does not show them there | Deviation: to be confirmed with the client |
| 6.1 | Output per record: status, category, reconstruction error, threshold, confidence, time, source and destination address, protocol | Table `detections`; detection page; CSV export | Figures 16.6 and 16.8; `test_history_filters_and_csv_export_headers` | Met |
| 6.2 | BENIGN for normal traffic | `predict_batch` | Table 12.1 | Met |
| 6.3 | No actual class or correctness claim for live traffic | Wording of the pages | Note on the detection page (Figure 16.5) | Met |
| 7.1 | Graphs 1 to 12 and 15 from real training and evaluation results | `results/graphs` | Chapter 20 | Met for `final-03` |
| 7.2 | Graphs 13 and 14: real-time traffic and attack timeline | Live charts of the monitoring page | Figures 14.3 to 14.6 and 17.4 | Met as live charts of simulated traffic |
| 7.3 | Graphs on the pages and download of graphs and reports | Evaluation page with download buttons | Figures 16.13 and 16.14; the downloads were not exercised for this document | Implemented |
| 8.1 | Accuracy, macro precision, recall, F1, class-wise scores, confusion matrix, ROC AUC, false positive rate, inference time | `results/metrics` | Chapter 19 | Met as a development evaluation with a row-level division |
| 9.1 | Dashboard alerts | `raiseAnomalyAlerts` in `common.js` | Figure 18.1 | Met; in the browser only |
| 9.2 | Live traffic charts | Monitoring page | Figures 14.3 to 14.6 | Met |
| 9.3 | History with date and time | Detection page, times in IST | Figure 16.5 | Met |
| 9.4 | CSV download of predictions | `/api/batches/<id>/predictions.csv`, `/api/detections/export.csv` | `test_upload_predicts_stores_and_exports` | Met |
| 9.5 | Error handling for invalid CSV files and missing features | `preprocessing.py`; upload route | `test_upload_rejects_bad_files` | Met |
| 9.6 | Secure login | `auth.py`, `security.py` | Tests of Table 21.3, TC-01 to TC-05 and TC-36 | Met |
| 9.7 | Folder structure and requirements file with installation instructions | `backend/requirements.txt`; `README.md`; start scripts | Chapter 22 | Met |
| 9.8 | Trained model files and backup of the final run | `backend/models` on the project computer | The three binary files are excluded from version control; the archive of `final-03` is not in the project folder | Partly: keep the archive with the project |
| 10 | Demonstration sequence of the client document | Part A of the viva guide (`docs/academic-report/Viva-Guide.pdf`) | Documented run | Met in the test environment; the original step list was not available |
| 11.1 | Title unchanged; autoencoder and ANN; CICIoT2023; no graph network | Whole project | Source code | Met |
| 11.2 | No sample values shown as detection results | Pages and `DetectionService.evaluation` | `test_evaluation_reports_missing_outputs_without_inventing_metrics` | Met; old test detections should be cleared before a demonstration |
| 11.3 | No claim of real-time detection unless every part works | Page label "experimental live predictions" | Section 13.9 | Respected |
| 11.4 | Validation in an authorised IIoT test environment | None | None | Not met |

## 3. Summary

Of the 45 requirements of Table 1, 37 are met, some of them with a stated qualification, 4 are met partly, 2 are implemented with a deviation, 1 was corrected in agreement with the client, and 1 is not met.

The open and qualified points are the following.

1. **Validation in an authorised IIoT test environment (11.4)** has not been carried out. This also limits requirement 4.1.
2. **Agreement of live features with the training data (4.2 and 4.3)** is partial. The learned limits make the normal or anomalous decision usable for live traffic; the category names remain approximate.
3. **Two deviations in the pages (5.3 and 5.6)** should be confirmed by the client: detection and history are one page, and the model performance is shown on the evaluation page instead of the dashboard.
4. **Backup of the trained model (9.8).** The model files exist on the project computer. The archive of the run should be stored with the project, because version control does not contain the binary files.

## 4. Functions added beyond the client document

The following functions are implemented although the recorded client requirements do not ask for them: limits learned from the monitored network, the test environment with simulated devices and attacks, the third outcome "unclassified anomaly", the unknown-attack test of the notebook, verification of the bundle by checksums, the restriction of the dashboard by source and period, counters and cards per device, and the dark theme.

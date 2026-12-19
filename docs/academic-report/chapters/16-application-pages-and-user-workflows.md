# Chapter 16. Application Pages and User Workflows

## 16.1 Pages and navigation

The application has eight pages. Two of them, sign-in and registration, are open to everybody. The other six require a session. All screenshots of this chapter were taken on 13 December 2026 from the running application: a frozen copy of the working tree, started on a spare port with a copy of the project database, and operated in the browser Microsoft Edge at a window size of 1440 by 900 pixels. The pictures were cropped where a page was too tall for one figure and were not edited in any other way. The stored data are those of the developers' test runs, so the counts on the pages are not results of an evaluation.

Table 16.1 gives an overview of the eight pages.

**Table 16.1** Pages of the application

| Page | Address | Purpose | Data from the server | Refresh |
|---|---|---|---|---|
| Sign in | `/login` | Start a session | `POST /api/auth/login` | On submit |
| Create account | `/register` | Register a user | `POST /api/auth/register` | On submit |
| Dashboard | `/dashboard` | Overview of all stored detections | `GET /api/dashboard` | Every 5 seconds |
| Real-Time Monitoring | `/monitoring` | Start and watch a capture or the test environment | `GET /api/monitoring/status` and the start, stop and simulator requests | Every 2 seconds |
| Detection and History | `/detection` | List, filter, inspect and export stored predictions | `GET /api/detections`, `GET /api/detections/export.csv` | Every 6 seconds |
| Dataset Upload | `/upload` | Offline prediction for a CSV file | `POST /api/upload`, `GET /api/batches/<id>/predictions.csv` | On submit |
| Model Evaluation | `/evaluation` | Results and graphs of the training run | `GET /api/evaluation`, `GET /api/graphs/...`, `GET /api/evaluation/report.csv` | On request |
| About Project | `/about` | Description of the system and its limitations | None | None |

A signed-in user moves between the pages with the sidebar on the left, whose entries are Dashboard, Real-Time Monitoring, Detection & History, Dataset Upload, Model Evaluation and About Project, followed by Logout. The top bar of every page shows the title of the page, a switch between the light and the dark theme, the notification bell, the current time in Indian Standard Time and the name of the user. The sidebar can be collapsed to a narrow strip of symbols. Opening the address of the server sends a signed-in user to the dashboard and everybody else to the sign-in page.

The client document lists "Attack Detection" and "Attack History" as two pages. In the delivered application they are one page, Detection and History, and the old address `/history` leads to it. This merger is recorded as a deviation in the requirement traceability matrix (`docs/requirements-traceability.md`).

## 16.2 Registration and sign-in

![Figure 16.1 Sign-in page](../figures/screenshots/01-login.png)

Figure 16.1 shows the sign-in page. Its objective is to start a session. The operator enters the user name and the password; the control "Show" reveals the typed password, and the option "Keep me signed in for 30 days" extends the session from 8 hours to 30 days. After a successful sign-in the dashboard opens. A wrong user name or password produces the message "Invalid username or password", and after five failures a waiting time of 60 seconds is announced. The link "Create one" leads to the registration page when self-registration is open.

![Figure 16.2 Registration page](../figures/screenshots/02-register.png)

Figure 16.2 shows the registration page. The form asks for a user name of 3 to 32 letters, digits or underscores and for a password of at least 8 characters, which must be typed twice. The page states that passwords are stored as salted hashes. After registration the user is signed in at once.

## 16.3 Dashboard

![Figure 16.3 Dashboard, upper part, all sources, light theme](../figures/screenshots/03-dashboard-all-sources-top.png)

The dashboard summarises all stored detections. Figure 16.3 shows its upper part. Below the title a status line reports whether the model bundle is loaded, whether a capture is running and when the last record was stored; it carries the remark "System state only, not network safety", because a loaded model does not mean a safe network. The controls under "Overview" restrict every figure of the page to one source (all sources, CSV upload, live capture or simulated) and one period (last hour, last 24 hours or all time); the number of records of each source is shown on its button. Six cards and five charts follow, and the list "Recent detection alerts" closes the page. Chapter 17 explains each of them.

The 45,581 records of Figure 16.3 are the accumulated test data of the development period from 7 to 13 December 2026. Most of them were stored before the learned limits existed, which is why 97.9 per cent of them are flagged. The figure demonstrates the page, not the quality of the detector.

![Figure 16.4 Dashboard in the dark theme](../figures/screenshots/04-dashboard-dark-theme-top.png)

Figure 16.4 shows the same page in the dark theme, which is selected with the moon symbol in the top bar.

## 16.4 Detection and History

![Figure 16.5 Detection and History page after the upload of the sample file](../figures/screenshots/09-detection-history.png)

This page lists every stored prediction, the newest first, 25 per page. Figure 16.5 shows it after the sample file had been uploaded. Its parts are the following.

1. **Filters and export.** The list can be restricted by traffic status (all records, anomaly, normal) and by predicted category. A badge shows the number of matching records. "Download CSV" exports all matching records with the columns identifier, time, traffic status, predicted category, detection status, reconstruction error, threshold, confidence, source and destination address, protocol and inference time.
2. **Table.** Each row shows the identifier, the time, the traffic status, the predicted category, the reconstruction error, the threshold, the confidence and, where available, the source, the destination and the protocol. An anomaly that the classifier called BENIGN carries the remark "unclassified".
3. **Chart "How unusual each listed record looks".** The reconstruction error of the listed records is drawn on a logarithmic axis, oldest to newest, with the detection threshold as a dashed line. Red points are suspected intrusions, amber points unclassified anomalies and green points normal records.
4. **Selected record.** Selecting a row or a point of the chart opens the evidence for that record.
5. **How to read this page.** Short definitions of normal, anomaly, predicted category and confidence, with the warning that stored predictions of files must never be described as live detection and that correctness is never claimed for live traffic without labels.

![Figure 16.6 A record of the uploaded file selected](../figures/screenshots/10-detection-record-selected-csv.png)

Figure 16.6 shows the panel "Selected record" for record 45612, the last row of the uploaded file. The panel explains in a sentence why the record received its status, gives the reconstruction error (459.4450), the threshold (0.7122) and its origin (the model bundle), states that the error is 645 times the threshold, and shows the confidence, the time, the inference time per record and the eight class probabilities as bars. Source, destination and protocol are "not provided", because the uploaded file has no such columns.

![Figure 16.7 Records of the test environment with their learned limits](../figures/screenshots/11-detection-live-records-learned-limits.png)

Figure 16.7 shows the same page after the documented run of the test environment. The rows now carry addresses and protocols, and the column "Threshold" differs from row to row, because every pair of devices is judged against its own learned limit: 4.8915 for the camera, 10.6585 for the controller and 1,756.8 for the operator panel. In the chart the dashed line follows these limits, and the green points lie below it.

![Figure 16.8 A window of the simulated port scan selected](../figures/screenshots/12-detection-record-selected-live.png)

Figure 16.8 shows a selected window of the simulated port scan after filtering for anomalies. The record has the source 127.0.10.66, the destination 127.0.10.1 and the protocol TCP. Its reconstruction error of 1,013.39 was judged against the threshold of the bundle, 0.7122, because the attacking device had not been present during learning. The classifier assigned the category RECON with 98.4 per cent; the neighbouring rows of the same scan carry the category DOS (Section 14.7).

## 16.5 Dataset Upload and offline prediction

![Figure 16.9 Dataset Upload page before a file is chosen](../figures/screenshots/07-upload-empty.png)

The upload page serves the offline analysis of files. Figure 16.9 shows it before a file is chosen. The card on the right states what a file must contain: the 25 feature columns with their exact names, optionally the columns `source_ip`, `destination_ip` and `protocol`, and the three possible results. A file is chosen by clicking the marked area or by dropping the file on it. "Upload and predict" sends it, and "View stored results" opens the detection page.

![Figure 16.10 Result of the upload of 31 held-out records](../figures/screenshots/08-upload-result.png)

Figure 16.10 shows the result for the file `sample-upload-31-held-out-records.csv`, which is stored in the evidence folder of this documentation. It contains the 31 held-out dataset records that are stored with the model bundle. The page reports 31 rows predicted in 0.47 seconds of server processing, 2 normal records, 29 anomalous records and 27 predicted attacks. The preview table lists for each row the detection outcome, the predicted category, the reconstruction error, the threshold and the confidence of the classifier, here labelled "ANN score". Rows 3 and 29 are unclassified anomalies, and rows 4 and 6 are normal. "Download predictions CSV" delivers all rows of the batch. An invalid file produces an error message in place of the result, and nothing is stored (Table 15.4).

The predictions of this page are stored like all others and appear on the dashboard under the source "CSV upload" and on the detection page. They are never counted as live capture.

## 16.6 Real-Time Monitoring

![Figure 16.11 Real-Time Monitoring page before a capture is started](../figures/screenshots/17-monitoring-before-capture.png)

The monitoring page controls the capture and shows its results. Its subtitle says "experimental live predictions". Figure 16.11 shows the page before a capture is started. The live card at the top reads "Ready to start", offers the two sources "Real network" and "Test environment", the list of network interfaces and the button "Start capture". Below it six figures describe the capture and the latest 60 windows, the chart "Traffic breakdown over time" and the table "Latest packet batches" show the most recent stored windows, and a notice explains that the charts per device are filled while a capture runs. The data visible in the figure are the last windows of an earlier capture on the wireless adapter.

The states of the live card during a session are shown in Chapter 14: test environment chosen (Figure 14.2), learning (Figure 14.3), monitoring (Figure 14.4) and a running simulated attack (Figure 14.5). While learning runs, the card offers "Cancel learning". Two panels at the bottom of the page can be opened: "Learned limits" (Figure 13.2), which also holds the button "Forget learned limits", and the reconstruction error chart of the latest windows (Figure 17.4).

![Figure 16.12 Monitoring page after "Stop test"](../figures/screenshots/27-monitoring-stopped-charts-held.png)

Figure 16.12 shows the page after the capture was stopped. The card reads "Stopped" with the interface, the kind of capture and the time of the stop, and the charts keep the last five minutes of the capture until the next start or a restart of the server.

## 16.7 Model Evaluation

![Figure 16.13 Model Evaluation page: result tables](../figures/screenshots/13-evaluation-tables.png)

The evaluation page presents the results of the training run that produced the installed bundle. Every number is read from the result files of that run; if the files are missing, the page says so and shows no numbers. Figure 16.13 shows its two tables. "Held-out performance" compares the autoencoder, the classifier alone and the two-stage system on the same test records by accuracy, macro precision, macro recall, macro F1, false positive rate and area under the ROC curve. "Class-wise performance" gives precision, recall, F1 and the number of records for each category, for the two-stage system or for the classifier alone. "Download report (CSV)" exports all stored metrics.

![Figure 16.14 Model Evaluation page: upper half of the graph gallery](../figures/screenshots/14-evaluation-graph-gallery.png)

Figure 16.14 shows the first nine of the 18 graphs of the gallery; each graph can be downloaded as a picture. The graphs themselves are discussed in Chapter 20.

![Figure 16.15 Model Evaluation page: provenance of the run](../figures/screenshots/15-evaluation-provenance.png)

Figure 16.15 shows the last card of the page, which identifies the run: dataset release, dataset source, whether it was a development run, the export time and the run identifier `final-03`.

These numbers describe the benchmark. They are deliberately kept on this page and are not repeated on the dashboard, so that benchmark results and operational counts cannot be confused.

## 16.8 About Project

![Figure 16.16 About Project page as it is displayed](../figures/screenshots/16-about.png)

The About page describes the system in five cards: what the system does, the model architecture, the class mapping, the known limitations and the commands to run the application. Figure 16.16 shows the page exactly as the application displays it. The sidebar and the top bar are missing, which is the defect described in Section 15.2. The card "Known limitations" marks the agreement of live features with the training data as unverified and states that a file upload is never live analysis.

## 16.9 Complete workflow from sign-in to investigation

The pages are designed to be used in the following order during a monitoring session.

1. **Sign in** on the sign-in page. The dashboard opens.
2. **Check the state** in the status line of the dashboard: the model bundle must be loaded.
3. **Open Real-Time Monitoring**, choose the source and, for a real network, the interface, and start the capture.
4. **Wait for the learning period** of three minutes while the network is in its ordinary state.
5. **Monitor.** The live card, the six figures and the charts show the capture. A new anomaly raises a banner, a toast message and a notification.
6. **Investigate.** Open Detection and History, filter for anomalies or for a category, and select a record. The panel shows the reconstruction error against its threshold, the origin of the threshold, the class probabilities, the addresses and the protocol.
7. **Judge.** Decide whether the record is a real problem. The application supports this decision with evidence; it does not make it.
8. **Review and export.** The dashboard shows the totals, the affected devices and the trend for the chosen source and period. The history can be exported as a CSV file.
9. **Stop the capture** and sign out with Logout.

For offline work the sequence is shorter: sign in, open Dataset Upload, upload a file, read the preview, download the predictions, and inspect single records on the detection page.

# Part A. Project Demonstration Guide

## A.1 Purpose and principles

This part gives a demonstration sequence for the project evaluation. Every step and every expected result was observed in the documented run of 13 December 2026 or follows directly from the code. Three principles apply.

1. **Say what kind of data each step uses.** The demonstration combines benchmark results, offline analysis of dataset records and live capture of simulated devices. Evaluators must never be left with the impression that simulated traffic is a real IIoT network or that an uploaded file is live capture.
2. **Use only authorised and controlled traffic.** The simulated attacks run between loopback addresses of the demonstration computer and cannot leave it. No attack tool may be run against the network of the college or against any device without written permission.
3. **Show the limits as well as the functions.** The weaknesses that the report states are part of the result, and stating them before an evaluator finds them is the stronger position.

## A.2 Kinds of data in the demonstration

The scenarios of the demonstration use different kinds of data, and the evaluators should be told which kind they are seeing. Table A.1 gives this information for each scenario.

**Table A.1** Demonstration scenarios and the kind of data they use

| Scenario | Kind of data | What it demonstrates | What it does not demonstrate |
|---|---|---|---|
| Model Evaluation page | Benchmark results: 815,882 held-out records of the dataset, computed in the cloud notebook | Measured quality of the models on the dataset | Quality on a real network |
| Upload of the sample file | Offline data: 31 held-out dataset records with known true category | The two-stage rule and all three outcomes on real dataset records | Anything about live capture |
| Test environment | Virtual devices that exchange genuine packets on loopback addresses; simulated attacks | The complete live path, learning of limits, alerts, investigation | Accuracy on real IIoT devices; correct category names |
| Capture on the adapter of the demonstration computer (optional) | Physical traffic of that computer on a network where capture is permitted | That a real adapter can be monitored and its traffic is judged normal after learning | Detection of attacks, since none may be carried out |
| Replay of recorded traffic | Not available in the application | | |

## A.3 Preparation before the evaluation

1. Carry out the installation of Chapter 22 on the demonstration computer and run through the whole sequence once.
2. Start with an empty history: create a new account, which starts with an empty dashboard and monitoring page, or stop the server and move the file `iiot.sqlite3` and the files `live_baseline-account*.json` out of `backend/database` (Section 22.6).
3. Keep the sample file `docs/academic-report/evidence/sample-upload-31-held-out-records.csv` at hand.
4. Start the server with `powershell -ExecutionPolicy Bypass -File .\run.ps1` about two minutes before the demonstration and wait for the line "Serving on http://127.0.0.1:5001".
5. Open `http://localhost:5001`, create an account and sign in.
6. If the network of the room is to be captured in the optional step, obtain permission first.
7. Keep the report open at Chapters 14 and 19 as a fallback. If the capture does not work on the day, the upload, the evaluation page and the history still work, and the screenshots of the documented run can be shown.

## A.4 Demonstration sequence

Table A.2 gives the sequence of sixteen steps with the result that should be visible after each step.

**Table A.2** Demonstration sequence with expected results

| Step | Action | What to point out | Expected visible result | Kind of data |
|---|---|---|---|---|
| 1 | Show the terminal of the server | The bundle is verified at start; inference runs on the processor | Log line "Model bundle verified: 25 features, 8 classes, detection threshold 0.7122" | |
| 2 | Sign in and show the dashboard | Status line: model loaded, capture stopped; no records yet | Empty-state texts in the charts instead of invented values | |
| 3 | Open Model Evaluation | The three systems on the same test records; class-wise table; graphs | Two-stage system: accuracy 0.9809, false positive rate 6.65 per cent; weak recall for RECON, MITM, WEB and BRUTEFORCE | Benchmark results |
| 4 | Open Dataset Upload and upload the sample file | Validation, prediction and storage in one request | 31 rows predicted; 2 normal, 29 anomalous, 27 predicted attacks; rows 3 and 29 are unclassified anomalies | Offline data |
| 5 | Press "Download predictions CSV" | Every row is stored and can be exported | A CSV file with 31 rows | Offline data |
| 6 | Open Detection and History and select the last record | Evidence behind a prediction | Error 459.4 against threshold 0.7122, confidence, eight class probabilities | Offline data |
| 7 | Open Real-Time Monitoring, choose "Test environment", press "Start test" | Simulated devices, genuine packets, loopback only; learning period of three minutes on the first start (later starts use the limits that were kept) | "Learning normal traffic" with a countdown; attack buttons locked; the verdict tiles wait ("Held until learning ends"); no alert is raised | Virtual devices |
| 8 | Use the three minutes to explain the architecture and the learned limits | Why the threshold of the dataset does not fit this traffic | Device cards appear for gateway, sensor, controller, camera and panel | Virtual devices |
| 9 | After learning, wait about one minute | Normal traffic is now judged against the learned limits | "Monitoring"; the note under the card says what was learned; the batches are normal; device cards "Normal" | Virtual devices |
| 10 | Open the panel "How the model decided" | One limit per pair of devices, and one for the whole network | Table with the whole network first, then the pairs with the batches learned from, usual error and limit | Virtual devices |
| 11 | Choose compromised-device as attacker and gateway as target, press "Port scan" | A device that was not present during learning. Being new is not an attack; it becomes a suspected attacker when it sends 40 anomalous batches within a minute | Note under the live card; new device card "New since learning" with isolated anomalies for about seven seconds, then "Suspected attack"; red segments in the breakdown; banner, toast and bell | Virtual devices, simulated attack |
| 12 | Open the bell and then Detection and History with the filter "Anomaly" | From alert to evidence | Windows from 127.0.10.66 to 127.0.10.1 with errors near 1,000 against the threshold 0.7122 | Virtual devices, simulated attack |
| 13 | Return to monitoring and press "Stop test" | Capture and devices stop; charts keep the last five minutes | Card "Stopped" with the time | Virtual devices |
| 14 | Open the dashboard, choose the source "Simulated" | Totals, attack events, affected devices, alert list | The records of the run; the port scan in "Recent detection alerts" | Virtual devices |
| 15 | Optional: capture on the wireless adapter with "Real network" | A real adapter; learning once per network; normal traffic afterwards; the figures of the test environment are not counted here | Batches of the computer's own traffic; some isolated anomalies; no suspected attack; no attack is run | Physical traffic |
| 16 | Sign out with Logout | | Sign-in page | |

The sequence takes about 15 to 20 minutes, of which three are the learning period.

## A.5 Points to state openly during the demonstration

1. **During learning nothing is judged.** The page shows "Learning normal traffic", the verdict tiles wait and no alert is raised. Explain that the models were trained on the traffic of the dataset, that their threshold calls nearly all traffic of another network unusual, and that the application therefore first learns what is normal for this network. A network that was learned before is not learned again.
2. **The category of the port scan may read DOS.** In the documented run the classifier named 88 of 90 scan windows DOS. The simulator itself describes the scan as resembling RECON. State that the detection was reliable and the category name approximate, and why (Section 14.7).
3. **The numbers of the evaluation page and of the dashboard are different things.** The first are measured against known labels of the dataset. The second are counts of what the detector said about traffic without labels.
4. **The devices are simulated.** Their packets are genuine, their content is not, and no industrial hardware is involved.
5. **A flooding attack makes the capture fall behind.** If "UDP flood" or "Connection flood" is shown, windows keep arriving for some time after the attack has ended, and "Stop test" may need many seconds. The port scan is the more suitable attack for a short demonstration.
6. **The About page lacks the navigation.** Avoid opening it, or mention the defect.
7. **An attack by a learned device shows the model at work.** Choose temperature-sensor as attacker and press "UDP flood". The sensor's batches then rise above the limit that was learned for the sensor itself (errors of 8 to 220 against a limit of 5.36 in the documented run) and are reported as a suspected attack within about two seconds. For the compromised device there is no learned limit, so the report rests on its being new and on the volume of its traffic.

## A.6 Questions that evaluators are likely to ask at the screen

1. *Is this a real attack?* No. It is traffic generated by the test environment between loopback addresses of this computer.
2. *How do you know the detection is correct?* For the uploaded file the true category of each record is known, and the outcome can be compared row by row (Table 12.3). For live traffic there is no ground truth; in the test environment only the device that sends the simulated attack is known.
3. *Why not show a real IIoT device?* None was available, and the validation in an authorised IIoT test network is an open requirement (`docs/requirements-traceability.md`).
4. *What happens if the attacker is active during learning?* Its traffic is learned as normal. The learning period must be run while the network is known to be in its ordinary state.
5. *Can it block the attack?* No. It is a detection system. It reports and records (Section 3.7).
6. *A new phone has joined the network. Is that reported as an attack?* No. Its card says "New since learning" and its batches are isolated anomalies. It is reported as a suspected attacker only when it sends at least 40 anomalous batches within a minute, as a flood or a scan does. "Learn again" includes it in the normal traffic.
7. *The laptop is one of several devices on this Wi-Fi. Does it see their traffic?* Only what they send to everybody, such as name and service discovery. What they exchange with the internet does not reach the laptop. Monitoring a whole network needs the capture on its gateway or on a mirror port (Part B, Q96).

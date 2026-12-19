# Chapter 24. Conclusion

## 24.1 Summary of the project

The project designed, trained and delivered a two-stage deep learning intrusion detection system for network traffic of connected devices, together with a web application that applies it to uploaded files and to captured packets. An autoencoder with a bottleneck of eight neurons, trained only on benign records of the CICIoT2023 dataset, decides whether a record is normal or anomalous. A classifier with three hidden layers, trained on the 34 original labels of the dataset, names one of eight categories for the anomalous records. A record that the autoencoder flags and the classifier calls benign is kept as an unclassified anomaly for review.

The data were prepared with a documented procedure. Of 7,845,673 records, 5,439,207 distinct and unambiguous feature vectors remained after the removal of duplicates and conflicts, and they were divided into training, validation and test partitions. Twenty-five of the 46 columns were kept as model inputs, namely those that a window of captured packets can reproduce. Both models were trained in a cloud notebook and exported as one verifiable bundle that runs on the processor of a laptop.

The application is a Flask server with a SQLite database and pages of plain HTML, CSS and JavaScript. It offers registration and sign-in, offline prediction for CSV files, live monitoring with conversations and windows of ten packets, limits learned from the monitored network, a dashboard, a detection history with the evidence for every record, alerts in the browser, a page with the evaluation results, and a test environment of simulated devices and attacks.

## 24.2 Major contributions

1. A complete and reproducible implementation of the two-stage architecture that the client specified, from the dataset to a running application.
2. A measured account of what the two-stage rule gains and costs against a classifier alone on the same test records.
3. The identification and removal of a column of the dataset that reveals the class label, and the honest reporting of the lower benchmark results that follow.
4. A measurement of the gap between benchmark-trained models and captured traffic, with its causes, and a working remedy in the form of limits learned per pair of devices.
5. A test environment that allows the whole live path to be demonstrated on one computer without industrial hardware.
6. An application that stores the evidence behind each prediction and separates benchmark results, offline analysis, simulated traffic and live capture throughout.

## 24.3 Experimental findings

On 815,882 held-out test records the two-stage system reached a binary accuracy of 98.09 per cent, reported 6.65 per cent of the benign records as attacks and left 1.75 per cent of the attack records without an attack report. The classifier alone reported 16.62 per cent of the benign records as attacks and missed 0.62 per cent of the attacks. Over eight categories the two-stage system reached 85.71 per cent accuracy and a macro F1 score of 0.621. Flooding and Mirai traffic were recognised well. Reconnaissance, man-in-the-middle, web and brute force attacks were recognised at rates around one half, and denial of service was frequently confused with distributed denial of service.

On captured traffic the threshold of the dataset was not usable: all normal windows of the simulated devices were flagged. With limits learned in three minutes, 221 of 223 normal windows were judged normal in the documented run and all 90 windows of a simulated attacker were flagged, while the category names given to these windows were mostly not the expected ones. Inference took about 15 ms per record on the project laptop.

## 24.4 Achievement of the client objectives

Table 24.1 states for each objective of the client the extent to which it was achieved.

**Table 24.1** Extent to which the objectives of the client were achieved

| Objective | Extent | Remark |
|---|---|---|
| Use of CICIoT2023 with cleaning, scaling and handling of imbalance | Achieved | Chapters 8 and 9 |
| Autoencoder trained on benign traffic with an optimised threshold | Achieved | Chapter 10 |
| Classifier for eight categories with a confidence from its probabilities | Achieved | Chapter 11 |
| Only anomalous traffic passed to the classifier | Achieved | Chapter 12 |
| Web application with the required pages, outputs and downloads | Achieved, with two deviations | Detection and history are one page; model performance is shown on the evaluation page and not on the dashboard |
| Fifteen graphs | Achieved | Two of them as live charts of simulated traffic (Chapter 20) |
| Evaluation with the required measures | Achieved as a development evaluation | Row-level division of the data (Section 9.4) |
| Real-time detection from capture to display | Achieved as a working pipeline | Feature values agree only partly with the training data; live predictions are labelled experimental |
| Demonstration with benign and simulated attack traffic | Achieved in the test environment | After learned limits were added |
| Validation in an authorised IIoT test environment | Not achieved | No industrial devices or test network were available |

The requirement traceability matrix (`docs/requirements-traceability.md`) gives the complete traceability of the requirements.

## 24.5 Practical significance

The project shows that a small autoencoder and a small classifier are sufficient to detect the loud attack types of a public dataset on ordinary hardware, and it shows with equal clarity where such a system stops: at quiet attack types, at the step from the benchmark to a real network, and at the naming of attacks in traffic that differs from the training data. For students the value of the work lies in having every stage in a form that can be run, inspected and questioned. For a practitioner the transferable results are the two-stage rule with its third outcome, the learning of limits per pair of devices, and the practice of storing the evidence behind each alert.

The system is a detection aid for laboratories, teaching and small test networks. It is not a validated protection system for an industrial plant, and it should not be presented as one until the validation in an authorised IIoT test network has been carried out.

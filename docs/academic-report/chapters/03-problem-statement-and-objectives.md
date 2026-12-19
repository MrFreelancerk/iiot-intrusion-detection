# Chapter 3. Problem Statement and Objectives

## 3.1 Problem statement

The devices of an IIoT network cannot be relied upon to protect themselves, and a rule for every possible attack cannot be written in advance. The problem addressed by this project is therefore the following: given the network traffic of connected devices, described by numerical statistics of small groups of packets, decide automatically whether a group of packets is normal or anomalous, name the attack category of anomalous traffic where this is possible, and present the result to a human operator in a form that supports investigation.

The project answers this with a detector that is trained on a public benchmark dataset and built into a web application. The same detector is applied in two situations. In offline use an operator uploads a file of traffic records in the format of the dataset. In live use the application captures packets on a network interface that the operator is authorised to monitor, converts them into records of the same form and judges them as they arrive.

## 3.2 Primary objective

The primary objective is to design, train and deliver a two-stage deep learning intrusion detection system for IIoT network traffic in which an autoencoder decides whether a record is normal or anomalous and an artificial neural network names the attack category of the anomalous records.

## 3.3 Secondary objectives

1. To prepare the CICIoT2023 dataset with a documented procedure: audit, removal of duplicates and conflicting records, division into training, validation and test partitions, and scaling fitted on training records only.
2. To train both models in a cloud notebook and export them, with their preprocessing, as one verifiable bundle that runs on the processor of an ordinary laptop.
3. To evaluate the autoencoder, the classifier and the combined system on held-out records with accuracy, precision, recall, F1 score, false positive rate, false negative rate, confusion matrices, ROC AUC and inference time.
4. To provide a web application with registration and sign-in, prediction for uploaded CSV files, live monitoring, a dashboard, a detection history with export, alerts and a page for the evaluation results.
5. To capture live packets on an authorised interface, group them per pair of communicating devices, compute the feature values of the dataset from them and pass them through the same preprocessing and models as uploaded files.
6. To provide a test environment in which simulated devices exchange real packets on the same computer, so that live monitoring and simulated attacks can be demonstrated without industrial hardware.
7. To state plainly which parts are implemented, which are tested and which remain open, and never to present sample values as detection results.

## 3.4 Motivation

Three observations motivated the work. Industrial devices are attractive targets and weakly protected. Public datasets of labelled IoT attack traffic have become large enough to train neural networks [1]. Students, finally, benefit from building a complete system, from raw data to a running application, in which every component can be explained and defended in an examination. The project rules written at its start require simplicity, reproducible training and honest reporting, and they forbid invented metrics.

## 3.5 Intended users

Four groups of users are expected. Table 3.1 names them and states how each group uses the system.

**Table 3.1** Intended users of the system

| User | Use of the system |
|---|---|
| Network or security operator of a small IIoT installation or laboratory | Starts monitoring, watches the dashboard, receives alerts and inspects detection records |
| Student or researcher | Uploads dataset files, studies the model outputs for individual records and reads the evaluation results |
| Project evaluator | Follows the demonstration sequence of the viva guide (Part A) and inspects the evidence behind the reported figures |
| Administrator of the installation | Installs a model bundle, creates accounts when self-registration is closed and operates the server |

## 3.6 Scope

The following items are inside the scope of the project.

1. Traffic that uses the Internet Protocol or ARP and reaches a network adapter of the computer on which the application runs.
2. The eight categories BENIGN, RECON, DOS, DDOS, MITM, MALWARE, WEB and BRUTEFORCE, which group the 34 labels of the dataset.
3. Detection per record: one record describes a window of up to ten packets, or one row of an uploaded file.
4. One local installation with one model bundle, one SQLite database and one or a few operators.

The following items are outside the scope.

1. Blocking, dropping or throttling of traffic. The system reports and records; it does not intervene.
2. Inspection of packet payloads and decoding of industrial protocols. The models read statistics of packet headers and sizes only.
3. Devices that do not communicate over the network, and traffic that never passes the monitoring computer.
4. A guarantee of accuracy in a real plant. The models were evaluated on a benchmark, and live monitoring was exercised with simulated devices and on one wireless network.

## 3.7 The system is a detection system, not a prevention system

An intrusion prevention system sits in the path of the traffic and can stop it. The application of this project is not placed in the path of the traffic. It receives a copy of the packets from the capture library, analyses them after they have been delivered and stores a record for each window. No function of the application changes firewall rules, closes connections or isolates devices. Its outputs are information for a person: a status on the monitoring page, an alert banner, a notification and a row in the detection history. Any reaction to an alert is the decision of the operator.

## 3.8 Practical significance

The project shows, with a working example, how a learned detector can be carried from a benchmark dataset into an application that captures real packets, and where the difficulties of that step lie. Its most instructive result is negative as well as positive: on the benchmark the detector performs well in several categories, while unchanged use of its threshold on captured traffic classified all normal traffic as anomalous until the application learned the normal behaviour of the monitored network itself. Reporting this gap, its measured causes and the remedy that was built is of more value to students and evaluators than a single accuracy figure.

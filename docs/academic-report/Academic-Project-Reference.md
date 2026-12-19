# Deep Learning Based Anomaly Detection and Intrusion Identification in IIoT Networks

 Academic project reference document

 Technical documentation of the implemented application, prepared for the final year project report, presentation, demonstration and viva examination

 State of the project folder documented: 13 December 2026, model bundle `final-03`

## About this document

This document describes the project as it exists in the project folder, not as it was first planned. Every figure quoted here was read from a file of the repository, from the output of the training run that produced the installed models, from a test that was executed while this document was prepared, or from a published source that is listed in Chapter 26. Where a number could not be found, the document says so and the open point is collected in Appendix D.

Three kinds of statement are kept apart throughout the text. A function is called **implemented** when its code exists in the repository. It is called **tested** when a recorded run exists, either an automated test or a run of the application itself. It is called **proposed** or **future work** when it does not exist yet. The traceability matrix in Appendix C names the implementation and the verification evidence of every client requirement and gives its status.

The application was still being changed while this document was written. The page descriptions and screenshots therefore refer to one frozen copy of the working tree, taken on 13 December 2026 at 13:56 IST from commit `cd0c3b0` with its uncommitted changes. The file list and checksums of that copy are stored in `evidence/application-snapshot.json`. If the pages are changed afterwards, Chapters 16 to 18 and the screenshots have to be brought up to date before the report is submitted.

The chapters follow the order of a college project report. Each chapter is also kept as a separate Markdown file in the `chapters` folder so that students can copy the content into the format their college prescribes. Diagrams are stored as PNG and SVG files together with their Mermaid sources.

## Contents

1. Chapter 1. Abstract
2. Chapter 2. Introduction
3. Chapter 3. Problem Statement and Objectives
4. Chapter 4. Literature Survey
5. Chapter 5. Existing System and Proposed System
6. Chapter 6. Requirement Analysis
7. Chapter 7. System Architecture and Design
8. Chapter 8. Dataset Description
9. Chapter 9. Data Preprocessing
10. Chapter 10. Autoencoder Model
11. Chapter 11. Artificial Neural Network
12. Chapter 12. Hybrid Intrusion Detection Methodology
13. Chapter 13. Network Communication and Feature Extraction
14. Chapter 14. IoT Connectivity and Real Time Testing
15. Chapter 15. Application Implementation
16. Chapter 16. Application Pages and User Workflows
17. Chapter 17. Dashboard Analytics and Visualization
18. Chapter 18. Security Alert Management
19. Chapter 19. Experimental Results and Performance Evaluation
20. Chapter 20. Required Graphs and Experimental Visualizations
21. Chapter 21. Software Testing
22. Chapter 22. Installation and Execution Guide
23. Chapter 23. Project Demonstration Guide
24. Chapter 24. Advantages, Limitations and Future Scope
25. Chapter 25. Conclusion
26. Chapter 26. References and Bibliography
27. Chapter 27. Viva Preparation
28. Appendix A. Dataset Feature Dictionary
29. Appendix B. API Reference
30. Appendix C. Client Requirement Traceability Matrix
31. Appendix D. Information Required Before Final Submission
32. Appendix E. Documentation Verification Report


## List of figures

1. Figure 7.1 Overall system architecture
2. Figure 7.2 Complete project workflow from the dataset to the application
3. Figure 7.3 Model training workflow of the notebook
4. Figure 7.4 Two-stage (hybrid) detection workflow for one record
5. Figure 7.5 Offline prediction workflow for an uploaded CSV file
6. Figure 7.6 Real-time monitoring workflow
7. Figure 7.7 Packet capture and window formation
8. Figure 7.8 Feature extraction from one packet window
9. Figure 7.9 Architecture of the installed autoencoder and its use at inference
10. Figure 7.10 Architecture of the installed classifier
11. Figure 7.11 Generation of alerts in the browser
12. Figure 7.12 Authentication sequence
13. Figure 7.13 Use case diagram
14. Figure 7.14 Activity diagram of a monitoring session
15. Figure 7.15 Sequence diagram of live monitoring
16. Figure 7.16 Level 0 data flow diagram
17. Figure 7.17 Level 1 data flow diagram
18. Figure 7.18 Entity relationship diagram
19. Figure 7.19 Database tables, columns and relationships
20. Figure 7.20 Deployment architecture
21. Figure 8.1 Number of records per original label in the dataset copy
22. Figure 10.1 Training and validation loss of the selected autoencoder
23. Figure 11.1 Training and validation accuracy of the classifier
24. Figure 11.2 Training and validation loss of the classifier
25. Figure 11.3 Macro F1 score of the classifier on the validation records
26. Figure 13.1 Learning of limits for normal traffic
27. Figure 13.2 Panel "Learned limits" of the monitoring page after the documented run
28. Figure 14.1 Architecture of the test environment
29. Figure 14.2 Live card of the monitoring page with the test environment chosen
30. Figure 14.3 Monitoring page during the learning period, upper part
31. Figure 14.4 Monitoring page 54 seconds after the end of learning, upper part
32. Figure 14.5 Monitoring page during the simulated port scan, upper part
33. Figure 14.6 Monitoring page during the simulated port scan, lower part with the device cards
34. Figure 16.1 Sign-in page
35. Figure 16.2 Registration page
36. Figure 16.3 Dashboard, upper part, all sources, light theme
37. Figure 16.4 Dashboard in the dark theme
38. Figure 16.5 Detection and History page after the upload of the sample file
39. Figure 16.6 A record of the uploaded file selected
40. Figure 16.7 Records of the test environment with their learned limits
41. Figure 16.8 A window of the simulated port scan selected
42. Figure 16.9 Dataset Upload page before a file is chosen
43. Figure 16.10 Result of the upload of 31 held-out records
44. Figure 16.11 Real-Time Monitoring page before a capture is started
45. Figure 16.12 Monitoring page after "Stop test"
46. Figure 16.13 Model Evaluation page: result tables
47. Figure 16.14 Model Evaluation page: upper half of the graph gallery
48. Figure 16.15 Model Evaluation page: provenance of the run
49. Figure 16.16 About Project page as it is displayed
50. Figure 17.1 Dashboard restricted to the simulated source, upper part
51. Figure 17.2 Dashboard restricted to the simulated source, lower part
52. Figure 17.3 Device charts and device cards of the monitoring page after learning
53. Figure 17.4 Reconstruction error of the latest 60 windows relative to their thresholds
54. Figure 18.1 Alert banner, toast message and notification list during the simulated port scan
55. Figure 18.2 Live card with the note on the running simulated attack
56. Figure 20.1 Distribution of the reconstruction error on the test partition
57. Figure 20.2 Reconstruction error distribution with the frozen threshold
58. Figure 20.3 Decision of the autoencoder on the test partition
59. Figure 20.4 Confusion matrix of the two-stage system over eight categories
60. Figure 20.5 Confusion matrix of the classifier alone over eight categories
61. Figure 20.6 Precision, recall and F1 score per category for the classifier alone and for the two-stage system
62. Figure 20.7 Categories predicted by the two-stage system on the test partition
63. Figure 20.8 ROC curves of the classifier, one category against all others
64. Figure 20.9 Accuracy, macro F1 and weighted F1 of the three systems in the binary task
65. Figure 20.10 Highest class probability of the classifier for all test records
66. Figure 20.11 Median inference time per batch in the cloud notebook
67. Figure 20.12 Median inference time per batch on the project laptop
68. Figure 20.13 Share of the test records of a withheld attack category that was noticed


## List of tables

1. Table 3.1 Intended users of the system
2. Table 4.1 Comparison of the surveyed publications
3. Table 5.1 Advantages and limitations of the existing approaches
4. Table 5.2 Comparison of existing approaches with the implemented two-stage system
5. Table 6.1 Functional requirements and their status
6. Table 6.2 Nonfunctional requirements and how they are met
7. Table 6.3 Hardware used in the project
8. Table 6.4 Software required to run the application
9. Table 6.5 The three environments of the project
10. Table 7.1 Components of the architecture and their source files
11. Table 7.2 Use cases, actors and entry points
12. Table 8.1 Files of the dataset copy used for training
13. Table 8.2 Original labels, their category and their number of records in the files
14. Table 8.3 Records per category before and after cleaning
15. Table 8.4 Statistics of the 25 model features over all records of the files
16. Table 8.5 Findings about feature definitions
17. Table 8.6 Result of the dataset audit
18. Table 9.1 Preprocessing operations and where they are implemented
19. Table 9.2 Records per category in the three partitions
20. Table 9.3 Removed columns and the reasons recorded for them
21. Table 9.4 Worked example of the scaling for five features of one held-out record
22. Table 9.5 Share of each category in the training partition and in the training batches of the classifier
23. Table 10.1 Layers of the installed autoencoder
24. Table 10.2 Training configuration of the autoencoder
25. Table 10.3 The four autoencoder candidates on the validation records
26. Table 10.4 Separation of benign validation records from each attack category by the selected model (area under the ROC curve)
27. Table 10.5 Candidate thresholds on the validation records
28. Table 10.6 Worked example of a normal record (record 4 of the stored held-out records, true category BENIGN)
29. Table 10.7 Worked example of an anomalous record (record 28 of the stored held-out records, true category DOS)
30. Table 11.1 Layers of the installed classifier
31. Table 11.2 Training configuration of the classifier
32. Table 11.3 The six highest label probabilities of the example record
33. Table 11.4 Category probabilities of the example record after the layer `category_sum`
34. Table 12.1 The three detection outcomes of the application
35. Table 12.2 Fields of one prediction result
36. Table 12.3 Outcomes of six stored held-out records
37. Table 12.4 Outcomes of the two-stage system by true category, in per cent of the records of the category
38. Table 13.1 Capture configuration of the application
39. Table 13.2 Computation of the 25 model features from one window
40. Table 13.3 The ten packets of the illustrative window
41. Table 13.4 Feature values computed by the application for the illustrative window
42. Table 13.5 Model features that differ between the live extractor and the published file
43. Table 13.6 Normal simulated traffic judged with the threshold of the bundle (0.7122)
44. Table 13.7 Limits learned in the documented run of the test environment (13 December 2026, 14:00 to 14:03 IST)
45. Table 14.1 Sources of traffic and their status
46. Table 14.2 Simulated devices of the test environment
47. Table 14.3 Simulated attacks
48. Table 14.4 Timeline and stored results of the documented run
49. Table 15.1 Technology stack of the delivered application
50. Table 15.2 Tables and important fields of the database
51. Table 15.3 Overview of the JSON interface
52. Table 15.4 Error situations and responses of the server
53. Table 15.5 Settings of the application
54. Table 16.1 Pages of the application
55. Table 17.1 Terms of the operational pages
56. Table 17.2 The six key figures of the dashboard
57. Table 17.3 Charts and lists of the dashboard
58. Table 17.4 The six key figures of the monitoring page
59. Table 17.5 Charts and lists of the monitoring page
60. Table 17.6 Behaviour of the dashboard and the monitoring page in special situations
61. Table 18.1 Functions of alert management and their status
62. Table 19.1 Binary results of the three systems on the test partition
63. Table 19.2 Binary confusion counts of the three systems
64. Table 19.3 Overall results over eight categories
65. Table 19.4 Class-wise precision, recall and F1 on the test partition
66. Table 19.5 Confusion matrix of the two-stage system on the test partition (rows: true category, columns: predicted category)
67. Table 19.6 Contribution of each stage to the errors of the two-stage system
68. Table 19.7 Earlier bundle and installed bundle on their own test records
69. Table 19.8 Outcomes for the test records of a category that was withheld from training, in per cent of its records
70. Table 19.9 Measured inference time of the models (median and 95th percentile over 20 repetitions after 3 warm-up batches)
71. Table 19.10 Summary of the comparison
72. Table 20.1 Inventory of the fifteen required visualisations
73. Table 20.2 True and predicted number of test records per category
74. Table 21.1 Levels of testing and their coverage
75. Table 21.2 Automated test modules
76. Table 21.3 Test cases executed by the automated tests
77. Table 21.4 System test cases of the documented run of 13 December 2026
78. Table 21.5 Tests that were not executed for this document
79. Table 22.1 Prerequisites
80. Table 22.2 Troubleshooting
81. Table 23.1 Demonstration scenarios and the kind of data they use
82. Table 23.2 Demonstration sequence with expected results
83. Table 24.1 Limitations of the system and the evidence for them
84. Table 25.1 Extent to which the objectives of the client were achieved
85. Table 26.1 External software and resources used by the project
86. Table A.1 Feature dictionary of the 46 dataset columns
87. Table B.1 Authentication endpoints
88. Table B.2 State endpoints
89. Table B.3 Dashboard, upload and history endpoints
90. Table B.4 Monitoring endpoints
91. Table B.5 Simulator endpoints (available only when `IIOT_SIMULATOR_ENABLED` is true)
92. Table B.6 Evaluation endpoints
93. Table C.1 Traceability of the client requirements
94. Table D.1 Missing information
95. Table D.2 Open work
96. Table E.1 What was inspected and what was executed
97. Table E.2 Verification of the thirteen required points
98. Table E.3 Contradictions found
99. Table E.4 Findings in the application


## List of abbreviations

| Abbreviation | Meaning |
|---|---|
| AE | Autoencoder |
| ANN | Artificial neural network |
| API | Application programming interface |
| ARP | Address Resolution Protocol |
| AUC | Area under the curve |
| CIC | Canadian Institute for Cybersecurity |
| CPU | Central processing unit |
| CSP | Content Security Policy |
| CSV | Comma-separated values |
| DDoS | Distributed denial of service |
| DFD | Data flow diagram |
| DNS | Domain Name System |
| DoS | Denial of service |
| ER | Entity relationship |
| FNR | False negative rate |
| FPR | False positive rate |
| GPU | Graphics processing unit |
| HTTP, HTTPS | Hypertext Transfer Protocol, and its secure form |
| ICMP | Internet Control Message Protocol |
| IDS | Intrusion detection system |
| IIoT | Industrial Internet of Things |
| IoT | Internet of Things |
| IP | Internet Protocol |
| IPS | Intrusion prevention system |
| IST | Indian Standard Time |
| JSON | JavaScript Object Notation |
| MITM | Man in the middle |
| MSE | Mean squared error |
| OT | Operational technology |
| PCAP | Packet capture file |
| PLC | Programmable logic controller |
| ReLU | Rectified linear unit |
| ROC | Receiver operating characteristic |
| SQL | Structured Query Language |
| SSH | Secure Shell |
| TCP | Transmission Control Protocol |
| TTL | Time to live |
| UDP | User Datagram Protocol |
| WSGI | Web Server Gateway Interface |


# Chapter 1. Abstract

Industrial Internet of Things (IIoT) networks connect sensors, controllers, cameras and operator stations to one another and to enterprise systems. The same connectivity exposes them to reconnaissance, flooding, spoofing, malware and web attacks, and many of the connected devices cannot run security software of their own. A network intrusion detection system observes the traffic instead and reports what looks suspicious. Detection based on fixed signatures recognises only what has been described in advance, so this project studies a learning approach that first decides whether traffic is unusual and then names the kind of attack.

The project builds a two-stage deep learning detector on the public CICIoT2023 dataset and delivers it inside a working web application. The first stage is an autoencoder with layers of 32, 16, 8, 16 and 32 neurons that is trained only on benign records. A record whose reconstruction error is above a threshold frozen on validation data is treated as an anomaly. The second stage is an artificial neural network with hidden layers of 256, 128 and 64 neurons. It is applied only to anomalous records and assigns one of seven attack categories (RECON, DOS, DDOS, MITM, MALWARE, WEB and BRUTEFORCE) together with the probability of that category. An anomaly that the classifier calls benign is reported as an unclassified anomaly that requires investigation.

The dataset subset used holds 7,845,673 records with 46 numerical columns and 34 original labels. After exact duplicates and label conflicts were removed, 5,439,207 records were divided into training, validation and test partitions in the ratio 70:15:15. The models read 25 of the 46 columns, namely those that a window of captured packets can reproduce. Training was carried out in a cloud notebook with graphics processors, and the exported models run on the central processor of an ordinary laptop.

On the 815,882 held-out test records the two-stage system separated attack records from benign records with an accuracy of 98.09 per cent. It reported 6.65 per cent of the benign records as attacks and did not report 1.75 per cent of the attack records. Over the eight categories the accuracy was 85.71 per cent and the macro F1 score was 0.621; DoS and DDoS floods are frequently confused with each other, and the web and brute force categories remain weak. These figures describe one benchmark and one random division of its records. Near-identical records of the same capture can lie on both sides of that division, so the figures are development results and not a measurement of accuracy in a deployed network.

The application is written with Flask, SQLite and plain HTML, CSS and JavaScript. It offers registration and sign-in, prediction for uploaded CSV files, live monitoring of an authorised network interface with Scapy, a dashboard, a searchable detection history, alerts and a page that shows the evaluation results of the installed models. Live feature values do not match the training data closely enough for the benchmark threshold to be used directly on captured traffic. Live monitoring therefore learns, during the first three minutes of every capture, how the normal traffic of each pair of devices scores and judges later traffic against those learned limits. In a test environment with simulated devices on the same computer, 590 of 594 batches of normal traffic were then shown as normal and all 513 batches sent by the simulated attacker were flagged. The system has not been tested on industrial hardware, and it detects and reports intrusions without blocking them.

**Keywords:** Industrial Internet of Things, intrusion detection system, anomaly detection, autoencoder, artificial neural network, CICIoT2023, network traffic analysis, Flask.


# Chapter 2. Introduction

## 2.1 The Internet of Things

The Internet of Things (IoT) is the name given to everyday and industrial objects that carry a processor, sensors or actuators and a network connection. A smart plug, a surveillance camera, a temperature probe and a voice assistant are typical examples. Such devices are small, inexpensive and numerous. They usually run a reduced operating system, receive few software updates and are installed by people who are not security specialists. The laboratory in which the dataset of this project was recorded contained 105 such devices [1].

## 2.2 The Industrial Internet of Things

The Industrial Internet of Things (IIoT) applies the same idea to factories, utilities, transport and other industrial settings. Sisinni and co-authors describe it as the use of connected devices to improve industrial processes, and they name energy efficiency, real-time behaviour, coexistence, interoperability and security as its main challenges [3]. Boyes and co-authors propose a framework for describing IIoT devices by characteristics such as industry sector, location and connectivity, with the aim of supporting threat and vulnerability analysis [4].

Industrial systems differ from office systems in what a failure costs. An interrupted web session is an inconvenience. An interrupted control loop can stop production or endanger people. Guidance on operational technology therefore stresses performance, reliability and safety requirements next to the usual security goals [5].

## 2.3 Industrial network communication

An industrial network carries several kinds of traffic at the same time. Sensors publish readings at regular intervals, often with lightweight publish and subscribe protocols. Controllers such as programmable logic controllers (PLCs) are polled with request and response protocols. Cameras send continuous streams of video frames. Operator panels load status pages from web servers. Most of this traffic travels over the Internet Protocol (IP) using the Transmission Control Protocol (TCP) or the User Datagram Protocol (UDP), which Chapter 13 explains in the detail this project needs.

The test environment of this project imitates exactly these four behaviours with small programs: a sensor that sends one reading per second over TCP, a controller that exchanges a request and a reply twice per second, a camera that sends about ten frames per second over UDP and an operator panel that loads a page every three seconds over HTTP (Chapter 14).

Normal industrial traffic is often more regular than office traffic, because machines repeat the same exchanges. This regularity is the reason why learning the usual behaviour of a network, and reporting departures from it, is an attractive idea for IIoT security.

## 2.4 Cybersecurity challenges

The attacks contained in the dataset of this project give a concrete picture of the threats to connected devices [1]:

1. **Reconnaissance.** An attacker scans hosts and ports to find out which devices exist and which services they offer.
2. **Denial of service (DoS) and distributed denial of service (DDoS).** One or many sources send so much traffic that a device or service can no longer answer.
3. **Spoofing and man in the middle.** An attacker forges ARP or DNS answers so that traffic is sent through a machine under the attacker's control.
4. **Malware.** Infected devices are recruited into a botnet. The dataset contains floods generated by the Mirai family.
5. **Web attacks.** Injection, cross-site scripting, malicious uploads and similar attacks target web interfaces.
6. **Brute force.** Passwords are guessed with a dictionary.

Several properties of IIoT networks make these threats hard to handle. The devices are heterogeneous, they often cannot run an antivirus agent, they stay in service for many years, and stopping them for maintenance is costly.

## 2.5 Intrusion detection systems

An intrusion detection system (IDS) monitors events in a computer or a network and analyses them for signs of security policy violations. An intrusion prevention system (IPS) does the same and also attempts to stop the detected incident [6]. Denning's model of 1987 already described the central idea of anomaly detection: profiles of normal behaviour are kept, and behaviour that deviates from the profile is reported [7].

Detection systems are commonly divided by where they look and by how they decide. A network IDS inspects traffic on the network, while a host IDS inspects one machine. A signature based system compares traffic with stored descriptions of known attacks; Snort is a well known rule based example [8]. An anomaly based system learns what normal looks like and reports departures from it [9].

The system built in this project is a network based detector that combines both ways of deciding. It reports its findings to an operator. It does not block traffic, so it is an intrusion detection system and not an intrusion prevention system.

## 2.6 Limits of traditional approaches

A signature describes an attack that somebody has already seen and analysed. Traffic that matches no signature passes unnoticed, which is a problem for new attacks, for variants of old attacks and for the proprietary protocols found in industry. Rule sets also have to be written and maintained by specialists for each environment.

Anomaly detection avoids the need for a description of every attack, at the price of false alarms: unusual traffic is not necessarily malicious. Sommer and Paxson argue that this is the main reason why machine learning based intrusion detection is harder to use in real networks than its results on benchmark data suggest [10]. This project meets the same difficulty and reports it openly in Chapters 13, 19 and 24.

## 2.7 Deep learning and its relevance

Deep learning uses neural networks with several layers that learn their internal representation from data [17]. Two properties make it relevant to intrusion detection. First, a network can be trained to reproduce its own input through a narrow middle layer. Such an autoencoder learns a compact description of the data it was trained on, and inputs unlike the training data are reproduced badly [13]. Trained on benign traffic alone, it becomes an anomaly detector that needs no examples of attacks. Second, a supervised classifier can learn to separate many attack categories from labelled examples, which hand-written rules do poorly when the categories differ in subtle statistical ways [11], [23].

Deep learning also has known weaknesses in this field. The result depends on the data that was available for training, on how the data was divided for evaluation, and on whether the features computed during training can be computed in the same way in operation [10], [12]. The present project was designed so that each of these points is measured and reported instead of assumed.

## 2.8 Organisation of the document

Chapters 3 to 6 state the problem, review the literature, compare existing approaches with the proposed one and analyse the requirements. Chapter 7 presents the design with its diagrams. Chapters 8 to 12 cover the dataset, the preprocessing, the two models and the way they work together. Chapters 13 and 14 explain the networking background, packet capture, feature extraction and the test environment. Chapters 15 to 18 describe the application, its pages, the dashboard and the alerts. Chapters 19 to 21 report the experimental results, the graphs and the software tests. Chapters 22 and 23 are practical guides for installation and demonstration. Chapters 24 and 25 discuss advantages, limitations, future work and conclusions. Chapter 26 lists the references and Chapter 27 prepares students for the viva examination.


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
| Project evaluator | Follows the demonstration sequence of Chapter 23 and inspects the evidence behind the reported figures |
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


# Chapter 4. Literature Survey

## 4.1 Method of the survey

The survey covers six topics: the foundations of intrusion detection, machine learning and deep learning for intrusion detection, autoencoders for anomaly detection, datasets for IoT and IIoT security, published studies on the CICIoT2023 dataset, and known pitfalls of evaluating learned detectors.

For every publication listed here the title, authors, year, venue and DOI were checked on 13 December 2026 against the publisher page, the DOI landing page or the official conference page. The short descriptions of method and findings restate what the abstracts and publisher pages say. The complete papers were not read in full while this document was prepared, with the exception of the dataset paper [1], whose definitions the project code follows. Students must read each paper they cite in their own report before submission; this is recorded in Appendix D.

## 4.2 Foundations of intrusion detection

Denning introduced a model in which audit records are compared with profiles of normal behaviour and abnormal patterns are reported, independent of any particular system or type of intrusion [7]. This is the origin of anomaly based detection. Roesch presented Snort as a lightweight, rule based network detector built on packet capture, which is the classic representative of signature based detection [8]. The NIST guide to intrusion detection and prevention systems defines detection as monitoring events for signs of violations and prevention as detection combined with an attempt to stop the incident [6]. The distinction matters for this project, which detects and reports only.

Chandola, Banerjee and Kumar surveyed anomaly detection across application domains and grouped the techniques by their assumptions [9]. Their observation that a technique is only as good as its notion of normal behaviour applies directly to the first stage of the present system.

## 4.3 Machine learning and deep learning for intrusion detection

Buczak and Guven reviewed data mining and machine learning methods for intrusion detection and discussed the datasets and the complexity of the algorithms [11]. Vinayakumar and co-authors compared deep neural networks with classical classifiers on several public datasets, among them KDD Cup 99, NSL-KDD, UNSW-NB15 and CICIDS2017, and reported better results for the deep networks [23]. Shone and co-authors combined a non-symmetric deep autoencoder for feature learning with a classifier and evaluated the combination on KDD Cup 99 and NSL-KDD [22]. Javaid and co-authors used sparse autoencoders followed by soft-max regression on NSL-KDD [19]. These studies established the two building blocks that the present project also uses: an autoencoder that learns a representation without labels, and a supervised network that assigns classes.

## 4.4 Autoencoders for anomaly detection

Hinton and Salakhutdinov showed that a multilayer autoencoder can compress high-dimensional data into a short code and reconstruct it better than principal component analysis [13]. Sakurada and Yairi applied autoencoders to anomaly detection and compared them with linear and kernel principal component analysis on artificial data and on spacecraft telemetry [18]. Two systems are close to the present work in purpose. Kitsune, by Mirsky and co-authors, detects network attacks online with an ensemble of small autoencoders and without supervision [20]. N-BaIoT, by Meidan and co-authors, trains a deep autoencoder on the normal traffic of each IoT device and detects botnet traffic as a deviation; it was evaluated on nine commercial devices infected with Mirai and BASHLITE [21].

Both systems learn normal behaviour from the monitored network itself. The present project started differently, with one autoencoder trained on the benign records of a benchmark, and arrived at a related idea for live use: limits learned per pair of devices from the monitored network (Chapters 13 and 14). The authors of Kitsune note that an adversary who is active during the initial training phase could evade detection [20]. The learning period of the present application has the same weakness and states it on the monitoring page.

## 4.5 Datasets for IoT and IIoT security

The quality of a learned detector is bounded by its data. CICIDS2017 provided labelled flows with more than 80 features for benign traffic and common attacks [24]. Bot-IoT was generated in a virtualised IoT testbed with botnet scenarios [25]. Edge-IIoTset collected traffic of IoT and IIoT applications with fourteen attacks in five categories and proposed 61 features [26]. X-IIoTID was designed to be independent of particular connectivity protocols and devices [27].

CICIoT2023, the dataset of this project, was recorded by the Canadian Institute for Cybersecurity in a laboratory with 105 real IoT devices. Thirty-three attacks in seven categories (DDoS, DoS, reconnaissance, web based, brute force, spoofing and Mirai) were executed, features were computed as mean values over windows of 10 or 100 packets, and logistic regression, perceptron, AdaBoost, random forest and deep neural network models were evaluated by its authors [1], [2]. Chapter 8 describes the subset used here.

## 4.6 Published studies on CICIoT2023

Becerra-Suarez and co-authors evaluated a deep neural network, a long short-term memory network and a convolutional network on CICIoT2023 and reported a multiclass accuracy of 99.10 per cent for the convolutional network [28]. Yaras and Dener combined a one-dimensional convolutional network with a long short-term memory network in a big data environment and reported 99.96 per cent multiclass accuracy [29]. Tseng and co-authors compared seven deep learning models, including a transformer, and reported 99.40 per cent multiclass accuracy for the transformer [30].

The present project reports lower figures for its installed models: 85.71 per cent accuracy over eight categories on its held-out records (Chapter 19). The difference must be read together with three decisions of this project, each of which lowers the benchmark score in exchange for a more realistic test. Exact duplicate records are removed before the division into partitions. Twenty-one of the 46 columns are not given to the models, among them the column `IAT`, whose values in this subset follow the class label and which the earlier models of the project depended on. The two-stage rule lets the autoencoder release records as normal before the classifier sees them. With the earlier models of this project, which read all 46 columns including `IAT`, the same two-stage rule reached 98.07 per cent accuracy on their test records. Whether the cited studies are affected by the same properties of the data was not examined, and no claim about them is made here.

## 4.7 Pitfalls of evaluation

Sommer and Paxson explained why good benchmark results in intrusion detection often fail to carry over to operational networks: the cost of errors is high, real traffic is diverse, and evaluation is difficult [10]. Arp and co-authors analysed thirty papers from leading security venues and described recurring pitfalls such as sampling bias, features that leak the label, inappropriate baselines and evaluation that does not reflect the deployment setting [12]. Three of these pitfalls were found and handled in this project: a column that follows the class label (`IAT`), near-duplicate records on both sides of a random division, and feature values that live capture cannot reproduce. Chapters 8, 9, 13 and 19 report how.

## 4.8 Comparison of the surveyed literature

Table 4.1 compares the publications discussed in this chapter. The findings are stated as their authors reported them and were not reproduced in this project.

**Table 4.1** Comparison of the surveyed publications

| Publication, authors and year | Dataset | Methodology | Findings as reported | Limitations | Relevance to this project |
|---|---|---|---|---|---|
| An intrusion-detection model. D. E. Denning, 1987 [7] | Audit records of a computer system (model paper) | Profiles of normal behaviour, statistical deviation, rule base | A general model of real-time intrusion detection that is independent of system and attack type | Gradual changes of behaviour and unmonitored features can escape detection | Conceptual basis of the anomaly stage |
| Snort: lightweight intrusion detection for networks. M. Roesch, 1999 [8] | Live packets | Packet capture with rule based content matching | A small, portable, rule based network detector | Detects what its rules describe | Representative of the signature based existing system in Chapter 5 |
| Anomaly detection: a survey. V. Chandola, A. Banerjee, V. Kumar, 2009 [9] | Survey | Classification of anomaly detection techniques by assumption | A structured overview with advantages and disadvantages of each family | Survey, no new experiment | Terminology and framing of the anomaly stage |
| Outside the closed world. R. Sommer, V. Paxson, 2010 [10] | Position paper | Analysis of why learned detectors are rarely deployed | Network intrusion detection is a harder domain for machine learning than others | No detector proposed | Explains the gap between benchmark and live results found in this project |
| A survey of data mining and machine learning methods for cyber security intrusion detection. A. L. Buczak, E. Guven, 2016 [11] | Survey of public datasets | Tutorial description and comparison of methods | Overview of methods, datasets and complexity | Survey, no new experiment | Background for the choice of a supervised classifier |
| Reducing the dimensionality of data with neural networks. G. E. Hinton, R. R. Salakhutdinov, 2006 [13] | Image and document data | Deep autoencoders with layer-wise initialisation | Autoencoders give better low-dimensional codes than principal component analysis | Depends on good initial weights | Basis of the autoencoder in Chapter 10 |
| Anomaly detection using autoencoders with nonlinear dimensionality reduction. M. Sakurada, T. Yairi, 2014 [18] | Artificial data and spacecraft telemetry | Reconstruction error of autoencoders compared with linear and kernel PCA | Autoencoders detect subtle anomalies that linear PCA misses | Manual parameter tuning, no temporal modelling | Supports reconstruction error as an anomaly score |
| A deep learning approach for network intrusion detection system. A. Javaid, Q. Niyaz, W. Sun, M. Alam, 2016 [19] | NSL-KDD | Sparse autoencoder for feature learning, soft-max regression | The self-taught approach outperformed plain soft-max regression | Evaluation limits for the multiclass cases | Early combination of an autoencoder with a classifier |
| Kitsune: an ensemble of autoencoders for online network intrusion detection. Y. Mirsky, T. Doitshman, Y. Elovici, A. Shabtai, 2018 [20] | Captured network traffic with attacks | Online, unsupervised ensemble of autoencoders | Performance comparable to offline detectors, runs on a small device | An adversary active during the training phase may evade detection | Closest relative of live monitoring with learned limits |
| N-BaIoT: network-based detection of IoT botnet attacks using deep autoencoders. Y. Meidan and six co-authors, 2018 [21] | Nine commercial IoT devices, Mirai and BASHLITE | One deep autoencoder per device trained on benign traffic | Effective detection of botnet traffic | Devices with diverse behaviour are harder to model | Supports learning normal behaviour per device |
| A deep learning approach to network intrusion detection. N. Shone, T. N. Ngoc, V. D. Phai, Q. Shi, 2018 [22] | KDD Cup 99, NSL-KDD | Non-symmetric deep autoencoder with a stacked classifier | Improved accuracy and shorter training than deep belief networks | Weak results for small attack classes | Same weakness for small classes is observed here |
| Deep learning approach for intelligent intrusion detection system. R. Vinayakumar and five co-authors, 2019 [23] | KDD Cup 99, NSL-KDD, UNSW-NB15, Kyoto, WSN-DS, CICIDS2017 | Deep neural networks compared with classical classifiers | Deep networks performed better; a scalable framework is proposed | More complex architectures were not trained because of cost | Supports a dense network as classifier |
| Toward generating a new intrusion detection dataset and intrusion traffic characterization. I. Sharafaldin, A. H. Lashkari, A. A. Ghorbani, 2018 [24] | CICIDS2017 (introduced) | Testbed capture, flow features with CICFlowMeter | A labelled dataset with benign traffic and common attacks | Not an IoT dataset | Predecessor from the same institute |
| Bot-IoT dataset. N. Koroniotis, N. Moustafa, E. Sitnikova, B. Turnbull, 2019 [25] | Bot-IoT (introduced) | Virtualised IoT testbed with botnet scenarios | A labelled dataset for network forensics | Virtualised environment, no attacks on real device firmware | Alternative IoT dataset |
| Edge-IIoTset. M. A. Ferrag and four co-authors, 2022 [26] | Edge-IIoTset (introduced) | IoT and IIoT testbed, 14 attacks, 61 features | A dataset for centralised and federated learning | None stated in the abstract | IIoT dataset that could be used in future work |
| X-IIoTID. M. Al-Hawawreh, E. Sitnikova, N. Aboutorab, 2022 [27] | X-IIoTID (introduced) | Connectivity-agnostic and device-agnostic IIoT data | A dataset with multi-view features | None stated in the abstract | IIoT dataset that could be used in future work |
| CICIoT2023: a real-time dataset and benchmark for large-scale attacks in IoT environment. E. C. P. Neto and five co-authors, 2023 [1] | CICIoT2023 (introduced) | 105 devices, 33 attacks in 7 categories, features averaged over 10 or 100 packets | Benchmark results for five machine learning models | Weaker results for web, brute force and reconnaissance traffic | Dataset of this project |
| Performance evaluation of deep learning models for classifying cybersecurity attacks in IoT networks. F. L. Becerra-Suarez and three co-authors, 2024 [28] | CICIoT2023 | DNN, LSTM and CNN | CNN: 99.10 per cent multiclass accuracy | LSTM found unsuitable for this data | Comparable supervised study |
| IoT-based intrusion detection system using new hybrid deep learning algorithm. S. Yaras, M. Dener, 2024 [29] | CICIoT2023 | 1D CNN combined with LSTM | 99.96 per cent multiclass accuracy | None stated | Comparable supervised study |
| Multi-class intrusion detection based on transformer for IoT networks using CIC-IoT-2023 dataset. S.-M. Tseng, Y.-Q. Wang, Y.-C. Wang, 2024 [30] | CICIoT2023 | Seven deep models including a transformer | Transformer: 99.40 per cent multiclass accuracy | Lower binary accuracy of the transformer than of other models | Comparable supervised study |
| Dos and don'ts of machine learning in computer security. D. Arp and seven co-authors, 2022 [12] | Review of 30 papers | Catalogue of pitfalls with empirical analysis | Pitfalls are widespread and inflate results | Not every pitfall can be prevented | Checklist applied to this project's evaluation |

## 4.9 Gap addressed by this project

The surveyed studies on CICIoT2023 train a supervised classifier on the published records and report benchmark accuracy. They do not describe a running application that captures packets, computes the same features from them and applies the trained model. The present project takes this additional step. It combines an autoencoder for the normal or anomalous decision with a classifier for the category, as required by the client, delivers both inside an application, and measures what happens when benchmark-trained models meet captured traffic. The contribution is therefore an engineering study of the complete path from dataset to live monitoring, with its limits documented, and not a new record on the benchmark.


# Chapter 5. Existing System and Proposed System

## 5.1 Existing approaches to intrusion detection

An intrusion detection system observes events in a computer or network and reports those that may be attacks [6]. Existing systems differ mainly in how they decide that an event is suspicious. Four approaches are relevant to this project.

### 5.1.1 Signature based detection

A signature is a stored description of a known attack, for example a byte sequence in a packet or a characteristic sequence of requests. The detector compares the observed traffic with its collection of signatures and raises an alert on a match. Snort is the best known open implementation of this idea for networks [8]. Signature based detection is precise for attacks that are already known, and each alert names the attack that was matched. It cannot report an attack for which no signature exists, and the collection must be updated continuously.

### 5.1.2 Rule based detection

A rule based detector applies conditions written by an administrator, such as "more than a given number of connection attempts per second from one address" or "a programmable controller contacted by a host outside the control network". Rules are easy to explain and cheap to evaluate. Writing and maintaining them for every device and every legitimate exception is laborious, and fixed limits either miss slow attacks or produce alerts for harmless bursts of traffic.

### 5.1.3 Anomaly based detection

Anomaly based detection was formulated by Denning: the system builds a profile of normal behaviour and reports significant deviations from it, without knowledge of specific attacks [7]. Chandola, Banerjee and Kumar give a broad survey of the techniques [9]. The approach can, in principle, notice attacks that have never been seen before. Its weakness is the false alarm: behaviour that is unusual but legitimate is also reported, and an alert states only that something is different, not what it is.

### 5.1.4 Classification by machine learning

A supervised classifier is trained on records that carry labels, normal or the name of an attack, and afterwards assigns one of these labels to every new record. Buczak and Guven survey the methods used for intrusion detection [11], and Chapter 4 lists deep learning examples, including three studies on CICIoT2023 [28], [29], [30]. A classifier names the category directly and reaches high scores on benchmark data. It can only choose among the classes it was trained on, so an unfamiliar attack is forced into one of the known classes or into the normal class, and its benchmark scores depend strongly on how the data were prepared and divided [10], [12].

**Table 5.1** Advantages and limitations of the existing approaches

| Approach | Decision is based on | Advantages | Limitations |
|---|---|---|---|
| Signature based | Stored descriptions of known attacks | Precise for known attacks; alert names the attack; few false alarms | No detection without a signature; continuous updating; payload inspection is hindered by encryption |
| Rule based | Conditions written by an administrator | Transparent; cheap to evaluate; adapted to one installation | Manual effort; fixed limits; rules age as the network changes |
| Anomaly based | Deviation from a profile of normal behaviour | Can notice unfamiliar behaviour; needs no attack examples | False alarms for unusual legitimate behaviour; no attack name; profile must fit the monitored network |
| Supervised classification | Labelled examples of normal and attack traffic | Names the category; high benchmark scores | Limited to trained classes; needs labelled data; scores depend on data preparation |

## 5.2 Limitations that motivated the proposed system

Two observations from Table 5.1 shaped the design. An anomaly detector alone does not tell the operator what kind of attack may be in progress. A classifier alone gives a name to every record, including records that resemble none of its training examples, and it has no notion of "normal for this network". The client therefore specified a system in which the two ideas are combined: one model decides whether a record is normal or anomalous, and a second model names the category of the anomalous records only.

## 5.3 The proposed system

The proposed and implemented system is a two-stage detector inside a web application. Its client name is the hybrid model. Figure 7.4 in Chapter 7 shows the decision flow.

1. **Stage 1, autoencoder.** An autoencoder is trained only on records of benign traffic. It learns to compress such a record to eight numbers and to rebuild it. For every new record the reconstruction error is computed, which measures how badly the record was rebuilt. A record whose error is above a fixed detection threshold is an anomaly. Every other record is normal and is reported as BENIGN.
2. **Stage 2, artificial neural network.** Only anomalous records are passed to a classifier that was trained on labelled records of all eight categories. It returns a probability for each category. The category with the highest probability is reported together with that probability as the confidence.
3. **Three outcomes.** A record below the threshold is "Normal". An anomaly that the classifier assigns to an attack category is a "Suspected intrusion". An anomaly that the classifier assigns to BENIGN stays an anomaly and is stored as "Unclassified anomaly requiring investigation".

The same two models, the same preprocessing and the same decision code serve two inputs. Uploaded CSV files are analysed offline. Packets captured on an authorised network interface are grouped into windows, converted into records of the same 25 features and analysed as they arrive. For live traffic the application can additionally learn, for each pair of communicating devices, a limit above the threshold of the bundle from three minutes of that network's own normal traffic (Chapter 13). This addition was made after measurements showed that the threshold of the dataset did not fit captured traffic.

## 5.4 How the two models work together

The autoencoder contributes what a classifier lacks: a decision that does not depend on the list of known attacks. In a test in which one attack category at a time was withheld from the training of the classifier, the autoencoder still marked between 43.8 and 99.7 per cent of the records of the withheld category as anomalous, 70.0 per cent on average over the seven categories (Section 19.9). The same test also showed the limit of this argument: the classifier alone, which had never seen the category, reported 76.0 per cent of these records as some other attack. On this benchmark the first stage therefore kept most unfamiliar attacks visible, but it did not notice more of them than the classifier. The classifier contributes what an anomaly detector lacks: a category name and a probability that help the operator to judge the alert.

The combination has a price that must be stated with equal clarity. The classifier never sees a record that the autoencoder has released as normal. On the held-out test records the autoencoder released 12,998 attack records, 1.65 per cent of all attack records, and these could not be recovered by the second stage (Section 19.6). The classifier run on every record would have reported 8,917 of them as attacks.

## 5.5 Comparison of the existing approaches with the implemented system

Table 5.2 compares the approaches by their properties. It is a qualitative comparison. The project did not run a signature based or rule based product on the same data, so no numerical comparison with such products is made.

**Table 5.2** Comparison of existing approaches with the implemented two-stage system

| Property | Signature or rule based | Anomaly detector alone | Classifier alone | Implemented two-stage system |
|---|---|---|---|---|
| Needs labelled attack data | No, needs signatures or rules | No | Yes | Yes, for the second stage only |
| Can flag behaviour outside the known classes | No | Yes | Only by assigning it to a known class | Yes, as an anomaly; measured in Section 19.9 |
| Names the attack category | Yes | No | Yes | Yes, for anomalous records |
| Behaviour for an attack that looks normal to the first decision | Not applicable | Missed | Not applicable | Missed; the classifier is not consulted |
| Output when the two decisions disagree | Not applicable | Not applicable | Not applicable | Stored as an unclassified anomaly for manual review |
| Adaptation to the monitored network | Manual rules | Profile of that network | None after training | Learned limits per pair of devices for live traffic |
| Inspection of packet content | Usually yes | Depends on the features | Depends on the features | No, header and size statistics only |

## 5.6 What the evidence does and does not show

The evaluation of Chapter 19 allows three statements. On the held-out benchmark records the two-stage system produced fewer false alarms for benign traffic than the classifier alone: 6.65 per cent against 16.62 per cent. It missed more attacks: 1.75 per cent against 0.62 per cent. Its accuracy over eight categories, 85.71 per cent, was slightly below that of the classifier alone, 86.15 per cent.

The evidence does not show that the two-stage system is better than the existing approaches in general, and the project makes no such claim. The published studies listed in Chapter 4 report higher benchmark accuracy with a classifier alone, under data preparation that differs from this project. The value of the implemented system lies in the combination of an explicit normal or anomalous decision, a category for the anomalous records, an honest third outcome when the two models disagree, and a complete application around them.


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


# Chapter 7. System Architecture and Design

## 7.1 Design principles

The architecture follows three rules of the project constitution. The system stays simple: one Python process, one database file and pages without a build step. Training and use are separated: the models are trained once in a cloud notebook, and the application only loads the exported files. One code path performs every prediction, whether the record comes from an uploaded file or from captured packets.

All diagrams of this chapter were drawn from the source code of the documented copy of the project. Their sources are stored in `diagrams/src` as Mermaid text files, and the rendered pictures in `diagrams/png` and `diagrams/svg`. The diagrams contain no component that does not exist in the code.

## 7.2 Overall system architecture

![Figure 7.1 Overall system architecture](diagrams/png/01-system-architecture.png)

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

![Figure 7.2 Complete project workflow from the dataset to the application](diagrams/png/02-project-workflow.png)

Figure 7.2 follows the project from the dataset to the pages. The upper half takes place in the cloud notebook: audit of the CSV files, cleaning and division into partitions, preparation of the 25 features, training of the autoencoder candidates, calibration of the threshold, training of the classifier, evaluation on the held-out records and export. The lower half takes place on the project computer: installation of the bundle, start of the application, the two ways of producing predictions and their storage in the database, from which the dashboard, the history, the alerts and the exports are built.

## 7.4 Model training workflow

![Figure 7.3 Model training workflow of the notebook](diagrams/png/03-model-training-workflow.png)

Figure 7.3 shows the twelve numbered sections of the training notebook. Each section is a stage that writes a completion file, so that a repeated run in the same session skips finished stages. Sections 8 and 9 are independent of each other and both depend on the prepared arrays of section 7. The evaluation of section 10 scores three systems on identical records: the autoencoder alone, the classifier alone and the two-stage system. The export of section 11 reloads the bundle through the inference code and compares the predictions of 31 held-out records with the stored expectations. Section 11b trains additional classifiers for the unknown-attack test and does not change the exported bundle.

## 7.5 Hybrid intrusion detection workflow

![Figure 7.4 Two-stage (hybrid) detection workflow for one record](diagrams/png/04-hybrid-detection-workflow.png)

Figure 7.4 is the central diagram of the project. One record of 25 values is validated, transformed and passed to the autoencoder. The reconstruction error is compared with the threshold. A record at or below the threshold ends as NORMAL with the category BENIGN, and the classifier is not run. A record above the threshold is passed to the classifier, which either names an attack category or returns BENIGN. In the second case the record remains an anomaly without a named attack. All three outcomes are stored. Chapter 12 explains the rule in detail.

## 7.6 Offline CSV prediction workflow

![Figure 7.5 Offline prediction workflow for an uploaded CSV file](diagrams/png/05-offline-csv-workflow.png)

Figure 7.5 shows what happens after the operator chooses a file. The server first checks the file name, the size limit of 64 MB and the limit of 200,000 rows. It then validates every required column of the whole file before any prediction is stored, so that an invalid late row cannot leave half a batch in the database. The rows are predicted in chunks of 2,048. If storing fails, the batch and its detections are deleted. The answer contains the counts per outcome and category and a preview of the first 100 rows; all rows are available as a CSV download and on the detection page.

## 7.7 Real-time network monitoring workflow

![Figure 7.6 Real-time monitoring workflow](diagrams/png/06-realtime-monitoring-workflow.png)

Figure 7.6 shows the live path. A start request is accepted only when capture is authorised by the setting of the server and the interface exists. The page then starts a learning period of 180 seconds. Packets are grouped into windows per pair of addresses, each window is converted into one record, and the record is judged against the learned limit of its pair or, where none exists, against the threshold of the bundle. Every result is stored with the mode `live` and the origin `network` or `simulated`. The page asks the server for the status every two seconds.

## 7.8 Network packet capture workflow

![Figure 7.7 Packet capture and window formation](diagrams/png/07-packet-capture-workflow.png)

Figure 7.7 details how windows are formed. Only ARP and IPv4 packets are used. Each packet is reduced to a small dictionary of header fields. The two addresses of the packet, in a fixed order, form the key of a conversation, so that both directions fall into the same buffer. A window is emitted when its buffer holds ten packets or when five seconds have passed since its first packet. Two further rules keep the memory bounded and the display current: partial windows of quiet devices are flushed every half second once they are older than five seconds, and above 512 conversations the one that has been idle longest is emitted and forgotten.

## 7.9 Feature extraction workflow

![Figure 7.8 Feature extraction from one packet window](diagrams/png/08-feature-extraction-workflow.png)

Figure 7.8 groups the feature computations. The extractor computes all 46 columns of the dataset from one window. The function `to_schema` then selects the 25 columns of the installed bundle in the saved order and raises an error if a required name is missing. The selected values pass through the same transformation and scaler as the rows of an uploaded file. Chapter 13 gives the formula of each feature and reports where the computed values differ from the dataset.

## 7.10 Autoencoder architecture

![Figure 7.9 Architecture of the installed autoencoder and its use at inference](diagrams/png/09-autoencoder-architecture.png)

Figure 7.9 shows the autoencoder of the installed bundle. The encoder reduces the 25 input values in three dense layers of 32, 16 and 8 neurons. The decoder mirrors it with 16 and 32 neurons and an output layer of 25 neurons without activation function. The lower part of the figure shows the use at inference: the reconstruction error is compared with the threshold 0.7122. Chapter 10 describes the model.

## 7.11 ANN architecture

![Figure 7.10 Architecture of the installed classifier](diagrams/png/10-ann-architecture.png)

Figure 7.10 shows the classifier. The trained part has three hidden layers of 256, 128 and 64 neurons with two dropout layers and a softmax output over the 34 original labels of the dataset. Two fixed layers follow. The layer `category_sum` adds the probabilities of the labels that belong to the same category, and a clipping layer keeps the eight sums between 0 and 1. The application therefore receives eight category probabilities. Chapter 11 describes the model.

## 7.12 Security alert generation workflow

![Figure 7.11 Generation of alerts in the browser](diagrams/png/11-alert-generation-workflow.png)

Figure 7.11 shows how a stored anomaly becomes an alert. The server does not push messages. The open page asks the server at a fixed interval, remembers the highest record number it has seen and treats anomalous records with a higher number as new. For these it builds a summary and shows it in three places: a banner with a Dismiss button, a short toast message and an entry in the notification list of the bell symbol. The first request after a page is opened only sets the starting point and produces no alert. Chapter 18 describes the alert experience and its limits.

## 7.13 User authentication workflow

![Figure 7.12 Authentication sequence](diagrams/png/12-authentication-workflow.png)

Figure 7.12 shows the sign-in sequence. A page request without a session is redirected to the sign-in page. The sign-in request is first checked against the lockout counter, which is kept per user name and client address. A wrong user name and a wrong password produce the same message, so the answer does not reveal which accounts exist. After five failures the pair is locked for 60 seconds. A successful sign-in clears the old session and returns a signed session cookie that is valid for eight hours, or for 30 days when the operator ticks the option to stay signed in.

## 7.14 Use case diagram

![Figure 7.13 Use case diagram](diagrams/png/13-use-case-diagram.png)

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

![Figure 7.14 Activity diagram of a monitoring session](diagrams/png/14-activity-diagram.png)

Figure 7.14 shows the activities of one monitoring session from sign-in to the review of the results. The two sources differ only in the first step: for a real network the operator chooses an interface, for the test environment the application chooses the loopback adapter. Both continue with the learning period and with monitoring.

## 7.16 Sequence diagram

![Figure 7.15 Sequence diagram of live monitoring](diagrams/png/15-sequence-diagram.png)

Figure 7.15 shows the messages between the page, the routes, the live monitor, the predictor and the database during a monitoring session. Two loops run independently. The capture thread produces one detection for every completed window. The page reads the status every two seconds. Starting and stopping return quickly because the capture runs in its own thread.

## 7.17 Data flow diagrams

![Figure 7.16 Level 0 data flow diagram](diagrams/png/16-dfd-level-0.png)

Figure 7.16 is the context diagram. Three external entities exchange data with the system: the operator, the monitored network or the simulated devices, and the training environment.

![Figure 7.17 Level 1 data flow diagram](diagrams/png/17-dfd-level-1.png)

Figure 7.17 divides the system into seven processes and six data stores. Processes 2 and 3 both deliver feature records to process 4, the two-stage detection, which is the reason why file analysis and live monitoring produce results of the same form. Process 5 receives the reconstruction errors of live records during the learning period and returns limits to process 4.

## 7.18 Entity relationship diagram

![Figure 7.18 Entity relationship diagram](diagrams/png/18-er-diagram.png)

Figure 7.18 shows the three entities of the database. A user creates many batches. A batch contains many detections. A batch is one uploaded file or, in live monitoring, one captured window. Alerts, devices and model versions are not entities of the database: alerts exist only in the browser, devices are derived from the addresses of the detections, and the model identity is part of the bundle.

## 7.19 Database relationship diagram

![Figure 7.19 Database tables, columns and relationships](diagrams/png/19-database-relationship-diagram.png)

Figure 7.19 gives the tables with their column types and constraints as they are created in `backend/database/db.py`. Deleting a batch deletes its detections through the cascade rule. The column `detail_json` of a detection holds the complete prediction, including the eight class probabilities, so that the selected record view can show them later. Section 15.4 explains the important fields.

## 7.20 Application deployment architecture

![Figure 7.20 Deployment architecture](diagrams/png/20-deployment-architecture.png)

Figure 7.20 shows the deployment that was used: everything runs on one computer. Waitress listens on the address 127.0.0.1 and port 5001 with eight threads, so the application is reachable only from the same computer unless the address is changed. TensorFlow runs inside the same process on the processor. The capture thread and the threads of the simulator also belong to this process. The cloud environment is drawn with a dotted line because it is not needed while the application runs. The settings for operation behind a reverse proxy exist (`IIOT_TRUSTED_PROXIES`, `IIOT_SECURE_COOKIES`), but no such deployment was set up or tested for this project.


# Chapter 8. Dataset Description

## 8.1 Origin and purpose of CICIoT2023

CICIoT2023 is a public dataset of network traffic that was recorded by the Canadian Institute for Cybersecurity of the University of New Brunswick [1], [2]. Its authors built a laboratory network of 105 IoT devices and carried out 33 attacks, which they arranged in seven groups: distributed denial of service, denial of service, reconnaissance, web-based attacks, brute force, spoofing and Mirai. The attacks were executed by IoT devices against other IoT devices. The purpose of the dataset is to support the development and comparison of intrusion detection methods for IoT environments on a large and realistic collection of traffic [1].

The dataset is published in two forms: the captured packets, and CSV files in which every row describes a group of consecutive packets by numerical features. This project uses the CSV form. The rows do not contain addresses, port numbers or packet contents, only statistics and indicators.

The client specified this dataset for the project. It was recorded in an IoT laboratory and not in an industrial plant, and the project uses it as its source of traffic for the IIoT detection task. This substitution is a limitation and is stated again in Chapter 24.

## 8.2 The subset used in this project

The project did not download the complete release. The training notebook obtains a copy that a third party published on the Kaggle platform under the name `himadri07/ciciot2023`, and the audit of the notebook recorded the files it found. Table 8.1 lists them. The copy is a sample of the complete release; how its publisher selected the rows is not documented in the project, and the address and licence of the copy could not be verified for this document (Appendix D).

**Table 8.1** Files of the dataset copy used for training

| File | Records | Size in bytes |
|---|---|---|
| `CICIOT23/train/train.csv` | 5,491,971 | 1,623,446,296 |
| `CICIOT23/test/test.csv` | 1,176,851 | 347,958,926 |
| `CICIOT23/validation/validation.csv` | 1,176,851 | 347,921,865 |
| Total | 7,845,673 | 2,319,327,087 |

The division into three files by the publisher of the copy was not used. The notebook reads all three files, removes duplicates across them and creates its own division (Chapter 9). Every file was fingerprinted with a SHA-256 checksum, which is stored in the metadata of the model bundle, so that the exact input of the training run can be identified later.

Each record has 46 numerical columns and one text column named `label`, which is the target variable. Appendix A lists all 46 columns. The installed models read 25 of them (Section 9.5).

## 8.3 Classes: original labels and grouped categories

The label column holds 34 different values: 33 attack names and `BenignTraffic`. The client specified eight categories for the application. The project therefore groups the 34 labels into eight categories with a fixed table that is stored in the bundle as `class_mapping.json`. The classifier is trained on the 34 original labels, and a fixed layer adds their probabilities per category (Section 11.6).

Two category names differ from the names of the dataset. MITM is the group that the dataset calls spoofing and consists of ARP spoofing and DNS spoofing. MALWARE is the group that the dataset calls Mirai. The label `Backdoor_Malware` belongs to the web-based group of the dataset and therefore to the category WEB, not to MALWARE.

**Table 8.2** Original labels, their category and their number of records in the files

| Original label | Category | Records in the files |
|---|---|---|
| `BenignTraffic` | BENIGN | 184,766 |
| `Recon-PingSweep` | RECON | 347 |
| `Recon-OSScan` | RECON | 16,520 |
| `Recon-PortScan` | RECON | 13,813 |
| `Recon-HostDiscovery` | RECON | 22,550 |
| `VulnerabilityScan` | RECON | 6,214 |
| `DoS-HTTP_Flood` | DOS | 12,125 |
| `DoS-SYN_Flood` | DOS | 339,804 |
| `DoS-TCP_Flood` | DOS | 448,927 |
| `DoS-UDP_Flood` | DOS | 557,495 |
| `DDoS-ACK_Fragmentation` | DDOS | 48,067 |
| `DDoS-UDP_Flood` | DDOS | 910,741 |
| `DDoS-SlowLoris` | DDOS | 3,999 |
| `DDoS-ICMP_Flood` | DDOS | 1,210,546 |
| `DDoS-RSTFINFlood` | DDOS | 678,823 |
| `DDoS-PSHACK_Flood` | DDOS | 687,565 |
| `DDoS-HTTP_Flood` | DDOS | 4,786 |
| `DDoS-UDP_Fragmentation` | DDOS | 48,614 |
| `DDoS-TCP_Flood` | DDOS | 756,122 |
| `DDoS-SYN_Flood` | DDOS | 683,505 |
| `DDoS-SynonymousIP_Flood` | DDOS | 603,358 |
| `DDoS-ICMP_Fragmentation` | DDOS | 75,878 |
| `MITM-ArpSpoofing` | MITM | 51,897 |
| `DNS_Spoofing` | MITM | 30,349 |
| `Mirai-greip_flood` | MALWARE | 126,967 |
| `Mirai-greeth_flood` | MALWARE | 165,977 |
| `Mirai-udpplain` | MALWARE | 149,664 |
| `SqlInjection` | WEB | 886 |
| `CommandInjection` | WEB | 871 |
| `Backdoor_Malware` | WEB | 574 |
| `Uploading_Attack` | WEB | 208 |
| `XSS` | WEB | 608 |
| `BrowserHijacking` | WEB | 957 |
| `DictionaryBruteForce` | BRUTEFORCE | 2,150 |

## 8.4 Class distribution and imbalance

**Table 8.3** Records per category before and after cleaning

| Category | Original labels | Records in the files | Share in per cent | Records after cleaning | Share in per cent |
|---|---|---|---|---|---|
| BENIGN | 1 | 184,766 | 2.36 | 178,372 | 3.28 |
| RECON | 5 | 59,444 | 0.76 | 57,311 | 1.05 |
| DOS | 4 | 1,358,351 | 17.31 | 1,146,030 | 21.07 |
| DDOS | 12 | 5,712,004 | 72.80 | 3,591,396 | 66.03 |
| MITM | 2 | 82,246 | 1.05 | 79,339 | 1.46 |
| MALWARE | 3 | 442,608 | 5.64 | 380,719 | 7.00 |
| WEB | 6 | 4,104 | 0.05 | 3,982 | 0.07 |
| BRUTEFORCE | 1 | 2,150 | 0.03 | 2,058 | 0.04 |
| Total | 34 | 7,845,673 | 100.00 | 5,439,207 | 100.00 |

The distribution is strongly imbalanced. The two flooding categories DDOS and DOS make up nine tenths of the records in the files. Benign traffic, which the autoencoder needs for training, is 2.36 per cent. The categories WEB and BRUTEFORCE together are less than one record in a thousand. Cleaning changes the shares, because the flooding categories contain many identical records, but it does not remove the imbalance.

Imbalance has two consequences that return in later chapters. A model can reach a high accuracy by serving the large categories well and the small ones badly, so accuracy alone is not a sufficient measure (Section 19.3). During training the small categories must be given more weight, which the project does through class-balanced batches (Section 9.8).

![Figure 8.1 Number of records per original label in the dataset copy](figures/graphs/class_distribution.png)

Figure 8.1 is the chart that the dataset audit of the notebook produced. Each horizontal bar is one of the 34 original labels and its length is the number of records in the files. The longest bar is `DDoS-ICMP_Flood` with 1,210,546 records, and the shortest is `Uploading_Attack` with 208.

## 8.5 Numerical features

The 46 columns fall into five groups: timing and rate, TCP flags, counts of flagged packets, indicators of application and transport protocols, and statistics of the packet lengths. Table 8.4 gives the statistics of the 25 columns that the installed models read, computed by the audit over all 7,845,673 records of the files before cleaning.

**Table 8.4** Statistics of the 25 model features over all records of the files

| Feature | Unit | Mean | Standard deviation | Minimum | Maximum |
|---|---|---|---|---|---|
| `Protocol Type` | protocol number | 9.067 | 8.945 | 0 | 47.000 |
| `Duration` | hops (time to live) | 66.362 | 14.067 | 0 | 255.000 |
| `Rate` | packets per second | 9,066.9 | 100,060.4 | 0 | 8,388,608.0 |
| `fin_flag_number` | share, 0 to 1 | 0.0865 | 0.2810 | 0 | 1.000 |
| `syn_flag_number` | share, 0 to 1 | 0.2072 | 0.4053 | 0 | 1.000 |
| `rst_flag_number` | share, 0 to 1 | 0.0904 | 0.2867 | 0 | 1.000 |
| `psh_flag_number` | share, 0 to 1 | 0.0877 | 0.2828 | 0 | 1.000 |
| `ack_flag_number` | share, 0 to 1 | 0.1234 | 0.3289 | 0 | 1.000 |
| `HTTP` | share, 0 to 1 | 0.0481 | 0.2141 | 0 | 1.000 |
| `HTTPS` | share, 0 to 1 | 0.0552 | 0.2284 | 0 | 1.000 |
| `DNS` | share, 0 to 1 | 1.32e-04 | 0.0115 | 0 | 1.000 |
| `SMTP` | share, 0 to 1 | 1.27e-07 | 3.57e-04 | 0 | 1.000 |
| `SSH` | share, 0 to 1 | 4.52e-05 | 0.0067 | 0 | 1.000 |
| `TCP` | share, 0 to 1 | 0.5736 | 0.4946 | 0 | 1.000 |
| `UDP` | share, 0 to 1 | 0.2121 | 0.4088 | 0 | 1.000 |
| `DHCP` | share, 0 to 1 | 1.91e-06 | 0.0014 | 0 | 1.000 |
| `ARP` | share, 0 to 1 | 6.58e-05 | 0.0081 | 0 | 1.000 |
| `ICMP` | share, 0 to 1 | 0.1638 | 0.3701 | 0 | 1.000 |
| `IPv` | share, 0 to 1 | 0.9999 | 0.0106 | 0 | 1.000 |
| `Tot sum` | bytes | 1,309.3 | 2,615.8 | 42.000 | 108,933.8 |
| `Min` | bytes | 91.651 | 139.884 | 42.000 | 5,858.0 |
| `Max` | bytes | 182.254 | 525.238 | 42.000 | 30,474.0 |
| `AVG` | bytes | 124.785 | 241.453 | 42.000 | 11,600.5 |
| `Std` | bytes | 33.426 | 160.637 | 0 | 10,996.3 |
| `Tot size` | bytes | 124.775 | 241.785 | 42.000 | 13,098.0 |

Three properties of these values matter for the models. Several features have very long tails: the mean of `Rate` is about 9,067 packets per second, its standard deviation about 100,060 and its maximum 8,388,608. Many indicator columns are almost always zero, for example `SMTP` and `DHCP`. The packet length statistics have a common minimum of 42 bytes. The transformation of Section 9.6 was introduced because of the first property.

## 8.6 Verified and assumed feature definitions

The short descriptions of the columns in Appendix A are those published by the authors of the dataset [1]. The project examined the actual values and found that some columns behave differently from what their names suggest. The findings were established on the records of the dataset copy, on the statistics of the training scaler and, for one capture file, by running the published packet files through the extractor of the project and comparing the result with the published CSV (Section 13.9).

Table 8.5 states the findings and how far each of them is verified.

**Table 8.5** Findings about feature definitions

| Column | Finding | Status |
|---|---|---|
| `Duration` | Holds the time-to-live value of the IP header, not a duration. The published CSV of the capture file names the same column `Time_To_Live` | Verified by the comparison of Section 13.9 |
| `Rate` | Packets of the window divided by its time span in seconds | Verified by the same comparison |
| `Srate`, `Drate` | `Srate` repeats `Rate`, and `Drate` is 0 in the records examined | Observed in the records stored with the bundle |
| `LLC` | Identical to `IPv` in the records examined | Observed in the records stored with the bundle |
| `Magnitue`, `Radius` | Equal to the square root of twice `AVG`, and to the square root of two times `Std` | Observed in the records stored with the bundle |
| `IAT` | Its values follow the class label, not the spacing of the packets. A model can identify the class from this column alone | Observed; reason for removing the column (Section 9.5) |
| `Protocol Type` | Takes values that are not whole numbers, for example 16.89, so it behaves as an average of protocol numbers over the window | Assumption from the observed values |
| Flag columns ending in `_flag_number` | Lie between 0 and 1. The exact rule of the published generator could not be reconstructed from the data of the project | Not verified |

## 8.7 Data quality: missing values, duplicates and conflicts

The audit of the notebook examined every record of the three files. Table 8.6 gives its result.

**Table 8.6** Result of the dataset audit

| Check | Result |
|---|---|
| Records read | 7,845,673 |
| Records with a missing value in a model feature | 0 |
| Records with a value that is not a number | 0 |
| Records with an infinite value | 0 |
| Records with a value too large for 32-bit numbers | 0 |
| Different feature vectors among the valid records | 5,458,189 |
| Records that repeat an earlier feature vector | 2,387,484 |
| Feature vectors that occur more than once | 869,457 |
| Feature vectors that occur with two or more different original labels | 18,982 |
| Records that belong to such conflicting vectors | 126,912 |
| Feature vectors kept for training, validation and testing | 5,439,207 |

No record had to be removed for missing or invalid values. Duplicates are the dominant quality problem: 30.4 per cent of the records repeat the feature vector of an earlier record. Two records are duplicates when their 25 model features are exactly equal as 32-bit numbers; the other 21 columns are not compared. A conflicting vector is a feature vector that appears with different original labels, so that no model could label it correctly from its features. Section 9.3 explains how both are handled.

## 8.8 Limitations of the dataset for this project

1. The traffic comes from a laboratory network of IoT devices. The project found no evidence that industrial protocols or industrial controllers are represented in it.
2. The project uses a sample of the release that a third party prepared. Rare categories have few records: 3,982 for WEB and 2,058 for BRUTEFORCE after cleaning.
3. The three CSV files merge many capture sessions and carry no session identifier. Records of the same capture can therefore fall on both sides of a random division. The notebook marks its division as a row-level split whose results are for development and not reportable as a capture-isolated evaluation (Section 9.4).
4. The metadata of the bundle records that the aggregation windows of the dataset differ by traffic type. A feature value therefore partly reflects the window size that was used for its class.
5. One column, `IAT`, follows the class label. Models that read it obtain very high benchmark scores that do not carry over to captured traffic.
6. The exact computation of several columns by the published generator is not reproducible from a window of captured packets (Section 13.9).


# Chapter 9. Data Preprocessing

## 9.1 Overview

Preprocessing turns the CSV files of Chapter 8 into three numerical arrays for training, validation and testing, and it fixes the transformations that every later record must pass through. The operations are implemented once, in the training notebook and in the matching module `training/utils.py`, and the part that is needed at inference is repeated identically in `backend/detection/preprocessing.py`. An automated test compares the shared definitions of the notebook with the Python modules, so that the two copies cannot drift apart unnoticed.

Table 9.1 lists the preprocessing operations in the order of their application and names the place of their implementation.

**Table 9.1** Preprocessing operations and where they are implemented

| Step | Operation | Implemented in |
|---|---|---|
| 1 | Check the columns: every required feature present once, label column present | `align_features` in `backend/detection/preprocessing.py`; audit section of the notebook |
| 2 | Parse the values as numbers and detect missing, non-numeric, infinite and overflowing values | `numeric_features` |
| 3 | Remove invalid records, exclude conflicting vectors, keep one record of every other feature vector | `prepare_data` in `training/utils.py` |
| 4 | Encode the labels: 34 original labels and 8 categories as whole numbers in a fixed order | `training/config.py`, `class_mapping.json` |
| 5 | Select the 25 model features in a fixed order | `FEATURES` and `REMOVED_FEATURES` in `training/config.py` |
| 6 | Divide the records into training, validation and test partitions | `split_indices` in `training/utils.py` |
| 7 | Transform every value with the signed logarithm | `compress_features` |
| 8 | Standardise with a scaler fitted on the training partition | `scale_features`; file `scaler.joblib` |
| 9 | Draw class-balanced batches for the training of the classifier | `class_sampling_probabilities` and `model_dataset` in `training/utils.py` |

## 9.2 Data cleaning and invalid values

A value is invalid when it is missing, cannot be read as a number, is infinite, or is too large to be stored as a 32-bit floating point number. The function `numeric_features` produces one mask for each of these four reasons. During training, records with an invalid value in a model feature are counted and removed. The audit found none in the dataset copy (Table 8.6).

At inference the same function is used with a stricter consequence: an uploaded file with an invalid value in a required column is rejected as a whole, and the error message names the position of the row and the feature. The application does not fill gaps with zeros or averages, because an invented value would produce an invented prediction.

## 9.3 Duplicate and conflicting records

Two records are duplicates when their 25 model features are exactly equal after conversion to 32-bit numbers. The cleaning step keeps the first record of every feature vector and drops the others: 2,387,484 records. Removing duplicates before the division into partitions is essential. If it were done afterwards, or not at all, copies of the same record would be present in the training partition and in the test partition, and the test would partly measure memorisation.

A feature vector that occurs with two or more different original labels is a conflict. The 18,982 conflicting vectors are excluded completely, because any label that is kept for them would be wrong for part of their records. After both steps 5,439,207 feature vectors remain, each with one label.

## 9.4 Division into training, validation and test partitions

The remaining records are divided in the proportions 70, 15 and 15 per cent with the random seed 42. The function `split_indices` first separates 30 per cent of the records and then halves this part. Both steps are stratified by the eight categories, which means that every partition receives the same share of each category.

Table 9.2 gives the resulting number of records of each category in the three partitions.

**Table 9.2** Records per category in the three partitions

| Category | Training | Validation | Test | Total |
|---|---|---|---|---|
| BENIGN | 124,860 | 26,756 | 26,756 | 178,372 |
| RECON | 40,118 | 8,596 | 8,597 | 57,311 |
| DOS | 802,221 | 171,904 | 171,905 | 1,146,030 |
| DDOS | 2,513,977 | 538,709 | 538,710 | 3,591,396 |
| MITM | 55,537 | 11,901 | 11,901 | 79,339 |
| MALWARE | 266,503 | 57,108 | 57,108 | 380,719 |
| WEB | 2,787 | 598 | 597 | 3,982 |
| BRUTEFORCE | 1,441 | 309 | 308 | 2,058 |
| Total | 3,807,444 | 815,881 | 815,882 | 5,439,207 |

The three partitions have different tasks. The training partition fits the scaler and the weights of both models. The validation partition selects the autoencoder design, the detection threshold and the best training epoch of the classifier. The test partition is used once, for the results of Chapter 19.

The notebook supports a second policy that keeps whole capture sessions together in one partition. It is the default setting, `SPLIT_POLICY = "capture"`. The dataset copy offers neither a session column nor one file per capture, so this policy could not be applied, and the run fell back to the row-level division described above. The metadata of the bundle records this as `"policy": "row"` and `"reportable": false`. The results of Chapter 19 are therefore development results on a benchmark. They are not an evaluation on unseen capture sessions.

## 9.5 Feature selection

The installed models read 25 of the 46 columns. A column was kept only if a window of captured packets can reproduce its value, because the same models must also judge live traffic. Table 9.3 lists the 21 removed columns with the reason recorded for each in `training/config.py` and in the feature schema of the bundle.

**Table 9.3** Removed columns and the reasons recorded for them

| Reason | Columns | Number |
|---|---|---|
| The value follows the class label instead of the traffic | `IAT` | 1 |
| The value cannot be reproduced from a window of captured packets | `flow_duration`, `Header_Length`, `ack_count`, `syn_count`, `fin_count`, `urg_count`, `rst_count`, `Number`, `Covariance`, `Variance`, `Weight` | 11 |
| The column repeats `Rate` | `Srate` | 1 |
| The column repeats `IPv` | `LLC` | 1 |
| The column is a function of `AVG` | `Magnitue` | 1 |
| The column is a function of `Std` | `Radius` | 1 |
| The column is nearly constant in the training data | `Drate`, `ece_flag_number`, `cwr_flag_number` | 3 |
| The column is constant in the training data | `Telnet`, `IRC` | 2 |

The removal of `IAT` deserves a comment. The earlier models of the project read all 46 columns and reached 98.07 per cent accuracy over eight categories on their test records. An analysis showed that the values of `IAT` in this dataset copy follow the class label, so the models could identify the class from this column. Captured traffic has no such column, and with those models no live window was ever judged normal. The present selection gives lower benchmark scores and removes this dependence.

## 9.6 Feature scaling

Scaling has two steps. The first is the signed logarithm.

$$ x' = \operatorname{sign}(x) \cdot \ln(1 + \lvert x \rvert) \tag{9.1} $$

Here $x$ is the raw value of a feature and $x'$ the transformed value. The step is needed because several features have very long tails (Section 8.5). Standardising them directly would press all ordinary values into a narrow band around zero. The logarithm spreads small values and pulls large values in. It keeps the order of the values, needs no fitted parameter and is defined for every real number.

The second step is standardisation.

$$ z = \frac{x' - \mu}{\sigma} \tag{9.2} $$

Here $\mu$ is the mean and $\sigma$ the standard deviation of the transformed feature over the 3,807,444 training records, and $z$ is the value that the models receive. The scaler is an object of the class `StandardScaler` of scikit-learn [33].

**Table 9.4** Worked example of the scaling for five features of one held-out record

| Feature | Raw value | After equation 9.1 | Mean of the scaler | Standard deviation of the scaler | Scaled value |
|---|---|---|---|---|---|
| `Rate` | 1137.7120 | 7.0377 | 4.037977 | 3.375549 | 0.8886 |
| `Duration` | 64.0000 | 4.1744 | 4.208273 | 0.152340 | -0.2224 |
| `UDP` | 1.0000 | 0.6931 | 0.199498 | 0.313818 | 1.5730 |
| `Tot sum` | 649.8000 | 6.4782 | 6.684227 | 0.897822 | -0.2295 |
| `Std` | 31.0125 | 3.4661 | 0.942827 | 1.781591 | 1.4163 |

The example uses record 28 of the 31 held-out records stored with the bundle, a record with the true category DOS. For the feature `Rate` the calculation reads as follows: the natural logarithm of 1 + 1137.712 is 7.0377, and (7.0377 minus 4.0380) divided by 3.3755 gives 0.8886. The values in the table were computed with the installed scaler through the preprocessing code of the application.

## 9.7 Prevention of data leakage

Data leakage means that information from the validation or test records, or information that would not be available in real use, influences the model. The project takes six measures against it.

1. Exact duplicates are removed before the division, so no feature vector is present in two partitions.
2. The scaler is fitted on the training partition only. The validation and test records are transformed with the fitted values and do not contribute to them.
3. The autoencoder is trained and its early stopping is controlled on benign records of the training and validation partitions. The test partition is not used.
4. The detection threshold is chosen on the validation partition and then frozen.
5. The best epoch of the classifier is chosen by its macro F1 score on the validation partition.
6. The column `IAT`, which reveals the class, is not given to the models.

One source of optimism remains and is disclosed: records of the same capture session can lie in different partitions, because the files carry no session information (Section 9.4).

## 9.8 Handling of class imbalance

The imbalance of Table 8.3 is handled during the training of the classifier, not by changing the data. No records are duplicated and no synthetic records are created; the validation and test partitions keep their natural distribution.

Every training batch of 1,024 records is drawn class by class. A class with $n_c$ training records receives the share

$$ p_c = \frac{n_c^{\,1-b}}{\sum_k n_k^{\,1-b}} \tag{9.3} $$

of the batch, where $b$ is the balance setting and the sum runs over all classes. With $b = 0$ the natural distribution is kept, with $b = 1$ every class receives the same share, and the project uses $b = 0.5$, the square root. The classes of this rule are the 34 original labels, because the classifier is trained on them. Inside a class the records are picked at random. Rare labels thus appear in every batch, while the frequent labels still dominate it. Table 9.5 shows the effect per category, as recorded in the metadata of the bundle. The loss function itself is not weighted.

**Table 9.5** Share of each category in the training partition and in the training batches of the classifier

| Category | Training records | Natural share in per cent | Share in the batches in per cent |
|---|---|---|---|
| BENIGN | 124,860 | 3.28 | 4.16 |
| RECON | 40,118 | 1.05 | 4.77 |
| DOS | 802,221 | 21.07 | 19.09 |
| DDOS | 2,513,977 | 66.03 | 55.68 |
| MITM | 55,537 | 1.46 | 3.89 |
| MALWARE | 266,503 | 7.00 | 10.49 |
| WEB | 2,787 | 0.07 | 1.49 |
| BRUTEFORCE | 1,441 | 0.04 | 0.45 |

The category WEB, for example, rises from 0.07 to 1.49 per cent of the examples, about twenty times its natural share, and BRUTEFORCE from 0.04 to 0.45 per cent.

The autoencoder needs no such measure, since it is trained on one class only.

## 9.9 Why training and inference must use the same transformations

A neural network learns a function of the numbers it receives. If the classifier was trained on values that were scaled with one mean and standard deviation, and at inference the values are scaled differently, the same traffic produces different numbers and the output is meaningless. The same holds for the order of the features: the network does not know names, only positions.

The bundle therefore carries everything that defines the input. The file `feature_schema.json` holds the 25 names in order, the data type, the name of the transformation and the list of removed columns. The file `scaler.joblib` holds the fitted scaler. When the application loads a bundle, the class `Preprocessor` checks that the number of features of the scaler equals the number of names, reads the name of the transformation from the schema and applies exactly these steps to every record, whether it comes from a file or from the capture. Both files are covered by the checksums of the manifest, so a changed scaler or schema stops the loading.

The following excerpt from `backend/detection/preprocessing.py` is the scaling code of the application; one documentation line is omitted.

```
def compress_features(values, transform="standard"):
    if transform == "standard":
        return values
    if transform == "signed_log1p_standard":
        wide = np.asarray(values, dtype=np.float64)
        return np.sign(wide) * np.log1p(np.abs(wide))
    raise ValueError(f"Unsupported feature transform: {transform!r}")


def scale_features(values, scaler, transform="standard"):
    with np.errstate(over="ignore", invalid="ignore"):
        scaled = scaler.transform(compress_features(values, transform)).astype(np.float32, copy=False)
    if not np.isfinite(scaled).all():
        raise ValueError("StandardScaler produced non-finite features.")
    return scaled
```


# Chapter 10. Autoencoder Model

## 10.1 The idea of an autoencoder

An autoencoder is a neural network that is trained to reproduce its own input [13], [17]. This task would be trivial if the network could simply pass the input through. It is made difficult on purpose: a layer in the middle of the network is much narrower than the input, so the network has to describe each record with a few numbers and rebuild the record from them. The network has two halves.

1. The **encoder** reduces the input step by step to the narrow middle layer.
2. The **latent representation**, also called the latent code or bottleneck, is the output of the middle layer. In the installed model it consists of eight numbers.
3. The **decoder** expands the latent code step by step back to the size of the input. Its output is the **reconstruction**.

The difference between the input and its reconstruction is the **reconstruction error**. A network that was trained on records of one kind learns the regularities of that kind. It rebuilds similar records well and other records badly. This property is what makes an autoencoder usable as an anomaly detector [18].

## 10.2 Why the model is trained on benign records only

The first stage of the system must answer one question: does this record look like normal traffic? The autoencoder is therefore shown only records with the category BENIGN, 124,860 of them in the training partition and 26,756 in the validation partition. It never sees an attack during training. A record of an attack that differs from benign traffic is then rebuilt badly and receives a high error, although the network was never told what an attack is. In principle this also holds for attacks that are not in the dataset, which is the reason for placing the autoencoder in front of the classifier.

The method has a condition that must be kept in mind: "normal" means "similar to the benign records of the training data". Benign traffic of a different network can also be rebuilt badly. Section 13.9 shows that this happened with captured traffic.

## 10.3 Architecture of the installed model

Figure 7.9 in Chapter 7 shows the architecture. Table 10.1 lists its layers with the number of trainable parameters, read from the installed file `autoencoder.keras`. A dense layer with $m$ inputs and $n$ neurons has $m \times n$ weights and $n$ bias values.

**Table 10.1** Layers of the installed autoencoder

| Layer | Role | Neurons | Activation | Parameters |
|---|---|---|---|---|
| Input | 25 scaled feature values | 25 | none | 0 |
| Dense | Encoder, first layer | 32 | ReLU | 832 |
| Dense | Encoder, second layer | 16 | ReLU | 528 |
| Dense | Latent code (bottleneck) | 8 | ReLU | 136 |
| Dense | Decoder, first layer | 16 | ReLU | 144 |
| Dense | Decoder, second layer | 32 | ReLU | 544 |
| Dense | Output: reconstruction | 25 | linear (none) | 825 |
| Total |  |  |  | 3,009 |

Each dense layer computes

$$ h^{(l)} = f\left( W^{(l)} h^{(l-1)} + b^{(l)} \right) \tag{10.1} $$

where $h^{(l-1)}$ is the output of the previous layer, $W^{(l)}$ the weight matrix, $b^{(l)}$ the bias vector and $f$ the activation function. The hidden layers use the rectified linear unit, $f(a) = \max(0, a)$. The output layer has no activation function, because the scaled feature values it must reproduce can be negative or positive without bound.

The model contains no dropout layer and no weight penalty. The narrow middle layer is its only regularisation. The weights are initialised with the Glorot uniform method and the bias values with zero, which are the defaults of Keras [32].

## 10.4 Training configuration

Table 10.2 gives the configuration with which the autoencoder was trained.

**Table 10.2** Training configuration of the autoencoder

| Setting | Value |
|---|---|
| Training records | 124,860 benign records of the training partition |
| Validation records | 26,756 benign records of the validation partition |
| Loss function | Mean squared error between input and reconstruction |
| Optimiser | Adam [15] with an initial learning rate of 0.001 |
| Batch size | 256 records, 488 steps per epoch |
| Maximum number of epochs | 150 |
| Early stopping | Stops when the validation loss has not improved for 10 epochs and restores the best weights |
| Learning rate schedule | Halved when the validation loss has not improved for 2 epochs, down to 0.00001 |
| Checkpoint | The weights with the lowest validation loss are saved |
| Random seed | 42 |
| Regularisation | None besides the bottleneck; one candidate adds Gaussian noise to its inputs during training |
| Epochs completed by the selected candidate | 150, the best epoch being the last one |

The loss function over a batch of $N$ records with $d = 25$ features is

$$ L = \frac{1}{N d} \sum_{i=1}^{N} \sum_{j=1}^{d} \left( z_{ij} - \hat{z}_{ij} \right)^2 \tag{10.2} $$

where $z_{ij}$ is the scaled value of feature $j$ of record $i$ and $\hat{z}_{ij}$ its reconstruction. The weights are adjusted by backpropagation of this loss [14].

![Figure 10.1 Training and validation loss of the selected autoencoder](figures/graphs/autoencoder_loss.png)

Figure 10.1 shows the loss of the selected candidate over its 150 epochs. The horizontal axis is the epoch and the vertical axis the mean squared error. The training loss falls from 0.7463 in the first epoch to 0.0153 in the last, and the validation loss from 0.1550 to 0.0159. The two curves lie close together over the whole run, so the model does not memorise the training records. One spike of the validation loss is visible in epoch 14; the learning rate was halved after it. Early stopping did not end the run, because the validation loss kept improving by very small amounts until the last epoch while the learning rate had fallen to its lower limit of 0.00001.

## 10.5 Selection among four candidate designs

The notebook does not train one autoencoder but four, which differ in the width of the bottleneck and in the use of input noise. This explains why the training log shows several complete runs of up to 150 epochs one after another. After training, each candidate is judged by how well its error separates benign validation records from the records of each attack category. The measure is the area under the ROC curve (Section 19.2), computed for benign records against each of the seven attack categories and then averaged, so that a small category counts as much as a large one.

**Table 10.3** The four autoencoder candidates on the validation records

| Candidate | Bottleneck | Input noise | Best validation loss | Mean AUC with plain error | Mean AUC with normalised error | Result |
|---|---|---|---|---|---|---|
| `bottleneck-8` | 8 | none | 0.01591 | 0.8159 | 0.8504 | Selected |
| `bottleneck-4` | 4 | none | 0.03353 | 0.8439 | 0.8326 |  |
| `bottleneck-16` | 16 | none | 0.00472 | 0.7961 | 0.8081 |  |
| `bottleneck-8-denoising` | 8 | Gaussian, standard deviation 0.1 | 0.00714 | 0.8001 | 0.8226 |  |

Table 10.3 holds an instructive result. The candidate with the widest bottleneck, 16 neurons, reconstructs benign records best: its validation loss is the lowest. It is nevertheless the weakest detector. A network with more capacity also rebuilds attack records well, and the errors of the two groups move closer together. A low reconstruction loss is therefore not the goal; the goal is a large difference between the errors of normal and abnormal records. The combination of the bottleneck of 8 with the normalised error of Section 10.6 reached the highest mean value, 0.8504, and was selected.

## 10.6 Calculation of the reconstruction error

The plain reconstruction error of one record is the mean of the squared differences over the 25 features. The installed bundle uses a normalised form. For every feature the notebook first computes the typical squared error on the benign training records,

$$ s_j = \max\left( \frac{1}{N_b} \sum_{i=1}^{N_b} \left( z_{ij} - \hat{z}_{ij} \right)^2 ,\; 0.001 \right) \tag{10.3} $$

where $N_b$ is the number of benign training records. The lower limit of 0.001 prevents a feature that is rebuilt almost perfectly from receiving an unbounded weight. The 25 values of $s_j$ are stored in `threshold.json`. The reconstruction error of a record is then

$$ e = \frac{1}{d} \sum_{j=1}^{d} \frac{\left( z_j - \hat{z}_j \right)^2}{s_j} \tag{10.4} $$

In words: the squared error of each feature is divided by the error that is usual for this feature in benign traffic, and the 25 ratios are averaged. A value of 1 means that the record was rebuilt exactly as badly as an average benign training record. A feature that the autoencoder normally rebuilds very precisely, such as an indicator that is almost always zero, counts strongly when it deviates. Table 10.4 shows the effect on the selected model: the normalised error separates every attack category from benign traffic better than the plain error.

**Table 10.4** Separation of benign validation records from each attack category by the selected model (area under the ROC curve)

| Attack category | Plain error | Normalised error |
|---|---|---|
| RECON | 0.7227 | 0.7712 |
| DOS | 0.9725 | 0.9827 |
| DDOS | 0.9874 | 0.9906 |
| MITM | 0.7244 | 0.7552 |
| MALWARE | 0.9880 | 0.9930 |
| WEB | 0.6653 | 0.7514 |
| BRUTEFORCE | 0.6511 | 0.7091 |
| Mean of the seven categories | 0.8159 | 0.8504 |

The function `reconstruction_errors` in `backend/detection/predictor.py` implements equation 10.4 for the application.

## 10.7 Selection of the anomaly threshold

The decision rule of the first stage is

$$ \text{record~is~anomalous} \quad \text{if} \quad e > \tau \tag{10.5} $$

with the threshold $\tau$. A record whose error equals the threshold exactly is normal. The threshold is chosen on the 815,881 records of the validation partition, of which 789,125 are attacks, and is then frozen. The notebook examines every distinct error value as a possible threshold, 813,901 candidates, and selects the one with the highest balanced accuracy

$$ B(\tau) = \frac{1}{2} \left( T(\tau) + \frac{1}{7} \sum_{c=1}^{7} D_c(\tau) \right) \tag{10.6} $$

where $T(\tau)$ is the share of benign records at or below the threshold and $D_c(\tau)$ the share of the records of attack category $c$ above it. Averaging over the categories again prevents the large flooding categories from deciding the result alone. Among equal values the candidate with fewer false alarms and then the higher threshold is preferred.

The selected value is **0.7122** (stored with full precision as 0.7122351929613637). Table 10.5 compares it with other points that the notebook recorded.

**Table 10.5** Candidate thresholds on the validation records

| Threshold | Value | Benign records flagged in per cent | Attack records detected in per cent | Balanced accuracy | RECON detected | MITM detected | WEB detected | BRUTEFORCE detected |
|---|---|---|---|---|---|---|---|---|
| Highest F1 of the anomaly decision | 0.4980 | 27.99 | 98.84 | 0.7629 | 67.7 | 68.4 | 67.7 | 61.2 |
| Highest balanced accuracy (frozen) | 0.7122 | 17.59 | 98.36 | 0.7788 | 58.9 | 55.3 | 50.5 | 50.5 |
| 90th percentile of benign errors | 1.1051 | 10.00 | 97.63 | 0.7723 | 49.7 | 37.3 | 34.8 | 32.4 |
| 95th percentile of benign errors | 2.0643 | 5.00 | 95.28 | 0.7586 | 42.1 | 19.9 | 19.6 | 23.9 |
| 97.5th percentile of benign errors | 3.8266 | 2.50 | 90.54 | 0.7420 | 38.8 | 8.3 | 11.5 | 19.4 |
| 99th percentile of benign errors | 8.8671 | 1.00 | 67.12 | 0.6873 | 33.4 | 2.9 | 6.5 | 17.5 |
| 99.5th percentile of benign errors | 12.0475 | 0.50 | 53.12 | 0.6533 | 29.2 | 2.1 | 3.0 | 16.8 |

The table shows the conflict that every threshold must settle. A low threshold detects more of the difficult categories and flags more benign traffic. A high threshold is quiet for benign traffic and misses most records of the difficult categories: at the 99th percentile of the benign errors only 2.9 per cent of the MITM records are still detected. The three large categories DOS, DDOS and MALWARE are detected at more than 99 per cent at the frozen threshold and are not shown. The frozen threshold accepts that 17.59 per cent of the benign validation records are flagged, because the second stage can still classify many of them as BENIGN.

## 10.8 Numerical examples

Both examples use held-out records of the dataset that are stored with the bundle, and all numbers were computed with the installed model through the code of the application. They are actual results, not illustrations. The tables show the six features with the largest contribution.

**Table 10.6** Worked example of a normal record (record 4 of the stored held-out records, true category BENIGN)

| Feature | Scaled input | Reconstruction | Squared error | Benign error scale | Ratio |
|---|---|---|---|---|---|
| `Protocol Type` | 0.0494 | -0.1834 | 0.054223 | 0.03896 | 1.3919 |
| `Max` | 2.7230 | 2.8773 | 0.023835 | 0.04273 | 0.5578 |
| `psh_flag_number` | -0.2771 | -0.2167 | 0.003648 | 0.02217 | 0.1646 |
| `Rate` | 0.0282 | -0.0549 | 0.006903 | 0.06195 | 0.1114 |
| `HTTP` | -0.2247 | -0.2358 | 0.000123 | 0.00145 | 0.0851 |
| `IPv` | 0.0124 | 0.0270 | 0.000213 | 0.00276 | 0.0771 |
| Remaining 19 features together |  |  |  |  | 0.2812 |
| Sum over the 25 features |  |  |  |  | 2.6691 |
| Reconstruction error: sum divided by 25 |  |  |  |  | 0.1068 |

The reconstruction error 0.1068 is not above the threshold 0.7122. The record is NORMAL, is reported as BENIGN, and the classifier is not run.

**Table 10.7** Worked example of an anomalous record (record 28 of the stored held-out records, true category DOS)

| Feature | Scaled input | Reconstruction | Squared error | Benign error scale | Ratio |
|---|---|---|---|---|---|
| `HTTP` | -0.2247 | -0.3157 | 0.008270 | 0.00145 | 5.7042 |
| `UDP` | 1.5730 | 1.6524 | 0.006296 | 0.00118 | 5.3272 |
| `Tot size` | -0.2273 | 0.0464 | 0.074883 | 0.01657 | 4.5185 |
| `Min` | -0.4269 | -0.5967 | 0.028823 | 0.00850 | 3.3890 |
| `HTTPS` | -0.2633 | -0.3544 | 0.008298 | 0.00280 | 2.9605 |
| `Protocol Type` | 0.9770 | 0.6978 | 0.077948 | 0.03896 | 2.0010 |
| Remaining 19 features together |  |  |  |  | 5.5794 |
| Sum over the 25 features |  |  |  |  | 29.4798 |
| Reconstruction error: sum divided by 25 |  |  |  |  | 1.1792 |

The reconstruction error 1.1792 is above the threshold 0.7122. The record is an ANOMALY and is passed to the classifier (Section 11.8). The example also shows the purpose of the normalisation. The plain mean squared error of this record is only 0.0112, and that of the normal record 0.0038. The differences of the indicator features `HTTP` and `UDP` are small in absolute terms, but they are five times larger than what is usual for these features in benign traffic, and this is what raises the error.

## 10.9 Strengths, limitations and false predictions

The autoencoder has three strengths in this project. It needs only benign records for training. It gives every record a continuous score that can be compared with a threshold and shown to the operator. On the held-out test records its score separates attacks from benign traffic with an area under the ROC curve of 0.9833.

Its limitations are equally clear from the measurements of Chapter 19.

1. **False alarms.** At the frozen threshold 17.87 per cent of the benign test records are above the threshold. Without the second stage each of them would be an alert.
2. **Missed attacks in four categories.** The autoencoder calls 41.5 per cent of the RECON test records normal, 45.5 per cent of MITM, 48.9 per cent of WEB and 53.6 per cent of BRUTEFORCE. These attacks resemble benign traffic in the 25 statistics, and no threshold separates them well (Table 10.5).
3. **Dependence on the training traffic.** The model describes the benign traffic of the dataset. Normal traffic of another network can receive high errors (Section 13.9).
4. **No explanation of the cause.** The error says that a record is unusual, not why. The contribution of each feature, as in Tables 10.6 and 10.7, is not shown by the application.


# Chapter 11. Artificial Neural Network

## 11.1 Supervised learning

In supervised learning a model is given examples together with the correct answer for each example. For this project an example is a record of 25 scaled feature values, and the answer is its label. During training the model compares its own output with the correct answer and changes its internal numbers, the weights, so that the difference becomes smaller. After training the model is given records without answers and returns its own.

The classifier of this project is an artificial neural network (ANN) of the simplest kind, a feed-forward network of fully connected layers. It is the second stage of the system and names the attack category of records that the autoencoder has marked as anomalous.

## 11.2 Neurons, dense layers and activation functions

An artificial neuron receives several numbers, multiplies each by a weight, adds the products and a bias value, and passes the sum through an activation function:

$$ a = f\left( \sum_{j=1}^{m} w_j x_j + b \right) \tag{11.1} $$

Here $x_j$ are the $m$ inputs, $w_j$ the weights, $b$ the bias, $f$ the activation function and $a$ the output of the neuron. A dense layer is a group of neurons that all receive the same inputs; each neuron has its own weights. A layer with $m$ inputs and $n$ neurons therefore has $m \times n + n$ adjustable numbers.

The activation function makes the network non-linear. Without it several layers would collapse into one linear calculation. The hidden layers of the project use the rectified linear unit

$$ \operatorname{ReLU}(a) = \max(0, a) \tag{11.2} $$

which passes positive values unchanged and replaces negative values by zero. It is cheap to compute and works well in deep networks [17].

## 11.3 Forward propagation and backpropagation

**Forward propagation** is the calculation of the output from the input. The 25 values enter the first layer, its outputs enter the second layer, and so on, until the last layer returns the result.

**Backpropagation** is the method by which the network learns [14]. After a forward pass a loss function measures how wrong the output was. Backpropagation computes, layer by layer from the output back to the input, how much each weight contributed to the loss. An optimiser then changes every weight by a small step in the direction that reduces the loss. The project uses the optimiser Adam, which adapts the step size for each weight [15]. One pass over a batch of records with one update of the weights is a step. An epoch of this project consists of 2,000 steps.

**Dropout** is a regularisation method [16]. During training a dropout layer sets a random part of its inputs to zero, 20 per cent in this project, so that the network cannot rely on single neurons. At inference dropout is switched off and all neurons are used.

## 11.4 Multiclass classification and the softmax function

A classifier for several classes ends in a layer with one neuron per class. The softmax function converts the raw outputs $u_1, \ldots, u_K$ of these neurons into probabilities:

$$ p_k = \frac{\exp(u_k)}{\sum_{i=1}^{K} \exp(u_i)} \tag{11.3} $$

Every $p_k$ lies between 0 and 1, and the $K$ values add up to 1. As an illustration with invented numbers: for three raw outputs 2.0, 1.0 and 0.1 the exponentials are 7.389, 2.718 and 1.105, their sum is 11.212, and the probabilities are 0.659, 0.242 and 0.099.

The loss function for training is the sparse categorical cross-entropy

$$ L = - \frac{1}{N} \sum_{i=1}^{N} \ln p_{i, y_i} \tag{11.4} $$

where $y_i$ is the correct class of record $i$ and $p_{i, y_i}$ the probability that the network gave to this class. The loss is small when the network gives a high probability to the correct class.

## 11.5 Architecture of the installed classifier

Figure 7.10 in Chapter 7 shows the architecture. Table 11.1 lists the layers and parameters of the installed file `ann.keras`.

**Table 11.1** Layers of the installed classifier

| Layer | Role | Neurons | Activation | Parameters | Trained |
|---|---|---|---|---|---|
| Input | 25 scaled feature values | 25 | none | 0 | no |
| Dense | First hidden layer | 256 | ReLU | 6,656 | yes |
| Dropout | Switches off 20 per cent of the outputs at random, during training only |  | none | 0 | no parameters |
| Dense | Second hidden layer | 128 | ReLU | 32,896 | yes |
| Dropout | As above |  | none | 0 | no parameters |
| Dense | Third hidden layer | 64 | ReLU | 8,256 | yes |
| Dense | Probabilities of the 34 original labels | 34 | softmax | 2,210 | yes |
| Dense, fixed | Adds the label probabilities of each category; no bias | 8 | none | 272 | no |
| ReLU with upper limit 1 | Keeps the eight sums between 0 and 1 | 8 | clipping | 0 | no parameters |
| Total |  |  |  | 50,290 | 50,018 trainable |

The input has 25 dimensions, one per feature. Three hidden layers of 256, 128 and 64 neurons follow, with dropout after the first and the second. The trained output layer has 34 neurons, one for each original label of the dataset, with the softmax function.

## 11.6 From 34 label probabilities to eight category probabilities

The client requires eight categories, yet the network is trained on the 34 original labels. The reason is that the original labels are a finer and cleaner target: the network learns to tell a DNS spoofing record from an ARP spoofing record, although both belong to MITM. Two fixed layers convert the result.

The layer `category_sum` adds the probabilities of the labels that belong to the same category:

$$ P_c = \sum_{k \in G_c} p_k \tag{11.5} $$

where $G_c$ is the set of original labels of category $c$ according to Table 8.2. Its weights are ones and zeros taken from the class mapping, and they are not trained. The last layer limits each sum to the range from 0 to 1 to remove rounding effects. The eight values $P_c$ still add up to 1.

The application names the category with the highest probability and reports this probability as the confidence:

$$ \hat{c} = \arg\max_c P_c , \quad \text{confidence} = P_{\hat{c}} \tag{11.6} $$

The bundle format also allows an additional threshold on the total attack probability. The installed bundle does not use it; its decision rule is recorded as `argmax`.

## 11.7 Training configuration

The settings with which the classifier was trained are collected in Table 11.2.

**Table 11.2** Training configuration of the classifier

| Setting | Value |
|---|---|
| Training records | 3,807,444 records of all categories, drawn in class-balanced batches (Section 9.8) |
| Validation records | 815,881 records in their natural proportions |
| Training target | 34 original labels |
| Loss function | Sparse categorical cross-entropy, not weighted |
| Optimiser | Adam with an initial learning rate of 0.001 |
| Batch size and steps | 1,024 records per batch, 2,000 steps per epoch |
| Maximum number of epochs | 80 |
| Dropout | 0.2 after the first and the second hidden layer |
| Model selection | Highest macro F1 score over the eight categories on the validation records |
| Early stopping | Stops when the validation macro F1 has not improved for 12 epochs and restores the best weights |
| Learning rate schedule | Halved when the validation macro F1 has not improved for 3 epochs, down to 0.00001 |
| Random seed | 42 |
| Epochs completed | 32; best epoch 20 |
| Validation result of the best epoch | Loss 0.3218, accuracy 0.8615, macro F1 0.6521 |

The model is selected by the macro F1 score and not by the accuracy. The macro F1 score gives every category the same weight (Section 19.2), so a model that neglects the small categories is not preferred.

![Figure 11.1 Training and validation accuracy of the classifier](figures/graphs/ann_accuracy.png)

Figure 11.1 shows the accuracy over the 32 epochs. The training accuracy rises from 0.698 to 0.792, and the validation accuracy from 0.841 to its best value 0.862. The validation curve lies above the training curve, which is unusual at first sight and has two causes. The training batches are class-balanced and contain far more records of the difficult small categories than the validation partition. Dropout is active during training and switched off during validation. The two curves therefore measure different mixtures of records and cannot be compared directly.

![Figure 11.2 Training and validation loss of the classifier](figures/graphs/ann_loss.png)

Figure 11.2 shows the loss. The training loss falls from 0.774 to 0.530 and the validation loss from 0.361 to about 0.321. Both curves flatten after roughly ten epochs. The validation loss does not rise again, so there is no sign of overfitting within the 32 epochs.

![Figure 11.3 Macro F1 score of the classifier on the validation records](figures/graphs/ann_macro_f1.png)

Figure 11.3 shows the quantity that selected the model. The macro F1 score on the validation records starts at 0.614, reaches its highest value 0.6521 in epoch 20, which the dashed vertical line marks, and does not improve in the following 12 epochs, after which training stops. From the third epoch onwards the score stays between 0.64 and 0.652: longer training did not help the small categories.

## 11.8 Numerical example of a classification

The example continues with record 28 of the stored held-out records, which the autoencoder marked as anomalous in Table 10.7. The values were computed with the installed model.

Table 11.3 lists the six labels with the highest probabilities, and Table 11.4 gives the probabilities of the eight categories after the summation.

**Table 11.3** The six highest label probabilities of the example record

| Original label | Category | Probability |
|---|---|---|
| `DoS-UDP_Flood` | DOS | 0.55836 |
| `DDoS-UDP_Flood` | DDOS | 0.44133 |
| `Mirai-greip_flood` | MALWARE | 0.00008 |
| `DoS-SYN_Flood` | DOS | 0.00006 |
| `DDoS-RSTFINFlood` | DDOS | 0.00005 |
| `DDoS-SynonymousIP_Flood` | DDOS | 0.00003 |

**Table 11.4** Category probabilities of the example record after the layer `category_sum`

| Category | Probability |
|---|---|
| BENIGN | 0.00000 |
| RECON | 0.00000 |
| DOS | 0.55842 |
| DDOS | 0.44150 |
| MITM | 0.00000 |
| MALWARE | 0.00008 |
| WEB | 0.00000 |
| BRUTEFORCE | 0.00000 |

The probability of DOS, 0.55842, is the sum of the probabilities of the four DoS labels, of which `DoS-UDP_Flood` contributes 0.55836. The highest category probability belongs to DOS, so the application reports "Suspected intrusion", category DOS, confidence 55.8 per cent. The true category of this record is DOS. The example also shows the typical difficulty of the classifier: the network hesitates between a UDP flood from one source and a UDP flood from many sources, which look alike in a single record of packet statistics.

## 11.9 Why confidence does not guarantee correctness

The confidence is the probability that the network assigned to its own choice. It describes how strongly the network prefers one category over the others for this record. It is not the probability that the prediction is correct, for three reasons.

1. The network must distribute a total of 1 over the categories it knows. A record that resembles none of them still receives probabilities that add up to 1, and one of them is the highest.
2. Neural networks are often more certain than their error rate justifies. No calibration of the probabilities was performed in this project.
3. The stored held-out records contain direct counterexamples. Record 15 has the true category DOS and was classified as DDOS with a confidence of 85.8 per cent. Record 16, also DOS, was classified as DDOS with 81.0 per cent.

The class-wise results of Chapter 19 confirm the point on the whole test partition. In the category WEB only 14.5 per cent of the records that the two-stage system assigned to this category truly belonged to it. The pages of the application therefore describe the confidence as the probability that the classifier gave to the category it chose, and add that it is not proof that the prediction is correct.


# Chapter 12. Hybrid Intrusion Detection Methodology

## 12.1 Overview

The client calls the combination of the two models the hybrid model. The source code and the pages of the application call it the two-stage system. Both names mean the same rule, which this chapter states precisely: the autoencoder decides for every record whether it is normal or anomalous, and the classifier is consulted only for the anomalous records. Figure 7.4 in Chapter 7 is the flowchart of the rule.

## 12.2 The complete inference process

Every record, whether it is a row of an uploaded file or a window of captured packets, passes through the same nine steps in the class `Predictor` of `backend/detection/predictor.py`.

1. **Column check.** Each of the 25 feature names of the bundle must be present exactly once. Additional columns are ignored, except the optional columns `record_id`, `actual_class`, `source_ip`, `destination_ip` and `protocol`, which are passed through to the result.
2. **Value check.** Every feature value must be a finite number that fits into 32 bits. Otherwise the request is rejected with the position of the row and the name of the feature.
3. **Transformation.** The signed logarithm of equation 9.1 is applied.
4. **Scaling.** The fitted scaler of the bundle standardises the values (equation 9.2).
5. **Reconstruction.** The autoencoder rebuilds the 25 scaled values.
6. **Reconstruction error.** The normalised error of equation 10.4 is computed.
7. **Comparison with the threshold.** The threshold is the value 0.7122 of the bundle. In live monitoring it is replaced by the learned limit of the pair of devices where one exists (Section 13.10). The record is an anomaly when its error is strictly above the threshold.
8. **Classification of anomalies.** The anomalous records of the batch, and only these, are passed to the classifier, which returns eight category probabilities for each of them.
9. **Result.** The status, the category, the confidence and the supporting numbers are assembled and stored.

## 12.3 Decision rules and detection outcomes

**Table 12.1** The three detection outcomes of the application

| Condition | Traffic status | Predicted category | Stored detection status | Classifier run | Confidence |
|---|---|---|---|---|---|
| Error at or below the threshold | NORMAL | BENIGN | Normal | No | None |
| Error above the threshold, highest category probability is an attack category | ANOMALY | That attack category | Suspected intrusion | Yes | Probability of that category |
| Error above the threshold, highest category probability is BENIGN | ANOMALY | BENIGN | Unclassified anomaly requiring investigation | Yes | Probability of BENIGN |

The three outcomes carry different meanings for the operator.

**Normal traffic.** The record resembles the benign traffic that defines the threshold. No category other than BENIGN is assigned, and no confidence is shown, because the classifier was not run.

**Suspected intrusion.** Both models agree that the record is not ordinary traffic, and the classifier names a category. The word "suspected" is deliberate: the result is a prediction of two models, not a confirmed attack. The pages show it as "Suspected attack".

**Unclassified anomaly.** The two models disagree. The autoencoder found the record unusual, and the classifier found it most similar to benign traffic. The application does not resolve the disagreement in either direction. The record keeps the status ANOMALY, is counted separately from the suspected intrusions, and is presented for manual review. This outcome can stand for a new kind of attack that the classifier does not know, for an attack of a known category that the classifier failed to recognise, or for unusual but harmless traffic.

## 12.4 Outputs of the inference

The inference returns one result for every record. Table 12.2 explains its fields.

**Table 12.2** Fields of one prediction result

| Field | Content |
|---|---|
| `record_id` | Position of the record in the request |
| `traffic_status` | `NORMAL` or `ANOMALY`, the decision of the first stage |
| `predicted_category` | One of the eight categories; BENIGN for normal records |
| `detection_status` | One of the three texts of Table 12.1 |
| `reconstruction_error` | The normalised error of the record |
| `detection_threshold` | The threshold that was applied to this record |
| `ann_executed` | Whether the classifier was run for this record |
| `confidence` | Probability of the reported category, empty for normal records |
| `class_probabilities` | The eight category probabilities, empty for normal records |
| `inference_time_ms` | Processing time of the chunk divided by its number of records |
| `timestamp` | Time of the prediction in UTC |
| `source_ip`, `destination_ip`, `protocol` | Present for captured windows, and for file rows that supply these columns |
| `actual_class` | Passed through when an uploaded file supplies it; never used for the decision |
| `threshold_source` | Present for live records that were judged against a learned limit |

The complete result is stored as JSON text in the column `detail_json` of the detection, and the most important fields are stored in columns of their own (Section 15.4).

## 12.5 Pseudocode

```
INPUT   records: table with the 25 feature columns
        tau: threshold of the bundle, or one learned limit per record
OUTPUT  one result per record

Z      <- scale(signed_log(validate(records)))        # Chapter 9
Z_hat  <- autoencoder(Z)                              # stage 1
FOR each record i:
    e[i] <- mean over j of (Z[i,j] - Z_hat[i,j])^2 / s[j]
    anomaly[i] <- e[i] > tau[i]
P <- classifier(Z[anomaly])                           # stage 2, anomalies only
FOR each record i:
    IF not anomaly[i]:
        result[i] <- (NORMAL, BENIGN, "Normal", no confidence)
    ELSE:
        c <- category with the highest probability in P[i]
        IF c = BENIGN:
            result[i] <- (ANOMALY, BENIGN,
                          "Unclassified anomaly requiring investigation", P[i][BENIGN])
        ELSE:
            result[i] <- (ANOMALY, c, "Suspected intrusion", P[i][c])
RETURN result
```

The function that implements the rule in the application is short enough to be shown in full. It is taken from `backend/detection/predictor.py`; its documentation text is omitted here.

```
def hybrid_outputs(autoencoder, ann, values, threshold, n_classes, attack_threshold=None,
                   error_scale=None):
    if len(values) == 0:
        raise ValueError("Provide at least one row to score.")
    errors = reconstruction_errors(values, autoencoder(values), error_scale)
    anomaly = errors > threshold
    final = np.zeros(len(values), dtype=np.int64)
    gated_scores = None
    if anomaly.any():
        gated_scores = probabilities(ann, values[anomaly], n_classes)
        final[anomaly] = decide_categories(gated_scores, attack_threshold)
    return errors, anomaly, final, gated_scores
```

Five automated tests in `tests/test_inference_rule.py` check this function: records that the autoencoder calls normal never reach the classifier, only anomalous records are classified, an error equal to the threshold is normal, the optional attack threshold can only remove attack labels, and an empty batch is rejected.

## 12.6 Six actual examples

Table 12.3 shows how the installed models judged six of the 31 held-out records that are stored with the bundle. The true category is known for these records because they come from the dataset. The examples were chosen to show every kind of outcome, including the errors.

**Table 12.3** Outcomes of six stored held-out records

| Record | True category | Reconstruction error | Above 0.7122 | Classifier result | Stored outcome | Assessment |
|---|---|---|---|---|---|---|
| 4 | BENIGN | 0.1068 | No | Not run | Normal | Correct |
| 28 | DOS | 1.1792 | Yes | DOS, 55.8 per cent | Suspected intrusion, DOS | Correct |
| 15 | DOS | 296.10 | Yes | DDOS, 85.8 per cent | Suspected intrusion, DDOS | Attack detected, wrong category |
| 3 | MITM | 0.7583 | Yes | BENIGN, 50.3 per cent | Unclassified anomaly | Attack kept as an anomaly although the classifier did not recognise it |
| 29 | BENIGN | 0.7768 | Yes | BENIGN, 49.6 per cent | Unclassified anomaly | False alarm of the first stage, not labelled as an attack |
| 6 | WEB | 0.3401 | No | Not run | Normal | Attack missed by the first stage |

Records 3 and 29 show the value of the third outcome. Record 3 is an attack that the classifier would have called benign; because the autoencoder had flagged it, it is not lost. Record 29 is benign traffic that the autoencoder flagged; because the classifier called it benign, it is not reported as an attack. Record 6 shows the weakness discussed in Sections 12.8 and 12.9.

Over all 31 stored records the application reports 2 normal records, 27 suspected intrusions and 2 unclassified anomalies. The category is correct for 24 of the 27 suspected intrusions; the three others are confusions between DOS and DDOS.

## 12.7 Outcomes on the complete test partition

Table 12.4 gives the share of each outcome for every true category on the 815,882 held-out test records.

**Table 12.4** Outcomes of the two-stage system by true category, in per cent of the records of the category

| True category | Test records | Normal | Unclassified anomaly | Suspected intrusion |
|---|---|---|---|---|
| BENIGN | 26,756 | 82.13 | 11.21 | 6.65 |
| RECON | 8,597 | 41.46 | 3.29 | 55.25 |
| DOS | 171,905 | 0.95 | 0.00 | 99.05 |
| DDOS | 538,710 | 0.31 | 0.00 | 99.69 |
| MITM | 11,901 | 45.53 | 3.76 | 50.71 |
| MALWARE | 57,108 | 0.42 | 0.00 | 99.58 |
| WEB | 597 | 48.91 | 5.36 | 45.73 |
| BRUTEFORCE | 308 | 53.57 | 4.22 | 42.21 |
| All attack categories together | 789,126 | 1.65 | 0.10 | 98.25 |

For benign records the desired outcome is Normal, reached for 82.13 per cent; another 11.21 per cent end as unclassified anomalies, and 6.65 per cent are wrongly reported as suspected intrusions. For attack records the desired outcome is Suspected intrusion. It is reached for more than 99 per cent of the records of DOS, DDOS and MALWARE, and for only 42 to 55 per cent of the records of RECON, MITM, WEB and BRUTEFORCE.

## 12.8 Advantages and limitations of the two-stage architecture

The measured advantages are the following.

1. **Fewer false attack reports for benign traffic.** The two-stage system reported 6.65 per cent of the benign test records as attacks. The classifier alone, run on every record, reported 16.62 per cent, and the autoencoder alone flagged 17.87 per cent.
2. **An explicit third outcome.** Of the 4,780 benign records that the autoencoder flagged, the classifier returned 3,000 to BENIGN. They are shown as unclassified anomalies instead of attacks.
3. **A decision that does not depend on the list of known attacks.** The first stage needs no attack examples. Section 19.9 reports how far this helped for attack categories that were withheld from training, and that the classifier alone did not do worse in that test.
4. **Less work for the classifier in ordinary operation.** The classifier runs only for anomalous records. In the test partition, which consists mostly of attacks, this was 780,908 of 815,882 records; on a network with mostly normal traffic it is a small part.

The measured limitations are the following.

1. **More missed attacks.** The two-stage system left 1.75 per cent of the attack test records without an attack report, the classifier alone 0.62 per cent.
2. **Slightly lower accuracy over eight categories.** 85.71 per cent against 86.15 per cent for the classifier alone.
3. **Dependence on one threshold.** The whole behaviour of the system rests on the threshold of the first stage, which was fixed on the dataset and does not fit other traffic without adaptation (Section 13.9).

## 12.9 Consequences when malicious traffic passes the autoencoder as normal

A record that the autoencoder releases as normal is final. The classifier is not run, the record is stored with the status NORMAL and the category BENIGN, it raises no alert, and on the dashboard it increases the count of normal records. Nothing in the stored record indicates that the classifier might have recognised it.

On the test partition this happened to 12,998 attack records, 1.65 per cent of all attack records. The share is very uneven across the categories (Table 12.4): below one per cent for the flooding categories and between 41 and 54 per cent for RECON, MITM, WEB and BRUTEFORCE. The classifier alone would have reported 8,917 of these 12,998 records as attacks. This number is the measured cost of the requirement that only anomalous traffic is passed to the classifier.

Three ways of reducing the cost exist, and none of them is free. A lower threshold lets fewer attacks pass and flags more benign traffic (Table 10.5). Running the classifier on every record removes the cost and gives up the two-stage rule that the client specified; the earlier bundle of the project was first exported with that rule. Better separation by the autoencoder would need features that distinguish the four difficult categories from benign traffic. The delivered application implements the two-stage rule as specified and reports its cost openly.


# Chapter 13. Network Communication and Feature Extraction

## 13.1 Purpose of this chapter

The models of this project never see a packet. They see 25 numbers that summarise a small group of packets. To understand what these numbers mean, and where their limits lie, a few fundamentals of network communication are needed. The first sections explain them briefly; the later sections describe how the application captures packets and converts them into feature records, and how well the result agrees with the training data.

## 13.2 Addresses, ports and network interfaces

An **IP address** identifies a device in a network, for example 192.168.1.20. Version 4 addresses consist of four numbers from 0 to 255. Addresses that begin with 127 are loopback addresses: they never leave the computer and are used when programs on the same machine talk to each other.

A **port** is a number from 0 to 65,535 that identifies a program or service on a device. A web server usually listens on port 80 or 443, a name server on port 53. A connection is described by the source address and port and the destination address and port.

A **network interface** is the connection of a computer to a network: a wireless adapter, an Ethernet adapter or the loopback adapter. A capture always takes place on one chosen interface, and only packets that pass this interface can be seen.

## 13.3 Packets, headers, payloads and protocols

Data travel through a network in small units called **packets**. A packet has **headers**, which carry the control information, and a **payload**, which carries the content. The headers are nested. The IP header holds the source and destination address, a protocol number that says what follows, and the time-to-live value, a counter that every router lowers by one. The next header belongs to the transport protocol.

1. **TCP**, the Transmission Control Protocol, has the protocol number 6. It sets up a connection, numbers the data and repeats lost parts. Its header carries the two ports and flags that control the connection: SYN opens it, ACK acknowledges data, PSH asks for immediate delivery, FIN closes it and RST aborts it.
2. **UDP**, the User Datagram Protocol, has the protocol number 17. It sends single messages without a connection and without repetition. It is used where speed matters more than completeness, for example for video and for name lookups.
3. **ICMP**, protocol number 1, carries control messages such as the echo request of the ping command.
4. **ARP**, the Address Resolution Protocol, finds the hardware address that belongs to an IP address in the local network. It is not carried inside IP.
5. **HTTP**, the Hypertext Transfer Protocol, is an application protocol that runs on top of TCP. A client sends a request and the server answers with a response. HTTPS is the encrypted form.

The application reads only header fields and the length of each packet. It never reads or stores a payload.

## 13.4 Sensor measurements and network traffic characteristics

The two kinds of data must be kept apart. A sensor measurement is what a device reports about the physical world: a temperature of 71.3 degrees, a valve position, a video frame. It is the payload of a packet. A network traffic characteristic describes how the device communicates: how many packets it sends per second, how large they are, which protocol and which flags they use.

This project analyses traffic characteristics only. An attacker who floods a gateway, scans its ports or redirects traffic changes the traffic characteristics, and this is what the models can notice. A device that sends a false temperature in an otherwise normal packet does not change them and cannot be detected by this system. The simulated temperature sensor of Chapter 14 illustrates the point: its readings are random numbers, and what the detector analyses is the rhythm and size of its packets.

## 13.5 Packet capture in the application

Packets are captured with the Python library Scapy [38]. The class `PacketCapture` in `backend/detection/packet_capture.py` starts an `AsyncSniffer`, which receives packets in a background thread and calls a function for each of them. Scapy is imported only when a capture starts, so the application also starts on a computer without capture support.

Table 13.1 summarises the configuration of the capture.

**Table 13.1** Capture configuration of the application

| Aspect | Implementation |
|---|---|
| Capture library | Scapy 2.8.0, class `AsyncSniffer` |
| Driver | Npcap on Windows [39]; libpcap on Linux |
| Permission | Linux: root or the capability CAP_NET_RAW. Windows: Npcap installed; an administrator terminal if the adapter is not visible otherwise |
| Authorisation | The server must be started with `IIOT_CAPTURE_AUTHORIZED=true`; otherwise a start request is refused with status 403 |
| Interfaces | Every interface that Scapy lists: identifier, friendly name, description and address. The page offers them in a selection list |
| Capture filter | `ip or arp`, without TCP packets of the port of the application itself, so that the dashboard does not analyse its own web traffic |
| Packets used | IPv4 and ARP. IPv6 packets are not analysed |
| Window | 10 packets (`IIOT_CAPTURE_WINDOW`) or 5 seconds (`IIOT_CAPTURE_WINDOW_SECONDS`), whichever comes first |
| Grouping | Per pair of addresses (`IIOT_CAPTURE_GROUPING=conversation`); the alternative `interface` windows consecutive packets regardless of their addresses |
| Stored data | Feature values and addresses of each window. Packets are not stored |

An interface is treated as a loopback interface when its address begins with 127 or its name or description says so. Windows captured on a loopback interface are stored with the origin `simulated`, all others with the origin `network`. The dashboard keeps the two apart.

## 13.6 From packets to windows

The function `summarise_packet` reduces every captured packet to a small record: capture time, source and destination address, protocol number and name, total length, header length, time to live, ports and TCP flags. An ARP packet receives the protocol number 0.

On a real network several devices communicate at the same time and their packets arrive mixed. A window of ten consecutive packets would therefore blend unrelated devices. The application sorts the packets into **conversations** first. A conversation is identified by its two addresses in a fixed order, so both directions belong to the same conversation. Each conversation fills its own window. Figure 7.7 in Chapter 7 shows the procedure.

A window is closed and passed on when it holds ten packets or when five seconds have passed since its first packet. A background loop additionally closes the partial windows of quiet devices every half second once they are five seconds old. Without this rule the last packets of a device that sends rarely would wait in memory indefinitely. At most 512 conversations are kept; beyond that, the one that has been silent longest is closed and forgotten.

Every window is attributed to a source device and a destination device. The source is the device that started the conversation: the sender of the first packet, or, if a TCP connection attempt (SYN without ACK) is seen in the first window, the sender of that attempt. The second rule was added because a loopback adapter can deliver the refusal of a connection before the attempt it answers.

In the terms of this document a **window** is this group of at most ten packets. The monitoring page calls it a packet batch. One window produces exactly one feature record and one stored detection.

## 13.7 Feature definitions of the live extractor

The function `extract_features` in `backend/detection/feature_extraction.py` computes all 46 dataset columns for a window. Table 13.2 gives the computation of the 25 columns that the installed models read. The order of the features is not taken from this table but from the feature schema of the bundle: the function `to_schema` arranges the values in the saved order and stops with an error if a name is missing.

**Table 13.2** Computation of the 25 model features from one window

| Feature | Computation in the live extractor | Unit |
|---|---|---|
| `Protocol Type` | IP protocol number of the first packet of the window; 0 for ARP | protocol number |
| `Duration` | Mean of the time-to-live fields of the packets; 0 for ARP packets | hops |
| `Rate` | Number of packets divided by the time between the first and the last packet; 0 when that time is 0 | packets per second |
| `fin_flag_number`, `syn_flag_number`, `rst_flag_number`, `psh_flag_number`, `ack_flag_number` | 1 when at least one packet of the window carries the TCP flag, otherwise 0 | 0 or 1 |
| `HTTP`, `HTTPS`, `DNS`, `SMTP`, `SSH` | Share of packets whose source or destination port is 80, 443, 53, 25 or 22 | share, 0 to 1 |
| `DHCP` | Share of packets whose source or destination port is 67 or 68 | share, 0 to 1 |
| `TCP`, `UDP`, `ICMP` | Share of packets with the IP protocol number 6, 17 or 1 | share, 0 to 1 |
| `ARP` | Share of ARP packets | share, 0 to 1 |
| `IPv` | Share of packets that are not ARP | share, 0 to 1 |
| `Tot sum` | Sum of the packet lengths | bytes |
| `Min`, `Max` | Smallest and largest packet length | bytes |
| `AVG` | Mean packet length | bytes |
| `Std` | Population standard deviation of the packet lengths | bytes |
| `Tot size` | Mean packet length, the same value as `AVG` | bytes |

Some quantities that are often named in connection with traffic analysis deserve a remark, because the extractor computes them but the installed models do not read all of them.

1. **Packet count.** The column `Number` is the number of packets of the window. It is 10 for every full window and was removed as a model input.
2. **Packet size.** The length of each packet in bytes, including its headers, is the basis of `Tot sum`, `Min`, `Max`, `AVG`, `Std` and `Tot size`, which the models read.
3. **Communication duration.** The column `flow_duration` is the time between the first and the last packet of the window in seconds. It was removed as a model input; the models read the related quantity `Rate`.
4. **Traffic rate.** `Rate` is the number of packets divided by that time span, as equation 13.1 states.
5. **Interarrival time.** The column `IAT` is computed as the mean time between consecutive packets in microseconds. In the training data this column follows the class label (Section 8.6), so it was removed as a model input.
6. **Protocol indicators.** The columns named after protocols state which share of the packets of the window uses the protocol or its well-known port.

$$ \text{Rate} = \frac{n}{t_n - t_1} \tag{13.1} $$

In equation 13.1, $n$ is the number of packets of the window and $t_1$ and $t_n$ are the capture times of its first and last packet in seconds.

## 13.8 Worked example: from ten packets to feature values

The following example is illustrative: the ten packets were written by hand for this document. The feature values, however, were computed from them with the function `extract_features` of the application, so the example shows exactly what the application would compute. A sensor with the address 192.168.1.20 opens a TCP connection to a gateway with the address 192.168.1.1 on port 8883, sends two readings and closes the connection.

Table 13.3 lists the ten packets of this window, and Table 13.4 gives the feature values that the application computes from them.

**Table 13.3** The ten packets of the illustrative window

| Packet | Time in seconds | Direction | TCP flags | Length in bytes | Time to live |
|---|---|---|---|---|---|
| 1 | 0.00 | sensor to gateway | SYN | 66 | 64 |
| 2 | 0.01 | gateway to sensor | SYN, ACK | 66 | 64 |
| 3 | 0.02 | sensor to gateway | ACK | 54 | 64 |
| 4 | 0.10 | sensor to gateway | ACK, PSH | 120 | 64 |
| 5 | 0.11 | gateway to sensor | ACK | 54 | 64 |
| 6 | 0.50 | sensor to gateway | ACK, PSH | 120 | 64 |
| 7 | 0.51 | gateway to sensor | ACK | 54 | 64 |
| 8 | 0.88 | sensor to gateway | ACK, FIN | 54 | 64 |
| 9 | 0.89 | gateway to sensor | ACK, FIN | 54 | 64 |
| 10 | 0.90 | sensor to gateway | ACK | 54 | 64 |

**Table 13.4** Feature values computed by the application for the illustrative window

| Feature | Computation | Value |
|---|---|---|
| `Protocol Type` | Protocol number of the first packet | 6 (TCP) |
| `Duration` | Mean time to live of the ten packets | 64 |
| `Rate` | 10 packets divided by 0.90 seconds | 11.11 packets per second |
| `fin_flag_number`, `syn_flag_number`, `psh_flag_number`, `ack_flag_number` | At least one packet carries the flag | 1 each |
| `rst_flag_number` | No packet carries the flag | 0 |
| `TCP` | Share of TCP packets | 1 |
| `UDP`, `ICMP`, `ARP` | Share of packets of these protocols | 0 each |
| `IPv` | Share of packets that are not ARP | 1 |
| `HTTP`, `HTTPS`, `DNS`, `SMTP`, `SSH`, `DHCP` | Share of packets on the well-known port; port 8883 is none of them | 0 each |
| `Tot sum` | 66 + 66 + 54 + 120 + 54 + 120 + 54 + 54 + 54 + 54 | 696 bytes |
| `Min` | Smallest packet length | 54 bytes |
| `Max` | Largest packet length | 120 bytes |
| `AVG` and `Tot size` | 696 divided by 10 | 69.6 bytes |
| `Std` | Population standard deviation of the ten lengths: the square root of 656.64 | 25.62 bytes |

The window is attributed to the sensor as the source and the gateway as the destination, because the sensor sent the connection attempt. The record of 25 values then passes through the transformation and the scaler of Chapter 9 and through the two models.

## 13.9 Does live feature extraction match the training representation?

This question decides whether predictions for captured traffic are meaningful, and the project investigated it by measurement. The answer is: partly. The differences are documented here without softening.

### 13.9.1 Comparison with the published extractor on one capture file

The script `training/feature_parity.py` reads a packet file of the dataset, replays every IPv4 and ARP packet through `summarise_packet`, forms windows of ten consecutive packets, runs `extract_features` and compares the result window by window with the CSV file that the dataset authors published for the same packet file. The recorded run used the file `Recon-PingSweep.pcap` with 22,943 packets, of which 22,619 were used, and compared 2,261 windows. A value counts as matching when it agrees within a tolerance of one part in a billion. The result is stored in `results/dataset/feature_parity.json`.

Of the 39 columns of the published file, 26 matched, 12 differed and one has no counterpart in the live extractor. For the 25 model features the result is: 18 match and 7 differ. Table 13.5 lists the seven.

**Table 13.5** Model features that differ between the live extractor and the published file

| Feature | Mean in the published file | Mean of the live extractor | Windows with equal values in per cent | Cause |
|---|---|---|---|---|
| `Protocol Type` | 6.5515 | 7.3295 | 77.6 | The extractor uses the first packet; the published value behaves as an average over the window |
| `fin_flag_number` | 0.0410 | 0.3043 | 69.6 | Any-packet rule against a share of packets |
| `syn_flag_number` | 0.0448 | 0.3078 | 69.2 | Any-packet rule against a share of packets |
| `rst_flag_number` | 0.0024 | 0.0168 | 98.3 | Any-packet rule against a share of packets |
| `psh_flag_number` | 0.1699 | 0.7134 | 28.7 | Any-packet rule against a share of packets |
| `ack_flag_number` | 0.6281 | 0.9337 | 24.2 | Any-packet rule against a share of packets |
| `Std` | 303.2044 | 287.6449 | 3.2 | Population formula against sample formula; the ratio 0.9487 is the square root of 0.9 |

Two remarks limit this evidence. The comparison covers one capture file of one attack type. The stored result was produced with an earlier version of the extractor: it still shows the column `LLC` as 0, whereas the present code sets it equal to `IPv`. The comparison should be repeated with the present code before the report is finalised (Appendix D). The text at the top of `feature_extraction.py` still states that the comparison is open, which contradicts the stored result file.

### 13.9.2 Effect on captured traffic with the threshold of the bundle

The practical test was carried out on 13 December 2026 with the installed bundle and is recorded in `docs/live-feature-diagnosis.md` and `results/dataset/live_feature_diagnosis_final-03_normal_only.json`. The normal traffic of the four simulated devices was captured for 45 seconds, which gave 108 full windows. Table 13.6 shows the result.

**Table 13.6** Normal simulated traffic judged with the threshold of the bundle (0.7122)

| Device | Windows | Median reconstruction error | Multiple of the threshold | Windows judged normal |
|---|---|---|---|---|
| camera (UDP) | 39 | 2.06 | 2.9 | 0 |
| temperature-sensor (TCP) | 18 | 3.43 | 4.8 | 0 |
| plc-controller (TCP) | 35 | 7.10 | 10 | 0 |
| operator-panel (HTTP) | 16 | 1,170 | 1,640 | 0 |
| All four devices | 108 | 3.56 | 5.0 | 0 |

Not one normal window was judged normal. The classifier named the 108 windows DDOS (69) and MALWARE (39). Four causes were measured.

1. **Flag columns.** The extractor sets a flag column to 1 when any packet of the window carries the flag. In the dataset records the flag columns do not follow this rule. The operator panel opens a new HTTP connection for every request, so nearly every one of its windows contains a SYN and a FIN, and these two columns alone raise its error above 900.
2. **Frame length on the loopback adapter.** A loopback frame has a header of 4 bytes where an Ethernet frame has 14. The smallest TCP packet is therefore 44 bytes in the test environment and 54 bytes in the dataset, which shifts the feature `Min`.
3. **Strictness of the normalised error.** A feature that the autoencoder rebuilds almost exactly in benign dataset records counts up to a thousand times more when it deviates (Section 10.6). This property separates the attack categories of the dataset best and makes small mismatches expensive.
4. **Different normal traffic.** The benign records of the dataset are, for example, HTTPS traffic with mean packet sizes of several hundred bytes at about 60 packets per second. The simulated devices send packets of about 89 bytes at about 10 packets per second. Even with identical feature definitions this traffic is not the traffic the autoencoder learned.

For comparison, with the earlier bundle that read all 46 columns the median error of normal windows was 336 times its threshold. The reduction to 25 reproducible columns brought the factor down to 5, which is a large improvement and still not sufficient.

### 13.9.3 Conclusion on compatibility

The names and the order of the features are identical in training and in live monitoring, and the preprocessing is the same code. The values of 18 of the 25 features were reproduced exactly on the examined capture file. Seven features are computed differently, and the normal traffic of a local network differs from the benign traffic of the dataset. Predictions for captured traffic are therefore an experimental representation, and the monitoring page labels them as experimental live predictions. The application does not claim that live traffic is in the verified training format.

## 13.10 Limits learned from the monitored network

Because the threshold of the bundle did not fit captured traffic, the application was extended so that it can learn what is normal for the network it monitors. The module `backend/detection/local_baseline.py` implements the method, and Figure 13.1 shows it.

![Figure 13.1 Learning of limits for normal traffic](diagrams/png/22-learned-limits-workflow.png)

When a capture is started from the monitoring page, a learning period of 180 seconds begins; periods from 30 to 900 seconds are accepted. During this time every window is still judged and stored as before, and its reconstruction error is recorded under its pair of addresses. When the period ends, every pair with at least five windows receives a limit

$$ \ell = \max\left( \tau ,\; 1.5 \cdot q_{99} \right) \tag{13.2} $$

where $\tau$ is the threshold of the bundle and $q_{99}$ the 99th percentile of the errors of the pair during learning. From then on a window of a learned pair is an anomaly when its error is strictly above the limit of its pair. A pair that was not learned, for example because a device was not present, keeps the threshold of the bundle and is therefore judged strictly. A limit is never below the threshold of the bundle. The limits are stored in the file `live_baseline.json` next to the database together with the identity of the model, and they are ignored as soon as another bundle is installed. Only live monitoring uses them; file analysis and the benchmark results are not affected.

**Table 13.7** Limits learned in the documented run of the test environment (13 December 2026, 14:00 to 14:03 IST)

| Pair of devices | Windows during learning | Median error | 99th percentile | Learned limit |
|---|---|---|---|---|
| other programs of the computer (127.0.0.1) | 55 | 3.085 | 926.030 | 1389.045 |
| gateway and temperature-sensor | 70 | 3.433 | 3.576 | 5.363 |
| gateway and plc-controller | 141 | 7.104 | 7.106 | 10.659 |
| gateway and camera | 159 | 1.945 | 3.261 | 4.891 |
| gateway and operator-panel | 64 | 1170.109 | 1171.202 | 1756.804 |

Three further pairs, traffic of the computer itself to a broadcast address and to two multicast addresses, were seen only once each and received no limit. For the pair of gateway and camera, 1.5 times 3.261 gives the limit 4.891.

![Figure 13.2 Panel "Learned limits" of the monitoring page after the documented run](figures/screenshots/28-monitoring-learned-limits.png)

Figure 13.2 shows how the page presents the same limits. The effect was measured in an acceptance run that is recorded in `results/dataset/local_baseline_acceptance_final-03.json`: after learning, the application judged 590 of 594 windows of normal traffic of the four simulated devices as normal and flagged all 513 windows that came from the address of the simulated attacker. Before learning it had judged none of 49 windows as normal. In a capture on the wireless adapter of the project computer, 307 of 313 windows were judged normal in the 64 seconds after learning; no attack was run on that network. The run made for this document confirmed the behaviour (Section 14.7).

The method has consequences that the page states as well.

1. "Normal" now means "like the traffic of this pair during the learning period". An attack that is running during learning is learned as normal.
2. A device whose ordinary traffic already receives very high errors gets a high limit. The operator panel has the limit 1,756.8, so an attack from this device with a lower error would be missed.
3. The learned limits replace the threshold only. The classifier is unchanged, and its category names for captured traffic remain approximate (Section 14.7).
4. The method was tested with simulated devices and on one wireless network. It was not tested with industrial devices.


# Chapter 14. IoT Connectivity and Real Time Testing

## 14.1 What the application can connect to

The application does not connect to devices in the sense of opening a session with each of them. It listens. It captures the packets that pass a network adapter of the computer on which it runs, and it treats every local address that appears in these packets as a device. There is no device registry, no pairing step and no connector for a particular industrial protocol. A device does not have to be configured, and it does not notice that it is being monitored.

Table 14.1 states precisely which sources of traffic exist in the delivered application and how far each was tested.

**Table 14.1** Sources of traffic and their status

| Source | How it reaches the application | Status |
|---|---|---|
| Physical devices on a network | Their IPv4 and ARP packets must pass an adapter of the monitoring computer: traffic to and from that computer, broadcasts, or all traffic when the computer is the gateway or receives a mirror port of a switch | Implemented. Tested only with the traffic of the project computer itself on a wireless network. Not tested with industrial devices |
| Simulated devices of the test environment | Python threads with their own loopback addresses exchange real TCP, UDP and HTTP packets, which are captured on the loopback adapter | Implemented and tested |
| Simulated attacks | Started from the monitoring page; a simulated compromised device sends attack-like traffic to a simulated device on loopback addresses | Implemented and tested |
| Recorded traffic replay | Not part of the application. A research script, `training/feature_parity.py`, replays a packet file through the feature extractor to compare feature values; it produces no predictions | Proposed as an enhancement |
| Uploaded CSV files | Rows of feature values are analysed offline | Implemented and tested; never presented as live capture |

On a typical wireless network an adapter receives only the traffic of its own computer and broadcast or multicast packets of other devices. To monitor the conversations between other devices, the monitoring computer must be placed where their traffic passes, for example as their gateway, or it must receive a copy of the traffic from a switch. This is a property of networks and not of the application, but it decides what a demonstration can show.

## 14.2 The test environment

Because no industrial devices were available, the project contains a test environment in the folder `simulator`. It is enabled with the setting `IIOT_SIMULATOR_ENABLED=true` and is started from the monitoring page. Figure 14.1 shows its structure.

![Figure 14.1 Architecture of the test environment](diagrams/png/21-test-environment-architecture.png)

Each simulated device is a thread of the application with its own loopback address. The devices communicate with a simulated gateway through ordinary sockets of the operating system. Every address is checked to be a loopback address before a socket is opened, so the traffic cannot leave the computer.

Table 14.2 lists the simulated devices, and Table 14.3 describes the three attacks that the test environment can generate.

**Table 14.2** Simulated devices of the test environment

| Device | Address | Behaviour | Transport |
|---|---|---|---|
| gateway | 127.0.10.1 | Accepts and answers the messages of every device | TCP ports 18830, 15020 and 18080; UDP port 15540 |
| temperature-sensor | 127.0.10.11 | Keeps one connection open and sends one reading of about 24 degrees per second as a short JSON text | TCP, port 18830 |
| plc-controller | 127.0.10.12 | Keeps one connection open and exchanges a request of 12 bytes and a reply twice per second | TCP, port 15020 |
| camera | 127.0.10.13 | Sends about ten datagrams of 400 to 900 bytes per second | UDP, port 15540 |
| operator-panel | 127.0.10.14 | Opens a new connection every three seconds and requests a status page | HTTP over TCP, port 18080 |
| compromised-device | 127.0.10.66 | Silent until an attack is started | Depends on the attack |

**Table 14.3** Simulated attacks

| Attack | What the simulator sends | Pattern it resembles according to the simulator |
|---|---|---|
| Port scan | Connection attempts to closed TCP ports of the target, one port after another, tens per second | RECON |
| UDP flood | Datagrams of 512 bytes to the target, at most a few hundred per second | DOS |
| Connection flood | Opens a TCP connection to the target, sends one short message and closes it, about 60 times per second | DOS |

An attack lasts 15 seconds unless another duration up to 60 seconds is requested, and it stops by itself. The attacker and the target can be chosen among the simulated devices. The column on the right is the description that the simulator gives of its own traffic. It is not a prediction of the model and it is not a label from the dataset.

## 14.3 Simulated readings and genuine packets

The test environment must be described with care, because two different things are simulated to different degrees.

The **content** is simulated. The temperature readings are random numbers around 24 degrees, the controller messages are random bytes, and the camera frames are empty blocks of data. The devices do not speak real industrial protocols. The comments of the source code call the sensor traffic "MQTT-style" and the controller traffic "Modbus-style", which describes the rhythm of the exchange and not the protocol.

The **packets** are genuine. They are created by the network stack of the operating system, carry real TCP, UDP and IP headers, and are captured through the capture driver with exactly the same code that captures a physical adapter. The feature extraction, the two models, the learned limits, the storage and the pages are the same as for a real network.

The test environment therefore demonstrates that the complete live path works. It does not show how accurate the models are on the traffic of real IIoT devices, and the source code of the simulator says so in its first lines.

## 14.4 Procedure for a monitoring session

For a real network the operator proceeds as follows.

1. Start the server with capture authorised (Section 22.7) on a computer through which the traffic of interest passes.
2. Open the page Real-Time Monitoring and keep the source "Real network".
3. Choose the network interface from the list and press "Start capture".
4. Leave the network in its ordinary state during the learning period of three minutes.
5. Watch the page. After the learning period each window is judged against the limit of its pair of devices.
6. Press "Stop capture" to end the session.

For the test environment the steps are simpler, because the application chooses the loopback adapter itself.

1. Start the server with the simulator enabled; the start scripts `run.ps1` and `run.sh` set this by default.
2. Open the page Real-Time Monitoring and choose the source "Test environment".
3. Press "Start test". The simulated devices start, the capture starts on the loopback adapter and the learning period begins.
4. After the learning period, choose an attacker and a target and press one of the attack buttons.
5. Press "Stop test".

![Figure 14.2 Live card of the monitoring page with the test environment chosen](figures/screenshots/18-monitoring-test-environment-chosen.png)

## 14.5 Handling of several devices and protocols

Several devices are handled by the grouping into conversations of Section 13.6: every pair of addresses fills its own windows, and every window is attributed to the device that started the conversation. The class `DeviceStats` in `backend/detection/device_stats.py` counts for every local address the packets it sent, the windows that were checked, the suspected attacks, the unclassified anomalies and the number of times it was the target of a flagged window. These counters are kept in memory for the current capture and are lost when the server restarts; the stored detections remain.

Protocols are not handled by separate code paths. A window of UDP camera traffic and a window of HTTP traffic pass through the same extractor, and the protocol shows only in the feature values. For the charts of the monitoring page the packets are counted as TCP, UDP, ICMP, ARP or other. Simulated devices are shown with their names; other addresses are shown as addresses.

## 14.6 The documented run of the test environment

For this document the test environment was run once from start to stop on 13 December 2026 between 14:00 and 14:05 IST, through the buttons of the monitoring page in a browser, on a frozen copy of the application with a copy of the project database. The figures of this section and of Chapters 16 to 18 were taken during this run. The numbers in Table 14.4 were counted afterwards from the detections that the application stored; the file `evidence/test-environment-run-2026-12-13.json` holds the details.

**Table 14.4** Timeline and stored results of the documented run

| Time (IST) | Event | Windows stored | Judged normal | Flagged |
|---|---|---|---|---|
| 14:00:35 | "Start test" pressed; the page showed "Learning normal traffic" half a second later | | | |
| 14:00:36 to 14:03:35 | Learning period of 180 seconds; every window still judged against the threshold of the bundle | 490 | 0 | 490 |
| 14:03:35 | Learning ended; five pairs received a limit (Table 13.7) | | | |
| 14:03:35 to 14:04:32 | Normal traffic of the four simulated devices | 141 | 139 | 2 |
| 14:04:32 | "Port scan" pressed: compromised-device against gateway for 15 seconds | | | |
| 14:04:32 to 14:05:05 | Four simulated devices during and after the scan | 82 | 82 | 0 |
| 14:04:33 to 14:05:02 | Windows from the address of the compromised device | 90 | 0 | 90 |
| 14:05:05 | "Stop test" pressed; 8,352 packets had been captured | | | |

The run stored 842 windows in total; the rows of Table 14.4 leave out 39 windows of other programs of the computer. Immediately before the stop the counters of the server showed 8,352 captured packets and 839 processed windows; three more windows were stored after that reading. The two flagged windows after the end of learning were stored in the very second in which learning ended and were still judged against the threshold of the bundle. The browser reported no script error and no failed request during the run.

![Figure 14.3 Monitoring page during the learning period, upper part](figures/screenshots/19-monitoring-learning-upper.png)

Figure 14.3 shows the page 25 seconds into the learning period. The live card counts down the remaining time and locks the attack buttons. Every window is still flagged, because the limits do not exist yet, and the page marks the anomaly rate and the number of suspected attacks as pending. The classifier named the flagged windows of the learning period DDOS (324), MALWARE (159), MITM (4) and RECON (3). These names belong to normal simulated traffic and are therefore wrong; they illustrate why the threshold of the bundle alone is not usable for captured traffic.

![Figure 14.4 Monitoring page 54 seconds after the end of learning, upper part](figures/screenshots/21-monitoring-normal-upper.png)

Figure 14.4 shows the page after learning. The live card reads "Monitoring" with five learned pairs, and the latest 60 windows are all judged normal.

![Figure 14.5 Monitoring page during the simulated port scan, upper part](figures/screenshots/23-monitoring-attack-upper.png)

![Figure 14.6 Monitoring page during the simulated port scan, lower part with the device cards](figures/screenshots/24-monitoring-attack-lower.png)

Figures 14.5 and 14.6 show the page during the port scan. A note under the live card names the attacker, the target and the remaining time. The traffic breakdown shows red segments for suspected attacks, the chart of packets per device shows the sudden rise of the packets sent by the gateway, which answers every probe, and a ninth device card, compromised-device, has appeared with the status "Suspected attack".

## 14.7 What the run shows and what it does not show

The run supports four statements.

1. The live path works from the button to the stored record: capture, windows, features, two-stage decision, storage and display.
2. After the learning period the normal traffic of the simulated devices was judged normal: 221 of 223 windows, and all of them once the limits were in force.
3. The traffic of a device that was not present during learning was flagged without exception: 90 of 90 windows, with reconstruction errors between 1,010 and 1,962 against the threshold 0.7122.
4. The other devices were not affected by the attack: their 82 windows during and after the scan were judged normal.

It also shows two weaknesses.

1. **The category names are approximate.** The classifier named 88 of the 90 scan windows DOS, one DDOS and one RECON, with confidences between 91.7 and 100 per cent. The simulator describes this traffic as resembling RECON. The classifier was trained on the port scans of the dataset, which were produced by other tools on other devices, and it sees a burst of short connection attempts as a flood. The detection that something is wrong was reliable in this run; the name of the attack was not.
2. **The capture falls behind under load.** The scan ended at 14:04:47, and windows from the attacker were still being stored at 14:05:02. The earlier acceptance run recorded the same effect more strongly for the flooding attacks: windows of a UDP flood were still being stored 69 seconds after the flood had ended, and stopping the test took 21 seconds.

The run does not show anything about real IIoT devices, real attack tools or a network with many devices, and one run is not a statistical evaluation.

## 14.8 Capture on a real adapter

The only capture on a physical adapter that is recorded in the project is the one that the project owner made on the wireless adapter of the project computer on the morning of 13 December 2026 (Section 13.10). It contained the traffic of that computer with servers on the internet and with multicast addresses of the local network. Before the learning period ended, 58 of 935 windows had been judged normal; in the 64 seconds after it, 307 of 313. No attack was carried out on that network, so this capture says nothing about detection.

The demonstration that the client document asks for, a capture in an authorised IIoT test network with benign and replayed attack traffic, has not been carried out. It is listed as an open requirement in Appendix C and as the first recommendation of Chapter 24.


# Chapter 15. Application Implementation

## 15.1 Technology stack

Table 15.1 lists the technologies that the delivered application actually uses. The client document asked for a Flask backend and a frontend of HTML, CSS and JavaScript, and the delivered stack is exactly that. No component was replaced by another technology during development.

**Table 15.1** Technology stack of the delivered application

| Layer | Technology | Use in the project |
|---|---|---|
| Pages | HTML, one CSS file, JavaScript without a framework | Eight pages in `frontend`; no build step, the files are served as they are |
| Charts | Chart.js 4.4.7, stored locally | All charts of the dashboard, monitoring and detection pages |
| Fonts | Three font families stored locally as WOFF2 files | No request to an external server |
| Web framework | Flask 3.1.3 | Routes, sessions, JSON responses |
| Web server | Waitress 3.0.2 | Serves the Flask application with eight threads |
| Database | SQLite through the module `sqlite3` of Python | Users, batches and detections in one file |
| Models | TensorFlow 2.21.0 with Keras 3.15.1 | Loading and running the autoencoder and the classifier on the processor |
| Preprocessing | NumPy, pandas, scikit-learn, joblib | CSV reading, validation, the fitted scaler |
| Packet capture | Scapy 2.8.0 with Npcap or libpcap | Live monitoring |
| Training | The same Python packages and Matplotlib in a cloud notebook | Not part of the running application |

## 15.2 Frontend architecture

The frontend consists of eight HTML files, one stylesheet and seven script files. The file `common.js` is loaded by every page and provides what all pages share. Each page then has its own script.

1. **Shell.** The function `mountShell` builds the navigation sidebar and the top bar with the page title, the theme switch, the notification bell, the clock in Indian Standard Time and the user name.
2. **Requests.** The function `api` sends a request to the server with the session cookie, converts the answer from JSON and turns an error answer into an error with the message of the server. An answer with status 401 sends the browser to the sign-in page.
3. **Time and numbers.** All times are formatted in Indian Standard Time with one shared formatter, and numbers and percentages with shared helpers.
4. **Theme.** A light and a dark theme are available. The choice is stored in the browser.
5. **Alerts.** The functions for the alert banner, the toast messages and the notification list of Chapter 18.

The pages obtain their data by polling. The dashboard asks the server every 5 seconds, the monitoring page every 2 seconds and the detection page every 6 seconds. There is no WebSocket connection and no server push. Text that comes from the server is escaped before it is inserted into a page.

One defect was found while the pages were inspected for this document. The page About Project loads `common.js` but no page script, and `mountShell` is called only by the page scripts. The About page is therefore displayed without the sidebar and without the top bar (Figure 16.16), and the operator has to use the back button of the browser to leave it. The defect exists in the committed version and in the working copy. It was not corrected, because this documentation task did not permit changes to the application; it is listed in Appendix E.

## 15.3 Backend architecture

The function `create_app` in `backend/app.py` builds the application. It reads the settings, configures the session cookie, installs the security functions, initialises the database, creates the detection service and the live monitor, creates the simulator if it is enabled, and registers three groups of routes: pages, authentication and the JSON interface.

Three objects live for the whole run of the server and are shared by all requests.

1. The **detection service** (`DetectionService`) loads the model bundle once, on first use or at start, and keeps the predictor in memory. A lock ensures that two requests cannot load it at the same time. It also keeps a small cache of dashboard query results, which is emptied whenever the stored data change.
2. The **live monitor** (`LiveMonitor`) owns the capture thread, the counters per device and the learned limits.
3. The **simulator** (`SimulatedNetwork`) exists only when the setting `IIOT_SIMULATOR_ENABLED` is true.

Waitress runs the application with eight worker threads. A request that takes long, such as a large upload, therefore does not block the polling of other pages.

## 15.4 Database

The database is one SQLite file, by default `backend/database/iiot.sqlite3`. The schema and every query are kept in the single module `backend/database/db.py`. Figures 7.18 and 7.19 show the structure.

**Table 15.2** Tables and important fields of the database

| Table | Field | Meaning |
|---|---|---|
| `users` | `username` | Unique without regard to upper and lower case |
| `users` | `password_hash` | Salted hash; the password itself is never stored |
| `batches` | `user_id` | The user who uploaded the file or started the capture |
| `batches` | `mode` | `csv` for an uploaded file, `live` for a captured window |
| `batches` | `origin` | `network` or `simulated` for live batches; empty for uploads |
| `batches` | `filename`, `rows`, `duration_ms` | Name of the uploaded file, number of records and processing time |
| `detections` | `batch_id` | The batch to which the record belongs; deleting the batch deletes its detections |
| `detections` | `traffic_status` | `NORMAL` or `ANOMALY` |
| `detections` | `predicted_category` | One of the eight categories |
| `detections` | `detection_status` | One of the three outcome texts of Table 12.1 |
| `detections` | `reconstruction_error`, `threshold` | The error of the record and the threshold or learned limit that judged it |
| `detections` | `confidence` | Probability of the reported category; empty for normal records |
| `detections` | `source_ip`, `destination_ip`, `protocol` | Present for captured windows and for file rows that supply them |
| `detections` | `inference_ms`, `detected_at` | Processing time per record and time of the prediction in UTC |
| `detections` | `detail_json` | The complete prediction as JSON text, including the eight class probabilities |

One uploaded file is one batch with many detections. In live monitoring every window is a batch of its own with exactly one detection, which is why the project database holds almost as many batches as detections. Several indexes serve the dashboard: its counters and time series are answered from covering indexes without reading the wide detection rows. The database is opened in write-ahead logging mode, so that the capture thread can write while pages read, and foreign keys are enforced.

The database stores no alerts, no devices and no audit trail. Alerts exist in the browser only (Chapter 18), devices are derived from the addresses in the detections, and the audit messages go to the log of the server.

## 15.5 Authentication and sessions

Registration and sign-in are implemented in `backend/routes/auth.py`.

1. A user name has 3 to 32 letters, digits or underscores. A password has at least 8 characters.
2. Passwords are stored as salted hashes with the functions of Werkzeug, the library on which Flask is built.
3. A successful sign-in stores the user identifier and name in a session cookie that is signed with the secret key of the server. The cookie cannot be read by scripts and carries the SameSite setting `Lax`, so that it is not attached to requests that another website sends in the background.
4. A session lasts 8 hours, or 30 days when "Keep me signed in" is ticked. The lifetime is checked by the server and not only by the expiry date of the cookie.
5. A failed sign-in returns the same message for an unknown user and for a wrong password. After five failures for the same user name and client address further attempts are refused for 60 seconds with status 429.
6. Self-registration can be switched off with `IIOT_ALLOW_REGISTRATION=false`. Accounts are then created with `python -m backend.manage create-user`.
7. Every protected page redirects to the sign-in page without a session, and every protected interface request answers with status 401.

The secret key is taken from the setting `IIOT_SECRET_KEY` or, if this is not set, generated once and kept in a file beside the database that is excluded from version control.

The application has no roles, but every account has its own workspace: a user sees only the detections of the files it uploaded and the captures it started, and a new account starts with an empty dashboard and monitoring page. The server runs one capture at a time; while one account captures, the others see that the capture is in use but not its traffic, and cannot stop it. Every account can start a capture and upload files.

## 15.6 Loading of the trained models

The bundle in `backend/models` consists of nine files: the two models, the scaler, the feature schema, the class mapping, the threshold file, the metadata, the fixture of 31 held-out records and the manifest. The class method `Predictor.from_directory` loads it in a fixed order and refuses the bundle at the first failed check.

1. The manifest is read. It must have format version 1 and list a SHA-256 checksum for each of the eight other files. Every checksum is recomputed and compared.
2. The feature schema, the class mapping and the threshold file are read and checked: 32-bit features, eight distinct classes with BENIGN first, a comparison rule of "greater than", and a finite threshold that is not negative.
3. The metadata must name the same run, features and classes as the manifest and the schema.
4. The scaler is loaded and must have as many features as the schema.
5. Both Keras models are loaded on the processor, and their input and output sizes are compared with the schema and the class list.

The server performs this loading at start and writes the result to its log, for example "Model bundle verified: 25 features, 8 classes, detection threshold 0.7122". If the bundle is missing or damaged, the application still starts; uploads and monitoring then answer with status 503, and the dashboard shows a notice with the button "Retry loading".

A new bundle is installed with `python -m backend.artifacts`, which accepts the archive or folder written by the notebook, verifies the checksums, refuses development runs unless they are explicitly allowed, and copies the model files and the result files to their places.

The checksums protect against damaged or mixed-up files. They do not protect against a bundle from an untrusted author, because loading a scaler file or a model file can execute code. Bundles must therefore only be taken from the project's own training runs, and the source code states this condition.

## 15.7 Prediction processing for uploaded files

The route `POST /api/upload` accepts one file with the extension `.csv`. Flask refuses requests above 64 MB. The file is read in chunks of 5,000 rows and refused when it has more than 200,000 rows. The method `predict_frame` of the detection service then validates the required columns of the whole file, creates the batch, predicts chunks of 2,048 rows, inserts their detections and finally writes the row count and the duration to the batch. If anything fails after the batch was created, the batch and its detections are deleted. The answer contains the counts and the first 100 predictions as a preview; all rows remain available through the download `GET /api/batches/<id>/predictions.csv`.

## 15.8 Monitoring updates

The capture thread stores one detection for every window, independently of any page. A monitoring page that is open asks `GET /api/monitoring/status` every two seconds. The answer combines five parts: the state of the capture (running, interface, origin, packets captured, windows processed, last error), the latest 60 live detections with summary counts, the counters per device and per protocol, the state of the learned limits, and the state of the simulator. The part that comes from the database is cached until a new record is stored. The page redraws its card, numbers, charts, table and alerts from this one answer.

## 15.9 Interface between pages and server

All data are exchanged as JSON over HTTP on the same origin. Table 15.3 gives an overview of the 26 endpoints; Appendix B documents the parameters and responses of each.

**Table 15.3** Overview of the JSON interface

| Group | Endpoints | Purpose |
|---|---|---|
| Authentication | `POST /api/auth/register`, `POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/auth/session` | Accounts and sessions |
| State | `GET /api/health`, `GET /api/model/status`, `POST /api/model/reload` | Availability of the server and of the model bundle |
| Dashboard | `GET /api/dashboard` | All figures of the dashboard for one source and one time range |
| File analysis | `POST /api/upload`, `GET /api/batches/<id>/predictions.csv` | Offline prediction and download of its results |
| History | `GET /api/detections`, `GET /api/detections/export.csv` | Stored detections with filters, and their export |
| Monitoring | `GET /api/monitoring/status`, `GET /api/monitoring/interfaces`, `POST /api/monitoring/start`, `POST /api/monitoring/stop` | Live capture |
| Learned limits | `POST /api/monitoring/baseline/learn`, `POST /api/monitoring/baseline/cancel`, `POST /api/monitoring/baseline/forget` | Learning period and removal of the limits |
| Test environment | `POST /api/simulator/start`, `POST /api/simulator/stop`, `POST /api/simulator/attack`, `POST /api/simulator/attack/stop` | Simulated devices and attacks |
| Evaluation | `GET /api/evaluation`, `GET /api/graphs/<folder>/<file>`, `GET /api/evaluation/report.csv` | Stored metrics and graphs of the training run |

Besides these, the server delivers the pages `/login`, `/register`, `/dashboard`, `/monitoring`, `/detection`, `/upload`, `/evaluation` and `/about` and the files under `/assets`. The address `/history` redirects to `/detection`, because the two former pages were merged.

## 15.10 Validation and error handling

Errors are returned as JSON objects of the form `{"error": "message"}` with a matching status code. The pages show the message of the server to the operator. Table 15.4 lists the situations that are handled.

**Table 15.4** Error situations and responses of the server

| Situation | Status | Behaviour |
|---|---|---|
| Request without a session | 401 | Interface answers with "Authentication required"; pages redirect to the sign-in page |
| Wrong user name or password | 401 | One generic message |
| Too many failed sign-ins | 429 | Message with the remaining seconds and a `Retry-After` header |
| Invalid user name or short password at registration | 400 | Message that states the rule |
| Registration while self-registration is switched off | 403 | Message that refers to the administrator |
| No file, or a file that is not `.csv` | 400 | Message; nothing is stored |
| File larger than 64 MB | 413 | Message with the limit |
| More than 200,000 rows, an empty file, or text that is not valid UTF-8 | 400 | Message; nothing is stored |
| Missing or duplicated feature column | 400 | Message that names the columns |
| Missing, non-numeric, infinite or overflowing value | 400 | Message with the row position and the feature; nothing is stored |
| Model bundle missing or damaged | 503 | Message with the cause; the dashboard offers "Retry loading" |
| Capture not authorised | 403 | Message that names the setting |
| Unknown interface, or capture already running | 400 | Message; for an unknown interface the available names are listed |
| Capture thread fails, for example for lack of permission | 200 on the status request | The field `last_error` carries the cause and the page shows it |
| Simulator not enabled | 403 | Message that names the setting |
| Request from another website that would change data | 403 | Refused before it reaches a route |
| Unknown dashboard source or time range | 400 | Message |
| No stored predictions for a batch, or an unknown graph | 404 | Message |
| Unexpected error in the server | 500 | A general message to the client; the details are written to the log of the server only |

## 15.11 Security considerations

The following measures are implemented in `backend/security.py`, `backend/routes/auth.py` and `backend/serve.py`.

1. A Content Security Policy allows scripts, styles, fonts and connections from the server itself only. The one small inline script at the top of each page is allowed through its hash, which is computed at start.
2. Further headers forbid embedding the pages in frames, forbid guessing of content types and restrict the referrer. Answers of the interface are marked as not cacheable.
3. Requests that change data are refused when their `Origin` or `Referer` header names another site.
4. The audit log records registrations, sign-ins and failed sign-ins, uploads, model reloads, and every start and stop of capture, learning and simulated attacks, each with the user name.
5. The name of the capture interface is disclosed by the health request to signed-in users only.
6. When the server is bound to an address other than the local one, it writes warnings to the log if self-registration is open or cookies are not marked secure.
7. Live capture requires the explicit setting `IIOT_CAPTURE_AUTHORIZED=true`, and the simulator accepts loopback addresses only.

The following points are not covered and are stated as limitations: the application uses plain HTTP unless a proxy with HTTPS is placed in front of it, the lockout counters are kept in memory and are cleared by a restart, there are no user roles, and stored detections are not encrypted.

## 15.12 Application startup and configuration

The command `python -m backend.serve` starts the application. It reads the settings, configures logging, creates the application, loads and verifies the model bundle, writes warnings for unsafe settings, registers a function that stops a running capture when the server exits, and starts Waitress. The scripts `run.ps1` for Windows and `run.sh` for Linux wrap this command: they create the virtual environment on first use, install the requirements, enable capture and the simulator unless these settings are already set, and start the server.

All settings are environment variables, so no secret and no machine-specific path is written into the code. Table 15.5 lists them with their default values.

**Table 15.5** Settings of the application

| Variable | Default | Meaning |
|---|---|---|
| `IIOT_HOST`, `IIOT_PORT`, `IIOT_THREADS` | 127.0.0.1, 5001, 8 | Address, port and worker threads of Waitress |
| `IIOT_DATABASE_PATH` | `backend/database/iiot.sqlite3` | Database file |
| `IIOT_MODEL_DIR`, `IIOT_RESULTS_DIR` | `backend/models`, `results` | Model bundle and result files |
| `IIOT_SECRET_KEY` | Generated once and stored locally | Key that signs the session cookie |
| `IIOT_MAX_UPLOAD_MB`, `IIOT_MAX_UPLOAD_ROWS` | 64, 200000 | Limits of an uploaded file |
| `IIOT_INFERENCE_BATCH` | 2048 | Records per model call and database transaction |
| `IIOT_LOGIN_MAX_ATTEMPTS`, `IIOT_LOGIN_LOCKOUT_SECONDS` | 5, 60 | Lockout after failed sign-ins |
| `IIOT_ALLOW_REGISTRATION` | true | Self-registration |
| `IIOT_CAPTURE_AUTHORIZED` | false | Must be true before any capture can start |
| `IIOT_CAPTURE_INTERFACE` | empty | Interface used when the page does not send one |
| `IIOT_CAPTURE_WINDOW`, `IIOT_CAPTURE_WINDOW_SECONDS` | 10, 5 | Size and maximum age of a window |
| `IIOT_CAPTURE_GROUPING` | conversation | Grouping of packets into windows |
| `IIOT_SIMULATOR_ENABLED` | false | Makes the test environment available |
| `IIOT_SECURE_COOKIES`, `IIOT_TRUSTED_PROXIES` | false, 0 | Operation behind an HTTPS reverse proxy |
| `IIOT_LOG_LEVEL`, `IIOT_LOG_FILE` | INFO, empty | Logging |

The start scripts set `IIOT_CAPTURE_AUTHORIZED` and `IIOT_SIMULATOR_ENABLED` to true when they are not set, so the defaults of the table apply only when the server is started directly.

## 15.13 Selected code excerpts

Further excerpts are given where they belong: the scaling code in Section 9.9 and the two-stage rule in Section 12.5. Two short excerpts complete the picture here.

The decorator that protects every interface route, from `backend/routes/auth.py`:

```
def login_required(view):
    """API guard: return JSON 401 instead of an HTML login page."""

    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("user_id"):
            return jsonify({"error": "Authentication required."}), 401
        return view(*args, **kwargs)

    return wrapped
```

The first lines of the method that starts a capture, from `backend/detection/live_monitor.py`. They show that the authorisation is checked before anything else happens and that an unknown interface is refused with a clear message:

```
def start(self, interface=None, operator_id=None):
    if not self.settings.capture_authorized:
        raise PermissionError(
            "Live capture is disabled. Set IIOT_CAPTURE_AUTHORIZED=true only on a "
            "network you are authorized to monitor."
        )
    interface = (interface or self.settings.capture_interface).strip()
    if not interface:
        raise ValueError("No capture interface configured (IIOT_CAPTURE_INTERFACE).")
    available = list_interfaces()
    chosen = find_interface(interface, available)
    if chosen is None:
        names = ", ".join(sorted(item["name"] for item in available))
        raise ValueError(f"Unknown network interface {interface!r}. Available: {names}")
    origin = "simulated" if chosen["loopback"] else "network"
```

In the second excerpt three comment lines of the original are omitted.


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

The client document lists "Attack Detection" and "Attack History" as two pages. In the delivered application they are one page, Detection and History, and the old address `/history` leads to it. This merger is recorded as a deviation in Appendix C.

## 16.2 Registration and sign-in

![Figure 16.1 Sign-in page](figures/screenshots/01-login.png)

Figure 16.1 shows the sign-in page. Its objective is to start a session. The operator enters the user name and the password; the control "Show" reveals the typed password, and the option "Keep me signed in for 30 days" extends the session from 8 hours to 30 days. After a successful sign-in the dashboard opens. A wrong user name or password produces the message "Invalid username or password", and after five failures a waiting time of 60 seconds is announced. The link "Create one" leads to the registration page when self-registration is open.

![Figure 16.2 Registration page](figures/screenshots/02-register.png)

Figure 16.2 shows the registration page. The form asks for a user name of 3 to 32 letters, digits or underscores and for a password of at least 8 characters, which must be typed twice. The page states that passwords are stored as salted hashes. After registration the user is signed in at once.

## 16.3 Dashboard

![Figure 16.3 Dashboard, upper part, all sources, light theme](figures/screenshots/03-dashboard-all-sources-top.png)

The dashboard summarises all stored detections. Figure 16.3 shows its upper part. Below the title a status line reports whether the model bundle is loaded, whether a capture is running and when the last record was stored; it carries the remark "System state only, not network safety", because a loaded model does not mean a safe network. The controls under "Overview" restrict every figure of the page to one source (all sources, CSV upload, live capture or simulated) and one period (last hour, last 24 hours or all time); the number of records of each source is shown on its button. Six cards and five charts follow, and the list "Recent detection alerts" closes the page. Chapter 17 explains each of them.

The 45,581 records of Figure 16.3 are the accumulated test data of the development period from 7 to 13 December 2026. Most of them were stored before the learned limits existed, which is why 97.9 per cent of them are flagged. The figure demonstrates the page, not the quality of the detector.

![Figure 16.4 Dashboard in the dark theme](figures/screenshots/04-dashboard-dark-theme-top.png)

Figure 16.4 shows the same page in the dark theme, which is selected with the moon symbol in the top bar.

## 16.4 Detection and History

![Figure 16.5 Detection and History page after the upload of the sample file](figures/screenshots/09-detection-history.png)

This page lists every stored prediction, the newest first, 25 per page. Figure 16.5 shows it after the sample file had been uploaded. Its parts are the following.

1. **Filters and export.** The list can be restricted by traffic status (all records, anomaly, normal) and by predicted category. A badge shows the number of matching records. "Download CSV" exports all matching records with the columns identifier, time, traffic status, predicted category, detection status, reconstruction error, threshold, confidence, source and destination address, protocol and inference time.
2. **Table.** Each row shows the identifier, the time, the traffic status, the predicted category, the reconstruction error, the threshold, the confidence and, where available, the source, the destination and the protocol. An anomaly that the classifier called BENIGN carries the remark "unclassified".
3. **Chart "How unusual each listed record looks".** The reconstruction error of the listed records is drawn on a logarithmic axis, oldest to newest, with the detection threshold as a dashed line. Red points are suspected intrusions, amber points unclassified anomalies and green points normal records.
4. **Selected record.** Selecting a row or a point of the chart opens the evidence for that record.
5. **How to read this page.** Short definitions of normal, anomaly, predicted category and confidence, with the warning that stored predictions of files must never be described as live detection and that correctness is never claimed for live traffic without labels.

![Figure 16.6 A record of the uploaded file selected](figures/screenshots/10-detection-record-selected-csv.png)

Figure 16.6 shows the panel "Selected record" for record 45612, the last row of the uploaded file. The panel explains in a sentence why the record received its status, gives the reconstruction error (459.4450), the threshold (0.7122) and its origin (the model bundle), states that the error is 645 times the threshold, and shows the confidence, the time, the inference time per record and the eight class probabilities as bars. Source, destination and protocol are "not provided", because the uploaded file has no such columns.

![Figure 16.7 Records of the test environment with their learned limits](figures/screenshots/11-detection-live-records-learned-limits.png)

Figure 16.7 shows the same page after the documented run of the test environment. The rows now carry addresses and protocols, and the column "Threshold" differs from row to row, because every pair of devices is judged against its own learned limit: 4.8915 for the camera, 10.6585 for the controller and 1,756.8 for the operator panel. In the chart the dashed line follows these limits, and the green points lie below it.

![Figure 16.8 A window of the simulated port scan selected](figures/screenshots/12-detection-record-selected-live.png)

Figure 16.8 shows a selected window of the simulated port scan after filtering for anomalies. The record has the source 127.0.10.66, the destination 127.0.10.1 and the protocol TCP. Its reconstruction error of 1,013.39 was judged against the threshold of the bundle, 0.7122, because the attacking device had not been present during learning. The classifier assigned the category RECON with 98.4 per cent; the neighbouring rows of the same scan carry the category DOS (Section 14.7).

## 16.5 Dataset Upload and offline prediction

![Figure 16.9 Dataset Upload page before a file is chosen](figures/screenshots/07-upload-empty.png)

The upload page serves the offline analysis of files. Figure 16.9 shows it before a file is chosen. The card on the right states what a file must contain: the 25 feature columns with their exact names, optionally the columns `source_ip`, `destination_ip` and `protocol`, and the three possible results. A file is chosen by clicking the marked area or by dropping the file on it. "Upload and predict" sends it, and "View stored results" opens the detection page.

![Figure 16.10 Result of the upload of 31 held-out records](figures/screenshots/08-upload-result.png)

Figure 16.10 shows the result for the file `sample-upload-31-held-out-records.csv`, which is stored in the evidence folder of this documentation. It contains the 31 held-out dataset records that are stored with the model bundle. The page reports 31 rows predicted in 0.47 seconds of server processing, 2 normal records, 29 anomalous records and 27 predicted attacks. The preview table lists for each row the detection outcome, the predicted category, the reconstruction error, the threshold and the confidence of the classifier, here labelled "ANN score". Rows 3 and 29 are unclassified anomalies, and rows 4 and 6 are normal. "Download predictions CSV" delivers all rows of the batch. An invalid file produces an error message in place of the result, and nothing is stored (Table 15.4).

The predictions of this page are stored like all others and appear on the dashboard under the source "CSV upload" and on the detection page. They are never counted as live capture.

## 16.6 Real-Time Monitoring

![Figure 16.11 Real-Time Monitoring page before a capture is started](figures/screenshots/17-monitoring-before-capture.png)

The monitoring page controls the capture and shows its results. Its subtitle says "experimental live predictions". Figure 16.11 shows the page before a capture is started. The live card at the top reads "Ready to start", offers the two sources "Real network" and "Test environment", the list of network interfaces and the button "Start capture". Below it six figures describe the capture and the latest 60 windows, the chart "Traffic breakdown over time" and the table "Latest packet batches" show the most recent stored windows, and a notice explains that the charts per device are filled while a capture runs. The data visible in the figure are the last windows of an earlier capture on the wireless adapter.

The states of the live card during a session are shown in Chapter 14: test environment chosen (Figure 14.2), learning (Figure 14.3), monitoring (Figure 14.4) and a running simulated attack (Figure 14.5). While learning runs, the card offers "Cancel learning". Two panels at the bottom of the page can be opened: "Learned limits" (Figure 13.2), which also holds the button "Forget learned limits", and the reconstruction error chart of the latest windows (Figure 17.4).

![Figure 16.12 Monitoring page after "Stop test"](figures/screenshots/27-monitoring-stopped-charts-held.png)

Figure 16.12 shows the page after the capture was stopped. The card reads "Stopped" with the interface, the kind of capture and the time of the stop, and the charts keep the last five minutes of the capture until the next start or a restart of the server.

## 16.7 Model Evaluation

![Figure 16.13 Model Evaluation page: result tables](figures/screenshots/13-evaluation-tables.png)

The evaluation page presents the results of the training run that produced the installed bundle. Every number is read from the result files of that run; if the files are missing, the page says so and shows no numbers. Figure 16.13 shows its two tables. "Held-out performance" compares the autoencoder, the classifier alone and the two-stage system on the same test records by accuracy, macro precision, macro recall, macro F1, false positive rate and area under the ROC curve. "Class-wise performance" gives precision, recall, F1 and the number of records for each category, for the two-stage system or for the classifier alone. "Download report (CSV)" exports all stored metrics.

![Figure 16.14 Model Evaluation page: upper half of the graph gallery](figures/screenshots/14-evaluation-graph-gallery.png)

Figure 16.14 shows the first nine of the 18 graphs of the gallery; each graph can be downloaded as a picture. The graphs themselves are discussed in Chapter 20.

![Figure 16.15 Model Evaluation page: provenance of the run](figures/screenshots/15-evaluation-provenance.png)

Figure 16.15 shows the last card of the page, which identifies the run: dataset release, dataset source, whether it was a development run, the export time and the run identifier `final-03`.

These numbers describe the benchmark. They are deliberately kept on this page and are not repeated on the dashboard, so that benchmark results and operational counts cannot be confused.

## 16.8 About Project

![Figure 16.16 About Project page as it is displayed](figures/screenshots/16-about.png)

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


# Chapter 17. Dashboard Analytics and Visualization

## 17.1 Two kinds of numbers

The application shows two kinds of numbers, and they must not be confused.

**Model evaluation metrics** state how often the models were right. They can only be computed where the true label of every record is known, which is the case for the held-out test records of the dataset. They are fixed for a given model bundle and are shown on the page Model Evaluation (Chapter 19).

**Operational monitoring statistics** count what the detector said about the records it has analysed: how many it judged normal, how many it flagged and which categories it named. For captured traffic nobody knows the true label, so these counts say nothing about correctness. They change with every new record and are shown on the dashboard and on the monitoring page.

A dashboard that reports "97 per cent anomalies" therefore does not report an accuracy of 97 per cent, nor that 97 per cent of the traffic was malicious. It reports that the detector flagged 97 per cent of the stored records. The source code of the dashboard states this separation in its first comment, and no evaluation metric appears on the dashboard.

## 17.2 Terms used on the pages

The operational pages count several different things, and the terms for them are easily confused. Table 17.1 defines the terms as this document uses them.

**Table 17.1** Terms of the operational pages

| Term | Meaning in this application |
|---|---|
| Captured packet | One IPv4 or ARP packet received from the capture driver. Packets are counted and summarised but not stored |
| Window, or packet batch | Up to ten packets of one pair of addresses, or fewer when five seconds have passed. The unit that is judged in live monitoring |
| Network flow | All packets of one connection. The application does not reconstruct flows. Its windows are per pair of addresses, not per connection, and one long connection yields many windows |
| Analysed record | One feature record that passed through the two-stage rule: one window, or one row of an uploaded file |
| Detection | The stored result of one analysed record. Every analysed record is stored as a detection, the normal ones included |
| Flagged record, or anomaly | A detection with the traffic status ANOMALY: a suspected attack or an unclassified anomaly |
| Suspected attack | A flagged record to which the classifier assigned an attack category |
| Unclassified anomaly | A flagged record that the classifier assigned to BENIGN |
| Attack event | A group of suspected attacks of the same category from the same source in which consecutive records are at most 60 seconds apart |
| Security alert | A message in the browser that summarises the new anomalies of one poll (Chapter 18). Alerts are not stored on the server |

The counts therefore form a chain: many packets give fewer windows, every window gives one detection, some detections are flagged, the flagged ones are grouped into fewer attack events, and the alerts summarise what is new. In the documented run, 8,352 packets had been captured when the test was stopped, 842 windows were stored, and the 90 flagged windows of the port scan reached the operator as a series of summarising alerts.

## 17.3 Scope of the dashboard

Every figure of the dashboard refers to the same selection of records, which the operator sets with two controls: the source (all sources, CSV upload, live capture, simulated) and the period (last hour, last 24 hours, all time). Captures of the loopback test environment count as "simulated" and never as "live capture". A line under the heading repeats the selection in words, for example "Showing simulated devices (test), all time". The request `GET /api/dashboard` delivers all figures for one selection in one answer, and the page repeats it every 5 seconds.

![Figure 17.1 Dashboard restricted to the simulated source, upper part](figures/screenshots/05-dashboard-simulated-upper.png)

![Figure 17.2 Dashboard restricted to the simulated source, lower part](figures/screenshots/06-dashboard-simulated-lower.png)

Figures 17.1 and 17.2 show the dashboard for the source "Simulated" over all time, after the documented run. The examples in the following sections are read from these two figures.

## 17.4 Key figures of the dashboard

**Table 17.2** The six key figures of the dashboard

| Card | Purpose | Calculation | Source fields | Unit |
|---|---|---|---|---|
| Devices observed | Size of the monitored network as far as it is visible | Number of different local addresses that occur as source or destination of a record. Local means private, loopback or link-local; multicast and broadcast addresses and internet hosts are not counted | `source_ip`, `destination_ip` | Devices |
| Records analyzed | Amount of work done by the detector | Number of detections in the selection; the second line gives the normal and the flagged part | `traffic_status` | Records |
| Detected attack events | Number of separate attack episodes, so that one long attack is not counted hundreds of times | Suspected attacks are ordered by time; a record starts a new event when no record of the same category from the same source lies within the preceding 60 seconds. For file rows without a source address the batch takes the place of the source | `traffic_status`, `predicted_category`, `source_ip`, `detected_at` | Events |
| Unclassified anomalies | Records that need a human decision | Number of detections with status ANOMALY and category BENIGN | `traffic_status`, `predicted_category` | Records |
| Affected devices | Devices that appear in flagged traffic | Number of local addresses that occur as source or destination of at least one flagged record | `traffic_status`, `source_ip`, `destination_ip` | Devices |
| Anomaly rate | Share of the analysed records that were flagged | Equation 17.1 | `traffic_status` | Per cent |

$$ \text{anomaly~rate} = \frac{\text{flagged~records}}{\text{records~analysed}} \times 100 \tag{17.1} $$

The second line of the first card states how many of the observed devices were the source of at least one suspected attack. The second line of the third card states from how many attack records the events were formed.

In Figure 17.1 the selection holds 11,210 records, of which 259 are normal and 10,951 flagged, which gives the anomaly rate of 97.69 per cent. The 10,877 attack records form 172 attack events, 74 records are unclassified anomalies, and 15 local addresses were observed, all of which occur in flagged traffic.

These particular numbers need the right interpretation. The simulated records were collected over several days of development. Most of them were stored before the learned limits existed or during learning periods, when every window of normal simulated traffic was flagged (Section 13.9). The high rate describes the history of the test database, not the state of a network. For a demonstration the database should be empty at the start, or the period "Last hour" should be selected. The card "Affected devices" likewise states an association only: a device that was the target of an attack is as much "affected" as its source, and the title of the neighbouring chart says "Association only".

## 17.5 Charts and lists of the dashboard

Table 17.3 describes the six charts and lists of the dashboard with their axes, their data and their use.

**Table 17.3** Charts and lists of the dashboard

| Element | Chart type | Horizontal axis | Vertical axis | Data and aggregation | Use |
|---|---|---|---|---|---|
| Network activity over time | Line with filled area | Time in IST, in buckets | Records analysed per bucket | All detections of the selection, counted per bucket. Bucket width: 5 minutes for the last hour, 1 hour for the last 24 hours; for all time the smallest of 5 minutes, 1 hour, 1 day and 1 week that needs at most 60 buckets | Shows when the detector was busy |
| Detection outcomes | Horizontal bars with three tiles | Number of records | Normal, unclassified anomaly, attack | The three outcomes are mutually exclusive and add up to all records. The tiles repeat count and share | Shows the composition of the selection |
| Suspicious activity trend | Stacked bars | Time in IST, same buckets as above | Flagged records per bucket | Classified attacks and unclassified anomalies, stacked | Shows when flagged records occurred |
| Detected attack categories | Horizontal bars | Number of records | Category | Suspected attacks counted per predicted category, largest first | Shows which categories the classifier named |
| Most affected devices | Horizontal bars | Number of flagged records | Local address | The ten local addresses that occur most often in flagged records, as source or as destination | Points to the devices to look at first |
| Recent detection alerts | List | | | The ten newest flagged records of the selection, with a filter for all, attacks or unclassified. Each entry shows the category, the addresses, the protocol, the confidence, the kind of source, the batch and the time | Entry point to the investigation; "View all detections" opens the detection page |

The time on the horizontal axes is the processing time, the moment at which the detector analysed the record. For a captured window this is within seconds of the traffic. For an uploaded file it is the time of the upload, not the time at which the traffic of the file was recorded.

In Figure 17.1 the activity chart uses buckets of one hour and shows the test sessions of 11 to 13 December as separate peaks; the largest one, about 7,000 records, belongs to the morning of 13 December. The outcome chart shows 259 normal records (2.3 per cent), 74 unclassified anomalies (0.7 per cent) and 10,877 attacks (97.0 per cent). In Figure 17.2 the category chart is led by MITM (4,765 records), MALWARE (3,381) and DDOS (1,986). These are the names that the classifier gave to simulated traffic, most of it normal, which again shows that its category names for captured traffic are approximate. The chart of affected devices is led by the gateway 127.0.10.1, because every simulated conversation involves it. The alert list shows the windows of the port scan of the documented run with the source 127.0.10.66.

## 17.6 Key figures and charts of the monitoring page

The monitoring page describes one capture and the most recent windows. Its figures have a short horizon by design: they answer the question "what is happening now".

Table 17.4 explains how each of the six key figures is calculated.

**Table 17.4** The six key figures of the monitoring page

| Figure | Calculation | Unit | Shown when no capture runs |
|---|---|---|---|
| Capture rate | Packets of all devices in the most recent complete two-second interval, divided by two | Packets per second | A dash with "Waiting for capture" or "Capture stopped" |
| Packets | Packets captured since the start of the capture; second line: windows built | Packets | The last value, or a dash before the first capture |
| Observed IPs | Number of different addresses recorded in the capture as senders of packets or as targets of suspected attacks; second line: how many are local | Addresses | The last value, or a dash |
| Analyzed | Number of the most recent live detections that are considered, at most 60; second line: normal and anomalous among them | Windows | Counts of the last stored live windows |
| Anomaly rate | Anomalous windows divided by analysed windows | Per cent | As above |
| Suspected attacks | Windows among them to which the classifier assigned an attack category | Windows | As above |

During the learning period the last two figures show a dash with the remarks "Pending, limits being learned" and "Held until learning ends", because every window is still judged against the threshold of the bundle and the numbers would mislead (Figure 14.3).

The charts and lists of the monitoring page are described in Table 17.5.

**Table 17.5** Charts and lists of the monitoring page

| Element | Chart type | Horizontal axis | Vertical axis | Data | Use |
|---|---|---|---|---|---|
| Traffic breakdown over time | Stacked bars | Processing time in IST, in buckets whose width adapts to the data | Windows per bucket | The latest 60 live detections by outcome: normal, unclassified anomaly, suspected attack | The main live chart: a red segment is a suspected attack |
| Latest packet batches | Table | | | The twelve newest windows with time, result and category | Reading single results |
| Packets per second by device | Lines | Time in IST, last 5 minutes in two-second steps | Packets per second | Packets sent by each of the five busiest devices; the others are added together | A device that suddenly sends much more stands out |
| Protocol mix over time | Stacked areas | As above | Packets per second | Packets counted as TCP, UDP, ICMP, ARP or other | A change of colour is a change in the kind of traffic |
| Suspected attacks per device | Horizontal stacked bars | Number of windows | Device | Suspected attacks since the start of the capture by sending device, coloured by category | Shows which device the flagged traffic came from |
| Attack types detected | Ring chart with a list | | | Suspected attacks among the latest 60 windows by category, as share and count | Shows what the classifier named |
| Devices in this capture | Cards, at most 24 | | | Per local device: packets sent, windows checked, suspected attacks, unclassified anomalies, times targeted, a small line of the last minute, the last result and the time of the last packet | One place to see the state of every device |
| Learned limits | Table in a panel | | | Per pair of devices: windows learned from, usual error, limit | Shows why a window was judged normal |
| How unusual each batch looks | Points | Processing time in IST | Reconstruction error divided by the threshold, on a compressed scale | The latest 60 windows; the dashed line marks 1, where error and threshold are equal | Shows how far each window is from its limit |

![Figure 17.3 Device charts and device cards of the monitoring page after learning](figures/screenshots/22-monitoring-normal-lower.png)

Figure 17.3 shows the lower part of the monitoring page 54 seconds after the end of learning. The chart on the left counts the suspected attacks per device since the start of the capture; all of them date from the learning period. The ring chart on the right is empty, because none of the latest 60 windows is a suspected attack. The device cards of the four simulated devices show the status "Normal". The card of the wireless address of the project computer still shows the status "Suspected attack": its three windows of broadcast and multicast lookups were captured in the first seconds, before any limit existed, and the classifier named them MITM.

![Figure 17.4 Reconstruction error of the latest 60 windows relative to their thresholds](figures/screenshots/29-monitoring-reconstruction-error-chart.png)

Figure 17.4 shows the panel "How unusual each batch looks" after the documented run. Each point is one window. The green circles are normal windows and lie below the dashed line at 1; the red squares are windows of the port scan and lie about a thousand times above their threshold. The display can be switched between the ratio and the raw error. This chart corresponds to the detection event timeline that the client document asks for (Section 20.5).

## 17.7 Behaviour without capture, without data and in case of errors

Table 17.6 states what the dashboard and the monitoring page show when no capture runs, when no data exist and when an error occurs.

**Table 17.6** Behaviour of the dashboard and the monitoring page in special situations

| Situation | Dashboard | Monitoring page |
|---|---|---|
| No capture is running | The status line shows "Capture: Stopped". All figures keep showing the stored records | The live card shows "Ready to start" or, after a capture, "Stopped" with the time. The capture rate shows a dash |
| No capture since the server started | Not affected | A notice "No capture to chart yet" replaces the charts per device, because their counters exist in memory only |
| A capture was stopped | Not affected | The charts per device stay on the last five minutes of that capture until the next start |
| No records in the selection | Charts show texts such as "No analyzed records in this selection" and "No flagged records in this selection" in place of empty axes | "No live batches yet" and "No suspected attacks in this capture" |
| Model bundle missing or damaged | The status line shows "Model bundle missing", and a notice explains that upload and monitoring are disabled and offers "Retry loading" | A start request is answered with an error message |
| A refresh request fails | The last valid figures stay on screen and the update badge reads "refresh failed" with the time of the last successful update | The message of the server is shown in the live card |
| The capture fails while running | The status line follows the state reported by the server | The card shows "Monitoring with errors" or "Stopped with an error" and the cause, for example a missing permission |
| Capture not authorised on the server | Not affected | Starting is disabled and the reason is shown |

In no situation does a page replace missing data by sample values. A test of the project checks that the evaluation interface reports missing result files instead of inventing metrics, and the pages follow the same rule.


# Chapter 18. Security Alert Management

## 18.1 From a prediction to an alert

Three things must be distinguished in the application: a prediction, a detection and an alert.

A **prediction** is the output of the two-stage rule for one record. A **detection** is the stored form of that prediction. Every analysed record becomes a detection in the database, whether it was judged normal, unclassified or a suspected intrusion. An **alert** is a message that draws the attention of the operator to new flagged detections. Alerts are produced in the browser and are not stored on the server.

Suspicious activity therefore becomes visible in two steps. The server stores a detection with the traffic status ANOMALY. A page that is open in a browser notices the new detection at its next request and raises an alert. Figure 7.11 in Chapter 7 shows the procedure.

## 18.2 Generation of alerts

The function `raiseAnomalyAlerts` in `frontend/assets/js/common.js` is called after every refresh of the dashboard and of the monitoring page. It receives the newest records that the page has loaded: the 10 newest records of all sources on the dashboard, and the latest 60 live records on the monitoring page. It works as follows.

1. It remembers the highest record number it has seen.
2. On the first call after a page is opened it only stores this number. Opening a page never raises an alert for old records.
3. On every later call it selects the records with a higher number and the traffic status ANOMALY. If there are none, nothing happens.
4. For the selected records it builds one summary: the number of anomalies, the categories that the classifier named and the number of suspected attacks among them.

The condition for an alert is thus the traffic status alone. An unclassified anomaly raises an alert as well as a suspected intrusion; a normal record never does. There is no severity level and no threshold on the confidence.

## 18.3 Delivery of notifications

The summary is shown in three places at once.

1. **Alert banner.** A red banner on the page, for example "12 new anomalies detected · latest 13 Dec 2026, 14:04:36 IST · category: DOS · 12 suspected attacks", with the button "Dismiss". The banner is replaced by the next alert and hidden by the button.
2. **Toast message.** A short message in a corner of the window, "New anomalies detected: 12", which disappears by itself.
3. **Notification bell.** The bell in the top bar counts unread alerts, up to "99+". A click opens the list of the last 20 summaries with their times. "Mark all read" sets the counter to zero.

![Figure 18.1 Alert banner, toast message and notification list during the simulated port scan](figures/screenshots/26-alert-banner-toast-and-notifications.png)

Figure 18.1 was taken during the port scan of the documented run with the notification list opened. The list shows one summary for each refresh of the page, such as "14 anomalies · DOS · 14 suspected attacks" at 14:04:37. The banner is visible at the top of the table "Latest packet batches", and the toast message in the lower right corner.

![Figure 18.2 Live card with the note on the running simulated attack](figures/screenshots/25-monitoring-attack-card.png)

Figure 18.2 shows the live card during the same attack. The note under the card is not an alert of the detector. It comes from the simulator and says what the simulator is sending, and it adds that what the model makes of this traffic is shown in the charts. The application thus keeps the statement of the test environment apart from the prediction of the model.

The notifications are delivered inside the browser only. The application sends no e-mail, no text message and no message to another system, and it plays no sound. An alert is raised only while the dashboard or the monitoring page is open in a browser. If no page is open, the detections are stored as usual and can be found later, but nobody is notified.

## 18.4 Displayed information and investigation

An alert tells the operator how many anomalies are new and which categories were named. The details are reached in three steps.

1. The list "Recent detection alerts" on the dashboard shows the ten newest flagged records with category, source and destination address, protocol, confidence, kind of source and time. It can be restricted to attacks or to unclassified anomalies.
2. The page Detection and History lists all detections and can be filtered by status and category (Section 16.4).
3. The panel "Selected record" shows the evidence for one detection: the sentence that explains the status, the reconstruction error, the threshold and where it came from, the ratio of the two, the confidence, the eight class probabilities, the addresses, the protocol and the time (Figures 16.6 and 16.8).

On the monitoring page the device cards and the chart of suspected attacks per device additionally show which device the flagged windows came from.

## 18.5 Storage of events and alerts

Detections are stored permanently in the table `detections` of the SQLite database, with all fields of Table 15.2, until the database file is removed. The export as a CSV file preserves them outside the application.

Alerts are stored in the local storage of the browser under two keys: the list of the last 20 summaries and the number of unread alerts. They belong to one browser on one computer. Another user, or the same user in another browser, has a separate list. Clearing the data of the browser removes them. The database has no table for alerts.

## 18.6 Alert lifecycle: implemented and not implemented

Table 18.1 separates the functions of alert management that the application provides from those that it does not provide.

**Table 18.1** Functions of alert management and their status

| Function | Status | Detail |
|---|---|---|
| Generation of an alert for new anomalies | Implemented | In the browser, at every refresh of the dashboard or monitoring page |
| Banner, toast message and bell counter | Implemented | Section 18.3 |
| Notification list | Implemented | Last 20 summaries, in the browser |
| Dismissing the banner | Implemented | Hides the banner until the next alert; nothing is recorded |
| Marking notifications as read | Implemented | Resets the counter for this browser; applies to all notifications at once |
| Summarising the anomalies of one refresh | Implemented | One alert per refresh, however many anomalies it brought |
| Grouping of attack records into attack events | Implemented for counting only | The dashboard card "Detected attack events" (Table 17.2); the events are not listed or managed individually |
| Inspection of the evidence for a detection | Implemented | Panel "Selected record" |
| Acknowledgement of a single alert by a named user | Not implemented | Possible enhancement |
| Status of an alert such as open, in progress, resolved | Not implemented | Possible enhancement |
| Comments, assignment to a person, severity levels | Not implemented | Possible enhancement |
| Storage of alerts on the server and a shared alert history | Not implemented | Possible enhancement |
| Notification by e-mail, text message or another system | Not implemented | Possible enhancement |
| Suppression rules, for example during the learning period | Not implemented | Possible enhancement |
| Marking a detection as a false alarm | Not implemented | Possible enhancement |

The lifecycle that exists is therefore short: an alert appears, the operator looks at the detections, and the operator dismisses the banner or marks the notifications as read. Whether a suspected intrusion was a real attack is not recorded anywhere in the application.

## 18.7 Observation from the documented run

During the learning period of the documented run the page raised an alert at almost every refresh, because all windows are still flagged against the threshold of the bundle while the limits are being learned (Section 14.6). The bell counted 11 unread alerts after 25 seconds of learning and 89 when learning had ended. The page holds back its anomaly rate and its count of suspected attacks during learning, but it does not hold back the alerts. An operator learns to ignore alerts that are raised constantly, so this behaviour weakens the alerts that matter. Suppressing alerts during the learning period is a small and useful enhancement.

## 18.8 A prediction is not a confirmed attack

The application avoids the word "attack" without qualification. The stored status is "Suspected intrusion", the pages say "Suspected attack", and the third outcome is called "Unclassified anomaly requiring investigation". The detection page states that the confidence is not proof that a prediction is correct and that correctness is never claimed for live traffic without labels.

The measurements justify this caution. On the benchmark the two-stage system reported 6.65 per cent of the benign test records as suspected intrusions (Section 19.4). In the test environment the detector flagged the traffic of the simulated attacker reliably but mostly gave it the name of another category (Section 14.7), and it named normal simulated traffic DDOS and MALWARE before the limits were learned. An alert of this system is a reason to look, and the decision remains with the operator.


# Chapter 19. Experimental Results and Performance Evaluation

## 19.1 Experimental setup

All results of this chapter were produced by the training notebook in the run `final-03`, on the test partition of 815,882 records that was used neither for training nor for any choice of a setting (Section 9.4). The partition contains 26,756 benign records and 789,126 attack records in eight categories. Three systems were scored on exactly the same records.

1. The **autoencoder alone**: a record is an attack when its reconstruction error is above the frozen threshold 0.7122.
2. The **classifier alone**: the classifier is run on every record, and a record is an attack when the classifier assigns an attack category. This system is not delivered; it serves as a reference.
3. The **two-stage system**: the delivered rule of Chapter 12.

The numbers are stored in `results/metrics` and are shown by the page Model Evaluation. They are development results on a benchmark: the division into partitions is row-level, and the metadata of the run marks them as not reportable as an evaluation on unseen capture sessions (Section 9.4).

## 19.2 Evaluation measures

For a decision between "attack" and "benign", every test record falls into one of four groups: true positives $TP$, attacks reported as attacks; true negatives $TN$, benign records reported as benign; false positives $FP$, benign records reported as attacks; and false negatives $FN$, attacks reported as benign.

$$ \text{Accuracy} = \frac{TP + TN}{TP + TN + FP + FN} \tag{19.1} $$

$$ \text{Precision} = \frac{TP}{TP + FP} \tag{19.2} $$

$$ \text{Recall} = \frac{TP}{TP + FN} \tag{19.3} $$

$$ F_1 = \frac{2 \cdot \text{Precision} \cdot \text{Recall}}{\text{Precision} + \text{Recall}} \tag{19.4} $$

$$ \text{FPR} = \frac{FP}{FP + TN} \tag{19.5} $$

$$ \text{FNR} = \frac{FN}{FN + TP} \tag{19.6} $$

Each measure answers a question of practical importance in security monitoring.

1. **Accuracy** is the share of all records that were judged correctly.
2. **Precision** asks: when the system raises an alarm, how often is it right? Low precision wastes the time of the operator.
3. **Recall** asks: which share of the real attacks was reported? Low recall means that attacks pass unnoticed.
4. The **F1 score** combines precision and recall in one number that is high only when both are high.
5. The **false positive rate** is the share of benign traffic that is reported as an attack. Because benign traffic dominates a real network, even a small rate produces many false alarms per day.
6. The **false negative rate** is the share of attacks that are missed. It equals one minus the recall.

For eight categories, precision, recall and F1 are computed for each category in turn, by treating that category as positive and all others as negative. Two averages are reported. The **macro average** is the plain mean over the categories,

$$ \text{Macro}~F_1 = \frac{1}{K} \sum_{k=1}^{K} F_{1,k} \tag{19.7} $$

with $K = 8$, so every category counts equally whatever its size. The **weighted average** weights each category by its number of records and is therefore dominated by the large categories.

A **confusion matrix** counts, for every true category, how the records were distributed over the predicted categories. Its diagonal holds the correct predictions.

The **ROC curve** shows, for a score such as the reconstruction error, the recall against the false positive rate for every possible threshold. The **area under the curve**, AUC, summarises it: 1.0 means that every attack scores higher than every benign record, and 0.5 means that the score is useless. The AUC does not depend on the threshold that was finally chosen.

**Inference latency** is the time that the models need for a batch of records.

## 19.3 Why accuracy alone is not sufficient

The test partition consists of 96.72 per cent attack records. A system that reports every record as an attack, without looking at it, would therefore reach an accuracy of 96.72 per cent in the binary task, with a false positive rate of 100 per cent. A system that assigns every record to DDOS would reach 66.03 per cent accuracy over eight categories. Accuracy rewards the large classes. The systems of this chapter must be judged by the false positive rate, the false negative rate and the results of the small categories, and the macro F1 score is the summary that reflects them.

## 19.4 Attack against benign: the three systems

Table 19.1 gives the results of the three systems for the decision between benign traffic and attack, and Table 19.2 gives the confusion counts behind these results.

**Table 19.1** Binary results of the three systems on the test partition

| System | Accuracy in per cent | Macro precision | Macro recall | Macro F1 | False positive rate in per cent | False negative rate in per cent | ROC AUC |
|---|---|---|---|---|---|---|---|
| Autoencoder alone | 97.82 | 0.8111 | 0.9024 | 0.8503 | 17.87 | 1.65 | 0.9833 |
| Classifier alone, on every record | 98.86 | 0.9078 | 0.9138 | 0.9108 | 16.62 | 0.62 | 0.9969 |
| Two-stage system | 98.09 | 0.8211 | 0.9580 | 0.8763 | 6.65 | 1.75 | 0.9901 |

**Table 19.2** Binary confusion counts of the three systems

| System | Benign reported as benign | Benign reported as attack | Attack reported as benign | Attack reported as attack |
|---|---|---|---|---|
| Autoencoder alone | 21,976 | 4,780 | 12,998 | 776,128 |
| Classifier alone | 22,309 | 4,447 | 4,858 | 784,268 |
| Two-stage system | 24,976 | 1,780 | 13,775 | 775,351 |

All three systems exceed 97.8 per cent accuracy, and all three are only slightly above the 96.72 per cent of the trivial system of Section 19.3, which confirms that accuracy says little here. The differences lie in the two error rates.

1. The **classifier alone** misses the fewest attacks, 0.62 per cent, and has the highest accuracy and AUC. It reports 16.62 per cent of the benign records as attacks.
2. The **autoencoder alone** flags 17.87 per cent of the benign records and misses 1.65 per cent of the attacks.
3. The **two-stage system** reports 6.65 per cent of the benign records as attacks, by far the lowest rate, and misses 1.75 per cent of the attacks, the highest rate. In absolute numbers it avoids 2,667 false attack reports for benign records compared with the classifier alone and loses 8,917 attack reports.

For the two-stage system an unclassified anomaly counts as "not reported as attack" in these tables. Section 12.7 shows the three outcomes separately.

## 19.5 Eight categories: classifier alone and two-stage system

Table 19.3 gives the overall results over the eight categories, and Table 19.4 gives the results of each category for both systems.

**Table 19.3** Overall results over eight categories

| Measure | Classifier alone | Two-stage system |
|---|---|---|
| Accuracy in per cent | 86.15 | 85.71 |
| Macro precision | 0.7205 | 0.7282 |
| Macro recall | 0.6525 | 0.6026 |
| Macro F1 | 0.6502 | 0.6213 |
| Weighted F1 | 0.8574 | 0.8516 |

**Table 19.4** Class-wise precision, recall and F1 on the test partition

| Category | Test records | Classifier alone: precision | Recall | F1 | Two-stage system: precision | Recall | F1 |
|---|---|---|---|---|---|---|---|
| BENIGN | 26,756 | 0.8212 | 0.8338 | 0.8274 | 0.6445 | 0.9335 | 0.7625 |
| RECON | 8,597 | 0.5628 | 0.6655 | 0.6098 | 0.6782 | 0.4931 | 0.5710 |
| DOS | 171,905 | 0.7594 | 0.6133 | 0.6786 | 0.7595 | 0.6062 | 0.6743 |
| DDOS | 538,710 | 0.8836 | 0.9372 | 0.9096 | 0.8841 | 0.9353 | 0.9090 |
| MITM | 11,901 | 0.7864 | 0.6395 | 0.7054 | 0.8512 | 0.4292 | 0.5707 |
| MALWARE | 57,108 | 0.9993 | 0.9924 | 0.9958 | 0.9994 | 0.9922 | 0.9958 |
| WEB | 597 | 0.1132 | 0.3534 | 0.1715 | 0.1451 | 0.2462 | 0.1826 |
| BRUTEFORCE | 308 | 0.8382 | 0.1851 | 0.3032 | 0.8636 | 0.1851 | 0.3048 |

The categories fall into three groups.

1. **MALWARE and DDOS** are recognised well by both systems, with F1 scores of 0.996 and 0.909.
2. **DOS** reaches a precision of 0.76 and a recall of 0.61. Its errors are almost entirely confusions with DDOS, discussed below.
3. **RECON, MITM, WEB and BRUTEFORCE** are recognised poorly. In the two-stage system their recall lies between 0.19 and 0.49, because the autoencoder releases about half of their records as normal. The precision of WEB is 0.145: of seven records assigned to WEB only one truly belongs to it.

The two-stage rule raises the precision of the attack categories slightly, since fewer benign records reach the classifier, and lowers the recall of RECON, MITM and WEB considerably. The benign category shows the opposite: its recall rises from 0.834 to 0.934, and its precision falls from 0.821 to 0.645, because the attack records that the autoencoder releases are counted as predicted BENIGN.

## 19.6 Confusion matrix of the two-stage system

**Table 19.5** Confusion matrix of the two-stage system on the test partition (rows: true category, columns: predicted category)

| True category | BENIGN | RECON | DOS | DDOS | MITM | MALWARE | WEB | BRUTEFORCE |
|---|---|---|---|---|---|---|---|---|
| BENIGN | 24,976 | 898 | 0 | 0 | 615 | 0 | 262 | 5 |
| RECON | 3,847 | 4,239 | 4 | 19 | 225 | 0 | 261 | 2 |
| DOS | 1,636 | 123 | 104,213 | 65,899 | 10 | 23 | 1 | 0 |
| DDOS | 1,687 | 172 | 32,970 | 503,865 | 3 | 12 | 1 | 0 |
| MITM | 5,866 | 599 | 0 | 2 | 5,108 | 0 | 324 | 2 |
| MALWARE | 237 | 76 | 27 | 103 | 0 | 56,664 | 1 | 0 |
| WEB | 324 | 96 | 0 | 0 | 30 | 0 | 147 | 0 |
| BRUTEFORCE | 178 | 47 | 0 | 0 | 10 | 0 | 16 | 57 |

Of the 815,882 records, 699,269 lie on the diagonal, which is the accuracy of 85.71 per cent. Of the 116,613 errors, 98,869 are confusions between DOS and DDOS in one direction or the other: 84.8 per cent of all errors. The two categories describe the same flooding techniques from one source and from many sources. In a single record of statistics over a few packets, without addresses, the number of sources is hardly visible.

The column BENIGN shows the attacks that end without an attack report. It combines the records that the autoencoder released as normal and the anomalies that the classifier called BENIGN. For MITM this column holds 5,866 of 11,901 records. Table 19.6 separates the two effects for the whole partition.

**Table 19.6** Contribution of each stage to the errors of the two-stage system

| Quantity | Records |
|---|---|
| Records the autoencoder marked as anomalous | 780,908 |
| Records the autoencoder released as normal | 34,974 |
| Attack records released as normal by the autoencoder | 12,998 |
| of these, records the classifier alone would have reported as attacks | 8,917 |
| Benign records marked as anomalous by the autoencoder | 4,780 |
| of these, returned to BENIGN by the classifier (unclassified anomalies) | 3,000 |
| of these, reported as attacks (final false positives) | 1,780 |
| Attack records marked as anomalous and called BENIGN by the classifier | 777 |

## 19.7 Area under the ROC curve

The reconstruction error of the autoencoder separates attack from benign with an AUC of 0.9833, the attack probability of the classifier alone with 0.9969, and the score of the two-stage system with 0.9901. For the classifier alone, the AUC of each category against all others is 0.997 for BENIGN, 0.994 for RECON, 0.918 for DOS, 0.939 for DDOS, 0.995 for MITM, 1.000 for MALWARE, 0.992 for WEB and 0.992 for BRUTEFORCE; the mean is 0.978.

These values look much better than the recall values of Table 19.4, and the difference is instructive. The AUC measures how well a score ranks the records. The scores of RECON or WEB records are, on the whole, higher than those of other records. But these categories are tiny, and at the single decision that the system has to make, many of their records still fall on the wrong side. A high AUC does not guarantee a usable alarm.

## 19.8 Comparison with the earlier models of the project

The earlier bundle `final-02` read all 46 columns, among them `IAT`. The notebook records its results for reference. The test records of the two runs are not identical, because duplicates were removed on different sets of columns, so Table 19.7 is an indication and not a like-for-like comparison.

**Table 19.7** Earlier bundle and installed bundle on their own test records

| Measure | `final-02`, two-stage rule | `final-03`, two-stage rule (installed) | `final-02`, classifier on every record |
|---|---|---|---|
| Benign records above the threshold, per cent | 16.09 | 17.87 | not recorded |
| Benign records reported as attack, per cent | 3.46 | 6.65 | 10.20 |
| Attack records not reported, per cent | 1.17 | 1.75 | 0.44 |
| Accuracy over eight categories, per cent | 98.07 | 85.71 | 98.35 |
| Macro F1 | 0.700 | 0.621 | 0.729 |
| F1 of BENIGN | 0.832 | 0.763 | 0.884 |
| F1 of RECON | 0.626 | 0.571 | 0.692 |
| F1 of DOS | 0.989 | 0.674 | 0.989 |
| F1 of DDOS | 0.996 | 0.909 | 0.996 |
| F1 of MITM | 0.636 | 0.571 | 0.745 |
| F1 of MALWARE | 0.996 | 0.996 | 0.996 |
| F1 of WEB | 0.230 | 0.183 | 0.230 |
| F1 of BRUTEFORCE | 0.297 | 0.305 | 0.298 |

The accuracy over eight categories fell from 98.07 to 85.71 per cent. The fall is concentrated in DOS and DDOS, whose F1 scores dropped from 0.989 and 0.996 to 0.674 and 0.909, while MALWARE is unchanged. The column `IAT` had made DOS and DDOS trivially separable, because its values follow the class label in this dataset copy (Section 8.6). The lower figures of the installed bundle are the honest ones for a model that must also work on captured traffic, where no such column exists. Chapter 4 notes that published studies on this dataset report accuracies above 99 per cent; whether those studies are affected by the same property was not examined.

## 19.9 Behaviour for an attack category that was not trained

To estimate what happens with an unfamiliar attack, the notebook repeats the training seven times. Each time one attack category is withheld completely: the classifier is trained without it for up to 12 epochs, and the autoencoder design and its threshold are chosen on validation records without it. The test records of the withheld category are then scored.

**Table 19.8** Outcomes for the test records of a category that was withheld from training, in per cent of its records

| Withheld category | Test records | Marked anomalous by the autoencoder | Reported as a known attack by the two-stage system | Unclassified anomaly | Released as normal | Reported as attack by the classifier alone | Most frequent assigned categories |
|---|---|---|---|---|---|---|---|
| RECON | 8,597 | 55.8 | 39.7 | 16.1 | 44.2 | 57.7 | BENIGN 16.1, MITM 12.9, WEB 11.9 |
| DOS | 171,905 | 99.2 | 99.2 | 0.0 | 0.8 | 100.0 | DDOS 92.5, MALWARE 6.1 |
| DDOS | 538,710 | 99.7 | 99.7 | 0.0 | 0.3 | 100.0 | DOS 90.7, RECON 7.7, MALWARE 1.3 |
| MITM | 11,901 | 47.8 | 31.9 | 16.0 | 52.2 | 50.8 | RECON 17.9, BENIGN 16.0, WEB 13.0 |
| MALWARE | 57,108 | 99.6 | 99.5 | 0.1 | 0.4 | 99.9 | DOS 69.9, DDOS 29.4 |
| WEB | 597 | 43.9 | 33.0 | 10.9 | 56.1 | 60.3 | RECON 17.6, MITM 15.2, BENIGN 10.9 |
| BRUTEFORCE | 308 | 43.8 | 38.6 | 5.2 | 56.2 | 63.6 | RECON 32.1, BENIGN 5.2, MITM 3.6 |
| Mean of the seven categories |  | 70.0 | 63.1 | 6.9 | 30.0 | 76.0 |  |

Three conclusions follow.

1. Flooding attacks stay visible. Withheld DOS, DDOS and MALWARE records were marked anomalous in more than 99 per cent of the cases, and the classifier assigned them to a neighbouring flooding category.
2. The four difficult categories are also difficult when unknown: between 44 and 56 per cent of their records were marked anomalous.
3. The classifier alone reported more of the withheld records as attacks than the autoencoder marked as anomalous, 76.0 against 70.0 per cent on average. The expectation that the autoencoder notices unfamiliar attacks which a classifier would overlook is therefore not confirmed by this test. What the two-stage rule adds is the outcome "unclassified anomaly", which applied to 6.9 per cent of the withheld records on average and to about 16 per cent for RECON and MITM.

The test has a limitation that its own result file states: a withheld category of the benchmark shares the capture environment and the feature extractor with the training data, so real unknown attacks may be harder to notice.

## 19.10 Inference latency

Table 19.9 gives the inference times that were measured in the cloud notebook and on the project laptop.

**Table 19.9** Measured inference time of the models (median and 95th percentile over 20 repetitions after 3 warm-up batches)

| Machine | Model | Batch size | Median per batch in ms | 95th percentile in ms | Median per record in ms |
|---|---|---|---|---|---|
| Cloud notebook, Intel Xeon 2.00 GHz | Autoencoder | 1 | 6.60 | 6.84 | 6.604 |
| Cloud notebook, Intel Xeon 2.00 GHz | Classifier | 1 | 6.72 | 7.11 | 6.717 |
| Cloud notebook, Intel Xeon 2.00 GHz | Two-stage system | 1 | 13.22 | 15.23 | 13.224 |
| Cloud notebook, Intel Xeon 2.00 GHz | Autoencoder | 256 | 7.46 | 7.78 | 0.029 |
| Cloud notebook, Intel Xeon 2.00 GHz | Classifier | 256 | 8.80 | 9.11 | 0.034 |
| Cloud notebook, Intel Xeon 2.00 GHz | Two-stage system | 256 | 15.92 | 16.63 | 0.062 |
| Project laptop, AMD Ryzen 3 3250U | Autoencoder | 1 | 7.41 | 9.28 | 7.409 |
| Project laptop, AMD Ryzen 3 3250U | Classifier | 1 | 7.77 | 16.57 | 7.774 |
| Project laptop, AMD Ryzen 3 3250U | Two-stage system | 1 | 14.62 | 15.74 | 14.620 |
| Project laptop, AMD Ryzen 3 3250U | Autoencoder | 31 | 7.42 | 8.42 | 0.239 |
| Project laptop, AMD Ryzen 3 3250U | Classifier | 31 | 7.75 | 15.29 | 0.250 |
| Project laptop, AMD Ryzen 3 3250U | Two-stage system | 31 | 15.11 | 36.98 | 0.487 |

The measurement covers the execution of the models, the conversion of the results and the decision, on data that are already scaled and in memory. It excludes scaling, loading of the models, capture, feature extraction, file access and the pages. The file of the cloud measurement is named `colab_latency.json`, although the run that exported the installed bundle recorded a Kaggle input directory; the name is a leftover of earlier runs (Appendix E).

Two observations matter. A single record takes about 13 to 15 ms for both stages on either machine, and the time hardly grows with the batch size: 256 records need 15.9 ms on the cloud machine, which is 0.06 ms per record. The fixed cost of calling the models dominates. The laptop, with two cores, is only about ten per cent slower than the cloud processor for single records.

In the running application the time per record includes preprocessing and is stored with each detection. The selected records of Figures 16.6 and 16.8 show 13.7 ms per record for the uploaded file of 31 rows and 54.8 ms for a single window during the simulated port scan, when the capture thread was under load. A window of ten packets is formed in at most five seconds, so the models are not the limiting factor of live monitoring. The limiting factor that was observed is the capture and extraction of packets under flooding load (Section 14.7).

## 19.11 Which system performs better under which conditions

No system is the best in every respect. Table 19.10 states for seven conditions which system performed better and on which evidence the statement rests.

**Table 19.10** Summary of the comparison

| Condition or goal | Better system | Evidence |
|---|---|---|
| Few false attack reports for benign traffic | Two-stage system | 6.65 per cent against 16.62 per cent |
| Few missed attacks | Classifier alone | 0.62 per cent against 1.75 per cent |
| Highest accuracy and macro F1 over eight categories | Classifier alone | 86.15 per cent and 0.650 against 85.71 per cent and 0.621 |
| Recall of RECON, MITM and WEB | Classifier alone | For example MITM 0.640 against 0.429 |
| A separate outcome for doubtful records | Two-stage system | 3,777 unclassified anomalies on the test partition |
| Attack category withheld from training | No clear advantage | Table 19.8 |
| Training without attack labels | Autoencoder alone | Trained on benign records only |

Which error matters more depends on the use. In monitoring of a network that carries mostly benign traffic, a false positive rate of 16 per cent would bury the operator in alarms, and the lower rate of the two-stage system is valuable. Where a missed attack is costly and few benign records are expected, the classifier alone would be the better choice. The client specified the two-stage rule, and the application delivers it.

## 19.12 Limitations of the experimental evidence

1. The division into partitions is row-level. Records of the same capture session can be present in training and test partitions, which makes all results optimistic.
2. The results describe one dataset copy, one run and one random seed. No confidence intervals were computed and the training was not repeated with other seeds.
3. The benchmark results do not carry over to captured traffic. With the threshold of the bundle, normal simulated traffic was flagged completely (Section 13.9).
4. No comparison with other methods was run on the same data. The accuracies of published studies were obtained under different data preparation.
5. The probabilities of the classifier were not calibrated.
6. Four categories, RECON, MITM, WEB and BRUTEFORCE, are detected at rates around one half. A system with these rates cannot be relied upon for these attack types.


# Chapter 20. Required Graphs and Experimental Visualizations

## 20.1 Inventory

The client document lists fifteen visualisations. Table 20.1 states for each of them where it is found in this document, which file it comes from and what kind of evidence it shows. All fifteen are available. Twelve are graphs that the training notebook produced from the results of the run `final-03` and that are stored in `results/graphs`. One was measured on the project laptop. Two, the real-time visualisations, exist as live charts of the application and are shown here as screenshots of the documented run of the test environment. No graph was drawn for this document from other data, and no value was invented.

**Table 20.1** Inventory of the fifteen required visualisations

| No. | Required visualisation | Figure | Source | Kind of evidence |
|---|---|---|---|---|
| 1 | Autoencoder training and validation loss | Figure 10.1 | `results/graphs/autoencoder_loss.png` | Training run |
| 2 | ANN training and validation accuracy | Figure 11.1 | `results/graphs/ann_accuracy.png` | Training run |
| 3 | ANN training and validation loss | Figure 11.2 | `results/graphs/ann_loss.png` | Training run |
| 4 | Reconstruction error distribution | Figure 20.1 | `results/graphs/reconstruction_errors.png` | Test partition |
| 5 | Anomaly threshold visualisation | Figure 20.2 | `results/graphs/threshold.png` | Test partition |
| 6 | Normal and anomalous traffic distribution | Figure 20.3 | `results/graphs/normal_anomaly.png` | Test partition |
| 7 | Multiclass confusion matrix | Figures 20.4 and 20.5 | `hybrid_confusion_matrix.png`, `ann_confusion_matrix.png` | Test partition |
| 8 | Class-wise precision, recall and F1 score | Figure 20.6 | `results/graphs/class_wise_scores.png` | Test partition |
| 9 | Predicted attack category distribution | Figure 20.7 | `results/graphs/predicted_categories.png` | Test partition |
| 10 | ROC AUC visualisation | Figure 20.8 | `results/graphs/ann_roc.png` | Test partition |
| 11 | Model performance comparison | Figure 20.9 | `results/graphs/binary_comparison.png` | Test partition |
| 12 | Confidence score distribution | Figure 20.10 | `results/graphs/ann_confidence.png` | Test partition |
| 13 | Real-time network monitoring visualisation | Figures 14.3 to 14.6 | Live charts of the monitoring page | Documented run of the test environment, simulated devices |
| 14 | Detection event timeline | Figures 17.4 and 14.5 | Live charts of the monitoring page | Documented run of the test environment, simulated devices |
| 15 | Inference time visualisation | Figures 20.11 and 20.12 | `inference_time.png`, `local_cpu_inference_time.png` | Latency measurements |

Three further graphs of the run are included because they support the text: the validation macro F1 of the classifier (Figure 11.3), the record counts per original label (Figure 8.1) and the unknown-attack test (Figure 20.13). All graphs can also be viewed and downloaded on the page Model Evaluation of the application.

## 20.2 Training curves

**Autoencoder loss (Figure 10.1).** The horizontal axis is the epoch from 1 to 150, the vertical axis the mean squared error. One line shows the loss on the benign training records and one the loss on the benign validation records. Both fall steeply in the first epochs and flatten below 0.02. Observation: the loss ends at 0.0153 for training and 0.0159 for validation, and the two lines almost coincide, so there is no overfitting. Source: history of the selected candidate in `results/training_history/autoencoder_history.json`.

**Classifier accuracy (Figure 11.1) and loss (Figure 11.2).** The horizontal axis is the epoch from 1 to 32. The vertical axis is the share of correctly classified records in Figure 11.1 and the cross-entropy in Figure 11.2. The line "Training batches (class-balanced)" is measured on the balanced batches with dropout, the line "Validation (natural mix)" on the validation partition. Observation: the validation accuracy reaches 0.8615 and the training accuracy 0.792; the difference is explained in Section 11.7 and is not a sign of an error. Source: `results/training_history/ann_history.json`.

## 20.3 Graphs of the first stage

![Figure 20.1 Distribution of the reconstruction error on the test partition](figures/graphs/reconstruction_errors.png)

**Figure 20.1, reconstruction error distribution.** The horizontal axis is the logarithm of one plus the reconstruction error; the logarithm is needed because the errors range from nearly 0 to several hundred thousand. The vertical axis is the number of test records per interval. The blue outline shows the benign records and the orange outline the attack records. Observation: the benign records are concentrated at the left edge, below about 1 on this axis. The attack records form several separate groups, at roughly 1.8, 2.6, 5.6, 6.2 and 7.5 on the axis, which correspond to errors of roughly 5, 12, 270, 490 and 1,800. Interpretation: most attacks are rebuilt far worse than benign traffic, which is the basis of the first stage. A part of the orange outline, however, lies at the far left and overlaps the benign records; these are the attacks that no threshold can separate.

![Figure 20.2 Reconstruction error distribution with the frozen threshold](figures/graphs/threshold.png)

**Figure 20.2, anomaly threshold.** The graph repeats Figure 20.1 and adds the frozen threshold as a dashed vertical line. The threshold 0.7122 lies at 0.538 on the logarithmic axis. Records to the right of the line are anomalies. Observation: the line cuts through the benign group. Of the benign test records, 17.87 per cent lie to its right, and 12,998 attack records lie to its left. Interpretation: the threshold is a compromise, and Table 10.5 shows what other positions of the line would cost.

![Figure 20.3 Decision of the autoencoder on the test partition](figures/graphs/normal_anomaly.png)

**Figure 20.3, normal and anomalous traffic.** Two bars show how many test records the autoencoder judged normal and anomalous. The vertical axis is the number of records. Observation: 34,974 records are normal and 780,908 anomalous. Interpretation: the proportion reflects the test partition, which consists of 96.7 per cent attack records. It is not what a real network would show, where normal traffic dominates.

## 20.4 Graphs of the classification

![Figure 20.4 Confusion matrix of the two-stage system over eight categories](figures/graphs/hybrid_confusion_matrix.png)

**Figure 20.4, confusion matrix of the two-stage system.** The rows are the true categories and the columns the predicted categories; each cell holds the number of test records, and darker cells hold more records. Observation: the diagonal dominates for DDOS (503,865), DOS (104,213) and MALWARE (56,664). The two largest cells outside the diagonal are DOS predicted as DDOS (65,899) and DDOS predicted as DOS (32,970). The first column shows the attack records that ended as BENIGN, for example 5,866 of the MITM records. Interpretation: Section 19.6. The numbers of the figure are those of Table 19.5.

![Figure 20.5 Confusion matrix of the classifier alone over eight categories](figures/graphs/ann_confusion_matrix.png)

**Figure 20.5, confusion matrix of the classifier alone.** The layout is the same. Observation: compared with Figure 20.4, the first column is smaller for the attack rows, for example 2,659 MITM records instead of 5,866, because no record is released by an autoencoder. In return the first row shows more benign records assigned to attack categories: 2,280 to RECON, 1,539 to MITM and 623 to WEB. The confusion between DOS and DDOS is the same in both figures.

![Figure 20.6 Precision, recall and F1 score per category for the classifier alone and for the two-stage system](figures/graphs/class_wise_scores.png)

**Figure 20.6, class-wise scores.** The upper panel, titled ANN, shows the classifier alone and the lower panel, titled HYBRID, the two-stage system. The horizontal axis lists the eight categories; the vertical axis is the score from 0 to 1; the three bars of each category are precision, recall and F1. Observation: MALWARE reaches nearly 1.0 in all three scores in both panels. WEB has the lowest precision, and BRUTEFORCE combines a high precision with a recall below 0.2. In the lower panel the recall bars of RECON, MITM and WEB are shorter than in the upper panel. The values are those of Table 19.4.

![Figure 20.7 Categories predicted by the two-stage system on the test partition](figures/graphs/predicted_categories.png)

**Figure 20.7, predicted category distribution.** Each bar is the number of test records that the two-stage system assigned to a category. Table 20.2 compares these numbers with the true numbers.

**Table 20.2** True and predicted number of test records per category

| Category | True records | Records predicted by the two-stage system |
|---|---|---|
| BENIGN | 26,756 | 38,751 |
| RECON | 8,597 | 6,250 |
| DOS | 171,905 | 137,214 |
| DDOS | 538,710 | 569,888 |
| MITM | 11,901 | 6,001 |
| MALWARE | 57,108 | 56,699 |
| WEB | 597 | 1,013 |
| BRUTEFORCE | 308 | 66 |
| Total | 815,882 | 815,882 |

Observation: the system predicts BENIGN and DDOS more often than they occur, and RECON, DOS, MITM and BRUTEFORCE less often. The 38,751 records predicted as BENIGN consist of 34,974 records that the autoencoder released and 3,777 unclassified anomalies. WEB is predicted 1,013 times although only 597 test records belong to it, which matches its low precision.

![Figure 20.8 ROC curves of the classifier, one category against all others](figures/graphs/ann_roc.png)

**Figure 20.8, ROC curves.** The horizontal axis is the false positive rate and the vertical axis the true positive rate, both from 0 to 1. Each line belongs to one category against all others, and the legend gives the area under each curve. The dashed diagonal is the line of a useless score. Observation: six curves rise almost vertically at the left edge, with areas from 0.992 to 1.000. The curves of DOS (0.918) and DDOS (0.939) bend more slowly, which is the confusion of these two categories seen from another angle. Interpretation: Section 19.7 explains why these high areas do not contradict the low recall of the small categories.

![Figure 20.9 Accuracy, macro F1 and weighted F1 of the three systems in the binary task](figures/graphs/binary_comparison.png)

**Figure 20.9, model performance comparison.** Three groups of bars stand for the autoencoder alone, the classifier alone (labelled ann) and the two-stage system (labelled hybrid), all on identical test records for the decision between attack and benign. The vertical axis is the score from 0 to 1; the bars are accuracy, macro F1 and weighted F1. Observation: accuracy and weighted F1 are close to 0.98 for all three systems and cannot distinguish them. The macro F1, which gives the small benign class the same weight as the attack class, differs: 0.850, 0.911 and 0.876. The values are those of Table 19.1. The graph does not show the false positive rate, in which the two-stage system is best; Table 19.1 must be read with it.

![Figure 20.10 Highest class probability of the classifier for all test records](figures/graphs/ann_confidence.png)

**Figure 20.10, confidence distribution.** The horizontal axis is the highest of the eight category probabilities that the classifier assigned to a record, from 0 to 1, and the vertical axis the number of test records. The graph was computed by running the classifier on all test records. Observation: almost no record has a highest probability below 0.5. The tallest bar is the last one, just below 1.0, with roughly 288,000 records, about one third of the partition. The remaining records are spread between 0.5 and 0.97. Interpretation: the classifier is very sure about one third of the records, which are mainly the flooding and Mirai records that it also classifies correctly. The broad middle range belongs largely to the decision between DOS and DDOS. The graph shows how confident the classifier is, not how often it is right; the two were not compared in a calibration analysis.

## 20.5 Real-time visualisations

The real-time graphs are produced by the browser from the stored detections and from the counters of the capture, and they change every two seconds while a capture runs. They cannot be stored as result files of the training run. The figures listed here were taken during the documented run of the test environment and show simulated devices; no such figure exists for an industrial network, because no capture on such a network was made.

**Visualisation 13, real-time network monitoring.** Figures 14.3 to 14.6 show the monitoring page during learning, during normal operation and during a simulated port scan. The chart "Packets per second by device" has the time of the last five minutes on the horizontal axis and packets per second on the vertical axis, with one line per device. The chart "Protocol mix over time" stacks the packets per second by protocol. Observation in Figure 14.5: when the scan starts, the line of the gateway rises to about 35 packets per second and the stacked protocol chart rises to about 80 packets per second, almost all of it TCP.

**Visualisation 14, detection event timeline.** Figure 17.4 shows the reconstruction error of the latest 60 windows, divided by their thresholds, over the processing time. The chart "Traffic breakdown over time" in Figure 14.5 shows the same windows as stacked bars per second by outcome. Observation: in Figure 17.4 the windows of the scan form a row of red squares about a thousand times above the threshold between 14:04:55 and 14:05:02, and the normal windows lie between 0 and 1. The dashboard chart "Suspicious activity trend" (Figure 17.1) is the corresponding timeline over several days, with one bar per hour.

## 20.6 Inference time

![Figure 20.11 Median inference time per batch in the cloud notebook](figures/graphs/inference_time.png)

![Figure 20.12 Median inference time per batch on the project laptop](figures/graphs/local_cpu_inference_time.png)

**Figures 20.11 and 20.12, inference time.** The horizontal axis lists the classifier (ann), the autoencoder and the two-stage system (hybrid). The vertical axis is the median time for one batch in milliseconds. The two bars of each group are two batch sizes: 1 and 256 records in the cloud measurement, 1 and 31 records on the laptop, where 31 held-out records were available. Observation: each model alone needs 6.6 to 8.8 ms per batch, the two stages together 13.2 to 15.9 ms, and the batch size changes the time only slightly. Interpretation: Section 19.10. The title of Figure 20.11 says "Colab CPU inference"; the title is fixed in the notebook and does not identify the cloud service of the run.

## 20.7 Unknown-attack test

![Figure 20.13 Share of the test records of a withheld attack category that was noticed](figures/graphs/unknown_attack_detection.png)

**Figure 20.13, unknown-attack test.** Each bar belongs to one attack category that was left out of the training of the classifier. The vertical axis is the share of the test records of that category. The blue part is the share that the autoencoder marked as anomalous and the classifier assigned to a category it knows; the orange part is the share that was marked anomalous and left unclassified. The short black line above a bar is the share that the classifier alone reported as an attack. Observation: the bars of DOS, DDOS and MALWARE reach almost 1.0. The bars of RECON, MITM, WEB and BRUTEFORCE end between 0.44 and 0.56, and for these four the black line lies above the bar. Interpretation: Section 19.9. The values are those of Table 19.8.

## 20.8 Visualisations that are not available

Every required visualisation could be supplied. Two qualifications apply. The real-time visualisations 13 and 14 show simulated devices only; a version for a real IIoT network needs a capture in an authorised test network, which has not been made. A calibration graph that compares the confidence of the classifier with its accuracy was not required and does not exist; it could be generated from the stored test predictions of the run.


# Chapter 21. Software Testing

## 21.1 Testing methodology

The project was tested on three levels, and this chapter reports only what was actually executed.

1. **Automated tests.** The folder `tests` holds 12 test files with 139 test functions written for the standard `unittest` framework of Python. They need no network, no dataset and no browser. Tests of the web application create the Flask application with a temporary database and, where the real models are not the subject, with a small stand-in for the predictor. Tests of the training code build small synthetic datasets and train small models on the processor.
2. **Verification of the installed models.** The installed bundle was loaded on the project laptop and applied to the 31 held-out records that were stored with it during export.
3. **System test in the browser.** The complete application was started and operated through its pages in one documented run (Section 14.6).

All automated tests were executed for this document on 13 December 2026 at 13:24 IST with the command

```
.venv-win\Scripts\python.exe -m unittest discover -s tests -v
```

The run ended with the lines "Ran 139 tests in 325.332s" and "OK". No test failed and none was skipped. The complete output is stored in `evidence/unit-tests-2026-12-13.log`.

## 21.2 Levels of testing

Table 21.1 relates the usual levels of software testing to the tests that exist in the project.

**Table 21.1** Levels of testing and their coverage

| Level | What was tested | How |
|---|---|---|
| Unit testing | Single functions: validation, scaling, the two-stage rule, window formation, feature extraction, learned limits, threshold selection, metrics | Automated tests |
| Integration testing | Routes together with the database and the detection service; capture together with counters and storage | Automated tests with a temporary database |
| Functional testing of the interface | Every group of endpoints with valid and invalid requests | Automated tests through the test client of Flask |
| Model testing | Training, calibration, export and reload on small data; reproduction of the stored records by the installed bundle | Automated tests; verification of Section 21.5 |
| Database testing | Schema, journal mode, upgrade of older databases, counters and grouping queries | Automated tests |
| Interface testing | Pages in a real browser | The documented run; no automated tests of the page scripts exist |
| System testing | Sign-in, upload, monitoring with simulated devices and a simulated attack, alerts, history, dashboard | The documented run |
| Performance testing | Inference time of the models | Measurements of Section 19.10; no load test of the server |

## 21.3 Automated test modules

The automated tests are organised in twelve modules. Table 21.2 lists them with the number of tests and the subject of each.

**Table 21.2** Automated test modules

| File | Tests | Subject |
|---|---|---|
| `tests/test_artifact_import.py` | 6 | Installation of an exported bundle from a folder or archive, checksums, refusal of development runs |
| `tests/test_backend.py` | 15 | Pages and sign-in, lockout, upload, history, dashboard counts, monitoring authorisation, evaluation page data, feature extraction |
| `tests/test_dashboard_overview.py` | 8 | Dashboard scope by source and period, attack events, devices, activity buckets |
| `tests/test_device_monitoring.py` | 19 | Windows per conversation, flushing, capture filter, counters per device, origin of batches, simulator and its interface |
| `tests/test_feature_parity.py` | 5 | Replay of packet files through the extractor and comparison with a reference file |
| `tests/test_inference_rule.py` | 5 | The two-stage rule |
| `tests/test_live_feature_diagnosis.py` | 4 | The script that measures how live windows compare with the training data |
| `tests/test_local_baseline.py` | 13 | Learned limits: learning, persistence, cancel and forget, thresholds per record, effect in monitoring |
| `tests/test_model_development.py` | 38 | Preprocessing, audit, label mapping, division into partitions, training logic, threshold selection, metrics, export and reload |
| `tests/test_notebook_sync.py` | 3 | Agreement of the notebook with the Python modules |
| `tests/test_operating_points.py` | 4 | Re-scoring of stored predictions under the two-stage rule |
| `tests/test_production.py` | 19 | Security headers, cross-site check, sessions, closed registration, command line accounts, upload robustness, cache, database mode, error handling, start-up warnings |
| Total | 139 |  |

## 21.4 Test cases

Table 21.3 lists test cases for the functions named in the requirements of this documentation. Each case refers to the automated test functions that implement it. The column "Actual result" states the outcome of the run of 13 December 2026. A case is marked as passed only because all of its test functions passed in that run.

**Table 21.3** Test cases executed by the automated tests

| ID | Module | Objective | Input | Execution | Expected result | Actual result | Status |
|---|---|---|---|---|---|---|---|
| TC-01 | Authentication | Register, sign in, sign out; protected pages need a session | New user name and password | `test_pages_and_auth_lifecycle` | Redirect without session; 201 on registration; 200 on sign-in; session ends on sign-out | As expected | Passed |
| TC-02 | Authentication | Lockout after repeated failed sign-ins | Wrong password five times | `test_repeated_failed_logins_are_throttled` | Status 401 for each failure, then 429 with a waiting time | As expected | Passed |
| TC-03 | Authentication | Rules for user name and password | Short password; user name with invalid characters | `test_short_password_and_bad_username_rejected` | Status 400 with the rule in the message | As expected | Passed |
| TC-04 | Authentication | Session lifetime of 8 hours or 30 days | Sign-in with and without the remember option | `test_remember_me_extends_the_session_cookie`, `test_server_enforces_each_session_lifetime` | Longer cookie only when remembered; an expired session is refused by the server | As expected | Passed |
| TC-05 | Authentication | Closed registration and accounts from the command line | `IIOT_ALLOW_REGISTRATION=false`; `manage create-user` | `test_registration_can_be_disabled`, `test_manage_cli_creates_an_account_that_can_sign_in` | Registration answers 403; the created account can sign in | As expected | Passed |
| TC-06 | CSV upload | A valid file is predicted, stored and exported | CSV file with all required columns | `test_upload_predicts_stores_and_exports` | Status 201 with counts and preview; rows stored; predictions downloadable | As expected | Passed |
| TC-07 | CSV validation | Invalid files are rejected | No file; wrong extension; missing column; text in a numeric column | `test_upload_rejects_bad_files` | Status 400 with a message; nothing stored | As expected | Passed |
| TC-08 | CSV validation | An invalid value in a late row leaves no partial batch | File whose last rows contain an invalid value | `test_invalid_late_row_leaves_no_partial_batch` | Status 400; no batch and no detection in the database | As expected | Passed |
| TC-09 | Invalid input | Missing, duplicated and non-finite inputs are detected | Records with missing columns, duplicate columns, infinite values | `test_missing_duplicate_and_nonfinite_input`, `test_non_numeric_value_masks_are_distinct` | Error naming the reason; the four reasons are told apart | As expected | Passed |
| TC-10 | CSV upload | Large uploads keep only the preview in memory | File with more rows than the preview | `test_upload_keeps_only_the_preview_in_memory_but_stores_every_row` | Preview limited to 100 rows; every row stored | As expected | Passed |
| TC-11 | Model loading | Installation of a bundle and detection of a damaged file | Bundle folder, bundle archive, bundle with a changed file | `test_directory_install_flattens_bundle_and_results`, `test_zip_install_extracts_models_and_results_only`, `test_checksum_mismatch_stops_installation` | Files installed; a checksum mismatch stops the installation | As expected | Passed |
| TC-12 | Model loading | Training, export and reload of small models on the processor | Small synthetic dataset | `test_train_calibrate_evaluate_export_and_reload`, `test_untrained_models_evaluate_export_and_reload_on_cpu` | Bundle written, reloaded and its fixture reproduced | As expected | Passed |
| TC-13 | Model loading | The installed bundle reproduces its stored held-out records | Bundle `final-03` and its 31 fixture records | Bundle loaded with the predictor of the application on 13 December 2026 and compared with the stored expectations | Same category and status for 31 of 31 records; errors within the stored tolerance | 31 of 31 reproduced; largest relative difference of the error 0.000012 | Passed |
| TC-14 | Anomaly detection | Records judged normal never reach the classifier | Batch with errors below the threshold | `test_rows_the_autoencoder_calls_normal_never_reach_the_ann` | Classifier not called; category BENIGN; no confidence | As expected | Passed |
| TC-15 | Anomaly detection | An error equal to the threshold is normal | Record whose error equals the threshold | `test_an_error_equal_to_the_threshold_is_normal` | Status NORMAL | As expected | Passed |
| TC-16 | Anomaly detection | The threshold objective counts every attack category equally | Synthetic errors with a small and a large attack category | `test_balanced_threshold_counts_every_attack_category_equally` | The selected threshold is not dominated by the large category | As expected | Passed |
| TC-17 | ANN classification | Only anomalous records are classified | Mixed batch | `test_only_anomalous_rows_are_classified` | The classifier receives exactly the anomalous records | As expected | Passed |
| TC-18 | ANN classification | Original labels map onto the eight categories | The 34 labels | `test_original_labels_map_onto_the_eight_categories`, `test_label_mapping_is_explicit` | Every label has exactly one category; sums of probabilities are correct | As expected | Passed |
| TC-19 | ANN classification | Class-balanced sampling follows the balance setting | Class counts and balance values | `test_class_sampling_shares_follow_the_balance_setting` | Shares follow equation 9.3 | As expected | Passed |
| TC-20 | Network capture | Capture needs explicit authorisation | Start request without the authorisation setting | `test_monitoring_requires_explicit_authorization` | Status 403; no capture started | As expected | Passed |
| TC-21 | Network capture | An unknown interface is rejected | Start request with a wrong interface name | `test_monitoring_rejects_unknown_interface` | Status 400 with the available names | As expected | Passed |
| TC-22 | Network capture | Interleaved devices get their own windows | Packets of several address pairs in mixed order | `test_interleaved_devices_get_their_own_windows`, `test_a_reply_is_attributed_to_the_device_that_started_the_conversation` | One window per pair; source is the device that started the conversation | As expected | Passed |
| TC-23 | Connection handling | Quiet devices are flushed and the number of conversations is bounded | Few packets followed by silence; more than the maximum of conversations | `test_quiet_devices_are_flushed_after_the_time_limit`, `test_conversation_limit_emits_before_forgetting` | Partial window emitted after the time limit; oldest conversation emitted before it is forgotten | As expected | Passed |
| TC-24 | Network capture | The port of the application is left out of the capture | Port number of the server | `test_the_dashboards_own_port_is_left_out_of_the_capture` | Capture filter excludes the port | As expected | Passed |
| TC-25 | Connection handling | A stop request that races the start still stops the capture | Stop immediately after start | `test_capture_is_stopped_when_stop_races_start` | No capture thread keeps running | As expected | Passed |
| TC-26 | Feature extraction | Window features are finite and ordered as the schema | Window of parsed packets; schema with an unknown name | `test_window_features_are_finite_and_schema_ordered`, `test_missing_schema_feature_is_reported` | All values finite and in saved order; a missing name raises an error | As expected | Passed |
| TC-27 | Test environment | Simulator is confined to loopback and attacks stop by themselves | Non-loopback address; unknown attack; short attack | `test_only_loopback_addresses_are_accepted`, `test_attacks_are_validated_before_any_traffic_is_sent`, `test_devices_send_traffic_and_an_attack_stops_by_itself` | Other addresses refused; invalid attacks refused before traffic; attack ends at its time | As expected | Passed |
| TC-28 | Learned limits | Limits per conversation, never below the bundle threshold, tied to the model | Scores of a learning period | `test_each_conversation_gets_its_own_limit_above_its_normal_scores`, `test_a_limit_is_never_below_the_bundle_threshold`, `test_limits_survive_a_restart_but_not_another_model` | Limit equals equation 13.2; kept after restart; ignored for another model | As expected | Passed |
| TC-29 | Learned limits | Normal traffic is normal after learning and an attack still stands out | Simulated scores before and after learning | `test_normal_traffic_is_normal_after_learning_and_an_attack_still_stands_out` | Learned pair judged normal; higher error flagged | As expected | Passed |
| TC-30 | Dashboard updates | Every figure follows the selected source and period | Records of several sources and times | `test_every_figure_follows_the_selected_source`, `test_every_figure_follows_the_selected_period` | All counters, charts and lists change with the selection | As expected | Passed |
| TC-31 | Dashboard updates | Attack events group records by device, category and time | Attack records with gaps below and above 60 seconds | `test_attack_events_group_records_by_device_attack_type_and_time` | Number of events as defined in Table 17.2 | As expected | Passed |
| TC-32 | Dashboard updates | Cached figures refresh after any write | Insert of a detection between two requests | `test_dashboard_cache_refreshes_after_any_write` | The second answer contains the new record | As expected | Passed |
| TC-33 | Dashboard updates | Counts of normal, anomalous and attack records | Stored records of each outcome | `test_summary_counts_normal_anomalous_and_attack_records`, `test_dashboard_counts_anomaly_outcomes_and_buckets_prediction_hours` | Counts as defined in Chapter 17 | As expected | Passed |
| TC-34 | History retrieval | Filters and CSV export of the history | Stored detections; filter by category and status | `test_history_filters_and_csv_export_headers` | Filtered list; export with the documented columns | As expected | Passed |
| TC-35 | History retrieval | Monitoring panels ignore uploaded files | Stored CSV batch | `test_monitoring_panels_ignore_uploaded_csv_batches` | No CSV record appears as captured traffic | As expected | Passed |
| TC-36 | Security | Security headers, cross-site check and error messages | Requests with foreign origin; forced internal error | `test_security_headers_and_csp_hash_match_inline_script`, `test_cross_origin_writes_are_refused`, `test_unexpected_errors_do_not_leak_details` | Headers present; status 403 for foreign origin; no internal detail in the answer | As expected | Passed |
| TC-37 | Evaluation | Missing result files are reported, not replaced | Empty results folder | `test_evaluation_reports_missing_outputs_without_inventing_metrics` | List of missing files; no metric values | As expected | Passed |
| TC-38 | Database | Write-ahead logging and upgrade of older databases | Database created by an earlier version | `test_database_uses_write_ahead_logging`, `test_existing_database_gains_the_origin_column`, `test_older_databases_gain_the_overview_index` | Journal mode WAL; missing column and index added | As expected | Passed |
| TC-39 | Training code | The notebook agrees with the Python modules | Notebook file and modules | `test_every_code_cell_is_valid_python`, `test_shared_definitions_match_the_python_modules` | Every code cell is valid; shared definitions are identical | As expected | Passed |

The 39 cases refer to 59 of the 139 test functions. The remaining functions test further details of the same modules and all passed.

## 21.5 Verification of the installed bundle

Test case TC-13 deserves a separate remark, because it concerns the real models and not stand-ins. During export the notebook stores 31 records of the test partition together with the outputs that the models produced for them in the cloud. For this document the bundle was loaded with the class `Predictor` of the application on the project laptop and applied to the same 31 records. Category and detection status agreed for all 31 records, and the largest relative difference of a reconstruction error was 0.000012, inside the tolerance of 0.0001 stored with the fixture. The models therefore behave on the local processor as they did where they were trained. The result is stored in `evidence/worked-examples-final-03.json`.

## 21.6 System test: the documented run

Table 21.4 records the twelve system test cases of the run of the test environment on 13 December 2026.

**Table 21.4** System test cases of the documented run of 13 December 2026

| ID | Module | Objective | Input | Execution | Expected result | Actual result | Status |
|---|---|---|---|---|---|---|---|
| ST-01 | Interface | Sign in through the page | Account `report_docs` | Sign-in request sent from the sign-in page | Dashboard opens | Status 200; dashboard displayed (Figure 16.3) | Passed |
| ST-02 | Offline prediction | Upload of a compatible file | `sample-upload-31-held-out-records.csv` | File chosen on the upload page, "Upload and predict" pressed | 31 rows predicted and listed | 31 rows; 2 normal, 29 anomalous, 27 predicted attacks; 0.47 s (Figure 16.10) | Passed |
| ST-03 | History retrieval | List and inspect stored records | Records of ST-02 | Detection page opened, one row selected | Row evidence shown | Panel with error, threshold, confidence and class probabilities (Figure 16.6) | Passed |
| ST-04 | Evaluation page | Stored results and graphs are shown | Result files of `final-03` | Evaluation page opened | Two tables and all graphs | Tables and 18 graphs loaded (Figures 16.13 and 16.14) | Passed |
| ST-05 | Network capture | Start of the test environment | Source "Test environment" | "Start test" pressed | Devices, capture and learning start | "Learning normal traffic" shown 0.5 s after the press | Passed |
| ST-06 | Anomaly detection | Normal traffic is judged normal after learning | Traffic of four simulated devices | Wait for the end of learning, then observe | Windows judged normal | Latest 60 windows all normal after 54 s; 221 of 223 stored windows normal | Passed |
| ST-07 | Anomaly detection | A simulated attack is flagged | Port scan for 15 seconds | "Port scan" pressed | Windows of the attacker flagged | 90 of 90 windows flagged; category DOS for 88 of them | Passed for detection; category approximate |
| ST-08 | Alert generation | New anomalies raise banner, toast and notification | Windows of ST-07 | Page observed during the scan; bell opened | Three kinds of notification | Banner, toast and notification list shown (Figure 18.1) | Passed |
| ST-09 | Connection handling | Stop of the capture | Running test | "Stop test" pressed | Capture and devices stop; charts kept | Card "Stopped"; charts held; no error reported by the server | Passed |
| ST-10 | Dashboard updates | Dashboard reflects the new records and the source filter | Records of the run | Dashboard opened, source "Simulated" selected | Counts include the run | 11,210 simulated records, the scan in the alert list (Figures 17.1 and 17.2) | Passed |
| ST-11 | Interface | Every page offers the navigation | All six protected pages | Each page opened | Sidebar and top bar on every page | The About page shows neither (Figure 16.16) | Failed |
| ST-12 | Interface | No script errors in the browser | The whole run | Browser console recorded | No error | None in the run; one message in a later pass came from an overlay of the browser itself | Passed |

The run was driven through the controls of the pages in the browser Microsoft Edge, and its states were recorded automatically; the record is stored in `evidence/test-environment-run-2026-12-13.json`. Test case ST-11 failed and documents the defect of the About page (Section 15.2). Test case ST-07 passed for the detection and showed that the category name was approximate (Section 14.7).

## 21.7 Tests pending verification

Nine tests were not executed for this document. Table 21.5 lists them with the reason, and their status is pending verification.

**Table 21.5** Tests that were not executed for this document

| ID | Module | Objective | Reason | Status |
|---|---|---|---|---|
| PV-01 | Network capture | Capture on Linux with `run.sh` | Not executed for this document | Pending verification |
| PV-02 | Network capture | Capture in an authorised IIoT test network with physical devices and replayed attacks | Not executed; required by the client document | Pending verification |
| PV-03 | Test environment | UDP flood and connection flood through the page | Executed in the acceptance run of 13 December 2026 that is recorded in `docs/live-feature-diagnosis.md`; not repeated for this document | Pending verification |
| PV-04 | CSV upload | File at the limits of 64 MB and 200,000 rows on the project laptop | Not executed | Pending verification |
| PV-05 | System | Several users at the same time | Not executed | Pending verification |
| PV-06 | Deployment | Operation behind an HTTPS reverse proxy | Not executed | Pending verification |
| PV-07 | Interface | Other browsers than Edge and Chrome; small screens | Not executed for this document | Pending verification |
| PV-08 | System | Capture over several hours: stability and memory | Not executed | Pending verification |
| PV-09 | Feature extraction | Repetition of the comparison with the published extractor using the present code | Not executed; the stored result predates later corrections | Pending verification |

## 21.8 Assessment

The automated tests cover the logic of the application thoroughly, including the cases that matter most for the integrity of the results: the two-stage rule, the handling of invalid input, the prevention of half-stored batches and the refusal to invent missing results. Three gaps remain. The scripts of the pages have no automated tests, which is how the defect of the About page stayed unnoticed. The capture itself is tested with prepared packet records and not with a real adapter, so the dependence on the capture driver is covered by the documented run only. No test addresses the behaviour under heavy traffic, where the acceptance run observed that the capture falls behind.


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
| Python | Version 3.11, 3.12 or 3.13, 64-bit | The documented environment uses 3.11.4 |
| Disk space | About 2 GB for the Python environment | The environment of the project laptop occupies 1.93 GB, most of it TensorFlow |
| Memory | Not measured | The project laptop has 5.9 GB and runs the application |
| Internet access | For the installation of the packages only | The running application needs none |
| Npcap | Windows only, for live monitoring and the test environment | Available from the Npcap website [39]; the installer of Wireshark also offers it |
| Capture permission | Linux only: root or the capability CAP_NET_RAW | Not needed for file analysis |
| Web browser | A current browser | Edge and Chrome were used |
| Model bundle | The archive written by the training notebook | See Section 22.5 |

## 22.3 Obtaining the project

Copy the project folder to the computer, or clone the repository whose address is recorded in the project folder:

```
git clone https://github.com/MrFreelancerk/iiot-intrusion-detection.git
cd iiot-intrusion-detection
```

Three points must be known before relying on a clone. The documented state of the application contains changes that had not been committed when this document was written. The three binary model files are excluded from version control by the file `.gitignore`, so a clone does not contain a complete model bundle. The database and the learned limits are excluded as well, so a clone starts with an empty history, which is the desired state for a demonstration.

## 22.4 Installing the dependencies

The simplest way is the start script of Section 22.7, which creates the environment on first use. The manual steps are the following.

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

The folder `backend/models` must contain the nine files of one bundle: `autoencoder.keras`, `ann.keras`, `scaler.joblib`, `feature_schema.json`, `class_mapping.json`, `threshold.json`, `model_metadata.json`, `reload_fixture.json` and `manifest.json`. On the project laptop they are present. On a fresh copy of the repository the first three are missing and must be installed from the archive that the training notebook wrote:

```
.\.venv-win\Scripts\python -m backend.artifacts --bundle C:\path\to\ciciot2023_artifacts_final-03.zip
```

The command accepts the archive or the unpacked folder. It verifies the checksum of every file, copies the nine model files to `backend/models` and the result files to `results`, and prints what it installed. For the run `final-03` it also prints a warning that the division of the data was row-level and that the metrics are for development only; this warning is expected (Section 9.4). A run that was made with the setting `DEVELOPMENT = True` is refused unless the option `--allow-development` is given, and such a run must never be used for a report.

The installed bundle can be checked on the local processor with

```
.\.venv-win\Scripts\python -m training.utils
```

which reloads the bundle, compares the 31 stored records and measures the inference time.

## 22.6 Database initialisation and first account

No step is needed. At its first start the application creates the database file `backend/database/iiot.sqlite3` with its tables and indexes, and it upgrades a database of an earlier version automatically. The first account is created on the page "Create account". When self-registration is switched off, accounts are created from the command line:

```
.\.venv-win\Scripts\python -m backend.manage create-user analyst
.\.venv-win\Scripts\python -m backend.manage list-users
.\.venv-win\Scripts\python -m backend.manage set-password analyst
```

To start a demonstration with an empty history, stop the server and move the database file and, if present, the file `live_baseline.json` beside it to another place. Both are created again at the next start.

## 22.7 Starting the application

The start scripts set the two settings that live monitoring needs, create the environment if it is missing and start the server.

On Windows:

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
7. Install the archive locally as described in Section 22.5 and restart the server.

The total duration of a complete run was not recorded in the project. In the log of a Colab run by the project owner one autoencoder epoch took 3 to 6 seconds, and four candidates of 150 epochs each are trained.

## 22.10 Running the automated tests

```
.\.venv-win\Scripts\python -m unittest discover -s tests -v
```

On the project laptop the 139 tests took about five and a half minutes. The expected last lines are "Ran 139 tests" and "OK".

## 22.11 Common problems and their remedies

Table 22.2 lists common problems with their causes and remedies.

**Table 22.2** Troubleshooting

| Symptom | Cause | Remedy |
|---|---|---|
| "The filename, directory name, or volume label syntax is incorrect" after typing a line that begins with `$env:` | A PowerShell command was typed in the Command Prompt | Use the `set` syntax of Section 22.7, or use PowerShell |
| "running scripts is disabled on this system" when starting `run.ps1` | Execution policy of PowerShell | Start it with `powershell -ExecutionPolicy Bypass -File .\run.ps1` |
| The installation of TensorFlow fails | Unsupported Python version or a 32-bit Python | Install a 64-bit Python 3.11, 3.12 or 3.13 and create the environment again |
| "Model bundle unavailable; uploads and monitoring will return 503" in the log, or the dashboard notice "Model inference is unavailable" | Files of the bundle are missing or a checksum does not match | Install the bundle (Section 22.5), then press "Retry loading" or restart |
| The server does not start because the port is in use | Another instance is still running | Stop it, or set `IIOT_PORT` to another port |
| "Live capture is disabled. Set IIOT_CAPTURE_AUTHORIZED=true ..." | The server was started without the authorisation setting | Set the variable in the same terminal and restart the server |
| The monitoring page lists no interfaces, or reports that Scapy is required | Npcap or the Python packages are missing | Install Npcap; install the requirements |
| "PermissionError: Operation not permitted" when a capture starts on Linux | Missing capture permission | Run with root rights or grant CAP_NET_RAW |
| The source "Test environment" is not offered | The simulator is not enabled | Set `IIOT_SIMULATOR_ENABLED=true` and restart |
| Every live window is flagged | The learning period has not ended, the limits were forgotten or a new bundle was installed | Wait for the end of learning while the network is in its ordinary state |
| Normal traffic is flagged again after some time | The traffic of the network has changed since learning | Stop and start the capture, which starts a new learning period |
| "Missing required columns" after an upload | The file does not use the 25 exact feature names | Use a file in the format of the dataset; the sample file of the evidence folder shows the columns |
| The evaluation page shows no results | The result files are not installed | Install the archive of the training run, which contains them |
| The About page shows no navigation | Known defect of the page (Section 15.2) | Use the back button of the browser |
| The dashboard shows a very high anomaly rate before any demonstration | Old test records in the database | Start with an empty database (Section 22.6) or select "Last hour" |


# Chapter 23. Project Demonstration Guide

## 23.1 Purpose and principles

This chapter gives a demonstration sequence for the project evaluation. Every step and every expected result was observed in the documented run of 13 December 2026 or follows directly from the code. Three principles apply.

1. **Say what kind of data each step uses.** The demonstration combines benchmark results, offline analysis of dataset records and live capture of simulated devices. Evaluators must never be left with the impression that simulated traffic is a real IIoT network or that an uploaded file is live capture.
2. **Use only authorised and controlled traffic.** The simulated attacks run between loopback addresses of the demonstration computer and cannot leave it. No attack tool may be run against the network of the college or against any device without written permission.
3. **Show the limits as well as the functions.** The weaknesses that this document reports are part of the result, and stating them before an evaluator finds them is the stronger position.

## 23.2 Kinds of data in the demonstration

The scenarios of the demonstration use different kinds of data, and the evaluators should be told which kind they are seeing. Table 23.1 gives this information for each scenario.

**Table 23.1** Demonstration scenarios and the kind of data they use

| Scenario | Kind of data | What it demonstrates | What it does not demonstrate |
|---|---|---|---|
| Model Evaluation page | Benchmark results: 815,882 held-out records of the dataset, computed in the cloud notebook | Measured quality of the models on the dataset | Quality on a real network |
| Upload of the sample file | Offline data: 31 held-out dataset records with known true category | The two-stage rule and all three outcomes on real dataset records | Anything about live capture |
| Test environment | Virtual devices that exchange genuine packets on loopback addresses; simulated attacks | The complete live path, learning of limits, alerts, investigation | Accuracy on real IIoT devices; correct category names |
| Capture on the adapter of the demonstration computer (optional) | Physical traffic of that computer on a network where capture is permitted | That a real adapter can be monitored and its traffic is judged normal after learning | Detection of attacks, since none may be carried out |
| Replay of recorded traffic | Not available in the application | | |

## 23.3 Preparation before the evaluation

1. Carry out the installation of Chapter 22 on the demonstration computer and run through the whole sequence once.
2. Start with an empty history: stop the server and move the files `iiot.sqlite3` and `live_baseline.json` out of `backend/database` (Section 22.6).
3. Keep the sample file `docs/academic-report/evidence/sample-upload-31-held-out-records.csv` at hand.
4. Start the server with `powershell -ExecutionPolicy Bypass -File .\run.ps1` about two minutes before the demonstration and wait for the line "Serving on http://127.0.0.1:5001".
5. Open `http://localhost:5001`, create an account and sign in.
6. If the network of the room is to be captured in the optional step, obtain permission first.
7. Keep this document open at Chapters 14 and 19 as a fallback. If the capture does not work on the day, the upload, the evaluation page and the history still work, and the screenshots of the documented run can be shown.

## 23.4 Demonstration sequence

Table 23.2 gives the sequence of sixteen steps with the result that should be visible after each step.

**Table 23.2** Demonstration sequence with expected results

| Step | Action | What to point out | Expected visible result | Kind of data |
|---|---|---|---|---|
| 1 | Show the terminal of the server | The bundle is verified at start; inference runs on the processor | Log line "Model bundle verified: 25 features, 8 classes, detection threshold 0.7122" | |
| 2 | Sign in and show the dashboard | Status line: model loaded, capture stopped; no records yet | Empty-state texts in the charts instead of invented values | |
| 3 | Open Model Evaluation | The three systems on the same test records; class-wise table; graphs | Two-stage system: accuracy 0.9809, false positive rate 6.65 per cent; weak recall for RECON, MITM, WEB and BRUTEFORCE | Benchmark results |
| 4 | Open Dataset Upload and upload the sample file | Validation, prediction and storage in one request | 31 rows predicted; 2 normal, 29 anomalous, 27 predicted attacks; rows 3 and 29 are unclassified anomalies | Offline data |
| 5 | Press "Download predictions CSV" | Every row is stored and can be exported | A CSV file with 31 rows | Offline data |
| 6 | Open Detection and History and select the last record | Evidence behind a prediction | Error 459.4 against threshold 0.7122, confidence, eight class probabilities | Offline data |
| 7 | Open Real-Time Monitoring, choose "Test environment", press "Start test" | Simulated devices, genuine packets, loopback only; learning period of three minutes | "Learning normal traffic" with a countdown; attack buttons locked; every window still flagged; alerts are raised | Virtual devices |
| 8 | Use the three minutes to explain the architecture and the learned limits | Why the threshold of the dataset does not fit this traffic | Device cards appear for gateway, sensor, controller, camera and panel | Virtual devices |
| 9 | After learning, wait about one minute | Normal traffic is now judged against the learned limits | "Monitoring" with five learned pairs; latest 60 windows all normal; device cards "Normal" | Virtual devices |
| 10 | Open the panel "Learned limits" | One limit per pair of devices | Table of pairs with windows learned from, usual error and limit | Virtual devices |
| 11 | Choose compromised-device as attacker and gateway as target, press "Port scan" | A device that was not present during learning | Note under the live card; red segments in the breakdown; new device card "Suspected attack"; banner, toast and bell | Virtual devices, simulated attack |
| 12 | Open the bell and then Detection and History with the filter "Anomaly" | From alert to evidence | Windows from 127.0.10.66 to 127.0.10.1 with errors near 1,000 against the threshold 0.7122 | Virtual devices, simulated attack |
| 13 | Return to monitoring and press "Stop test" | Capture and devices stop; charts keep the last five minutes | Card "Stopped" with the time | Virtual devices |
| 14 | Open the dashboard, choose the source "Simulated" | Totals, attack events, affected devices, alert list | The records of the run; the port scan in "Recent detection alerts" | Virtual devices |
| 15 | Optional: capture on the wireless adapter with "Real network" | A real adapter; learning; normal traffic afterwards | Windows of the computer's own traffic; no attack is run | Physical traffic |
| 16 | Sign out with Logout | | Sign-in page | |

The sequence takes about 15 to 20 minutes, of which three are the learning period.

## 23.5 Points to state openly during the demonstration

1. **During learning everything is flagged.** This is expected. The page holds back its anomaly rate, but alerts are still raised. Explain that the models were trained on the traffic of the dataset and that the application learns what is normal for this network.
2. **The category of the port scan may read DOS.** In the documented run the classifier named 88 of 90 scan windows DOS. The simulator itself describes the scan as resembling RECON. State that the detection was reliable and the category name approximate, and why (Section 14.7).
3. **The numbers of the evaluation page and of the dashboard are different things.** The first are measured against known labels of the dataset. The second are counts of what the detector said about traffic without labels.
4. **The devices are simulated.** Their packets are genuine, their content is not, and no industrial hardware is involved.
5. **A flooding attack makes the capture fall behind.** If "UDP flood" or "Connection flood" is shown, windows keep arriving for some time after the attack has ended, and "Stop test" may need many seconds. The port scan is the more suitable attack for a short demonstration.
6. **The About page lacks the navigation.** Avoid opening it, or mention the defect.

## 23.6 Questions that evaluators are likely to ask at the screen

1. *Is this a real attack?* No. It is traffic generated by the test environment between loopback addresses of this computer.
2. *How do you know the detection is correct?* For the uploaded file the true category of each record is known, and the outcome can be compared row by row (Table 12.3). For live traffic there is no ground truth; in the test environment only the device that sends the simulated attack is known.
3. *Why not show a real IIoT device?* None was available, and the validation in an authorised IIoT test network is an open requirement (Appendix C).
4. *What happens if the attacker is active during learning?* Its traffic is learned as normal. The learning period must be run while the network is known to be in its ordinary state.
5. *Can it block the attack?* No. It is a detection system. It reports and records (Section 3.7).


# Chapter 24. Advantages, Limitations and Future Scope

## 24.1 Advantages of the implemented system

The following advantages are properties of the delivered system that were verified in this document.

1. **A complete path from data to operation.** The project covers the audit of the dataset, training, evaluation, export, local installation, file analysis, live capture, storage, alerts and investigation in one coherent system, and every step was executed.
2. **One decision for both inputs.** Uploaded files and captured windows pass through the same validation, the same scaling and the same two-stage rule (Chapter 12).
3. **An explicit outcome for disagreement.** When the autoencoder flags a record and the classifier calls it benign, the record is kept as an unclassified anomaly. On the test partition this concerned 3,777 records: 777 attacks that the classifier alone would have called benign, and 3,000 benign records that the first stage had flagged and that are thereby not reported as attacks.
4. **Fewer false attack reports than a classifier alone.** 6.65 per cent of the benign test records against 16.62 per cent (Section 19.4).
5. **Adaptation to the monitored network.** After a learning period of three minutes, 221 of 223 windows of normal simulated traffic were judged normal in the documented run, and all 90 windows of a device that had not been present during learning were flagged (Section 14.6).
6. **Inference on an ordinary processor.** About 15 ms for one record on a laptop with two cores, without a graphics processor (Section 19.10).
7. **Verifiable model files.** Every file of the bundle is protected by a checksum, development runs are refused, and the installed bundle reproduced its 31 stored records locally (Section 21.5).
8. **Evidence for every detection.** Each stored record carries its reconstruction error, the threshold that judged it, the origin of that threshold and the eight class probabilities, and the detection page shows them.
9. **A demonstration without hardware.** The test environment produces genuine packets from simulated devices and attacks on one computer (Chapter 14).
10. **No invented values.** Missing results are reported as missing, live predictions are labelled experimental, and simulated traffic is never counted as live capture.
11. **Tested logic.** 139 automated tests cover the rules that decide about the integrity of the results (Chapter 21).

## 24.2 Limitations

The limitations of the system are listed in Table 24.1, each with the evidence on which it rests.

**Table 24.1** Limitations of the system and the evidence for them

| Area | Limitation | Evidence |
|---|---|---|
| Dataset coverage | The training traffic comes from a laboratory of IoT devices, not from an industrial network, and the project uses a sample of the dataset prepared by a third party | Sections 8.1 and 8.2 |
| Dataset coverage | The categories WEB and BRUTEFORCE have about 4,000 and 2,000 records after cleaning | Table 8.3 |
| Evaluation | The division into partitions is row-level; records of one capture session can be in training and test partitions. The results are marked as not reportable for unseen sessions | Section 9.4 |
| Evaluation | One run with one random seed; no confidence intervals; no other method was run on the same data | Section 19.12 |
| Model generalisation | The autoencoder flags 17.87 per cent of benign test records and releases between 41 and 54 per cent of the records of RECON, MITM, WEB and BRUTEFORCE as normal | Table 12.4 |
| Model generalisation | DOS and DDOS are confused with each other; these confusions are 84.8 per cent of all errors over eight categories | Section 19.6 |
| Model generalisation | With the threshold of the bundle, none of 108 windows of normal simulated traffic was judged normal | Table 13.6 |
| Feature extraction compatibility | Seven of the 25 model features are computed differently from the published dataset files; the comparison covers one capture file and predates later corrections of the extractor | Section 13.9 |
| Learned limits | An attack that is active during learning is learned as normal; a device with very high ordinary errors receives a limit that can hide attacks; limits are not renewed automatically when the traffic changes | Section 13.10 |
| Network visibility | Only IPv4 and ARP packets that pass an adapter of the monitoring computer are seen. IPv6 traffic is not analysed. Payloads and industrial protocols are not inspected | Sections 13.5 and 14.1 |
| Classification confidence | The probabilities are not calibrated. Category names for captured traffic are approximate: 88 of 90 windows of a simulated port scan were named DOS | Sections 11.9 and 14.7 |
| Hardware performance | Under flooding load the capture falls behind; in the acceptance run windows of a flood were still being stored 69 seconds after it had ended, and stopping took 21 seconds | Section 14.7 |
| Deployment environment | One process on one computer with a file database; plain HTTP unless a proxy is added; no user roles; counters per device are lost at a restart | Sections 15.3 and 15.5 |
| Alert management | Alerts exist in the browser only; there is no acknowledgement, no status, no external notification, and alerts are raised during the learning period | Chapter 18 |
| Interface | The About page is displayed without navigation. The scripts of the pages have no automated tests | Sections 15.2 and 21.8 |
| Validation | No capture in an authorised IIoT test network with physical devices was carried out | Section 14.8 |
| Trust in the bundle | Loading a bundle can execute code, so a bundle must come from the project's own training run | Section 15.6 |

Two of these limitations decide how the results may be presented. The benchmark results are development results on a dataset and must be described as such. The live monitoring is a working pipeline whose normal or anomalous decision adapted well in the tests, and whose category names and behaviour on real industrial traffic are unverified.

## 24.3 Future scope

The following enhancements are realistic continuations of the work. None of them is implemented.

1. **Validation in an authorised IIoT test network.** A small isolated network with real devices, for example a programmable controller, a sensor gateway and a camera, benign operation and replayed attack traffic. This is the open requirement of the client document and the most valuable next step.
2. **One extractor for training and live use.** The remaining mismatch between dataset features and live features can be removed at its root by computing the training features from the published packet files with the project's own extractor, instead of using the published CSV files. The models would then learn exactly the representation that the capture produces.
3. **Capture-isolated evaluation.** Using the original files of the dataset, one per capture, so that whole sessions are kept out of training, and repeating the training with several random seeds to state the variation of the results.
4. **Better recognition of the four weak categories.** More records for the rare categories, which the notebook already supports through an optional supplementary dataset folder, and features over longer windows or whole connections.
5. **Calibration of the confidence.** A calibration step on the validation partition and a graph of confidence against accuracy.
6. **Explanation of anomalies.** Showing on the detection page which features contributed most to a reconstruction error, as in Tables 10.6 and 10.7.
7. **Alert management on the server.** A table of alerts with acknowledgement, status and comments, notification by e-mail or to another system, and suppression of alerts during learning.
8. **Replay of recorded traffic.** Loading a packet file into the live path for repeatable demonstrations and regression tests.
9. **Renewal of learned limits.** Displaying the age of the limits, warning when the share of flagged traffic rises slowly, and learning again with the approval of the operator.
10. **Capacity.** A faster capture path, for example a separate capture process, sampling under load and support for IPv6.
11. **Deployment.** User roles, HTTPS by default, an audit trail in the database, and automated tests of the pages in a browser.
12. **Industrial protocols.** Features that describe protocol behaviour of Modbus/TCP, MQTT or OPC UA, once traffic of such devices is available.


# Chapter 25. Conclusion

## 25.1 Summary of the project

The project designed, trained and delivered a two-stage deep learning intrusion detection system for network traffic of connected devices, together with a web application that applies it to uploaded files and to captured packets. An autoencoder with a bottleneck of eight neurons, trained only on benign records of the CICIoT2023 dataset, decides whether a record is normal or anomalous. A classifier with three hidden layers, trained on the 34 original labels of the dataset, names one of eight categories for the anomalous records. A record that the autoencoder flags and the classifier calls benign is kept as an unclassified anomaly for review.

The data were prepared with a documented procedure. Of 7,845,673 records, 5,439,207 distinct and unambiguous feature vectors remained after the removal of duplicates and conflicts, and they were divided into training, validation and test partitions. Twenty-five of the 46 columns were kept as model inputs, namely those that a window of captured packets can reproduce. Both models were trained in a cloud notebook and exported as one verifiable bundle that runs on the processor of a laptop.

The application is a Flask server with a SQLite database and pages of plain HTML, CSS and JavaScript. It offers registration and sign-in, offline prediction for CSV files, live monitoring with conversations and windows of ten packets, limits learned from the monitored network, a dashboard, a detection history with the evidence for every record, alerts in the browser, a page with the evaluation results, and a test environment of simulated devices and attacks.

## 25.2 Major contributions

1. A complete and reproducible implementation of the two-stage architecture that the client specified, from the dataset to a running application.
2. A measured account of what the two-stage rule gains and costs against a classifier alone on the same test records.
3. The identification and removal of a column of the dataset that reveals the class label, and the honest reporting of the lower benchmark results that follow.
4. A measurement of the gap between benchmark-trained models and captured traffic, with its causes, and a working remedy in the form of limits learned per pair of devices.
5. A test environment that allows the whole live path to be demonstrated on one computer without industrial hardware.
6. An application that stores the evidence behind each prediction and separates benchmark results, offline analysis, simulated traffic and live capture throughout.

## 25.3 Experimental findings

On 815,882 held-out test records the two-stage system reached a binary accuracy of 98.09 per cent, reported 6.65 per cent of the benign records as attacks and left 1.75 per cent of the attack records without an attack report. The classifier alone reported 16.62 per cent of the benign records as attacks and missed 0.62 per cent of the attacks. Over eight categories the two-stage system reached 85.71 per cent accuracy and a macro F1 score of 0.621. Flooding and Mirai traffic were recognised well. Reconnaissance, man-in-the-middle, web and brute force attacks were recognised at rates around one half, and denial of service was frequently confused with distributed denial of service.

On captured traffic the threshold of the dataset was not usable: all normal windows of the simulated devices were flagged. With limits learned in three minutes, 221 of 223 normal windows were judged normal in the documented run and all 90 windows of a simulated attacker were flagged, while the category names given to these windows were mostly not the expected ones. Inference took about 15 ms per record on the project laptop.

## 25.4 Achievement of the client objectives

Table 25.1 states for each objective of the client the extent to which it was achieved.

**Table 25.1** Extent to which the objectives of the client were achieved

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

Appendix C gives the complete traceability of the requirements.

## 25.5 Practical significance

The project shows that a small autoencoder and a small classifier are sufficient to detect the loud attack types of a public dataset on ordinary hardware, and it shows with equal clarity where such a system stops: at quiet attack types, at the step from the benchmark to a real network, and at the naming of attacks in traffic that differs from the training data. For students the value of the work lies in having every stage in a form that can be run, inspected and questioned. For a practitioner the transferable results are the two-stage rule with its third outcome, the learning of limits per pair of devices, and the practice of storing the evidence behind each alert.

The system is a detection aid for laboratories, teaching and small test networks. It is not a validated protection system for an industrial plant, and it should not be presented as one until the validation in an authorised IIoT test network has been carried out.


# Chapter 26. References and Bibliography

## 26.1 Notes on the references

The entries are formatted in the IEEE style and are numbered by subject: the dataset, background on industrial networks, foundations of intrusion detection, deep learning, related detection methods, datasets, studies on CICIoT2023 and the software used. The IEEE style numbers references in the order of their first citation in the text. If the college requires this strictly, or prescribes another style, the entries must be renumbered or reformatted when the final report is assembled.

Every entry was checked on 13 December 2026 against the page of its publisher, the page of its digital object identifier or the official website of the software. Only these pages and the abstracts were consulted for this document. The complete texts of the papers were not read, and the statements made about a paper in Chapter 4 are limited to what its abstract or publisher page says. Students must read the papers they cite before submitting the report (Appendix D). The record of the search is stored in `evidence/literature-search-results.json`.

## 26.2 References

[1] E. C. P. Neto, S. Dadkhah, R. Ferreira, A. Zohourian, R. Lu, and A. A. Ghorbani, "CICIoT2023: A real-time dataset and benchmark for large-scale attacks in IoT environment," *Sensors*, vol. 23, no. 13, Art. no. 5941, 2023, doi: 10.3390/s23135941.

[2] Canadian Institute for Cybersecurity, "CIC IoT dataset 2023," University of New Brunswick. [Online]. Available: https://www.unb.ca/cic/datasets/iotdataset-2023.html (accessed 13 December 2026).

[3] E. Sisinni, A. Saifullah, S. Han, U. Jennehag, and M. Gidlund, "Industrial Internet of Things: Challenges, opportunities, and directions," *IEEE Transactions on Industrial Informatics*, vol. 14, no. 11, pp. 4724-4734, 2018, doi: 10.1109/TII.2018.2852491.

[4] H. Boyes, B. Hallaq, J. Cunningham, and T. Watson, "The industrial internet of things (IIoT): An analysis framework," *Computers in Industry*, vol. 101, pp. 1-12, 2018, doi: 10.1016/j.compind.2018.04.015.

[5] K. Stouffer, M. Pease, C. Tang, T. Zimmerman, V. Pillitteri, S. Lightman, A. Hahn, S. Saravia, A. Sherule, and M. Thompson, *Guide to Operational Technology (OT) Security*, NIST Special Publication 800-82, Revision 3, National Institute of Standards and Technology, 2023, doi: 10.6028/NIST.SP.800-82r3.

[6] K. Scarfone and P. Mell, *Guide to Intrusion Detection and Prevention Systems (IDPS)*, NIST Special Publication 800-94, National Institute of Standards and Technology, 2007, doi: 10.6028/NIST.SP.800-94.

[7] D. E. Denning, "An intrusion-detection model," *IEEE Transactions on Software Engineering*, vol. SE-13, no. 2, pp. 222-232, 1987, doi: 10.1109/TSE.1987.232894.

[8] M. Roesch, "Snort: Lightweight intrusion detection for networks," in *Proceedings of the 13th USENIX Conference on System Administration (LISA)*, 1999, pp. 229-238.

[9] V. Chandola, A. Banerjee, and V. Kumar, "Anomaly detection: A survey," *ACM Computing Surveys*, vol. 41, no. 3, Art. no. 15, 2009, doi: 10.1145/1541880.1541882.

[10] R. Sommer and V. Paxson, "Outside the closed world: On using machine learning for network intrusion detection," in *Proceedings of the IEEE Symposium on Security and Privacy*, 2010, pp. 305-316, doi: 10.1109/SP.2010.25.

[11] A. L. Buczak and E. Guven, "A survey of data mining and machine learning methods for cyber security intrusion detection," *IEEE Communications Surveys and Tutorials*, vol. 18, no. 2, pp. 1153-1176, 2016, doi: 10.1109/COMST.2015.2494502.

[12] D. Arp, E. Quiring, F. Pendlebury, A. Warnecke, F. Pierazzi, C. Wressnegger, L. Cavallaro, and K. Rieck, "Dos and don'ts of machine learning in computer security," in *Proceedings of the 31st USENIX Security Symposium*, 2022, pp. 3971-3988. [Online]. Available: https://www.usenix.org/conference/usenixsecurity22/presentation/arp

[13] G. E. Hinton and R. R. Salakhutdinov, "Reducing the dimensionality of data with neural networks," *Science*, vol. 313, no. 5786, pp. 504-507, 2006, doi: 10.1126/science.1127647.

[14] D. E. Rumelhart, G. E. Hinton, and R. J. Williams, "Learning representations by back-propagating errors," *Nature*, vol. 323, pp. 533-536, 1986, doi: 10.1038/323533a0.

[15] D. P. Kingma and J. Ba, "Adam: A method for stochastic optimization," in *International Conference on Learning Representations (ICLR)*, 2015. [Online]. Available: https://arxiv.org/abs/1412.6980

[16] N. Srivastava, G. Hinton, A. Krizhevsky, I. Sutskever, and R. Salakhutdinov, "Dropout: A simple way to prevent neural networks from overfitting," *Journal of Machine Learning Research*, vol. 15, no. 56, pp. 1929-1958, 2014. [Online]. Available: https://jmlr.org/papers/v15/srivastava14a.html

[17] I. Goodfellow, Y. Bengio, and A. Courville, *Deep Learning*. Cambridge, MA, USA: MIT Press, 2016, ISBN 9780262035613. [Online]. Available: https://www.deeplearningbook.org

[18] M. Sakurada and T. Yairi, "Anomaly detection using autoencoders with nonlinear dimensionality reduction," in *Proceedings of the MLSDA 2014 2nd Workshop on Machine Learning for Sensory Data Analysis*, 2014, p. 4, doi: 10.1145/2689746.2689747.

[19] A. Javaid, Q. Niyaz, W. Sun, and M. Alam, "A deep learning approach for network intrusion detection system," in *Proceedings of the 9th EAI International Conference on Bio-inspired Information and Communications Technologies (BICT)*, 2016, pp. 21-26, doi: 10.4108/eai.3-12-2015.2262516.

[20] Y. Mirsky, T. Doitshman, Y. Elovici, and A. Shabtai, "Kitsune: An ensemble of autoencoders for online network intrusion detection," in *Network and Distributed System Security Symposium (NDSS)*, 2018, doi: 10.14722/ndss.2018.23204.

[21] Y. Meidan, M. Bohadana, Y. Mathov, Y. Mirsky, A. Shabtai, D. Breitenbacher, and Y. Elovici, "N-BaIoT: Network-based detection of IoT botnet attacks using deep autoencoders," *IEEE Pervasive Computing*, vol. 17, no. 3, pp. 12-22, 2018, doi: 10.1109/MPRV.2018.03367731.

[22] N. Shone, T. N. Ngoc, V. D. Phai, and Q. Shi, "A deep learning approach to network intrusion detection," *IEEE Transactions on Emerging Topics in Computational Intelligence*, vol. 2, no. 1, pp. 41-50, 2018, doi: 10.1109/TETCI.2017.2772792.

[23] R. Vinayakumar, M. Alazab, K. P. Soman, P. Poornachandran, A. Al-Nemrat, and S. Venkatraman, "Deep learning approach for intelligent intrusion detection system," *IEEE Access*, vol. 7, pp. 41525-41550, 2019, doi: 10.1109/ACCESS.2019.2895334.

[24] I. Sharafaldin, A. H. Lashkari, and A. A. Ghorbani, "Toward generating a new intrusion detection dataset and intrusion traffic characterization," in *Proceedings of the 4th International Conference on Information Systems Security and Privacy (ICISSP)*, 2018, pp. 108-116, doi: 10.5220/0006639801080116.

[25] N. Koroniotis, N. Moustafa, E. Sitnikova, and B. Turnbull, "Towards the development of realistic botnet dataset in the Internet of Things for network forensic analytics: Bot-IoT dataset," *Future Generation Computer Systems*, vol. 100, pp. 779-796, 2019, doi: 10.1016/j.future.2019.05.041.

[26] M. A. Ferrag, O. Friha, D. Hamouda, L. Maglaras, and H. Janicke, "Edge-IIoTset: A new comprehensive realistic cyber security dataset of IoT and IIoT applications for centralized and federated learning," *IEEE Access*, vol. 10, pp. 40281-40306, 2022, doi: 10.1109/ACCESS.2022.3165809.

[27] M. Al-Hawawreh, E. Sitnikova, and N. Aboutorab, "X-IIoTID: A connectivity-agnostic and device-agnostic intrusion data set for Industrial Internet of Things," *IEEE Internet of Things Journal*, vol. 9, no. 5, pp. 3962-3977, 2022, doi: 10.1109/JIOT.2021.3102056.

[28] F. L. Becerra-Suarez, V. A. Tuesta-Monteza, H. I. Mejia-Cabrera, and J. Arcila-Diaz, "Performance evaluation of deep learning models for classifying cybersecurity attacks in IoT networks," *Informatics*, vol. 11, no. 2, Art. no. 32, 2024, doi: 10.3390/informatics11020032.

[29] S. Yaras and M. Dener, "IoT-based intrusion detection system using new hybrid deep learning algorithm," *Electronics*, vol. 13, no. 6, Art. no. 1053, 2024, doi: 10.3390/electronics13061053.

[30] S.-M. Tseng, Y.-Q. Wang, and Y.-C. Wang, "Multi-class intrusion detection based on transformer for IoT networks using CIC-IoT-2023 dataset," *Future Internet*, vol. 16, no. 8, Art. no. 284, 2024, doi: 10.3390/fi16080284.

[31] M. Abadi *et al.*, "TensorFlow: A system for large-scale machine learning," in *Proceedings of the 12th USENIX Symposium on Operating Systems Design and Implementation (OSDI)*, 2016, pp. 265-283.

[32] F. Chollet *et al.*, "Keras." [Online]. Available: https://keras.io (accessed 13 December 2026).

[33] F. Pedregosa *et al.*, "Scikit-learn: Machine learning in Python," *Journal of Machine Learning Research*, vol. 12, pp. 2825-2830, 2011.

[34] C. R. Harris *et al.*, "Array programming with NumPy," *Nature*, vol. 585, pp. 357-362, 2020, doi: 10.1038/s41586-020-2649-2.

[35] W. McKinney, "Data structures for statistical computing in Python," in *Proceedings of the 9th Python in Science Conference*, 2010, pp. 51-56.

[36] Pallets, "Flask documentation." [Online]. Available: https://flask.palletsprojects.com (accessed 13 December 2026).

[37] Pylons Project, "Waitress documentation." [Online]. Available: https://docs.pylonsproject.org/projects/waitress/ (accessed 13 December 2026).

[38] Scapy community, "Scapy: Packet crafting for Python." [Online]. Available: https://scapy.net (accessed 13 December 2026).

[39] Nmap Project, "Npcap: Packet capture library for Windows." [Online]. Available: https://npcap.com (accessed 13 December 2026).

[40] SQLite Consortium, "SQLite." [Online]. Available: https://www.sqlite.org (accessed 13 December 2026).

[41] Chart.js contributors, "Chart.js." [Online]. Available: https://www.chartjs.org (accessed 13 December 2026).

## 26.3 Attribution of reused software and resources

The source code of the project was written for the project. No source code of third parties was found inside the modules of the backend, the simulator, the training code or the page scripts. The external resources that are part of the project folder or are installed as packages are listed in Table 26.1.

**Table 26.1** External software and resources used by the project

| Resource | Use in the project | Form | Licence note found in the project |
|---|---|---|---|
| Chart.js 4.4.7 [41] | Charts of the pages | One file in `frontend/assets/vendor` | The file carries the notice "Released under the MIT License" |
| Fonts Chakra Petch, JetBrains Mono and Share Tech Mono | Text of the pages | WOFF2 files in `frontend/assets/fonts` | The stylesheet describes them as self-hosted fonts under the SIL Open Font License |
| TensorFlow and Keras [31], [32] | Models | Python packages | Not stored in the project |
| NumPy, pandas, scikit-learn, joblib [33], [34], [35] | Data handling and scaler | Python packages | Not stored in the project |
| Flask and Waitress [36], [37] | Web application and server | Python packages | Not stored in the project |
| Scapy [38] and Npcap [39] | Packet capture | Python package and Windows driver | Not stored in the project; the licence terms of Npcap must be checked for the intended use |
| SQLite [40] | Database | Part of Python | Not stored in the project |
| CICIoT2023 [1], [2] | Training and evaluation data | Used in the cloud notebook; not stored in the project | The terms of the dataset and of the copy on Kaggle must be checked (Appendix D) |

The diagrams of this document were drawn with Mermaid 10.9.3 from the source files in `diagrams/src`, and the graphs of the training run with Matplotlib in the notebook. The project folder itself contains no licence file; a licence should be chosen before the repository is published (Appendix D).


# Chapter 27. Viva Preparation

## 27.1 How to use this guide

This chapter contains 91 questions that evaluators may ask in a viva examination, with answers in plain language. The answers use the actual numbers of the project, so they agree with the report and with what the application shows. They are meant to be understood and then given in the student's own words; an examiner notices a memorised sentence at once. Each answer names the idea first and the detail second, which is also the best order when speaking. Where an answer admits a weakness, it should be given exactly as openly: every limitation in this chapter is documented in the report, and an honest answer about a limit is stronger than a claim that an examiner can disprove.

## 27.2 Project fundamentals

**Q1. What does the project do, in one minute?**

It detects suspicious network traffic of connected devices and shows it in a web application. Traffic is described by 25 numbers per small group of packets. An autoencoder decides whether a record is normal or anomalous. Only anomalous records go to a neural network classifier, which names one of eight categories. The application analyses uploaded CSV files and packets captured live, stores every result, raises alerts and lets the operator inspect the evidence.

**Q2. Why is the model called hybrid or two-stage?**

Because two different models are combined in sequence. The first, an autoencoder, is trained without attack labels and answers the question normal or anomalous. The second, a classifier, is trained with labels and answers the question which category. The client document calls the combination the hybrid model; the code calls it the two-stage system.

**Q3. Is this an intrusion detection system or an intrusion prevention system?**

A detection system. It receives a copy of the packets, analyses them and reports. It never blocks, drops or delays traffic, and it changes no firewall rule. A prevention system would sit in the path of the traffic and stop it.

**Q4. What are the eight categories?**

BENIGN, RECON, DOS, DDOS, MITM, MALWARE, WEB and BRUTEFORCE. They group the 34 labels of the dataset. MITM is the group that the dataset calls spoofing, and MALWARE is the group that the dataset calls Mirai.

**Q5. What are the three possible outcomes for a record?**

Normal: the reconstruction error is at or below the threshold, the category is BENIGN and the classifier is not run. Suspected intrusion: the error is above the threshold and the classifier names an attack category. Unclassified anomaly requiring investigation: the error is above the threshold and the classifier says BENIGN, so the two models disagree and a person should look.

**Q6. What is your own contribution? The dataset and the libraries already existed.**

The dataset, TensorFlow, Flask and Scapy are tools. Our work is the system built with them: the data preparation with removal of duplicates and of a column that reveals the label, the two models and the rule that joins them, the selection of the autoencoder and its threshold, the live feature extraction, the limits learned from the monitored network, the test environment, the application and the measurements that show where the system works and where it does not.

**Q7. Who is the intended user?**

An operator of a small network or laboratory who wants to see whether the traffic of the devices looks unusual, and students or evaluators who want to study how each prediction was made.

## 27.3 IIoT and cybersecurity

**Q8. What is the difference between IoT and IIoT?**

IoT is the connection of everyday devices to networks. IIoT is the use of connected sensors, controllers and machines in industry. The technology is similar. The difference lies in the consequences: a failure in industry can stop production or endanger people, so reliability and safety come first.

**Q9. Why are IIoT networks difficult to protect?**

Many devices are small and cannot run security software, they stay in service for many years, they often use protocols designed without security, and they cannot be restarted or updated at will. An attacker who reaches the network finds many weak devices.

**Q10. What is the difference between signature based and anomaly based detection?**

A signature based system compares traffic with stored descriptions of known attacks. It is precise for known attacks and blind to new ones. An anomaly based system learns what normal looks like and reports deviations. It can notice new behaviour and produces more false alarms. Our first stage is anomaly based and our second stage is a classifier of known categories.

**Q11. Explain DoS, DDoS, reconnaissance and man-in-the-middle in one sentence each.**

A denial of service attack floods a target from one source so that it cannot serve legitimate requests. A distributed denial of service attack does the same from many sources. Reconnaissance is the scanning of a network to find devices, open ports and weaknesses. In a man-in-the-middle attack the attacker places himself between two devices, for example by ARP or DNS spoofing, and can read or change their traffic.

**Q12. What are a false positive and a false negative, and which is worse?**

A false positive is benign traffic reported as an attack. A false negative is an attack that is not reported. Which is worse depends on the situation. Many false positives make the operator ignore alarms. A false negative lets an attack pass. Our two-stage system has fewer false positives and more false negatives than the classifier alone.

**Q13. Can your system detect a sensor that sends a wrong temperature?**

No. It analyses how devices communicate, such as packet rate, packet size, protocol and flags. It never reads the content of a packet. A wrong value inside a normal looking packet does not change these statistics.

## 27.4 Networking, packet capture and feature extraction

**Q14. What is a packet, and what are header and payload?**

A packet is a small unit of data sent over a network. The header carries control information such as source and destination address, protocol, ports and flags. The payload carries the content. Our application uses header fields and the length of the packet only.

**Q15. What is the difference between TCP and UDP?**

TCP sets up a connection, numbers the data and repeats lost parts, so it is reliable. UDP sends single messages without a connection and without repetition, so it is faster and less reliable. In the test environment the sensor, the controller and the panel use TCP and the camera uses UDP.

**Q16. What are TCP flags?**

Single bits in the TCP header that control a connection. SYN opens it, ACK acknowledges data, PSH asks for immediate delivery, FIN closes it and RST aborts it. A port scan produces many SYN packets and many RST answers, which is why flags are useful features.

**Q17. How does the application capture packets?**

With the Python library Scapy. Its AsyncSniffer receives packets in a background thread through the capture driver of the operating system, which is Npcap on Windows and libpcap on Linux. The filter accepts IPv4 and ARP packets and leaves out the web traffic of the application itself.

**Q18. Which permissions does capture need?**

On Linux root rights or the capability CAP_NET_RAW. On Windows the driver Npcap must be installed. In addition the server must be started with IIOT_CAPTURE_AUTHORIZED set to true; without it every start request is refused. This setting exists so that nobody monitors a network by accident.

**Q19. What is a window, and why ten packets?**

A window is a group of at most ten packets of one pair of addresses, or fewer if five seconds pass. One window gives one feature record. The published dataset averages its features over windows of 10 or 100 packets, and the project uses 10. The size is a setting.

**Q20. Why do you group packets per pair of addresses?**

On a real network the packets of many devices arrive mixed. Ten consecutive packets could belong to five different devices, and their statistics would describe nothing. Grouping by the two addresses gives windows that belong to one conversation and can be attributed to one device.

**Q21. Name some features and how they are computed.**

Rate is the number of packets divided by the time between the first and the last packet. Tot sum, Min, Max, AVG and Std are the sum, smallest, largest, mean and standard deviation of the packet lengths in bytes. TCP, UDP and ICMP are the shares of packets of these protocols. HTTP, HTTPS and DNS are the shares of packets on ports 80, 443 and 53. The flag columns say whether a flag occurs in the window. Duration is, despite its name, the mean time-to-live value.

**Q22. The dataset has 46 columns. Why does the model use 25?**

A column was kept only if a window of captured packets can reproduce it, because the same model must judge live traffic. Eleven columns cannot be reproduced, six repeat other columns or are functions of them, five are constant or nearly constant, and one, IAT, follows the class label.

**Q23. What was wrong with the column IAT?**

Its values in our dataset copy depend on the class label and not on the spacing of the packets. A model that reads it can recognise the class from this column alone. Our earlier models did so and reached 98 per cent accuracy, and on live traffic they never judged a window normal. Removing the column lowered the benchmark accuracy to 85.7 per cent and made the model honest.

**Q24. Do the live features match the training features exactly?**

No, and we say so. Names, order and preprocessing are identical. In a comparison with the published files on one capture file, 18 of the 25 features matched exactly and 7 differed: the protocol type, five flag columns and the standard deviation. The application labels live predictions as experimental for this reason.

**Q25. What are learned limits?**

With the threshold of the dataset every normal window of our test traffic was flagged. So the application watches the network for three minutes after a capture starts and records the reconstruction errors of each pair of devices. Each pair then receives its own limit: one and a half times the 99th percentile of its errors, and never less than the threshold of the bundle. A window is an anomaly when its error is above the limit of its pair.

**Q26. What is the danger of learned limits?**

Normal now means similar to the traffic during learning. If an attack is running during learning, it is learned as normal. A device whose ordinary traffic already has very high errors gets a high limit, and an attack from it may be missed. A device that was not present during learning has no limit and is judged strictly.

## 27.5 Dataset and preprocessing

**Q27. Which dataset did you use and how large is it?**

CICIoT2023 of the Canadian Institute for Cybersecurity, recorded with 105 IoT devices and 33 attacks. We used a copy from Kaggle with 7,845,673 records in three CSV files, 46 numerical columns and one label column with 34 values. After cleaning, 5,439,207 records remained.

**Q28. The project is about IIoT. Why an IoT dataset?**

The client specified this dataset. It was recorded in an IoT laboratory, not in an industrial plant, and we state this as a limitation. The attack types, flooding, scanning, spoofing and brute force, also occur in industrial networks, but industrial protocols are not represented.

**Q29. How did you handle duplicates, and why before splitting the data?**

Two records are duplicates when their 25 model features are exactly equal. We keep one of each; about 2.39 million records were dropped. This must happen before the split. Otherwise copies of the same record would be in the training and in the test partition, and the test would measure memory instead of learning.

**Q30. What is a conflicting record?**

A feature vector that occurs with two or more different labels. No model can label it correctly from its features. We removed 18,982 such vectors.

**Q31. How did you split the data?**

70 per cent for training, 15 for validation and 15 for testing, with the seed 42, stratified by category so that each partition has the same class shares. Training fits the models, validation chooses the threshold and the best epoch, and the test partition is used once for the final results.

**Q32. What is data leakage and how did you prevent it?**

Leakage means that information which would not be available in real use, or information from the test data, influences the model. We removed duplicates before the split, fitted the scaler on training data only, chose the threshold and the best epoch on validation data, used the test partition only once and removed the column that reveals the label. One weakness remains: records of the same capture session can be in different partitions, because the files carry no session information.

**Q33. How are the features scaled?**

In two steps. First each value x becomes sign(x) times the natural logarithm of one plus its absolute value. This pulls in the very large values. Then a StandardScaler subtracts the training mean and divides by the training standard deviation. For example, a rate of 1137.7 becomes 7.04 after the logarithm and 0.89 after scaling.

**Q34. Why must the same scaler be used at inference?**

The network learned from numbers scaled with one particular mean and standard deviation. If new records were scaled differently, the same traffic would give different numbers and the predictions would be meaningless. The fitted scaler and the list of feature names are therefore stored in the bundle and loaded by the application.

**Q35. How did you handle class imbalance?**

The data were not changed. During the training of the classifier every batch is drawn class by class, and a class with n records receives a share proportional to the square root of n. Rare classes thus appear in every batch. The category WEB rises from 0.07 to 1.49 per cent of the training examples. We also select the model by macro F1, which gives every category the same weight.

## 27.6 Autoencoder

**Q36. What is an autoencoder?**

A neural network trained to reproduce its input through a narrow middle layer. The encoder compresses the record, the middle layer holds the compressed code, and the decoder rebuilds the record. The difference between input and output is the reconstruction error.

**Q37. What is the architecture of your autoencoder?**

25 inputs, dense layers of 32, 16 and 8 neurons in the encoder, 16 and 32 in the decoder, and an output layer of 25 neurons. The hidden layers use ReLU and the output layer is linear. It has 3,009 parameters.

**Q38. Why is it trained on benign records only?**

So that it learns what normal traffic looks like. It then rebuilds normal records well and others badly, without ever being told what an attack is. This is what allows a decision that does not depend on a list of known attacks.

**Q39. How is the reconstruction error computed?**

For each of the 25 features the squared difference between input and reconstruction is divided by the typical squared error of that feature on benign training records, with a lower limit of 0.001. The 25 ratios are averaged. A value of 1 means the record was rebuilt as badly as an average benign record.

**Q40. How was the threshold chosen, and what is it?**

On the validation partition. Every distinct error value was tried as a threshold, and the one with the highest balanced accuracy was frozen: the mean of the share of benign records below it and the detection rate averaged over the seven attack categories. The value is 0.7122.

**Q41. Why did the training log show several runs of 150 epochs?**

Because four autoencoder designs are trained and compared: bottlenecks of 8, 4 and 16 neurons, and one with noise added to the inputs. The one that separates benign records from each attack category best on validation data is selected, which was the bottleneck of 8.

**Q42. The bottleneck of 16 had the lowest loss. Why was it not selected?**

A lower loss means better reconstruction of benign records. A larger network also reconstructs attack records better, so their errors move closer to the benign ones. We want the largest difference between normal and abnormal, not the smallest error. The bottleneck of 16 had the lowest loss and the weakest separation.

**Q43. Which loss function, optimiser and stopping rule were used?**

Mean squared error, the optimiser Adam with a learning rate of 0.001 that is halved when the validation loss stops improving, batches of 256 records, at most 150 epochs, and early stopping after 10 epochs without improvement with the best weights restored.

**Q44. What are the weaknesses of your autoencoder?**

It flags 17.9 per cent of the benign test records, and it releases about half of the records of reconnaissance, man-in-the-middle, web and brute force attacks as normal, because they resemble benign traffic in our 25 statistics. It also describes the benign traffic of the dataset and not of every network.

## 27.7 Artificial neural network

**Q45. What is the architecture of the classifier?**

25 inputs, three dense hidden layers of 256, 128 and 64 neurons with ReLU, dropout of 0.2 after the first two, and an output layer of 34 neurons with softmax. Two fixed layers then add the 34 label probabilities into 8 category probabilities. It has 50,290 parameters, of which 50,018 are trained.

**Q46. Why 34 outputs when you report eight categories?**

The network is trained on the original labels of the dataset, which are a finer target. A fixed layer adds the probabilities of the labels that belong to the same category. For example, the probability of DOS is the sum of the probabilities of the four DoS labels.

**Q47. What does softmax do?**

It converts the raw outputs of the last layer into values between 0 and 1 that add up to 1, so they can be read as probabilities. Each output is its exponential divided by the sum of all exponentials.

**Q48. What is backpropagation?**

The method by which the network learns. After a forward pass the loss measures the error. Backpropagation computes how much each weight contributed to it, from the last layer back to the first, and the optimiser changes each weight slightly in the direction that reduces the loss.

**Q49. What is dropout and why is it used?**

During training a dropout layer sets a random 20 per cent of its inputs to zero. The network cannot rely on single neurons and generalises better. At inference dropout is switched off.

**Q50. What is the confidence, and does a high confidence mean the prediction is correct?**

The confidence is the probability the classifier gave to the category it chose. It shows how strongly the network prefers that category. It is not the probability of being right. Among our stored test records one DOS record was classified as DDOS with 85.8 per cent confidence. The probabilities were not calibrated.

**Q51. Why is the training accuracy lower than the validation accuracy?**

The two are measured on different mixtures. Training batches are class-balanced and contain many more records of the difficult small classes, and dropout is active. Validation uses the natural mixture, dominated by easy classes, without dropout. It is not a sign of an error.

**Q52. Why a simple dense network and not a CNN, an LSTM or a graph network?**

Each record is a fixed list of 25 statistics without spatial or temporal structure, for which a dense network is the natural choice. The client specified an autoencoder and an ANN and excluded graph networks. The project rules also ask for a model that students can explain.

## 27.8 Hybrid inference

**Q53. Walk through what happens to one record.**

The 25 columns are checked and the values validated. They are transformed and scaled. The autoencoder rebuilds them and the reconstruction error is computed. If the error is not above the threshold, the record is stored as normal with the category BENIGN. Otherwise the classifier computes eight probabilities; the highest gives the category and the confidence. If that category is BENIGN the record is stored as an unclassified anomaly, otherwise as a suspected intrusion.

**Q54. What happens when the autoencoder says anomaly and the classifier says benign?**

The record stays an anomaly and is stored as an unclassified anomaly requiring investigation. We do not let either model overrule the other. On the test data this concerned 3,777 records, among them 777 real attacks that would otherwise have been lost.

**Q55. What happens when an attack passes the autoencoder as normal?**

It is stored as normal, the classifier never sees it and no alert is raised. This happened to 12,998 attack records of the test partition, 1.65 per cent. The classifier alone would have reported 8,917 of them. This is the measured cost of the two-stage rule.

**Q56. Then why not run the classifier on every record?**

The client specified that only anomalous traffic is passed to the classifier. The rule also has a benefit: the classifier alone reports 16.6 per cent of benign records as attacks, the two-stage system 6.65 per cent. On a network with mostly benign traffic this difference decides whether the alarms are usable.

**Q57. Which is better, the classifier alone or the two-stage system?**

Neither in every respect. The two-stage system has far fewer false alarms. The classifier alone misses fewer attacks and has slightly higher accuracy over eight categories, 86.15 against 85.71 per cent. We report both.

## 27.9 Evaluation metrics and results

**Q58. Define accuracy, precision, recall and F1.**

Accuracy is the share of all records judged correctly. Precision is the share of reported attacks that are real. Recall is the share of real attacks that were reported. F1 is the harmonic mean of precision and recall and is high only when both are high.

**Q59. Why is accuracy not enough?**

Our test partition is 96.7 per cent attacks. A system that calls everything an attack would have 96.7 per cent accuracy and would be useless. Accuracy rewards the large classes. We therefore report the false positive rate, the false negative rate and the macro F1.

**Q60. What are your main results?**

On 815,882 held-out records the two-stage system has a binary accuracy of 98.09 per cent, a false positive rate of 6.65 per cent and a false negative rate of 1.75 per cent. Over eight categories the accuracy is 85.71 per cent and the macro F1 is 0.621. These are development results on a benchmark with a row-level split.

**Q61. What is macro F1 and why do you use it?**

The plain average of the F1 scores of the eight categories. Every category counts equally, however small it is. It exposes weak small categories that the accuracy hides.

**Q62. What does your confusion matrix show?**

The diagonal is strong for DDOS, DOS and MALWARE. The largest errors are DOS predicted as DDOS and the reverse, which are 84.8 per cent of all errors. The first column shows attacks that ended as BENIGN, mainly from the four weak categories.

**Q63. Why are DOS and DDOS confused?**

They are the same flooding techniques from one source or from many. A record is a statistic over a few packets without addresses, so the number of sources is hardly visible. The earlier model separated them only through the column that reveals the label.

**Q64. What is the ROC AUC?**

The ROC curve plots recall against the false positive rate for every possible threshold. The area under it is 1.0 for a perfect score and 0.5 for a useless one. Our autoencoder reaches 0.983. A high area does not guarantee a good result at the one threshold that is finally used.

**Q65. Published papers report 99 per cent on this dataset. Why is yours lower?**

Three decisions lower our score and make it more realistic. We remove duplicates before splitting. We do not use 21 columns, among them the one that follows the label. And the two-stage rule releases some attacks before classification. With the earlier model that used all columns we also reached 98 per cent. We did not examine how the published studies prepared their data.

**Q66. How fast is the system?**

Both stages together need about 15 ms for one record on our laptop with two cores and no graphics processor, and the time hardly grows for larger batches. The models are not the bottleneck. Under flooding traffic the capture of packets falls behind.

## 27.10 Application, database, alerts and testing

**Q67. What is the technology stack?**

Python with Flask for the backend, Waitress as web server, SQLite as database, TensorFlow and Keras for the models, scikit-learn for the scaler, Scapy for capture, and plain HTML, CSS and JavaScript with Chart.js for the pages.

**Q68. How do the pages get new data?**

By polling. The dashboard asks the server every 5 seconds, the monitoring page every 2 seconds and the detection page every 6 seconds. There is no push connection.

**Q69. Which tables does the database have?**

Three. Users, batches and detections. A user creates batches. A batch is one uploaded file or one captured window and contains detections. A detection stores the status, category, reconstruction error, threshold, confidence, addresses, protocol, time and the complete prediction as JSON.

**Q70. How are passwords protected?**

They are stored as salted hashes, never in clear text. The session is a signed cookie that lasts 8 hours or 30 days. After five failed sign-ins the user name and address are locked for 60 seconds, and the error message does not reveal whether a user exists.

**Q71. How do you know the model files were not changed or damaged?**

A manifest stores a SHA-256 checksum of every file of the bundle. The application recomputes them when it loads the bundle and refuses it on a mismatch. The bundle also contains 31 test records with their expected outputs, which our local installation reproduced.

**Q72. How is an uploaded CSV file validated?**

The file name must end in csv, the file may have at most 64 MB and 200,000 rows, all 25 feature columns must be present once, and every value must be a finite number. The whole file is validated before anything is stored. An error names the row and the feature.

**Q73. How are alerts generated and where are they stored?**

The open page remembers the highest record number it has seen. When a refresh brings newer records with the status ANOMALY, it shows a banner, a toast message and an entry in the notification bell. The alerts are kept in the browser. The detections themselves are stored in the database.

**Q74. Is there acknowledgement or resolution of alerts?**

No. The banner can be dismissed and the notifications can be marked as read. Acknowledgement by a named user, a status and notification by e-mail are not implemented and are listed as future work.

**Q75. What does the dashboard figure 'Detected attack events' mean?**

Many records can belong to one attack. Suspected attacks of the same category from the same source are grouped into one event as long as no more than 60 seconds lie between consecutive records. So the figure counts episodes, not records.

**Q76. What is the difference between the evaluation page and the dashboard?**

The evaluation page shows how often the models were right on labelled test data. The dashboard counts what the detector said about traffic without labels. An anomaly rate on the dashboard is not an accuracy.

**Q77. How was the software tested?**

With 139 automated tests in 12 files, all of which passed on 13 December 2026, with a check that the installed models reproduce their 31 stored records, and with one documented run of the complete application in a browser using the test environment.

**Q78. Where were the models trained, and why not on the laptop?**

In a cloud notebook that runs on Google Colab and Kaggle. The dataset has 7.8 million records, and the laptop has two cores and under 6 GB of memory. The cloud session provides a graphics processor. The laptop only loads the finished models.

**Q79. Does the application need the internet or a graphics processor?**

No. After installation everything runs locally on the processor. The chart library and the fonts are stored in the project, and the cloud notebook is not needed while the application runs.

## 27.11 Demonstration

**Q80. Are the devices in your demonstration real?**

No. They are simulated by small programs with their own loopback addresses on the same computer. Their packets are genuine TCP and UDP packets and are captured by the same code as a real adapter, but their content is random and no industrial hardware is involved.

**Q81. Why is everything flagged during the first three minutes?**

During the learning period the windows are still judged against the threshold from the dataset, which does not fit this traffic. After three minutes each pair of devices has its own limit and normal traffic is judged normal. In our run 221 of 223 windows were then normal.

**Q82. The simulated port scan is shown as DOS. Why?**

The detection was reliable: all 90 windows of the attacker were flagged. The category name is approximate. The classifier learned the port scans of the dataset, made with other tools on other devices, and a burst of short connection attempts looks like a flood to it. We state this openly.

**Q83. How do you know that a live detection is correct?**

For live traffic there is no ground truth, so we never claim correctness. In the test environment we only know which device sends the simulated attack. For the uploaded sample file the true categories are known and can be compared row by row.

**Q84. Could you connect a real camera or controller?**

The application does not connect to devices. It captures packets on a network adapter of its computer. Any device whose IPv4 traffic passes that adapter appears automatically as a device card. To see traffic between other devices, the monitoring computer must be their gateway or receive a mirror port of the switch. We did not test this with industrial devices.

**Q85. What happens if someone starts a capture on a network without permission?**

The server refuses every start request unless it was started with the authorisation setting. That setting is the responsibility of the person who runs the server. Capturing traffic of a network without permission is not allowed, and our demonstration uses loopback traffic only.

## 27.12 Originality, limitations and future work

**Q86. Is the code copied from somewhere?**

No third-party source code is inside our modules. We use libraries as installed packages, the chart library as one file under the MIT licence, and three fonts under an open licence. The dataset is public and is cited.

**Q87. What are the main limitations of your project?**

The dataset is from an IoT laboratory, not from industry. Four attack categories are detected at rates around one half. Seven live features differ from the dataset. The evaluation uses a row-level split. The system was never tested with real IIoT devices. Alerts exist only in the browser.

**Q88. Is the system ready for a factory?**

No. It is a working detection aid for laboratories, teaching and small test networks. Before industrial use it would need validation in an authorised IIoT test network, a capture path that keeps up with heavy traffic, user roles and server-side alert management.

**Q89. What is the most important thing you learned?**

That a high accuracy on a benchmark does not mean a model works on a real network. Our first models had 98 per cent accuracy and never judged a live window normal, because they relied on a column that does not exist in reality and because local traffic differs from the dataset. Measuring this gap and building a remedy taught us more than the accuracy figure.

**Q90. What would you do next?**

First, validate the system in an authorised test network with real devices. Second, compute the training features from the packet files of the dataset with our own extractor, so that training and live monitoring use exactly the same representation. Third, evaluate with whole capture sessions held out, and add alert management on the server.

**Q91. If the autoencoder misses half of the reconnaissance attacks, what is the use of the system?**

It detects the loud attacks, flooding and Mirai, almost completely, and these are the attacks that threaten the availability of devices. For the quiet attacks it is not reliable, and we say so. A real installation would combine it with other measures. Knowing precisely what a tool cannot do is part of using it responsibly.


# Appendix A. Dataset Feature Dictionary

## A.1 Reading the dictionary

Table A.1 lists the 46 numerical columns of the dataset in the order of the CSV files. All columns are numbers and are read by the project as 32-bit floating point values; the target is the text column `label` with 34 values (Table 8.2). The table has the following columns.

1. **Description** is the short description published by the authors of the dataset [1], as stored in `training/config.py` and in the feature schema of the model bundle.
2. **Unit** is given where the project verified it or where it follows from the audited values. "Not verified" means that the project could not establish the unit. The ranges of the removed columns were not audited.
3. **Purpose** states in one phrase what the column tells a detector. These phrases are explanations written for this document and are not taken from the dataset paper.
4. **Use** states whether the installed bundle `final-03` reads the column, with its position in the input vector, or the recorded reason for its removal.

Section 8.6 lists the columns whose actual values differ from what their names suggest, and Section 13.7 gives the exact computation of the 25 model inputs in the live extractor.

## A.2 Dictionary

**Table A.1** Feature dictionary of the 46 dataset columns

| No. | Column | Description published with the dataset | Unit | Purpose for detection | Use in the installed models |
|---|---|---|---|---|---|
| 1 | `flow_duration` | Packet flow duration | seconds, by observation | Length of the window in time | Removed: not reproducible from a packet window |
| 2 | `Header_Length` | Header length | not verified | Size of the packet headers | Removed: not reproducible from a packet window |
| 3 | `Protocol Type` | Numeric protocol code | protocol number | Which transport protocol dominates the window | Model input 1 |
| 4 | `Duration` | IP time to live | hops (time to live) | Distance and operating system of the sender; verified to be the time-to-live field | Model input 2 |
| 5 | `Rate` | Flow packet rate | packets per second | Intensity of the traffic; floods have very high rates | Model input 3 |
| 6 | `Srate` | Outbound packet rate | packets per second | Intensity in the outbound direction | Removed: repeats Rate |
| 7 | `Drate` | Inbound packet rate | packets per second | Intensity in the inbound direction | Removed: nearly constant in the training data |
| 8 | `fin_flag_number` | TCP FIN flag value | 0 to 1 | Closing of connections | Model input 4 |
| 9 | `syn_flag_number` | TCP SYN flag value | 0 to 1 | Opening of connections; scans and SYN floods raise it | Model input 5 |
| 10 | `rst_flag_number` | TCP RST flag value | 0 to 1 | Refused or aborted connections; scans raise it | Model input 6 |
| 11 | `psh_flag_number` | TCP PSH flag value | 0 to 1 | Delivery of application data | Model input 7 |
| 12 | `ack_flag_number` | TCP ACK flag value | 0 to 1 | Acknowledged, established traffic | Model input 8 |
| 13 | `ece_flag_number` | TCP ECE flag value | 0 to 1 | Congestion notification | Removed: nearly constant in the training data |
| 14 | `cwr_flag_number` | TCP CWR flag value | 0 to 1 | Congestion notification | Removed: nearly constant in the training data |
| 15 | `ack_count` | Count of packets with TCP ACK set | packets | Number of acknowledging packets | Removed: not reproducible from a packet window |
| 16 | `syn_count` | Count of packets with TCP SYN set | packets | Number of connection attempts | Removed: not reproducible from a packet window |
| 17 | `fin_count` | Count of packets with TCP FIN set | packets | Number of closing packets | Removed: not reproducible from a packet window |
| 18 | `urg_count` | Count of packets with TCP URG set | packets | Number of urgent packets | Removed: not reproducible from a packet window |
| 19 | `rst_count` | Count of packets with TCP RST set | packets | Number of reset packets | Removed: not reproducible from a packet window |
| 20 | `HTTP` | Indicator for HTTP | 0 to 1 | Web traffic on port 80 | Model input 9 |
| 21 | `HTTPS` | Indicator for HTTPS | 0 to 1 | Encrypted web traffic on port 443 | Model input 10 |
| 22 | `DNS` | Indicator for DNS | 0 to 1 | Name lookups on port 53 | Model input 11 |
| 23 | `Telnet` | Indicator for Telnet | 0 to 1 | Remote terminal on port 23 | Removed: constant in the training data |
| 24 | `SMTP` | Indicator for SMTP | 0 to 1 | Mail transfer on port 25 | Model input 12 |
| 25 | `SSH` | Indicator for SSH | 0 to 1 | Secure shell on port 22 | Model input 13 |
| 26 | `IRC` | Indicator for IRC | 0 to 1 | Chat protocol on port 6667 | Removed: constant in the training data |
| 27 | `TCP` | Indicator for TCP | 0 to 1 | Share of TCP traffic | Model input 14 |
| 28 | `UDP` | Indicator for UDP | 0 to 1 | Share of UDP traffic | Model input 15 |
| 29 | `DHCP` | Indicator for DHCP | 0 to 1 | Address assignment on ports 67 and 68 | Model input 16 |
| 30 | `ARP` | Indicator for ARP | 0 to 1 | Address resolution; spoofing raises it | Model input 17 |
| 31 | `ICMP` | Indicator for ICMP | 0 to 1 | Control messages; ping floods raise it | Model input 18 |
| 32 | `IPv` | Indicator for IPv | 0 to 1 | Share of IP packets | Model input 19 |
| 33 | `LLC` | Indicator for LLC | 0 to 1 | Link layer indicator | Removed: repeats IPv |
| 34 | `Tot sum` | Sum of flow packet lengths | bytes | Volume of the window | Model input 20 |
| 35 | `Min` | Minimum flow packet length | bytes | Smallest packet | Model input 21 |
| 36 | `Max` | Maximum flow packet length | bytes | Largest packet | Model input 22 |
| 37 | `AVG` | Mean flow packet length | bytes | Typical packet size | Model input 23 |
| 38 | `Std` | Standard deviation of flow packet lengths | bytes | Variation of the packet size; floods of identical packets give 0 | Model input 24 |
| 39 | `Tot size` | Packet length | bytes | Packet length; equals the mean length in the live extractor | Model input 25 |
| 40 | `IAT` | Elapsed time since previous packet | not verified | Time between packets | Removed: follows the class label instead of the traffic |
| 41 | `Number` | Flow packet count | packets | Number of packets of the window | Removed: not reproducible from a packet window |
| 42 | `Magnitue` | Square root of summed directional mean packet lengths | derived from bytes | Combined mean packet size of both directions | Removed: function of AVG |
| 43 | `Radius` | Square root of summed directional packet-length variances | derived from bytes | Combined variation of packet size of both directions | Removed: function of Std |
| 44 | `Covariance` | Covariance of directional packet lengths | derived from bytes | Joint variation of the packet sizes of both directions | Removed: not reproducible from a packet window |
| 45 | `Variance` | Ratio of directional packet-length variances | ratio | Ratio of the variations of the two directions | Removed: not reproducible from a packet window |
| 46 | `Weight` | Product of incoming and outgoing packet counts | packets squared | Product of the packet counts of both directions | Removed: not reproducible from a packet window |

## A.3 Model input vector

The installed models receive the following 25 columns in exactly this order, which is stored in `feature_schema.json`: `Protocol Type`, `Duration`, `Rate`, `fin_flag_number`, `syn_flag_number`, `rst_flag_number`, `psh_flag_number`, `ack_flag_number`, `HTTP`, `HTTPS`, `DNS`, `SMTP`, `SSH`, `TCP`, `UDP`, `DHCP`, `ARP`, `ICMP`, `IPv`, `Tot sum`, `Min`, `Max`, `AVG`, `Std`, `Tot size`.

An uploaded CSV file must contain these 25 column names. It may contain the other 21 columns of the dataset and a label column; they are ignored. The optional columns `source_ip`, `destination_ip` and `protocol` are stored with the predictions when they are present.


# Appendix B. API Reference

## B.1 Conventions

All endpoints are served by the same server as the pages, by default at `http://127.0.0.1:5001`. Requests and responses use JSON unless a table states otherwise. Every endpoint except those of Table B.1 and the health request requires a session; without one the answer is status 401 with `{"error": "Authentication required."}`. Every error has the form `{"error": "message"}`. Requests that change data are refused with status 403 when their `Origin` or `Referer` header names another site. Times in JSON responses are UTC in ISO 8601 form; times in CSV exports are Indian Standard Time with the offset. The reference was written from `backend/routes/auth.py` and `backend/routes/api.py` of the documented copy.

## B.2 Authentication

**Table B.1** Authentication endpoints

| Endpoint | Method | Purpose | Request parameters | Response | Errors |
|---|---|---|---|---|---|
| `/api/auth/register` | POST | Create an account and sign in | JSON or form: `username` (3 to 32 letters, digits, underscores), `password` (at least 8 characters) | 201 with `ok`, `username`; session cookie | 400 invalid input or name taken; 403 self-registration disabled |
| `/api/auth/login` | POST | Start a session | `username`, `password`, optional `remember` (true extends the session to 30 days) | 200 with `ok`, `username`; session cookie | 401 invalid user name or password; 429 locked, with `Retry-After` |
| `/api/auth/logout` | POST | End the session | None | 200 with `ok` | None |
| `/api/auth/session` | GET | Ask whether a session exists | None | 200 with `authenticated`, `username` | 401 with `authenticated: false` |

## B.3 State of the server and the model

Table B.2 describes the three endpoints that report the state of the server and of the model bundle and that reload the bundle.

**Table B.2** State endpoints

| Endpoint | Method | Purpose | Request parameters | Response | Errors |
|---|---|---|---|---|---|
| `/api/health` | GET | Basic state; no session needed | None | `ok`, `models_available`, `registration_open`, `capture_authorized`, `capture_interface` (only for signed-in users), `monitor_running`, `simulator_enabled` | None |
| `/api/model/status` | GET | State of the model bundle | None | Loaded: `available: true`, `message`, `features`, `classes`, `threshold`, `attack_threshold`, `model_directory`. Not loaded: `available: false`, `message`, `model_directory` | None |
| `/api/model/reload` | POST | Try to load the bundle again after a failed attempt | None | Same as the status | None |

## B.4 Dashboard, file analysis and history

The endpoints behind the dashboard, the upload page and the history page are described in Table B.3.

**Table B.3** Dashboard, upload and history endpoints

| Endpoint | Method | Purpose | Request parameters | Response | Errors |
|---|---|---|---|---|---|
| `/api/dashboard` | GET | All figures of the dashboard for one selection | Query: `source` = `all`, `csv`, `live` or `simulated`; `range` = `1h`, `24h` or `all` | `summary` (total, normal, anomalous, attacks, unclassified, autoencoder_flagged, batches, anomaly_rate, attack_rate, last_detection), `categories`, `attack_categories`, `recent`, `recent_suspicious`, `activity` (bucket_seconds and buckets with start, normal, unclassified, attacks), `kpis` (devices, attack_source_devices, affected_device_count, affected_devices, records_by_source, attack_events, attack_events_by_type, attack_event_gap_seconds), `scope`, `monitor`, `model` | 400 unknown source or range |
| `/api/upload` | POST | Predict every row of a CSV file and store the result | Multipart form with the field `file`; name ending in `.csv`; at most 64 MB and 200,000 rows | 201 with `batch_id`, `rows`, `duration_ms`, `normal`, `anomalies`, `attacks`, `category_counts`, `preview` (first 100 predictions), `preview_truncated`, `filename` | 400 invalid file or values; 413 too large; 503 model bundle unavailable |
| `/api/batches/<id>/predictions.csv` | GET | Download all predictions of one batch | Path: batch identifier | CSV with id, detected_at, traffic_status, predicted_category, detection_status, reconstruction_error, threshold, confidence, source_ip, destination_ip, protocol, inference_ms | 404 no predictions for the batch |
| `/api/detections` | GET | Page through the stored detections, newest first | Query: `limit` (1 to 500, default 50), `offset`, `category`, `status` (`ANOMALY` or `NORMAL`) | `total` and `items`; each item holds the columns of the detection and `detail`, the complete prediction with the class probabilities | 400 invalid limit, offset or category |
| `/api/detections/export.csv` | GET | Export all detections that match the filters | Query: `category`, `status` | CSV file `attack_history.csv` with the same columns as the batch download | None |

## B.5 Live monitoring and learned limits

Table B.4 describes the seven endpoints for the capture and for the learned limits.

**Table B.4** Monitoring endpoints

| Endpoint | Method | Purpose | Request parameters | Response | Errors |
|---|---|---|---|---|---|
| `/api/monitoring/status` | GET | Everything the monitoring page shows | None | Capture state (`running`, `interface`, `interface_id`, `origin`, `packets_captured`, `windows_processed`, `last_window_at`, `last_error`, `started_at`), `recent` (latest 60 live detections), `stats` (window, anomalies, attacks), `traffic` (counters and series per device and protocol), `baseline` (state of learning and learned limits), `simulator` | None |
| `/api/monitoring/interfaces` | GET | List the interfaces that can be captured | None | `interfaces` (id, name, description, address, loopback) and `configured` | 503 capture library missing |
| `/api/monitoring/start` | POST | Start a capture | JSON: optional `interface` (identifier, name or description); otherwise the configured interface | 202 with the capture state | 403 capture not authorised; 400 unknown interface or already running; 503 model bundle unavailable |
| `/api/monitoring/stop` | POST | Stop the capture | None | 200 with the capture state | None |
| `/api/monitoring/baseline/learn` | POST | Start a learning period for the running capture | JSON: optional `seconds` (30 to 900, default 180) | 202 with the baseline state | 400 no capture running or invalid duration; 503 model bundle unavailable |
| `/api/monitoring/baseline/cancel` | POST | Cancel a running learning period; earlier limits stay | None | Baseline state | None |
| `/api/monitoring/baseline/forget` | POST | Delete the learned limits | None | Baseline state | None |

The baseline state has the fields `state` (`none`, `learning`, `active` or `stale`), `message`, `rule` (percentile 99, margin 1.5, minimum of 5 batches), `default_seconds`, `bundle_threshold`, `learning` (seconds, seconds_left, batches, conversations) and `learned` (learned_at, seconds, origin, interface, run_id and one entry per pair with batches, median, percentile, highest and limit).

## B.6 Test environment

The four endpoints of the test environment are given in Table B.5.

**Table B.5** Simulator endpoints (available only when `IIOT_SIMULATOR_ENABLED` is true)

| Endpoint | Method | Purpose | Request parameters | Response | Errors |
|---|---|---|---|---|---|
| `/api/simulator/start` | POST | Start the simulated devices | None | `enabled`, `running`, `started_at`, `devices` (name, address, role, description, messages_sent), `attack`, `attacks`, `errors` | 403 simulator disabled; 400 start failed |
| `/api/simulator/stop` | POST | Stop the simulated devices and any attack | None | As above | 403 simulator disabled |
| `/api/simulator/attack` | POST | Start a simulated attack | JSON: `kind` = `port_scan`, `udp_flood` or `connection_flood`; optional `source`, `target` (loopback addresses), `seconds` (default 15, at most 60) | As above, with the running `attack` and its `seconds_left` | 403 simulator disabled; 400 invalid attack, address or duration |
| `/api/simulator/attack/stop` | POST | Stop the running attack | None | As above | 403 simulator disabled |

## B.7 Evaluation results

Table B.6 describes the three endpoints that deliver the stored evaluation results, the graphs and the report file.

**Table B.6** Evaluation endpoints

| Endpoint | Method | Purpose | Request parameters | Response | Errors |
|---|---|---|---|---|---|
| `/api/evaluation` | GET | Stored results of the training run | None | `metrics` (autoencoder, ann, hybrid, as written by the notebook), `graphs` (name and address of every picture), `missing` (result files that were not found), `model_metadata`, `threshold` | None; missing files are listed, not replaced |
| `/api/graphs/<folder>/<file>` | GET | One graph picture | Path: `folder` = `graphs` or `dataset`; file name | PNG picture | 404 unknown graph |
| `/api/evaluation/report.csv` | GET | All stored metrics as one table | None | CSV with model, section, metric, value | 404 no metrics stored |

## B.8 Pages

The server also delivers the pages `/login`, `/register`, `/dashboard`, `/monitoring`, `/detection`, `/upload`, `/evaluation` and `/about`, the static files under `/assets`, and redirects `/` to the dashboard or the sign-in page and `/history` to `/detection`. A protected page redirects to `/login` without a session.


# Appendix C. Client Requirement Traceability Matrix

## C.1 Basis of the matrix

The requirement document of the client is not stored in the repository. The matrix is therefore based on `docs/client-requirements-review.md`, in which the project team recorded the twelve sections of that document on 11 December 2026, and its numbering follows the sections of the client document as that review gives them. The status of each requirement was established anew for this document from the source code, the installed bundle `final-03`, the automated tests and the documented run. Where the review states a different status, the difference is explained in Appendix E.

The status words are: **Met**, the requirement is implemented and evidence of its working exists; **Partly**, it works with the stated gap; **Deviation**, the implementation differs from the wording of the requirement; **Corrected**, the requirement was changed in agreement with the client; **Not met**, the requirement is open.

## C.2 Matrix

**Table C.1** Traceability of the client requirements

| Section | Client requirement | Implementation | Verification evidence | Status |
|---|---|---|---|---|
| 2.1 | CICIoT2023 is used for training and evaluation | Training notebook; `training/config.py` | Dataset files with checksums in `model_metadata.json`; Tables 8.1 and 8.6 | Met |
| 2.2 | Cleaning and preprocessing of the data | `prepare_data` in `training/utils.py`; `backend/detection/preprocessing.py` | Audit result (Table 8.6); automated tests of `tests/test_model_development.py` | Met |
| 2.3 | "71 numerical features" | The dataset has 46 numerical columns; the models read 25 | Audit of the files. The requirements review records that the client agreed on 11 December 2026 that 71 was a mistake; that correspondence is not in the repository | Corrected |
| 2.4 | Feature scaling | `compress_features`, `scale_features`; `scaler.joblib` | Table 9.4; `test_signed_log_transform_is_monotonic_and_defined_everywhere` | Met |
| 2.5 | Handling of class imbalance | `class_sampling_probabilities` in `training/utils.py` | Table 9.5; `test_class_sampling_shares_follow_the_balance_setting` | Met |
| 2.6 | Same feature names and order in training and testing | `feature_schema.json`; `align_features` | `test_reordered_features_ignore_metadata_and_labels` | Met |
| 3.1 | Stage 1: autoencoder trained on benign traffic; reconstruction error against an optimised threshold gives normal or anomaly | Notebook section 8; `reconstruction_errors`; `threshold.json` | Chapter 10; `tests/test_inference_rule.py` | Met |
| 3.2 | Stage 2: only anomalous traffic is passed to the ANN, which names the category | `hybrid_outputs` in `backend/detection/predictor.py` | `test_only_anomalous_rows_are_classified`; reproduction of the 31 stored records (Section 21.5) | Met |
| 3.3 | Confidence from the actual output probabilities of the model | `predict_batch` | Class probabilities stored with every detection; Figure 16.6 | Met |
| 3.4 | Classes BENIGN, RECON, DOS, DDOS, MITM, MALWARE, WEB, BRUTEFORCE | `class_mapping.json` | Table 8.2. MITM is the spoofing group and MALWARE the Mirai group of the dataset | Met |
| 4.1 | Capture from an authorised network or simulator | `packet_capture.py`, `live_monitor.py`, `simulator/network.py` | Documented run of the test environment; one capture on a wireless adapter | Partly: no IIoT test network |
| 4.2 | Extraction of flow features | `feature_extraction.py` | `test_window_features_are_finite_and_schema_ordered`; comparison of Section 13.9 | Partly: windows per pair of addresses; 7 of 25 values differ from the dataset |
| 4.3 | Same feature format as in training | `to_schema` | Section 13.9 | Partly: same names and order, values partly different |
| 4.4 | Same preprocessing and scaling | One `Predictor` for files and capture | Chapter 12 | Met |
| 4.5 to 4.8 | Autoencoder, threshold, ANN for anomalies, category | `hybrid_outputs` with one threshold per record; `local_baseline.py` | Documented run; `tests/test_local_baseline.py` | Met; the live threshold is a learned limit, an addition to the client document |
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
| 10 | Demonstration sequence of the client document | Chapter 23 | Documented run | Met in the test environment; the original step list was not available |
| 11.1 | Title unchanged; autoencoder and ANN; CICIoT2023; no graph network | Whole project | Source code | Met |
| 11.2 | No sample values shown as detection results | Pages and `DetectionService.evaluation` | `test_evaluation_reports_missing_outputs_without_inventing_metrics` | Met; old test detections should be cleared before a demonstration |
| 11.3 | No claim of real-time detection unless every part works | Page label "experimental live predictions" | Section 13.9 | Respected |
| 11.4 | Validation in an authorised IIoT test environment | None | None | Not met |

## C.3 Summary

Of the 45 requirements of Table C.1, 37 are met, some of them with a stated qualification, 4 are met partly, 2 are implemented with a deviation, 1 was corrected in agreement with the client, and 1 is not met.

The open and qualified points are the following.

1. **Validation in an authorised IIoT test environment (11.4)** has not been carried out. This also limits requirement 4.1.
2. **Agreement of live features with the training data (4.2 and 4.3)** is partial. The learned limits make the normal or anomalous decision usable for live traffic; the category names remain approximate.
3. **Two deviations in the pages (5.3 and 5.6)** should be confirmed by the client: detection and history are one page, and the model performance is shown on the evaluation page instead of the dashboard.
4. **Backup of the trained model (9.8).** The model files exist on the project computer. The archive of the run should be stored with the project, because version control does not contain the binary files.

## C.4 Functions added beyond the client document

The following functions are implemented although the recorded client requirements do not ask for them: limits learned from the monitored network, the test environment with simulated devices and attacks, the third outcome "unclassified anomaly", the unknown-attack test of the notebook, verification of the bundle by checksums, the restriction of the dashboard by source and period, counters and cards per device, and the dark theme.


# Appendix D. Information Required Before Final Submission

This appendix collects everything that could not be established from the project folder, and every decision that only the students, their guide or the client can take. Each point should be settled before the official report is submitted.

## D.1 Information that is missing

Table D.1 lists the information that is still missing, the reason why each item is needed and the person who can provide it.

**Table D.1** Missing information

| No. | Item | Why it is needed | Who can provide it |
|---|---|---|---|
| 1 | The original abstract and requirement document of the client | This documentation could only use the review written by the project team. The abstract of Chapter 1 was written from the implementation, not from the client's abstract | Client or project lead |
| 2 | Written record of the client's agreement that "71 features" was a mistake and that 46 is correct | The correction is reported in the review only | Client |
| 3 | Report format of the college: template, chapter order, citation style, page limits, font and margins | The chapters follow a common order; the college format takes precedence | Guide |
| 4 | Names and register numbers of the students, name of the guide, department, college, university and academic year; certificate, declaration and acknowledgement pages | Not present in the project folder; the front matter leaves them out | Students |
| 5 | Exact spelling of the title | The task states "Deep Learning Based"; the application, the README and the project rules write "Deep Learning-Based" | Guide or client |
| 6 | Address, publisher and licence terms of the dataset copy `himadri07/ciciot2023` on Kaggle, and how it was sampled from the full release | The copy is named in the notebook only; its page could not be verified for this document | Students |
| 7 | Terms of use of the original dataset and the citation its authors request | To be checked on the page of the institute [2] | Students |
| 8 | Evidence of the training platform: the executed notebook with its outputs, the kind of graphics processor and the total duration | The installed bundle records a Kaggle session. If the report names Google Colab, the output of a Colab run must be kept | Students |
| 9 | The archive of the run `final-03` | The three binary model files are excluded from version control; the archive is the only portable copy and was not found in the project folder | Project lead |
| 10 | Minimum hardware and memory use of the running application | Not measured; Table 6.3 lists only the machine that was used | Students, by measurement |
| 11 | Confirmation by the client of the two page deviations: merged Detection and History page; model performance on the evaluation page instead of the dashboard | Appendix C, requirements 5.3 and 5.6 | Client |
| 12 | Licence of the project repository | The folder contains no licence file | Project lead |
| 13 | Licence terms of Npcap for the intended use in the college | Not examined | Students |
| 14 | Which commit of the repository is submitted | The documented copy is commit `cd0c3b0` with uncommitted changes | Project lead |

## D.2 Work that remains to be done

**Table D.2** Open work

| No. | Task | Reason |
|---|---|---|
| 1 | Read every cited paper in full and adjust Chapter 4 where necessary | Only abstracts and publisher pages were consulted for this document |
| 2 | Check reference [19] against the paper: two indexes give different author orders and two digital object identifiers that differ in one digit. Check the page range of reference [18] | Bibliographic accuracy |
| 3 | Decide on the validation in an authorised IIoT test network: carry it out, or state its absence as a limitation in the report and in the viva | Requirement 11.4 of the client |
| 4 | Repeat the comparison of the live extractor with the published dataset files using the present code, and on more than one capture file | The stored result predates later corrections (Section 13.9) |
| 5 | Retake the screenshots if the pages are changed after 13 December 2026, 13:56 IST | The pages were being restyled by other tools while this document was written; Chapters 16 to 18 describe the frozen copy |
| 6 | Consider retaking the screenshots with an empty database | The present screenshots show the test data of the developers, among them a private network address of the development computer and addresses of internet hosts |
| 7 | Correct the About page or mention the defect | Section 15.2 |
| 8 | Bring the project documents listed in Table E.3 up to date | They still describe earlier states |
| 9 | Run the application once on Linux if the report claims Linux support as tested | Not executed for this document |
| 10 | Rewrite the text in the students' own words where the college requires it, and run the similarity check that the college prescribes | Academic integrity rules of the institution |
| 11 | Renumber the references in the order of first citation if the college requires strict IEEE numbering | Section 26.1 |

## D.3 Statements that must not be made without further evidence

1. That the system was validated on IIoT devices or in an industrial network.
2. That live feature extraction reproduces the training representation.
3. That the reported metrics hold for unseen capture sessions or for real networks.
4. That the category names for captured traffic are reliable.
5. That the system outperforms published methods on CICIoT2023.
6. That the models were trained on Google Colab, unless the output of such a run is kept.


# Appendix E. Documentation Verification Report

## E.1 Scope and method

This report states how the documentation was verified and what the verification found. The documentation was prepared on 13 December 2026 from the project folder at commit `cd0c3b0` with its uncommitted changes. No file of the application was changed. Everything that the documentation task created lies in the folder `docs/academic-report`.

Table E.1 states what was inspected and what was executed, and where the record of each activity is kept.

**Table E.1** What was inspected and what was executed

| Activity | Extent | Record |
|---|---|---|
| Reading of the project rules and specifications | `AGENTS.md`, `specs/constitution.md`, `specs/architecture.md`, `specs/model-development.md`, `docs/client-requirements-review.md` and the further files of `docs` | Appendix C and Table E.3 |
| Reading of the source code | All modules of `backend`, `simulator`, `training`, the page scripts and the tests | Chapters 9 to 18 name the functions |
| Reading of the model bundle and result files | The nine bundle files; `results/metrics`, `results/dataset`, `results/graphs`, `results/training_history` | `evidence/facts.json` |
| Automated tests | All 139 tests, executed once | `evidence/unit-tests-2026-12-13.log` |
| Verification of the installed bundle | 31 stored records reproduced with the predictor of the application | `evidence/worked-examples-final-03.json` |
| Numerical examples | Intermediate values of four stored records computed with the installed models | The same file; Chapters 9 to 12 |
| Run of the application | A frozen copy started on a spare port with a copy of the database; all pages opened in a browser; one complete run of the test environment with a simulated port scan | `evidence/test-environment-run-2026-12-13.json`, `evidence/application-snapshot.json`, `figures/screenshots` |
| Literature check | Every reference looked up on the page of its publisher or identifier | `evidence/literature-search-results.json` |
| Checks of the document | Numbering of figures and tables, existence of every picture, cross-references, search for dash characters and dash bullets | Section E.5 |

Three things were not done. The models were not trained again. No capture was made on an industrial network. The complete texts of the cited papers were not read.

## E.2 Result of the required checks

The documentation task named thirteen points that had to be verified before completion. Table E.2 gives the result for each of them.

**Table E.2** Verification of the thirteen required points

| No. | Check | Result | Remark |
|---|---|---|---|
| 1 | All original client requirements are accounted for | Yes, as far as they are recorded | The client document itself is not in the repository; Appendix C uses the review of 11 December 2026 |
| 2 | Every chapter represents the current implementation | Yes, for the frozen copy of 13 December 2026, 13:56 IST | The pages were being changed by other tools during the work; later changes are not covered |
| 3 | All model metrics come from genuine experimental results | Yes | Read from the result files of the run `final-03` and from the metadata of the bundle; nothing was recomputed by estimation |
| 4 | All diagrams match the implemented architecture | Yes | Drawn from the source code; the use case diagram was corrected after the reload button of the dashboard was found |
| 5 | All screenshots come from the actual application | Yes | Taken from the running frozen copy; cropped only |
| 6 | All charts have meaningful interpretations | Yes | Chapter 20 and Chapter 17 |
| 7 | All external references are genuine | Yes, at the level of bibliographic data | Checked against publisher pages; full texts not read; one entry needs a second look (Table D.2) |
| 8 | All known limitations are disclosed | Yes | Section 24.2 and the chapters it refers to |
| 9 | The installation instructions are accurate | Yes for Windows; not executed for Linux | The start on Windows was carried out several times for this document |
| 10 | No unsupported functionality is presented as completed | Yes | Alert lifecycle, replay of recorded traffic and validation on IIoT devices are marked as not implemented or not done |
| 11 | Technical terminology is consistent | Yes | Window, record, detection, flagged record, suspected intrusion, unclassified anomaly, learned limit; the user interface writes "analyzed" and "suspected attack", which are quoted as they appear |
| 12 | Prose contains no unnecessary dash punctuation | Yes | Section E.5 |
| 13 | The documentation is suitable as a reference for the college report | Yes, subject to Appendix D | Names, college format and the points of Appendix D must be added by the students |

## E.3 Contradictions between project documents and the implementation

The statements of existing project documents that are listed in Table E.3 do not agree with the source code or with the installed state. In every case this documentation follows the implementation. The documents themselves were not changed.

**Table E.3** Contradictions found

| No. | Document | What it states | What the implementation shows |
|---|---|---|---|
| 1 | `README.md`, status table | The bundle `final-02` is installed; held-out results of `final-02` | `backend/models/manifest.json` names the run `final-03`. Another paragraph of the same file already says so |
| 2 | `docs/client-requirements-review.md`, header | "No `final-03` run exists yet"; several statuses refer to `final-02` | `final-03` is installed and evaluated |
| 3 | The same review, dashboard requirement | Model performance metrics were added to the dashboard | The dashboard of the documented copy shows none; they are on the page Model Evaluation |
| 4 | The same review, demonstration requirement | Not met: normal traffic is not recognised as normal | With learned limits, normal simulated traffic is judged normal (Section 14.6) |
| 5 | The same review, simulator behaviour | A port scan is labelled RECON and a UDP flood MALWARE | With `final-03` the documented port scan was named DOS for 88 of 90 windows |
| 6 | `README.md` and `simulator/README.md` | Two buttons, "Start simulated devices" and then "Start capture" | One button "Start test" starts devices, capture and learning |
| 7 | `PROJECT_CONTEXT.md` | "all 73 tests" | 139 tests |
| 8 | `backend/detection/feature_extraction.py`, introductory text | The comparison with the published extractor is still open | A result of that comparison is stored in `results/dataset/feature_parity.json` |
| 9 | `results/dataset/feature_parity.csv` | The column `LLC` of the live extractor is 0 | The present code sets `LLC` equal to `IPv`; the stored comparison predates this correction |
| 10 | `results/metrics/decision_rule.json`, `operating_points.json`, `hard_gate_reference.json`; `results/dataset/live_feature_diagnosis.json` | Results of the runs `final-02` and `final-01` | They lie beside the results of `final-03` and are not marked as earlier results in their file names |
| 11 | `results/metrics/colab_latency.json` and the graph title "Colab CPU inference" | Name Google Colab | The run that exported the bundle recorded a Kaggle input directory |
| 12 | `backend/requirements.txt`, comment | The bundle was exported with Keras 3.15.1 and Python 3.13; Python 3.12 or 3.13 is required | The metadata of the bundle records Keras 3.13.2 for the export. The local environment runs Python 3.11.4 and passes all tests, and `run.ps1` accepts 3.11 to 3.13 |
| 13 | Training notebook, error message of the settings cell | Suggests installing TensorFlow 2.19.1 | The run used TensorFlow 2.21.0 |
| 14 | `README.md` | Live capture on Windows needs an administrator terminal | `docs/live-monitoring.md` records that loopback capture worked without administrator rights on the project laptop |
| 15 | About page and the last line printed by `backend.artifacts` | Start the application with `python -m backend.app` | That command starts the development server; the documented and recommended start is `python -m backend.serve` |
| 16 | Commit message of `cd0c3b0` | "commit the model files" | The three binary model files are excluded by `.gitignore` and are not part of the commit; only the six JSON files of the bundle are tracked |
| 17 | `specs/requirements.md`, `specs/plan.md`, `specs/tasks.md` | Named in the project rules as specification documents | The three files are empty |
| 18 | Title | "Deep Learning Based" in the documentation task | "Deep Learning-Based" in `AGENTS.md`, `README.md` and the About page |

In addition, the folder `backend/models/before-two-stage` holds three files of an earlier bundle, and the project folder holds the bundles of the runs `final-01` and `final-02`. They are not used by the application.

## E.4 Defects and weaknesses found in the application

The preparation of the document brought six findings about the application itself to light. Table E.4 lists them with their evidence and a suggested action.

**Table E.4** Findings in the application

| No. | Finding | Evidence | Suggested action |
|---|---|---|---|
| 1 | The About page is displayed without sidebar and top bar | `frontend/about.html` loads only `common.js`, and `mountShell` is called by the page scripts only; Figure 16.16 | Call `mountShell` for this page |
| 2 | Alerts are raised continuously during the learning period | Bell counter 11 after 25 seconds and 89 at the end of learning in the documented run | Hold back alerts while learning runs |
| 3 | Category names for captured traffic are approximate | 88 of 90 windows of a simulated port scan named DOS | State in the pages; align extractor and training data (Section 24.3) |
| 4 | Windows of an attack are stored late | Windows of the scan stored until 15 seconds after it ended | Faster capture path |
| 5 | The dashboard of the development database shows an anomaly rate near 98 per cent | Old test records | Empty database before a demonstration |
| 6 | The page scripts have no automated tests | Chapter 21 | Browser tests |

These findings were not corrected, because the documentation task did not permit changes to the application.

## E.5 Checks of the document itself

The following checks were run on the chapter and appendix files after writing.

1. **Figures.** The document contains 68 numbered figures: 22 diagrams, 18 graphs of the training run and 28 screenshots. The figures of every chapter are numbered consecutively, every picture file exists, and every figure is referred to by its number in the text.
2. **Tables.** The document contains 99 numbered tables, numbered consecutively within each chapter and appendix, and the list of abbreviations. Every numbered table is referred to by its number in the text.
3. **Equations.** 25 numbered equations.
4. **Dash characters.** No em dash and no en dash occurs in the text. No list uses a dash or an asterisk as a bullet. Hyphens occur inside compound words, in file names, in command lines, in page ranges of references and as minus signs in equations.
5. **References.** All 41 entries of the reference list are cited in the text.
6. **Cross-references.** Every reference to a figure, table, section, chapter or appendix points to an existing number, and every such reference was compared with the title of its target.
7. **Word document.** The Word file was built from the same sources, its tables of contents, figures and tables were updated in Microsoft Word, and the PDF file was exported from it. Pages of the PDF were inspected visually.

## E.6 Limits of this verification

The verification confirms that the documentation agrees with the files of the project and with one run of the application. It does not confirm the correctness of the training run itself beyond what its stored results and the reproduced fixture show, and it cannot confirm statements of the cited literature beyond their abstracts.

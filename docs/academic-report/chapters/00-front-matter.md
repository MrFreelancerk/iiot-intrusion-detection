# Deep Learning Based Anomaly Detection and Intrusion Identification in IIoT Networks

{subtitle} Academic project reference document

{subtitle} Technical documentation of the implemented application, prepared for the final year project report, presentation, demonstration and viva examination

{subtitle} State of the project folder documented: 13 December 2026, model bundle `final-03`

## About this document

This document describes the project as it exists in the project folder, not as it was first planned. Every figure quoted here was read from a file of the repository, from the output of the training run that produced the installed models, from a test that was executed while this document was prepared, or from a published source that is listed in Chapter 25. Where a number could not be found, the document says so and the open point is collected in Part C of the viva guide (`Viva-Guide.pdf`).

Three kinds of statement are kept apart throughout the text. A function is called **implemented** when its code exists in the repository. It is called **tested** when a recorded run exists, either an automated test or a run of the application itself. It is called **proposed** or **future work** when it does not exist yet. The requirement traceability matrix (`docs/requirements-traceability.md`) names the implementation and the verification evidence of every client requirement and gives its status.

The application was still being changed while this document was written. The page descriptions and screenshots therefore refer to one frozen copy of the working tree, taken on 13 December 2026 at 13:56 IST from commit `cd0c3b0` with its uncommitted changes. The file list and checksums of that copy are stored in `evidence/application-snapshot.json`. If the pages are changed afterwards, Chapters 16 to 18 and the screenshots have to be brought up to date before the report is submitted.

The chapters follow the order of a college project report. Each chapter is also kept as a separate Markdown file in the `chapters` folder so that students can copy the content into the format their college prescribes. Diagrams are stored as PNG and SVG files together with their Mermaid sources.

## Contents

[[TOC]]

## List of figures

[[LOF]]

## List of tables

[[LOT]]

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

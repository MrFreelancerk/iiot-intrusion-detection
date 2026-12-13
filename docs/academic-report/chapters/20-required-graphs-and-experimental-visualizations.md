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

![Figure 20.1 Distribution of the reconstruction error on the test partition](../figures/graphs/reconstruction_errors.png)

**Figure 20.1, reconstruction error distribution.** The horizontal axis is the logarithm of one plus the reconstruction error; the logarithm is needed because the errors range from nearly 0 to several hundred thousand. The vertical axis is the number of test records per interval. The blue outline shows the benign records and the orange outline the attack records. Observation: the benign records are concentrated at the left edge, below about 1 on this axis. The attack records form several separate groups, at roughly 1.8, 2.6, 5.6, 6.2 and 7.5 on the axis, which correspond to errors of roughly 5, 12, 270, 490 and 1,800. Interpretation: most attacks are rebuilt far worse than benign traffic, which is the basis of the first stage. A part of the orange outline, however, lies at the far left and overlaps the benign records; these are the attacks that no threshold can separate.

![Figure 20.2 Reconstruction error distribution with the frozen threshold](../figures/graphs/threshold.png)

**Figure 20.2, anomaly threshold.** The graph repeats Figure 20.1 and adds the frozen threshold as a dashed vertical line. The threshold 0.7122 lies at 0.538 on the logarithmic axis. Records to the right of the line are anomalies. Observation: the line cuts through the benign group. Of the benign test records, 17.87 per cent lie to its right, and 12,998 attack records lie to its left. Interpretation: the threshold is a compromise, and Table 10.5 shows what other positions of the line would cost.

![Figure 20.3 Decision of the autoencoder on the test partition](../figures/graphs/normal_anomaly.png)

**Figure 20.3, normal and anomalous traffic.** Two bars show how many test records the autoencoder judged normal and anomalous. The vertical axis is the number of records. Observation: 34,974 records are normal and 780,908 anomalous. Interpretation: the proportion reflects the test partition, which consists of 96.7 per cent attack records. It is not what a real network would show, where normal traffic dominates.

## 20.4 Graphs of the classification

![Figure 20.4 Confusion matrix of the two-stage system over eight categories](../figures/graphs/hybrid_confusion_matrix.png)

**Figure 20.4, confusion matrix of the two-stage system.** The rows are the true categories and the columns the predicted categories; each cell holds the number of test records, and darker cells hold more records. Observation: the diagonal dominates for DDOS (503,865), DOS (104,213) and MALWARE (56,664). The two largest cells outside the diagonal are DOS predicted as DDOS (65,899) and DDOS predicted as DOS (32,970). The first column shows the attack records that ended as BENIGN, for example 5,866 of the MITM records. Interpretation: Section 19.6. The numbers of the figure are those of Table 19.5.

![Figure 20.5 Confusion matrix of the classifier alone over eight categories](../figures/graphs/ann_confusion_matrix.png)

**Figure 20.5, confusion matrix of the classifier alone.** The layout is the same. Observation: compared with Figure 20.4, the first column is smaller for the attack rows, for example 2,659 MITM records instead of 5,866, because no record is released by an autoencoder. In return the first row shows more benign records assigned to attack categories: 2,280 to RECON, 1,539 to MITM and 623 to WEB. The confusion between DOS and DDOS is the same in both figures.

![Figure 20.6 Precision, recall and F1 score per category for the classifier alone and for the two-stage system](../figures/graphs/class_wise_scores.png)

**Figure 20.6, class-wise scores.** The upper panel, titled ANN, shows the classifier alone and the lower panel, titled HYBRID, the two-stage system. The horizontal axis lists the eight categories; the vertical axis is the score from 0 to 1; the three bars of each category are precision, recall and F1. Observation: MALWARE reaches nearly 1.0 in all three scores in both panels. WEB has the lowest precision, and BRUTEFORCE combines a high precision with a recall below 0.2. In the lower panel the recall bars of RECON, MITM and WEB are shorter than in the upper panel. The values are those of Table 19.4.

![Figure 20.7 Categories predicted by the two-stage system on the test partition](../figures/graphs/predicted_categories.png)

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

![Figure 20.8 ROC curves of the classifier, one category against all others](../figures/graphs/ann_roc.png)

**Figure 20.8, ROC curves.** The horizontal axis is the false positive rate and the vertical axis the true positive rate, both from 0 to 1. Each line belongs to one category against all others, and the legend gives the area under each curve. The dashed diagonal is the line of a useless score. Observation: six curves rise almost vertically at the left edge, with areas from 0.992 to 1.000. The curves of DOS (0.918) and DDOS (0.939) bend more slowly, which is the confusion of these two categories seen from another angle. Interpretation: Section 19.7 explains why these high areas do not contradict the low recall of the small categories.

![Figure 20.9 Accuracy, macro F1 and weighted F1 of the three systems in the binary task](../figures/graphs/binary_comparison.png)

**Figure 20.9, model performance comparison.** Three groups of bars stand for the autoencoder alone, the classifier alone (labelled ann) and the two-stage system (labelled hybrid), all on identical test records for the decision between attack and benign. The vertical axis is the score from 0 to 1; the bars are accuracy, macro F1 and weighted F1. Observation: accuracy and weighted F1 are close to 0.98 for all three systems and cannot distinguish them. The macro F1, which gives the small benign class the same weight as the attack class, differs: 0.850, 0.911 and 0.876. The values are those of Table 19.1. The graph does not show the false positive rate, in which the two-stage system is best; Table 19.1 must be read with it.

![Figure 20.10 Highest class probability of the classifier for all test records](../figures/graphs/ann_confidence.png)

**Figure 20.10, confidence distribution.** The horizontal axis is the highest of the eight category probabilities that the classifier assigned to a record, from 0 to 1, and the vertical axis the number of test records. The graph was computed by running the classifier on all test records. Observation: almost no record has a highest probability below 0.5. The tallest bar is the last one, just below 1.0, with roughly 288,000 records, about one third of the partition. The remaining records are spread between 0.5 and 0.97. Interpretation: the classifier is very sure about one third of the records, which are mainly the flooding and Mirai records that it also classifies correctly. The broad middle range belongs largely to the decision between DOS and DDOS. The graph shows how confident the classifier is, not how often it is right; the two were not compared in a calibration analysis.

## 20.5 Real-time visualisations

The real-time graphs are produced by the browser from the stored detections and from the counters of the capture, and they change every two seconds while a capture runs. They cannot be stored as result files of the training run. The figures listed here were taken during the documented run of the test environment and show simulated devices; no such figure exists for an industrial network, because no capture on such a network was made.

**Visualisation 13, real-time network monitoring.** Figures 14.3 to 14.6 show the monitoring page during learning, during normal operation and during a simulated port scan. The chart "Packets per second by device" has the time of the last five minutes on the horizontal axis and packets per second on the vertical axis, with one line per device. The chart "Protocol mix over time" stacks the packets per second by protocol. Observation in Figure 14.5: when the scan starts, the line of the gateway rises to about 35 packets per second and the stacked protocol chart rises to about 80 packets per second, almost all of it TCP.

**Visualisation 14, detection event timeline.** Figure 17.4 shows the reconstruction error of the latest 60 windows, divided by their thresholds, over the processing time. The chart "Traffic breakdown over time" in Figure 14.5 shows the same windows as stacked bars per second by outcome. Observation: in Figure 17.4 the windows of the scan form a row of red squares about a thousand times above the threshold between 14:04:55 and 14:05:02, and the normal windows lie between 0 and 1. The dashboard chart "Suspicious activity trend" (Figure 17.1) is the corresponding timeline over several days, with one bar per hour.

## 20.6 Inference time

![Figure 20.11 Median inference time per batch in the cloud notebook](../figures/graphs/inference_time.png)

![Figure 20.12 Median inference time per batch on the project laptop](../figures/graphs/local_cpu_inference_time.png)

**Figures 20.11 and 20.12, inference time.** The horizontal axis lists the classifier (ann), the autoencoder and the two-stage system (hybrid). The vertical axis is the median time for one batch in milliseconds. The two bars of each group are two batch sizes: 1 and 256 records in the cloud measurement, 1 and 31 records on the laptop, where 31 held-out records were available. Observation: each model alone needs 6.6 to 8.8 ms per batch, the two stages together 13.2 to 15.9 ms, and the batch size changes the time only slightly. Interpretation: Section 19.10. The title of Figure 20.11 says "Colab CPU inference"; the title is fixed in the notebook and does not identify the cloud service of the run.

## 20.7 Unknown-attack test

![Figure 20.13 Share of the test records of a withheld attack category that was noticed](../figures/graphs/unknown_attack_detection.png)

**Figure 20.13, unknown-attack test.** Each bar belongs to one attack category that was left out of the training of the classifier. The vertical axis is the share of the test records of that category. The blue part is the share that the autoencoder marked as anomalous and the classifier assigned to a category it knows; the orange part is the share that was marked anomalous and left unclassified. The short black line above a bar is the share that the classifier alone reported as an attack. Observation: the bars of DOS, DDOS and MALWARE reach almost 1.0. The bars of RECON, MITM, WEB and BRUTEFORCE end between 0.44 and 0.56, and for these four the black line lies above the bar. Interpretation: Section 19.9. The values are those of Table 19.8.

## 20.8 Visualisations that are not available

Every required visualisation could be supplied. Two qualifications apply. The real-time visualisations 13 and 14 show simulated devices only; a version for a real IIoT network needs a capture in an authorised test network, which has not been made. A calibration graph that compares the confidence of the classifier with its accuracy was not required and does not exist; it could be generated from the stored test predictions of the run.

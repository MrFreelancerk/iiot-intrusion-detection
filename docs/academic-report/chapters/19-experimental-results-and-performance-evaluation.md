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

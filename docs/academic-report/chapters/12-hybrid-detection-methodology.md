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

Five automated tests of the development test suite (Chapter 21) check this function: records that the autoencoder calls normal never reach the classifier, only anomalous records are classified, an error equal to the threshold is normal, the optional attack threshold can only remove attack labels, and an empty batch is rejected.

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

# Chapter 9. Data Preprocessing

## 9.1 Overview

Preprocessing turns the CSV files of Chapter 8 into three numerical arrays for training, validation and testing, and it fixes the transformations that every later record must pass through. The operations are implemented in the training notebook, and the part that is needed at inference is repeated identically in `backend/detection/preprocessing.py`. During development an automated test compared the shared definitions of the notebook with the Python modules, so that the copies could not drift apart unnoticed.

Table 9.1 lists the preprocessing operations in the order of their application and names the place of their implementation.

**Table 9.1** Preprocessing operations and where they are implemented

| Step | Operation | Implemented in |
|---|---|---|
| 1 | Check the columns: every required feature present once, label column present | `align_features` in `backend/detection/preprocessing.py`; audit section of the notebook |
| 2 | Parse the values as numbers and detect missing, non-numeric, infinite and overflowing values | `numeric_features` |
| 3 | Remove invalid records, exclude conflicting vectors, keep one record of every other feature vector | `prepare_data` in the notebook (section 7) |
| 4 | Encode the labels: 34 original labels and 8 categories as whole numbers in a fixed order | Configuration cell of the notebook, `class_mapping.json` |
| 5 | Select the 25 model features in a fixed order | `FEATURES` and `REMOVED_FEATURES` in the configuration cell of the notebook |
| 6 | Divide the records into training, validation and test partitions | `split_indices` in the notebook (section 7) |
| 7 | Transform every value with the signed logarithm | `compress_features` |
| 8 | Standardise with a scaler fitted on the training partition | `scale_features`; file `scaler.joblib` |
| 9 | Draw class-balanced batches for the training of the classifier | `class_sampling_probabilities` and `model_dataset` in the notebook (section 9) |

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

The installed models read 25 of the 46 columns. A column was kept only if a window of captured packets can reproduce its value, because the same models must also judge live traffic. Table 9.3 lists the 21 removed columns with the reason recorded for each in the configuration cell of the notebook and in the feature schema of the bundle.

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

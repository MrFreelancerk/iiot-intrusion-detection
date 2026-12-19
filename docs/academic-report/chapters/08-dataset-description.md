# Chapter 8. Dataset Description

## 8.1 Origin and purpose of CICIoT2023

CICIoT2023 is a public dataset of network traffic that was recorded by the Canadian Institute for Cybersecurity of the University of New Brunswick [1], [2]. Its authors built a laboratory network of 105 IoT devices and carried out 33 attacks, which they arranged in seven groups: distributed denial of service, denial of service, reconnaissance, web-based attacks, brute force, spoofing and Mirai. The attacks were executed by IoT devices against other IoT devices. The purpose of the dataset is to support the development and comparison of intrusion detection methods for IoT environments on a large and realistic collection of traffic [1].

The dataset is published in two forms: the captured packets, and CSV files in which every row describes a group of consecutive packets by numerical features. This project uses the CSV form. The rows do not contain addresses, port numbers or packet contents, only statistics and indicators.

The client specified this dataset for the project. It was recorded in an IoT laboratory and not in an industrial plant, and the project uses it as its source of traffic for the IIoT detection task. This substitution is a limitation and is stated again in Chapter 23.

## 8.2 The subset used in this project

The project did not download the complete release. The training notebook obtains a copy that a third party published on the Kaggle platform under the name `himadri07/ciciot2023`, and the audit of the notebook recorded the files it found. Table 8.1 lists them. The copy is a sample of the complete release; how its publisher selected the rows is not documented in the project, and the address and licence of the copy could not be verified for this document (Part C of the viva guide, `Viva-Guide.pdf`).

**Table 8.1** Files of the dataset copy used for training

| File | Records | Size in bytes |
|---|---|---|
| `CICIOT23/train/train.csv` | 5,491,971 | 1,623,446,296 |
| `CICIOT23/test/test.csv` | 1,176,851 | 347,958,926 |
| `CICIOT23/validation/validation.csv` | 1,176,851 | 347,921,865 |
| Total | 7,845,673 | 2,319,327,087 |

The division into three files by the publisher of the copy was not used. The notebook reads all three files, removes duplicates across them and creates its own division (Chapter 9). Every file was fingerprinted with a SHA-256 checksum, which is stored in the metadata of the model bundle, so that the exact input of the training run can be identified later.

Each record has 46 numerical columns and one text column named `label`, which is the target variable. The feature dictionary (`docs/feature-dictionary.md`) lists all 46 columns. The installed models read 25 of them (Section 9.5).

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

![Figure 8.1 Number of records per original label in the dataset copy](../figures/graphs/class_distribution.png)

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

The short descriptions of the columns in the feature dictionary (`docs/feature-dictionary.md`) are those published by the authors of the dataset [1]. The project examined the actual values and found that some columns behave differently from what their names suggest. The findings were established on the records of the dataset copy, on the statistics of the training scaler and, for one capture file, by running the published packet files through the extractor of the project and comparing the result with the published CSV (Section 13.9).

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

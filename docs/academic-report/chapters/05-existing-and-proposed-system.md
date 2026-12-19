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

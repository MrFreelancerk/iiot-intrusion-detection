# Part B. Questions and Answers

## B.1 How to use this guide

This part contains 101 questions that evaluators may ask in a viva examination, with answers in plain language. The answers use the actual numbers of the project, so they agree with the report and with what the application shows. They are meant to be understood and then given in the student's own words; an examiner notices a memorised sentence at once. Each answer names the idea first and the detail second, which is also the best order when speaking. Where an answer admits a weakness, it should be given exactly as openly: every limitation in this part is documented in the report, and an honest answer about a limit is stronger than a claim that an examiner can disprove.

## B.2 Project fundamentals

**Q1. What does the project do, in one minute?**

It detects suspicious network traffic of connected devices and shows it in a web application. Traffic is described by 25 numbers per small group of packets. An autoencoder decides whether a record is normal or anomalous. Only anomalous records go to a neural network classifier, which names one of eight categories. The application analyses uploaded CSV files and packets captured live, stores every result, raises alerts and lets the operator inspect the evidence.

**Q2. Why is the model called hybrid or two-stage?**

Because two different models are combined in sequence. The first, an autoencoder, is trained without attack labels and answers the question normal or anomalous. The second, a classifier, is trained with labels and answers the question which category. The client document calls the combination the hybrid model; the code calls it the two-stage system.

**Q3. Is this an intrusion detection system or an intrusion prevention system?**

A detection system. It receives a copy of the packets, analyses them and reports. It never blocks, drops or delays traffic, and it changes no firewall rule. A prevention system would sit in the path of the traffic and stop it.

**Q4. What are the eight categories?**

BENIGN, RECON, DOS, DDOS, MITM, MALWARE, WEB and BRUTEFORCE. They group the 34 labels of the dataset. MITM is the group that the dataset calls spoofing, and MALWARE is the group that the dataset calls Mirai.

**Q5. What are the three possible outcomes for a record?**

Normal: the reconstruction error is at or below the threshold, the category is BENIGN and the classifier is not run. Suspected intrusion: the error is above the threshold and the classifier names an attack category. Unclassified anomaly requiring investigation: the error is above the threshold and the classifier says BENIGN, so the two models disagree and a person should look. Captured traffic has one more outcome, the isolated anomaly: the error is above its limit, but the batch is a single unusual one and not part of a sustained run, so no attack is reported (Q92 and Q93).

**Q6. What is your own contribution? The dataset and the libraries already existed.**

The dataset, TensorFlow, Flask and Scapy are tools. Our work is the system built with them: the data preparation with removal of duplicates and of a column that reveals the label, the two models and the rule that joins them, the selection of the autoencoder and its threshold, the live feature extraction, the limits learned from the monitored network, the test environment, the application and the measurements that show where the system works and where it does not.

**Q7. Who is the intended user?**

An operator of a small network or laboratory who wants to see whether the traffic of the devices looks unusual, and students or evaluators who want to study how each prediction was made. Every account works in its own workspace: it sees only the files it uploaded and the captures it started. The server runs one capture at a time; while one account captures, the others see that the capture is in use.

## B.3 IIoT and cybersecurity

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

## B.4 Networking, packet capture and feature extraction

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

With the threshold of the dataset every normal window of our test traffic was flagged. So the application watches the network for three minutes after a capture starts and records the reconstruction errors of each pair of devices. Each pair then receives its own limit: one and a half times the 99th percentile of its errors, and never less than the threshold of the bundle. A window is an anomaly when its error is above the limit of its pair. In addition, each device receives a profile limit for its traffic to the internet and to group addresses, so a new connection of a known device, for example to a website first visited after learning, is judged against that profile instead of the dataset threshold. The records captured during learning are kept but left out of the dashboard and the alerts.

**Q26. What is the danger of learned limits?**

Normal now means similar to the traffic during learning. If an attack is running during learning, it is learned as normal. A device whose ordinary traffic already has very high errors gets a high limit, and an attack from it may be missed. A device that was not present during learning has no limit and is judged strictly.

## B.5 Dataset and preprocessing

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

## B.6 Autoencoder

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

## B.7 Artificial neural network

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

## B.8 Hybrid inference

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

## B.9 Evaluation metrics and results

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

## B.10 Application, database, alerts and testing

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

## B.11 Demonstration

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

## B.12 Originality, limitations and future work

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

## B.13 Anomalies on a network without an attack

**Q92. The monitoring page shows anomalies although nobody is attacking the network. Is the system wrong?**

No. The first stage does not look for attacks. It measures how unusual a batch is compared with the traffic it learned, and a learned limit lies just above the 99th percentile of that traffic. A small share of ordinary batches is therefore above its limit by design: the first packets of a connection to a server that was not contacted while learning, a software update, a burst of name lookups. In 75 minutes of ordinary Wi-Fi traffic on the project laptop this was 104 of 14,409 batches, 0.7 per cent. The page counts them as isolated anomalies. They are not attacks and raise no alert.

**Q93. Then when does the system report an attack on captured traffic?**

When the anomalies are sustained. A batch above its limit is reported as a suspected attack only if at least 8 batches of the same device were above their limits within 60 seconds and they are at least half of that device's batches in that time. A flood, a scan or a password-guessing run produces exactly that. A device that was not on the network while normal traffic was learned has no limit of its own; for it the run must be 40 batches, because being new is not an attack (Q97). In the test environment the flood of a learned device was confirmed about two seconds after its start, and the three attacks of a device that was never learned after three to seven seconds. In the 75 minutes of ordinary traffic no device came close: a busy device never had more than 16 per cent anomalous batches in a minute, and a quiet one never more than four anomalous batches.

**Q94. Is the confirmation step a way to hide false alarms?**

No. Nothing is hidden. Every isolated anomaly is stored, is counted on the page under its own name and can be opened with the classifier's suggestion and the counts behind the decision. Reporting only after several matching events from one source within a time window is standard practice in intrusion detection: Snort calls it a detection filter and Suricata a threshold. The step has a price, and we state it: the first seven anomalous batches of an attack are not counted as an attack (the first 39 when the attacker is a device that was never learned), and an attack that stays below that number a minute, or that is a small part of a busy device's traffic, is not confirmed. It remains visible as isolated anomalies.

**Q95. An earlier screenshot shows 77 suspected attacks on a quiet network. What changed?**

Until 20 December 2026 every batch above its limit that the classifier gave an attack category was counted as a suspected attack. With an anomaly rate of a few per cent this gave dozens of "attacks" in fifteen minutes of ordinary traffic, as in that screenshot. The two models and the learned limits are unchanged. What changed is the report: a single unusual batch is an isolated anomaly, and only a sustained run is a suspected attack. In that screenshot most of the red bars also lie in the minutes before the grey learning period; limits learned earlier, on other or on too little traffic, flag more, which is why the page offers "Learn again".

**Q96. The laptop is on a phone hotspot together with six other devices. What does the monitoring page show?**

The laptop, the phone and the other devices as local addresses, and the internet hosts the laptop talks to. Nearly all batches belong to the laptop. A computer that is one station of a Wi-Fi network receives the frames addressed to it and what the other stations send to everybody, such as name and service discovery and address lookups. It does not receive what the other devices exchange with the internet. The other devices therefore appear with a few batches each, and an attack between two of them would not be in the capture. The page reports a suspected attack when a device sustains anomalous traffic that the laptop can see: a flood or a scan against the laptop, or a sweep of the network. To monitor all traffic of a network, the capture must run on its gateway or on a mirror port of its switch. We did not set that up, and we had no second device to test with: on the project laptop the network consisted of the laptop and the phone.

**Q97. A new device joins the network after learning. Is it reported as an attack?**

No. Its card says "New since learning". There is nothing to compare its traffic with, so its batches count as unusual and are shown as isolated anomalies. It is reported as a suspected attacker only when it sends at least 40 unusual batches within a minute. A device that joins a network announces itself to about ten discovery addresses and stays far below that; the simulated port scan sends about 360 batches a minute and the floods more than 1,000. A device that was on the network while learning but sent too little for a limit of its own is not new: it is judged by the limit of the whole network. Before this rule the phone that provides the hotspot, of which a single batch had been seen in a short learning period, was reported with 12 suspected attacks in a minute of ordinary use; with it, its 25 batches in a repetition were 19 normal and 6 isolated anomalies.

**Q98. What happens when the laptop is taken to another network?**

It learns that network first. The model's own threshold was set on the dataset and calls nearly all traffic of a real network unusual: a capture judged with it alone reported 868 of 915 ordinary batches as suspected attacks. The application therefore judges nothing before the network it is on has been learned, and it stores what it learned together with the address range of that network. On another network, at the next start or when the Wi-Fi changes during a capture, a new learning period starts by itself, and the limits of the earlier networks are kept for a return. Two networks that use the same address range cannot be told apart; there the operator presses "Learn again". The results of the test environment and of real networks are also shown apart, so a simulated attack is never counted on a real network.

**Q99. An attack lasts three hours. Does the system send hundreds of alert emails?**

No. Emails report attacks, not batches. The batches of one device's suspected attack form one incident as long as no more than 15 minutes pass between two of them. The recipient gets one email when it starts, sent 30 seconds after the first confirmed batch so that devices starting together share one email; nothing while it continues except an optional reminder, hourly by default; and one email when it ends. In our scenario test a three-hour attack of about 18,000 suspected attack batches gave five emails: start, three hourly reminders and end. An account never receives more than six alert emails an hour; whatever has to wait is combined into the next email, which says so. Isolated anomalies and the learning period are never emailed. The grouping is the practice of alert routers such as Prometheus Alertmanager. What we have not verified is delivery through a real mail provider: the end-to-end test used a local test mail server.

**Q100. You have no mail server. How are the emails sent, and why are they laid out as cards?**

Through the Brevo email API by default: the server sends one HTTPS request to Brevo with an API key the account pastes on the Email Alerts page, and Brevo delivers the message. Its free plan sends 300 emails a day, which is far more than our limit of six alert emails an hour per account needs, and nothing has to be installed. The account confirms its sender address in Brevo once; the key is stored encrypted with Windows DPAPI and never shown again. An SMTP account, such as Gmail with an app password, can be chosen instead. The email opens with four KPI cards, attack type, number of attack batches, start time and duration, followed by one card per attack coloured by its state and a button to the Detection & History page, because a recipient decides from the first screen whether to act; a plain-text version is included. Not verified: delivery through the real Brevo service. Our tests used a local stand-in for the Brevo API; the real API was reached only with an invalid key, which it refused as expected. The first emails from a new sender may also land in spam.

**Q101. The Monitoring page says "Suspected attacks 2" but "498 batches". Which is it?**

Both, at two levels. A batch is a few seconds of one device's traffic, and the model judges every batch. An attack produces many batches: a simulated UDP flood of 18 seconds gave 294 suspected attack batches. Counting batches would make one attack look like hundreds, so the page groups them: an attack is a run of suspected attack batches from one device with no pause longer than 60 seconds. In our test the attacker 127.0.10.66 ran a UDP flood and, three minutes later, a connection flood; the page shows 2 attacks, 498 batches, 1 device. The email alerts use the same idea, one email per attack and not per batch, and the Dashboard counts attack events with the same 60-second gap.

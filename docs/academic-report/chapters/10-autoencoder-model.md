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

![Figure 10.1 Training and validation loss of the selected autoencoder](../figures/graphs/autoencoder_loss.png)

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

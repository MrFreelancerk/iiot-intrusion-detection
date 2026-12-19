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

![Figure 11.1 Training and validation accuracy of the classifier](../figures/graphs/ann_accuracy.png)

Figure 11.1 shows the accuracy over the 32 epochs. The training accuracy rises from 0.698 to 0.792, and the validation accuracy from 0.841 to its best value 0.862. The validation curve lies above the training curve, which is unusual at first sight and has two causes. The training batches are class-balanced and contain far more records of the difficult small categories than the validation partition. Dropout is active during training and switched off during validation. The two curves therefore measure different mixtures of records and cannot be compared directly.

![Figure 11.2 Training and validation loss of the classifier](../figures/graphs/ann_loss.png)

Figure 11.2 shows the loss. The training loss falls from 0.774 to 0.530 and the validation loss from 0.361 to about 0.321. Both curves flatten after roughly ten epochs. The validation loss does not rise again, so there is no sign of overfitting within the 32 epochs.

![Figure 11.3 Macro F1 score of the classifier on the validation records](../figures/graphs/ann_macro_f1.png)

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

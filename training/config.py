"""Shared choices for the CICIoT2023 offline experiment."""

from dataclasses import dataclass
from pathlib import Path
import re

# The 46 numeric columns of the CICIoT2023 CSV files, in file order.
DATASET_FEATURES = (
    "flow_duration", "Header_Length", "Protocol Type", "Duration", "Rate", "Srate",
    "Drate", "fin_flag_number", "syn_flag_number", "rst_flag_number", "psh_flag_number",
    "ack_flag_number", "ece_flag_number", "cwr_flag_number", "ack_count", "syn_count",
    "fin_count", "urg_count", "rst_count", "HTTP", "HTTPS", "DNS", "Telnet", "SMTP",
    "SSH", "IRC", "TCP", "UDP", "DHCP", "ARP", "ICMP", "IPv", "LLC", "Tot sum",
    "Min", "Max", "AVG", "Std", "Tot size", "IAT", "Number", "Magnitue", "Radius",
    "Covariance", "Variance", "Weight",
)
# Dataset columns the models do not use, each with the reason. The models must see live
# traffic the way they saw the training rows, so a column is kept only if a window of
# captured packets can reproduce it. With all 46 columns (the runs up to final-02) no live
# window was ever recognised as normal. Measured on normal simulated traffic against the
# training mean and standard deviation of each column, the mean squared z-score was 663
# over the 46 columns and 1.6 over the kept ones; about 1 means "looks like the training
# data" (docs/live-feature-diagnosis.md). Approved by the project owner on 2026-12-12
# (specs/architecture.md section 18). Empty the dictionary to train on all 46 columns again.
REMOVED_FEATURES = {
    # In the real rows stored with the final-02 bundle its values sit in three bands that
    # follow the class label (about 166 million, about 83 million, or a few milliseconds),
    # so a model can read the label from it. Live traffic always has a small value.
    "IAT": "follows the class label instead of the traffic",
    # Computed inside the dataset generator over a whole flow or capture; a window of
    # captured packets cannot reproduce them.
    "flow_duration": "not reproducible from a packet window",
    "Header_Length": "not reproducible from a packet window",
    "ack_count": "not reproducible from a packet window",
    "syn_count": "not reproducible from a packet window",
    "fin_count": "not reproducible from a packet window",
    "urg_count": "not reproducible from a packet window",
    "rst_count": "not reproducible from a packet window",
    "Number": "not reproducible from a packet window",
    "Covariance": "not reproducible from a packet window",
    "Variance": "not reproducible from a packet window",
    "Weight": "not reproducible from a packet window",
    # Copies or simple functions of a kept column, so they add no information.
    "Srate": "repeats Rate",
    "LLC": "repeats IPv",
    "Magnitue": "function of AVG",
    "Radius": "function of Std",
    # Constant, or constant in practice, in the training data.
    "Drate": "nearly constant in the training data",
    "ece_flag_number": "nearly constant in the training data",
    "cwr_flag_number": "nearly constant in the training data",
    "Telnet": "constant in the training data",
    "IRC": "constant in the training data",
}
# The model inputs, in dataset order: 25 columns. The audit requires and reads only these;
# the other columns of a CSV file are recorded as extra columns and ignored.
FEATURES = tuple(name for name in DATASET_FEATURES if name not in REMOVED_FEATURES)
# The eight classes of the project. MITM and MALWARE are the project's names for the
# CICIoT2023 groups published as "Spoofing" and "Mirai": MITM holds the ARP-spoofing
# man-in-the-middle and DNS-spoofing captures, MALWARE the three Mirai botnet attacks.
# Runs up to final-02 exported them as SPOOFING and MIRAI; the application translates
# those bundles when it loads them (backend/detection/predictor.py).
CLASSES = ("BENIGN", "RECON", "DOS", "DDOS", "MITM", "MALWARE", "WEB", "BRUTEFORCE")

# CIC release spellings. At audit time every observed value must match explicitly.
LABEL_GROUPS = {
    "BENIGN": ("BenignTraffic",),
    "RECON": ("Recon-PingSweep", "Recon-OSScan", "Recon-PortScan", "Recon-HostDiscovery",
              "VulnerabilityScan"),
    "DOS": ("DoS-HTTP_Flood", "DoS-SYN_Flood", "DoS-TCP_Flood", "DoS-UDP_Flood"),
    "DDOS": ("DDoS-ACK_Fragmentation", "DDoS-UDP_Flood", "DDoS-SlowLoris",
             "DDoS-ICMP_Flood", "DDoS-RSTFINFlood", "DDoS-PSHACK_Flood",
             "DDoS-HTTP_Flood", "DDoS-UDP_Fragmentation", "DDoS-TCP_Flood",
             "DDoS-SYN_Flood", "DDoS-SynonymousIP_Flood", "DDoS-ICMP_Fragmentation"),
    "MITM": ("MITM-ArpSpoofing", "DNS_Spoofing"),
    "MALWARE": ("Mirai-greip_flood", "Mirai-greeth_flood", "Mirai-udpplain"),
    "WEB": ("SqlInjection", "CommandInjection", "Backdoor_Malware",
            "Uploading_Attack", "XSS", "BrowserHijacking"),
    "BRUTEFORCE": ("DictionaryBruteForce",),
}
LABEL_MAP = {label: category for category, labels in LABEL_GROUPS.items() for label in labels}
LABEL = "label"
SEED = 42
CHUNK_SIZE = 20_000
BATCH_SIZE = 256
# Feature transform applied before the StandardScaler (see backend/detection/preprocessing.py).
# "signed_log1p_standard" compresses the heavy-tailed rate, size and duration features with
# sign(x) * log(1 + |x|) so ordinary traffic is not squeezed into a sliver around zero by a
# few extreme records. "standard" reproduces the runs up to final-02.
FEATURE_TRANSFORM = "signed_log1p_standard"
EPOCHS = 80
# The autoencoder had not converged when the 50-epoch cap stopped it: validation loss was
# still falling at epoch 50 of 50, unlike the ANN which flattened at epoch 47. Give it room
# to reach a plateau; early stopping still ends it when validation loss stops improving.
AUTOENCODER_EPOCHS = 150
PATIENCE = 10
LEARNING_RATE = 0.001

# ---- Stage 1: autoencoder (anomaly detection) ------------------------------------------
# The autoencoder is trained on benign traffic only. A record it rebuilds badly, with a
# reconstruction error above the frozen threshold, is an anomaly and goes to the ANN; every
# other record is normal and the ANN never sees it. An attack the autoencoder calls normal
# is therefore lost, so the two-stage system can only be as good as this model. On the
# final-02 test rows its error separated the flood attacks from benign traffic almost
# perfectly (ROC-AUC 0.98 to 1.00 for DoS, DDoS and Mirai) but Recon, MITM, Web and Brute
# force only weakly (0.66 to 0.78). Several designs are therefore trained and the one that
# separates the attack categories best is kept; every choice uses validation rows.
#
# Candidate designs, as (name, bottleneck width, input noise). The encoder and decoder keep
# 32 and 16 units around the bottleneck. Input noise makes a denoising autoencoder: random
# noise is added to the scaled inputs during training only, so the network must learn what
# benign traffic looks like instead of copying its input.
AUTOENCODER_CANDIDATES = (
    ("bottleneck-8", 8, 0.0),              # the final-02 design
    ("bottleneck-4", 4, 0.0),
    ("bottleneck-16", 16, 0.0),
    ("bottleneck-8-denoising", 8, 0.1),
)
# Anomaly scores compared for every candidate. "mse" is the mean squared reconstruction error.
# "normalized_mse" first divides each feature's squared error by that feature's typical
# squared error on benign training rows, so a few features the autoencoder always rebuilds
# roughly cannot drown out a real deviation elsewhere.
AUTOENCODER_SCORES = ("mse", "normalized_mse")
# Smallest value the per-feature error scale may take (scaled-feature units squared). It
# stops features that never vary in benign traffic from receiving an unbounded weight.
AUTOENCODER_ERROR_FLOOR = 1e-3
# The candidate and score that are kept: the highest ROC-AUC of benign rows against each
# attack category, averaged over the categories so that DDoS cannot outvote Web or Brute
# force. ROC-AUC measures how well the score separates the two groups at every threshold;
# 0.5 is no better than chance and 1.0 is perfect.

# Frozen threshold of the autoencoder: the "optimized threshold" of the two-stage design.
# It is chosen on validation rows, never on test rows. Three ways to choose it are measured
# and recorded for every run; THRESHOLD_OBJECTIVE selects the one that is frozen.
#   "balanced"    highest balanced accuracy: the mean of the share of benign rows called
#                 normal and the share of attack rows called anomalous, where the attack
#                 share is first averaged over the attack categories. It does not depend on
#                 how many rows of each kind the dataset happens to contain.
#   "f1"          highest anomaly F1 on the validation rows as they are. 97% of the rows
#                 are attacks, so this choice tolerates many benign false alarms (15.9% of
#                 benign rows on final-02). It is the rule of the runs up to final-02.
#   "target_fpr"  lowest threshold whose benign false-positive rate stays at or below
#                 TARGET_FALSE_POSITIVE_RATE.
THRESHOLD_OBJECTIVE = "balanced"
TARGET_FALSE_POSITIVE_RATE = 0.01

# ---- Two-stage decision ----------------------------------------------------------------
# "two_stage": the autoencoder decides normal or anomaly, and only anomalies are passed to
# the ANN, which names the attack category. Every record ends as one of three outcomes:
#   normal                 the autoencoder called it normal; it is reported BENIGN
#   attack                 an anomaly the ANN assigned to an attack category
#   unclassified anomaly   an anomaly the ANN called BENIGN: unusual traffic that matches
#                          no known attack and is shown for investigation
# The runs final-01 (same rule) and final-02 (ANN on every row, autoencoder advisory) are
# compared with it in specs/model-development.md sections 14 and 19.
DECISION_RULE = "two_stage"

# ---- Unknown-attack test ---------------------------------------------------------------
# What the two stages do with an attack the ANN was never trained on. For each attack
# category listed, an ANN is trained with that category removed from training and
# validation, and the autoencoder design and its threshold are chosen without it, so the
# category influences nothing before it is scored. Its test rows then show how many the
# autoencoder still calls anomalous, and what the ANN makes of them.
UNKNOWN_ATTACK_FAMILIES = ("RECON", "DOS", "DDOS", "MITM", "MALWARE", "WEB", "BRUTEFORCE")
# Epoch cap of each of these extra ANN trainings (early stopping still applies). They answer
# a yes/no question about unseen traffic, so they need not be trained as long as the final ANN.
UNKNOWN_ATTACK_EPOCHS = 12

# ---- Stage 2: eight-class ANN (intrusion identification) -------------------------------
# Runs up to final-02 recognized the flood classes (DDoS, DoS, Mirai) at about 99% but only
# 31-71% of Web, Brute force, Recon and MITM rows, and called 10.2% of benign rows an attack.
# Three causes are addressed here; each setting can be switched back to compare.
#
# 1. Class-balanced batches. A natural batch of 256 rows contains a Brute force row about
#    once in eleven batches, so the network mostly learns floods. Each training batch is now
#    drawn class by class: a class with n rows is picked with probability proportional to
#    n ** (1 - ANN_CLASS_BALANCE). 0 keeps the natural mix, 1 gives every class an equal
#    share, 0.5 (square root) is the usual compromise that shows rare classes far more often
#    without repeating their few rows endlessly. Sampling replaces the former loss weights.
ANN_CLASS_BALANCE = 0.5
ANN_BATCH_SIZE = 1024
# Batches per epoch. With balanced sampling an "epoch" is a fixed amount of training, not
# one pass over the 3.9 million rows; 2,000 x 1,024 is about two million rows per epoch.
ANN_STEPS_PER_EPOCH = 2000
# 2. A wider network. Dense layers of these sizes with ReLU and dropout between them.
ANN_UNITS = (256, 128, 64)
ANN_DROPOUT = 0.2
#    Training targets. "original_labels" teaches the network the 34 original CICIoT2023
#    labels (specs/model-development.md section 16, lever a). WEB alone merges six different
#    attacks and RECON five; with one boundary per original attack the network no longer has
#    to describe them as a single shape. Two fixed layers at the end of the saved model add
#    each category's label probabilities together, so the application still receives the
#    eight category probabilities and the artifact contract is unchanged. "categories"
#    trains directly on the eight categories as before.
ANN_TARGETS = "original_labels"
# 3. Model selection on validation macro-F1. The best checkpoint, early stopping and the
#    learning-rate schedule follow the unweighted mean of the eight per-class F1 scores on
#    the natural validation rows. Validation loss, used before, is dominated by DDoS and DoS
#    and barely moves when a rare class improves or collapses.
ANN_SELECTION_METRIC = "val_macro_f1"
ANN_PATIENCE = 12
# Category decision. "argmax": the highest score names the category, and the confidence shown
# is that score. "target_fpr" additionally reports an attack only when 1 - P(BENIGN) is above
# a threshold calibrated on validation rows so that at most ANN_TARGET_FALSE_POSITIVE_RATE of
# benign rows are called an attack by the ANN on its own; it can only remove attack labels.
# The candidate points are measured and recorded either way, so the report can state the
# trade-off between false alarms and missed attacks before the setting is changed.
ANN_DECISION = "argmax"
ANN_TARGET_FALSE_POSITIVE_RATE = 0.02
ANN_OPERATING_POINTS = (0.005, 0.01, 0.02, 0.05)
# Split policy for the reported metrics. "capture" isolates whole capture
# sessions, which is the only split that survives a leakage review: a session
# column if the CSV provides one, otherwise one source CSV per capture (the
# CICIoT2023 release layout). A class captured in a single session is divided
# into ordered row blocks and that limitation is recorded. "row" keeps the
# duplicate-aware stratified row split and is only acceptable for development
# runs, because near-duplicate records from one capture can cross partitions.
SPLIT_POLICY = "capture"
# Rows per block when a class was captured in a single session and must still
# reach train, validation and test. Blocks stay contiguous so adjacent records
# from the same capture never straddle a partition boundary.
CAPTURE_BLOCK_ROWS = 2_000
DEVELOPMENT_ROWS_PER_CLASS = 2_000
DEVELOPMENT_EPOCHS = 3
DATASET_SOURCE = "https://www.unb.ca/cic/datasets/iotdataset-2023.html"
PAPER = "https://doi.org/10.3390/s23135941"

# Definitions summarized from Table 4, one per dataset column. CSV spellings are retained
# verbatim above.
DATASET_FEATURE_DEFINITIONS = (
    "Packet flow duration", "Header length", "Numeric protocol code", "IP time to live",
    "Flow packet rate", "Outbound packet rate", "Inbound packet rate",
    *("TCP " + flag + " flag value" for flag in ("FIN", "SYN", "RST", "PSH", "ACK", "ECE", "CWR")),
    *("Count of packets with TCP " + flag + " set" for flag in ("ACK", "SYN", "FIN", "URG", "RST")),
    *("Indicator for " + protocol for protocol in DATASET_FEATURES[19:33]),
    "Sum of flow packet lengths", "Minimum flow packet length", "Maximum flow packet length",
    "Mean flow packet length", "Standard deviation of flow packet lengths", "Packet length",
    "Elapsed time since previous packet", "Flow packet count",
    "Square root of summed directional mean packet lengths",
    "Square root of summed directional packet-length variances",
    "Covariance of directional packet lengths", "Ratio of directional packet-length variances",
    "Product of incoming and outgoing packet counts",
)

if len(DATASET_FEATURE_DEFINITIONS) != len(DATASET_FEATURES):
    raise ValueError("Every dataset column must have exactly one definition.")
if not FEATURES or not set(REMOVED_FEATURES) <= set(DATASET_FEATURES):
    raise ValueError("REMOVED_FEATURES must name dataset columns and leave at least one model feature.")
# The definitions of the model features, in the same order as FEATURES.
FEATURE_DEFINITIONS = tuple(definition for name, definition
                            in zip(DATASET_FEATURES, DATASET_FEATURE_DEFINITIONS) if name in FEATURES)


@dataclass(frozen=True)
class Run:
    root: Path
    run_id: str
    development: bool = False

    def __post_init__(self):
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]*", self.run_id):
            raise ValueError("Run ID must use letters, numbers, underscores or hyphens.")

    @property
    def processed(self):
        return self.root / "processed" / self.run_id

    @property
    def checkpoints(self):
        return self.root / "checkpoints" / self.run_id

    @property
    def models(self):
        return self.root / "models" / self.run_id

    @property
    def results(self):
        return self.root / "results" / self.run_id

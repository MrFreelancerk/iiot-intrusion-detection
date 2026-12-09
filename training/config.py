"""Shared choices for the CICIoT2023 offline experiment."""

from dataclasses import dataclass
from pathlib import Path
import re

FEATURES = (
    "flow_duration", "Header_Length", "Protocol Type", "Duration", "Rate", "Srate",
    "Drate", "fin_flag_number", "syn_flag_number", "rst_flag_number", "psh_flag_number",
    "ack_flag_number", "ece_flag_number", "cwr_flag_number", "ack_count", "syn_count",
    "fin_count", "urg_count", "rst_count", "HTTP", "HTTPS", "DNS", "Telnet", "SMTP",
    "SSH", "IRC", "TCP", "UDP", "DHCP", "ARP", "ICMP", "IPv", "LLC", "Tot sum",
    "Min", "Max", "AVG", "Std", "Tot size", "IAT", "Number", "Magnitue", "Radius",
    "Covariance", "Variance", "Weight",
)
CLASSES = ("BENIGN", "RECON", "DOS", "DDOS", "SPOOFING", "MIRAI", "WEB", "BRUTEFORCE")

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
    "SPOOFING": ("MITM-ArpSpoofing", "DNS_Spoofing"),
    "MIRAI": ("Mirai-greip_flood", "Mirai-greeth_flood", "Mirai-udpplain"),
    "WEB": ("SqlInjection", "CommandInjection", "Backdoor_Malware",
            "Uploading_Attack", "XSS", "BrowserHijacking"),
    "BRUTEFORCE": ("DictionaryBruteForce",),
}
LABEL_MAP = {label: category for category, labels in LABEL_GROUPS.items() for label in labels}
LABEL = "label"
SEED = 42
CHUNK_SIZE = 20_000
BATCH_SIZE = 256
EPOCHS = 50
PATIENCE = 10
LEARNING_RATE = 0.001
# Frozen-threshold objective. "f1" maximizes anomaly F1 on validation rows;
# "target_fpr" takes the lowest threshold whose benign false-positive rate stays
# at or below TARGET_FALSE_POSITIVE_RATE. Both operating points are always
# recorded, so the report can state each one against the same evidence.
THRESHOLD_OBJECTIVE = "f1"
TARGET_FALSE_POSITIVE_RATE = 0.01
DEVELOPMENT_ROWS_PER_CLASS = 2_000
DEVELOPMENT_EPOCHS = 3
DATASET_SOURCE = "https://www.unb.ca/cic/datasets/iotdataset-2023.html"
PAPER = "https://doi.org/10.3390/s23135941"

# Definitions summarized from Table 4. CSV spellings are retained verbatim above.
FEATURE_DEFINITIONS = (
    "Packet flow duration", "Header length", "Numeric protocol code", "IP time to live",
    "Flow packet rate", "Outbound packet rate", "Inbound packet rate",
    *("TCP " + flag + " flag value" for flag in ("FIN", "SYN", "RST", "PSH", "ACK", "ECE", "CWR")),
    *("Count of packets with TCP " + flag + " set" for flag in ("ACK", "SYN", "FIN", "URG", "RST")),
    *("Indicator for " + protocol for protocol in FEATURES[19:33]),
    "Sum of flow packet lengths", "Minimum flow packet length", "Maximum flow packet length",
    "Mean flow packet length", "Standard deviation of flow packet lengths", "Packet length",
    "Elapsed time since previous packet", "Flow packet count",
    "Square root of summed directional mean packet lengths",
    "Square root of summed directional packet-length variances",
    "Covariance of directional packet lengths", "Ratio of directional packet-length variances",
    "Product of incoming and outgoing packet counts",
)

if len(FEATURE_DEFINITIONS) != len(FEATURES):
    raise ValueError("Every model feature must have exactly one definition.")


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

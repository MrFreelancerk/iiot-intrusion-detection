"""Replay one official CICIoT2023 PCAP through the live extractor and compare it.

The live-monitoring gate (`docs/live-monitoring.md`) asks for the same packets to
be read by the dataset-producing extractor and by this project's extractor, then
for each feature to be compared window by window. This script does the second
half: it reads a PCAP with Scapy, converts every IP/ARP packet with
`packet_capture.summarise_packet`, groups consecutive packets exactly like the
official script (fixed 10-packet windows), runs `extract_features` and compares
the result with the official CSV for the same PCAP.

The official extractor is not vendored here. Pass the CSV it produced for the
same PCAP as `--reference`; `--official-run` accepts a second CSV produced by
running that extractor locally, so the released CSV itself can be checked for
reproduction before any difference is blamed on this project.

Window grouping: the official extractor averages *every* packet row in fixed
10-row blocks, while production `PacketCapture` also flushes early after five
seconds of wall-clock time. Offline replay therefore groups strictly by packet
count; it is the correct comparison for a PCAP, not a simulation of live timing.
Packets that are neither IPv4 nor ARP are discarded by both paths and are
reported in the metadata.

Outputs:
  - a per-feature CSV (default `results/dataset/feature_parity.csv`);
  - a metadata JSON with input hashes, packet/window counts and the optional
    reproduction check (default `results/dataset/feature_parity.json`).

Nothing is retrained, and live classification remains experimental regardless
of the table: this measures feature agreement on one capture, not accuracy.
"""

import argparse
import hashlib
import json
from pathlib import Path

import numpy as np
import pandas as pd

from backend.detection.feature_extraction import extract_features
from backend.detection.packet_capture import summarise_packet
from training.config import DATASET_FEATURES

# Reference CSV name -> live feature name. The released extractor calls the
# mean TTL "Time_To_Live"; the training schema calls it "Duration".
COLUMN_MAP = {"Time_To_Live": "Duration"}
TOLERANCE = 1e-9


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def replay_windows(pcap_path, window_packets=10):
    """Return feature dictionaries for consecutive IP/ARP windows of a PCAP."""
    from scapy.all import rdpcap

    packets = rdpcap(str(pcap_path))
    records = [summarise_packet(packet) for packet in packets]
    usable = [record for record in records if record is not None]
    counts = {
        "packets_read": len(records),
        "packets_used": len(usable),
        "packets_discarded": len(records) - len(usable),
        "window_packets": int(window_packets),
    }
    windows = [extract_features(usable[start:start + window_packets])
               for start in range(0, len(usable) - window_packets + 1, window_packets)]
    counts["windows"] = len(windows)
    counts["packets_in_partial_window"] = len(usable) % window_packets
    return windows, counts


def compare(reference, live_rows, tolerance=TOLERANCE):
    """Compare shared columns window by window; annotate unshared features."""
    live = pd.DataFrame(live_rows)
    full = reference[reference["Number"] == live["Number"].iloc[0]] \
        if "Number" in reference and len(live) else reference
    windows = min(len(live), len(full))
    rows = []

    for column in reference.columns:
        live_name = COLUMN_MAP.get(column, column)
        if live_name not in live:
            rows.append({
                "feature": live_name, "reference_column": column, "windows": 0,
                "reference_mean": None, "live_mean": None,
                "mean_absolute_difference": None, "median_live_over_reference": None,
                "exact_match_rate": None, "verdict": "not_in_live_extractor",
            })
            continue
        expected = full[column].to_numpy(dtype=np.float64)[:windows]
        actual = live[live_name].to_numpy(dtype=np.float64)[:windows]
        difference = np.abs(expected - actual)
        scale = np.maximum(1.0, np.abs(expected))
        nonzero = expected != 0
        ratio = (float(np.median(actual[nonzero] / expected[nonzero]))
                 if nonzero.any() else None)
        exact = float(np.mean(difference <= tolerance * scale)) if windows else None
        rows.append({
            "feature": live_name,
            "reference_column": column,
            "windows": int(windows),
            "reference_mean": float(expected.mean()) if windows else None,
            "live_mean": float(actual.mean()) if windows else None,
            "mean_absolute_difference": float(difference.mean()) if windows else None,
            "median_live_over_reference": ratio,
            "exact_match_rate": exact,
            "verdict": verdict(exact, ratio),
        })

    compared = {COLUMN_MAP.get(column, column) for column in reference.columns}
    # Every dataset column is compared, including those the models no longer read.
    for name in DATASET_FEATURES:
        if name in compared or name not in live:
            continue
        values = live[name].to_numpy(dtype=np.float64)
        rows.append({
            "feature": name, "reference_column": None, "windows": int(len(live)),
            "reference_mean": None, "live_mean": float(values.mean()),
            "mean_absolute_difference": None, "median_live_over_reference": None,
            "exact_match_rate": None, "verdict": "not_emitted_by_reference",
        })
    return rows


def verdict(exact_match_rate, ratio):
    if exact_match_rate is None:
        return "no_overlap"
    if exact_match_rate >= 0.99:
        return "match"
    if ratio is not None:
        for factor in (1e3, 1e6, 1e9):
            if abs(ratio / factor - 1.0) < 0.05:
                return f"unit_scale_x{factor:g}"
            if abs(ratio * factor - 1.0) < 0.05:
                return f"unit_scale_div_{factor:g}"
    return "differs"


def reproduction_check(released, official_run):
    """Confirm the released CSV equals a local official-extractor run."""
    if len(released) != len(official_run):
        return {"rows_released": len(released), "rows_official_run": len(official_run),
                "agrees": False}
    shared = [column for column in released.columns if column in official_run.columns
              and column != "Protocol Type"]
    deltas = (released[shared].astype(float) - official_run[shared].astype(float)).abs()
    protocol = (released["Protocol Type"] == official_run["Protocol Type"]).mean()
    return {
        "rows_released": len(released),
        "rows_official_run": len(official_run),
        "max_absolute_difference": float(deltas.to_numpy().max()),
        "protocol_column_agreement": float(protocol),
        "agrees": bool(deltas.to_numpy().max() < 1e-6 and protocol == 1.0),
    }


def main():
    parser = argparse.ArgumentParser(
        description="Compare the live feature extractor with an official CICIoT2023 CSV.")
    parser.add_argument("--pcap", type=Path, required=True)
    parser.add_argument("--reference", type=Path, required=True,
                        help="Official CSV released for the same PCAP.")
    parser.add_argument("--official-run", type=Path,
                        help="CSV produced by running the official extractor locally.")
    parser.add_argument("--output", type=Path,
                        default=Path("results/dataset/feature_parity.csv"))
    parser.add_argument("--metadata", type=Path,
                        default=Path("results/dataset/feature_parity.json"))
    parser.add_argument("--window-packets", type=int, default=10)
    arguments = parser.parse_args()

    reference = pd.read_csv(arguments.reference)
    windows, counts = replay_windows(arguments.pcap, arguments.window_packets)
    table = compare(reference, windows)

    metadata = {
        "method": "Replay every IPv4/ARP packet of one PCAP through "
                  "packet_capture.summarise_packet, group consecutive packets into "
                  "fixed windows, run feature_extraction.extract_features, and "
                  "compare window by window with the official CSV. No retraining.",
        "window_packets": int(arguments.window_packets),
        "tolerance": TOLERANCE,
        "pcap": {
            "name": arguments.pcap.name,
            "bytes": arguments.pcap.stat().st_size,
            "sha256": sha256(arguments.pcap),
            **counts,
        },
        "reference_csv": {
            "name": arguments.reference.name,
            "bytes": arguments.reference.stat().st_size,
            "sha256": sha256(arguments.reference),
            "rows": len(reference),
            "columns": list(reference.columns),
        },
        "aligned_windows": int(min(len(windows),
                                   len(reference[reference["Number"] == arguments.window_packets]))),
        "reference_rows_outside_window_size": int(
            (reference["Number"] != arguments.window_packets).sum()),
    }
    if arguments.official_run:
        official = pd.read_csv(arguments.official_run)
        metadata["reproduction_check"] = {
            "official_run_csv": arguments.official_run.name,
            **reproduction_check(reference, official),
        }

    arguments.output.parent.mkdir(parents=True, exist_ok=True)
    pd.DataFrame(table).to_csv(arguments.output, index=False)
    arguments.metadata.write_text(json.dumps(metadata, indent=2, allow_nan=False) + "\n",
                                  encoding="utf-8")

    print(f"{metadata['pcap']['windows']} windows from "
          f"{metadata['pcap']['packets_used']:,} packets "
          f"({metadata['pcap']['packets_discarded']:,} discarded); "
          f"{metadata['aligned_windows']} aligned with the reference")
    for row in table:
        if row["exact_match_rate"] is None:
            print(f"{row['feature']:<16}{row['verdict']}")
        else:
            print(f"{row['feature']:<16}{row['verdict']:<18}"
                  f"exact={row['exact_match_rate']:.3f} "
                  f"reference={row['reference_mean']:.6g} live={row['live_mean']:.6g}")


if __name__ == "__main__":
    main()

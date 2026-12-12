"""Measure how far live-extracted features are from the training data.

    python -m training.live_feature_diagnosis                 # capture the simulator, then analyse
    python -m training.live_feature_diagnosis --windows saved.json

No training and no dataset are needed. The script uses what is stored with the
installed model bundle: the training scaler (mean and spread of every feature
over the training rows) and the 31 real held-out rows of `reload_fixture.json`.

It answers three questions and writes `results/dataset/live_feature_diagnosis.json`:

1. Which live features fall outside the training distribution, and by how much?
   (z = distance from the training mean, in training standard deviations.)
2. What does the installed model output for simulated normal traffic and for
   simulated attacks, with the previous and the current extractor definitions?
3. How much of the model's decision depends on the `IAT` column alone? `IAT` is
   replaced by the constants found in the real rows, in live windows and in the
   real rows themselves. Nothing else is changed. This is a diagnostic; the
   application never overrides a feature.

The live windows come from the loopback device simulator (`simulator/`), so the
"normal" and "attack" labels are the simulator's own description of what it sent.
"""

import argparse
import json
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from backend.detection.feature_extraction import extract_features
from backend.detection.predictor import Predictor

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_MODELS = ROOT / "backend" / "models"
DEFAULT_OUTPUT = ROOT / "results" / "dataset" / "live_feature_diagnosis.json"
# Constants the IAT column takes in the real rows (see `iat_by_class` in the output).
IAT_CONSTANTS = {"benign_and_recon_rows": 1.665e8, "ddos_dos_mirai_rows": 8.3e7,
                 "spoofing_web_bruteforce_rows": 0.0}


def capture_simulated_windows(normal_seconds=30, attack_seconds=8):
    """Record the simulated devices, then group packets exactly like the application."""
    from scapy.all import AsyncSniffer

    from backend.detection.live_monitor import list_interfaces
    from backend.detection.packet_capture import PacketCapture, summarise_packet
    from simulator import SimulatedNetwork

    loopback = next(item for item in list_interfaces() if item["loopback"])
    records = []
    network = SimulatedNetwork()
    network.start()
    sniffer = AsyncSniffer(iface=loopback["id"], store=False, filter="ip or arp",
                           prn=lambda packet: records.append(summarise_packet(packet)))
    sniffer.start()
    time.sleep(1.5)
    phases = []
    try:
        for label, seconds in (("normal", normal_seconds), ("port_scan", attack_seconds),
                               ("udp_flood", attack_seconds), ("connection_flood", attack_seconds)):
            started = time.time()
            if label != "normal":
                network.start_attack(label, seconds=seconds)
            time.sleep(seconds + 0.5)
            phases.append((label, started, time.time()))
    finally:
        sniffer.stop()
        network.stop()

    records = sorted((record for record in records if record), key=lambda item: item["timestamp"])
    clock = {"now": 0.0}
    grouped = []
    grouping = PacketCapture("offline", lambda packets, source, destination: grouped.append(
        {"packets": packets, "source": source, "destination": destination}),
        window_packets=10, window_seconds=5.0, clock=lambda: clock["now"])
    for record in records:
        clock["now"] = record["timestamp"]
        grouping.add_packet(record)

    windows = []
    for window in grouped:
        simulated = all(address.startswith("127.0.10.") for address in (window["source"], window["destination"]))
        if len(window["packets"]) != 10 or not simulated:
            continue                      # partial windows and other local programs are left out
        middle = window["packets"][5]["timestamp"]
        phase = next((label for label, start, end in phases if start <= middle <= end), "between")
        # Only the simulated attacker sends attack traffic; everything else is normal.
        window["truth"] = phase if window["source"] == "127.0.10.66" else "normal"
        windows.append(window)
    return windows


def previous_definitions(window):
    """The extractor's formulas before 2026-12-11 for the six corrected features."""
    features = extract_features(window["packets"])
    packets = sorted(window["packets"], key=lambda packet: packet["timestamp"])
    lengths = np.asarray([packet["length"] for packet in packets], dtype=np.float64)
    outbound = np.asarray([packet["source_ip"] == packets[0]["source_ip"] for packet in packets])
    span = packets[-1]["timestamp"] - packets[0]["timestamp"]
    out_lengths, in_lengths = lengths[outbound], lengths[~outbound]

    def mean(values):
        return float(values.mean()) if values.size else 0.0

    def variance(values):
        return float(values.var()) if values.size else 0.0

    features.update({
        "flow_duration": span * 1e6,
        "Srate": int(outbound.sum()) / span if span > 0 else 0.0,
        "Drate": int((~outbound).sum()) / span if span > 0 else 0.0,
        "LLC": 0.0,
        "Magnitue": float(np.sqrt(mean(out_lengths) + mean(in_lengths))),
        "Radius": float(np.sqrt(variance(out_lengths) + variance(in_lengths))),
    })
    return features


def current_definitions(window):
    return extract_features(window["packets"])


def with_iat(value):
    def build(window):
        features = current_definitions(window)
        features["IAT"] = value
        return features
    return build


def distance_table(windows, names, scaler):
    """Per-feature distance of normal simulated traffic from the training distribution."""
    normal = [window for window in windows if window["truth"] == "normal"]
    centre = pd.Series(scaler.mean_, index=names)
    spread = pd.Series(scaler.scale_, index=names)
    columns = {"training_mean": centre, "training_std": spread}
    for label, build in (("previous", previous_definitions), ("current", current_definitions)):
        frame = pd.DataFrame([build(window) for window in normal])[names]
        z = (frame - centre) / spread
        columns[f"live_median_{label}"] = frame.median()
        columns[f"median_abs_z_{label}"] = z.abs().median()
        columns[f"mean_z_squared_{label}"] = (z ** 2).mean()
    table = pd.DataFrame(columns).sort_values("mean_z_squared_previous", ascending=False)
    totals = {label: float(table[f"mean_z_squared_{label}"].mean()) for label in ("previous", "current")}
    return table, totals, len(normal)


def model_outputs(predictor, windows, names, build):
    frame = pd.DataFrame([build(window) for window in windows])[names]
    results = predictor.predict_batch(frame)
    table = pd.DataFrame({
        "truth": [window["truth"] for window in windows],
        "error": [result["reconstruction_error"] for result in results],
        "category": [result["predicted_category"] for result in results],
        "status": [result["traffic_status"] for result in results],
    })
    return {
        truth: {
            "windows": int(len(group)),
            "median_reconstruction_error": float(group["error"].median()),
            "share_labelled_normal": float((group["status"] == "NORMAL").mean()),
            "predicted_categories": group["category"].value_counts().to_dict(),
        }
        for truth, group in table.groupby("truth")
    }


def real_row_checks(predictor, models, names):
    """Relations inside the real dataset rows, and their predictions when only IAT changes."""
    fixture = pd.DataFrame(json.loads((models / "reload_fixture.json").read_text(encoding="utf-8"))["records"])
    values = fixture[names].astype(float)
    truth = fixture["actual_class"].tolist()
    varied = values["Std"] > 1
    relations = {
        "rows": int(len(fixture)),
        "class_counts": fixture["actual_class"].value_counts().to_dict(),
        "LLC_equals_IPv_in_every_row": bool(np.allclose(values["LLC"], values["IPv"])),
        "Srate_equals_Rate_in_every_row": bool(np.allclose(values["Srate"], values["Rate"])),
        "Drate_maximum": float(values["Drate"].max()),
        "Magnitue_squared_over_2_AVG_min_median_max": [
            float(v) for v in ((values["Magnitue"] ** 2) / (2 * values["AVG"])).agg(["min", "median", "max"])],
        "Radius_squared_over_2_Std_squared_min_median_max": [
            float(v) for v in ((values["Radius"] ** 2) / (2 * values["Std"] ** 2))[varied].agg(["min", "median", "max"])],
        "Variance_min_max": [float(values["Variance"].min()), float(values["Variance"].max())],
        "Number_Weight_pairs": sorted({(float(a), round(float(b), 2)) for a, b in zip(values["Number"], values["Weight"])}),
        "iat_by_class": {
            name: {"rows": int(len(group)), "min": float(group.min()), "max": float(group.max())}
            for name, group in values["IAT"].groupby(fixture["actual_class"])
        },
    }
    substitutions = {}
    for label, constant in (("unchanged", None), *IAT_CONSTANTS.items()):
        frame = values.copy()
        if constant is not None:
            frame["IAT"] = constant
        predicted = [result["predicted_category"] for result in predictor.predict_batch(frame)]
        substitutions[label] = {
            "iat": constant,
            "correct_of_rows": int(sum(actual == guess for actual, guess in zip(truth, predicted))),
            "changed_rows": [
                {"actual": actual, "predicted": guess}
                for actual, guess in zip(truth, predicted) if actual != guess
            ],
        }
    return relations, substitutions


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--models", type=Path, default=DEFAULT_MODELS)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--windows", type=Path,
                        help="reuse windows saved by an earlier run instead of capturing the simulator")
    parser.add_argument("--save-windows", type=Path, help="save the captured windows for later runs")
    arguments = parser.parse_args(argv)

    if arguments.windows:
        windows = json.loads(arguments.windows.read_text(encoding="utf-8"))
    else:
        windows = capture_simulated_windows()
        if arguments.save_windows:
            arguments.save_windows.write_text(json.dumps(windows), encoding="utf-8")

    names = json.loads((arguments.models / "feature_schema.json").read_text(encoding="utf-8"))["names"]
    scaler = joblib.load(arguments.models / "scaler.joblib")
    predictor = Predictor.from_directory(arguments.models)
    manifest = json.loads((arguments.models / "manifest.json").read_text(encoding="utf-8"))

    table, totals, normal_windows = distance_table(windows, names, scaler)
    relations, substitutions = real_row_checks(predictor, arguments.models, names)
    report = {
        "run_id": manifest.get("run_id"),
        "measured_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "source": "loopback device simulator; 10-packet windows grouped per conversation; "
                  "labels are the simulator's own description of what it sent",
        "advisory_cutoff": predictor.threshold,
        "windows_by_truth": pd.Series([window["truth"] for window in windows]).value_counts().to_dict(),
        "normal_windows_in_distance_table": normal_windows,
        "mean_z_squared_over_46_features": totals,
        "feature_distance": table.reset_index(names="feature").to_dict("records"),
        "model_outputs": {
            "previous_definitions": model_outputs(predictor, windows, names, previous_definitions),
            "current_definitions": model_outputs(predictor, windows, names, current_definitions),
            **{f"current_definitions_with_iat_of_{label}": model_outputs(predictor, windows, names, with_iat(value))
               for label, value in IAT_CONSTANTS.items()},
        },
        "real_rows": relations,
        "real_rows_with_only_iat_changed": substitutions,
    }
    arguments.output.parent.mkdir(parents=True, exist_ok=True)
    arguments.output.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print(f"{len(windows)} windows; mean z^2 over 46 features: "
          f"{totals['previous']:.4g} (previous) -> {totals['current']:.4g} (current)")
    for label in ("previous_definitions", "current_definitions"):
        for truth, row in report["model_outputs"][label].items():
            print(f"  {label:<21} {truth:<17} error {row['median_reconstruction_error']:<12.4g} "
                  f"{row['predicted_categories']}")
    for label, row in substitutions.items():
        print(f"  real rows, IAT {label:<29} correct {row['correct_of_rows']}/{relations['rows']}")
    print(f"wrote {arguments.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

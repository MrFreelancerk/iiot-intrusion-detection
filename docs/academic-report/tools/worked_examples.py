r"""Recompute the numerical examples of the report with the installed model bundle.

    .venv-win\Scripts\python docs\academic-report\tools\worked_examples.py <output.json>

Run it from the project folder with the Python environment of the application,
because it needs TensorFlow and the modules of the backend. The script only reads:
the installed bundle in backend/models, the inference code of the application and
the 31 held-out records in ../evidence/sample-upload-31-held-out-records.csv.

It writes every intermediate value that Chapters 9 to 12 quote: raw values, values
after the signed logarithm, scaled values, reconstruction, squared errors, the
normalised reconstruction error, the label and category probabilities, and the
layers of both models. The stored result is ../evidence/worked-examples-final-03.json,
which also holds the check of the bundle fixture that was added separately. Write to
another file name and compare, so that the stored evidence is not overwritten.
"""
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

if len(sys.argv) != 2:
    sys.exit(__doc__)

ROOT = Path(__file__).resolve().parents[3]            # tools -> academic-report -> docs -> project
sys.path.insert(0, str(ROOT))

import joblib
import tensorflow as tf

from backend.detection.predictor import Predictor, load_json, reconstruction_errors
from backend.detection.preprocessing import compress_features

MODELS = ROOT / "backend" / "models"
SAMPLE = ROOT / "docs" / "academic-report" / "evidence" / "sample-upload-31-held-out-records.csv"
OUTPUT = Path(sys.argv[1])

frame = pd.read_csv(SAMPLE)
schema = load_json(MODELS / "feature_schema.json")
names = schema["names"]
threshold = load_json(MODELS / "threshold.json")
scale = np.asarray(threshold["feature_error_scale"], dtype=np.float64)
mapping = load_json(MODELS / "class_mapping.json")
scaler = joblib.load(MODELS / "scaler.joblib")

predictor = Predictor.from_directory(MODELS)
results = predictor.predict_batch(frame)

autoencoder = tf.keras.models.load_model(MODELS / "autoencoder.keras", compile=False)
ann = tf.keras.models.load_model(MODELS / "ann.keras", compile=False)


def describe(model):
    layers = []
    for layer in model.layers:
        config = layer.get_config()
        try:
            shape = list(layer.output.shape)
        except Exception:
            shape = None
        layers.append({
            "name": layer.name, "type": type(layer).__name__, "output_shape": shape,
            "units": config.get("units"), "activation": config.get("activation"), "rate": config.get("rate"),
            "use_bias": config.get("use_bias"), "trainable": layer.trainable, "max_value": config.get("max_value"),
            "parameters": int(layer.count_params()),
        })
    return {"name": model.name, "input_shape": list(model.input_shape), "output_shape": list(model.output_shape),
            "total_parameters": int(model.count_params()),
            "trainable_parameters": int(sum(np.prod(weight.shape) for weight in model.trainable_weights)),
            "layers": layers}


record = {
    "run_id": load_json(MODELS / "manifest.json")["run_id"],
    "threshold": threshold["value"],
    "feature_names": names,
    "transform": schema.get("transform"),
    "scaler_mean": [float(value) for value in scaler.mean_],
    "scaler_scale": [float(value) for value in scaler.scale_],
    "feature_error_scale": [float(value) for value in scale],
    "classes": list(predictor.classes),
    "class_mapping_keys": list(mapping.keys()),
    "models": {"autoencoder": describe(autoencoder), "ann": describe(ann)},
    "all_rows": [{key: (value if not isinstance(value, float) else float(value)) for key, value in result.items()
                  if key in ("record_id", "traffic_status", "predicted_category", "detection_status",
                             "reconstruction_error", "detection_threshold", "confidence", "actual_class")}
                 for result in results],
    "examples": [],
}

# The layer of the ANN that holds the probabilities of the original labels, if present.
label_layer = None
for layer in ann.layers:
    try:
        if layer.get_config().get("units") == len(mapping.get("original_labels", mapping.get("original_to_category", {}))):
            label_layer = layer
    except Exception:
        pass


def label_model(values):
    """Apply the layers of the sequential ANN in order and stop after the label layer."""
    output = tf.convert_to_tensor(values)
    for layer in ann.layers:
        try:
            output = layer(output, training=False)
        except TypeError:
            output = layer(output)
        if layer is label_layer:
            return output
    return output

record["label_layer"] = label_layer.name if label_layer is not None else None
original_labels = mapping.get("original_labels") or list(mapping.get("original_to_category", {}).keys())
record["original_labels"] = original_labels

chosen = {}
for result in results:
    status = result["detection_status"]
    if status not in chosen:
        chosen[status] = result["record_id"]
# One more suspected intrusion with a clear, moderately sized error, for a readable example.
candidates = [result for result in results if result["detection_status"] == "Suspected intrusion"
              and result["reconstruction_error"] < 20]
if candidates:
    chosen["Suspected intrusion"] = min(candidates, key=lambda item: item["reconstruction_error"])["record_id"]
    chosen["Suspected intrusion, second"] = max(candidates, key=lambda item: item["confidence"])["record_id"]

for label, row_id in chosen.items():
    row = frame.iloc[[row_id]]
    raw = row[names].to_numpy(dtype=np.float64)[0]
    compressed = compress_features(raw.reshape(1, -1), schema.get("transform", "standard"))[0]
    scaled = predictor.preprocessor.transform(row)
    rebuilt = autoencoder(scaled, training=False).numpy()
    squared = np.square(scaled.astype(np.float64) - rebuilt)[0]
    scaled_squared = squared / scale
    score = float(reconstruction_errors(scaled, rebuilt, scale)[0])
    plain_mse = float(reconstruction_errors(scaled, rebuilt)[0])
    probabilities = ann(scaled, training=False).numpy()[0]
    example = {
        "label": label, "row": int(row_id), "actual_class": str(frame.iloc[row_id].get("actual_class")),
        "application_result": {key: value for key, value in results[row_id].items()
                               if key not in ("class_probabilities", "timestamp")},
        "raw": [float(value) for value in raw],
        "after_signed_log1p": [float(value) for value in compressed],
        "scaled": [float(value) for value in scaled[0]],
        "reconstructed": [float(value) for value in rebuilt[0]],
        "squared_error": [float(value) for value in squared],
        "squared_error_divided_by_scale": [float(value) for value in scaled_squared],
        "score_normalized_mse": score,
        "plain_mse": plain_mse,
        "ann_probabilities_8": dict(zip(predictor.classes, [float(value) for value in probabilities])),
    }
    if label_layer is not None:
        label_probabilities = label_model(scaled).numpy()[0]
        order = np.argsort(label_probabilities)[::-1][:6]
        example["top_original_labels"] = [[original_labels[index] if index < len(original_labels) else int(index),
                                           float(label_probabilities[index])] for index in order]
        example["label_probability_sum"] = float(label_probabilities.sum())
    record["examples"].append(example)

OUTPUT.write_text(json.dumps(record, indent=1), encoding="utf-8")
print("written", OUTPUT, "examples:", [(item["label"], item["row"]) for item in record["examples"]])

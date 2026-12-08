"""Two-stage CPU inference from a trusted, exported artifact bundle."""

from collections.abc import Mapping
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from time import perf_counter

import joblib
import numpy as np
import pandas as pd

from backend.detection.preprocessing import Preprocessor


ARTIFACT_FILES = (
    "autoencoder.keras", "ann.keras", "scaler.joblib", "feature_schema.json",
    "class_mapping.json", "threshold.json", "model_metadata.json", "reload_fixture.json",
)


def reconstruction_errors(original, reconstructed):
    reconstructed = np.asarray(reconstructed)
    if original.ndim != 2 or reconstructed.shape != original.shape:
        raise ValueError("Autoencoder reconstruction shape differs from the input batch.")
    # Float64 arithmetic prevents overflow when squaring large float32 residuals.
    with np.errstate(over="ignore", invalid="ignore"):
        errors = np.mean(np.square(original.astype(np.float64) - reconstructed), axis=1)
    if not np.isfinite(errors).all():
        raise ValueError("Autoencoder returned a non-finite reconstruction error.")
    return errors


def probabilities(ann, values, n_classes):
    scores = np.asarray(ann(values))
    if (scores.shape != (len(values), n_classes) or not np.isfinite(scores).all()
            or (scores < 0).any() or (scores > 1).any()
            or not np.allclose(scores.sum(axis=1), 1, atol=1e-5)):
        raise ValueError("ANN did not return valid probabilities in the expected shape.")
    return scores


def hybrid_outputs(autoencoder, ann, values, threshold, n_classes):
    errors = reconstruction_errors(values, autoencoder(values))
    anomaly = errors > threshold
    final = np.zeros(len(values), dtype=np.int8)
    gated_scores = None
    if anomaly.any():
        gated_scores = probabilities(ann, values[anomaly], n_classes)
        final[anomaly] = gated_scores.argmax(axis=1)
    return errors, anomaly, final, gated_scores


def load_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def verify_bundle(directory):
    manifest = load_json(directory / "manifest.json")
    if manifest.get("format_version") != 1 or set(manifest.get("sha256", {})) != set(ARTIFACT_FILES):
        raise ValueError("Unsupported or incomplete model manifest.")
    for name, expected in manifest["sha256"].items():
        with (directory / name).open("rb") as stream:
            actual = hashlib.file_digest(stream, "sha256").hexdigest()
        if actual != expected:
            raise ValueError(f"Artifact checksum mismatch: {name}")
    return manifest


def read_model_contract(directory):
    schema = load_json(directory / "feature_schema.json")
    mapping = load_json(directory / "class_mapping.json")
    threshold = load_json(directory / "threshold.json")
    names, classes = schema["names"], mapping["classes"]
    if (schema["dtype"] != "float32" or schema["target"] in names
            or names != [feature["name"] for feature in schema["features"]]
            or any(feature["dtype"] != "float32" for feature in schema["features"])):
        raise ValueError("Invalid saved feature schema.")
    if (len(classes) != 8 or classes[0] != "BENIGN" or len(set(classes)) != len(classes)
            or set(mapping["original_to_category"].values()) != set(classes)):
        raise ValueError("Invalid saved class mapping.")
    if threshold["comparison"] != ">":
        raise ValueError("Unsupported threshold comparison rule.")
    return names, classes, threshold["value"]


def keras_models(directory, dimensions, n_classes):
    import tensorflow as tf

    autoencoder = tf.keras.models.load_model(directory / "autoencoder.keras", compile=False)
    ann = tf.keras.models.load_model(directory / "ann.keras", compile=False)
    for model, output_width in ((autoencoder, dimensions), (ann, n_classes)):
        if model.input_shape != (None, dimensions) or model.output_shape != (None, output_width):
            raise ValueError(f"{model.name} dimensions do not match the saved feature or class schema.")
    return autoencoder, ann


class Predictor:
    def __init__(self, preprocessor, autoencoder, ann, classes, threshold, batch_size=256):
        self.preprocessor = preprocessor
        self.autoencoder = autoencoder
        self.ann = ann
        self.classes = tuple(classes)
        self.threshold = float(threshold)
        if len(set(self.classes)) != 8 or self.classes[0] != "BENIGN" or len(self.classes) != 8:
            raise ValueError("Expected eight classes with BENIGN at index zero.")
        if not np.isfinite(self.threshold) or self.threshold < 0:
            raise ValueError("Expected a finite, nonnegative reconstruction threshold.")
        if not isinstance(batch_size, int) or batch_size <= 0:
            raise ValueError("Batch size must be a positive integer.")
        self.batch_size = batch_size

    @classmethod
    def from_directory(cls, directory, batch_size=256):
        """Load once per instance. The caller must trust the source of the bundle."""
        directory = Path(directory)
        manifest = verify_bundle(directory)
        metadata = load_json(directory / "model_metadata.json")
        names, classes, threshold = read_model_contract(directory)
        if (metadata["run_id"] != manifest["run_id"] or metadata["development"] != manifest["development"]
                or metadata["features"] != names or metadata["classes"] != classes):
            raise ValueError("Bundle metadata differs from the exported model contract.")
        processor = Preprocessor(names, joblib.load(directory / "scaler.joblib"))

        import tensorflow as tf

        with tf.device("/CPU:0"):
            autoencoder, ann = keras_models(directory, len(names), len(classes))

        def on_cpu(model):
            def predict(values):
                with tf.device("/CPU:0"):
                    return model(values, training=False).numpy()
            return predict

        return cls(processor, on_cpu(autoencoder), on_cpu(ann), classes, threshold, batch_size)

    def predict(self, record):
        if not isinstance(record, Mapping):
            raise TypeError("predict expects one mapping of feature names to values.")
        return self.predict_batch(record)[0]

    def predict_batch(self, records):
        """Read required features. Pass through only supplied metadata and ground truth.

        Timing is the chunk's shared preprocessing and model time, divided by its
        row count. A single-record call measures that one record's elapsed time.
        """
        if isinstance(records, Mapping):
            records = pd.DataFrame([records])
        elif not isinstance(records, pd.DataFrame):
            records = pd.DataFrame(list(records))
        if len(records) == 0:
            raise ValueError("Provide at least one record.")
        metadata = ("record_id", "actual_class", "source_ip", "destination_ip", "protocol")
        if set(records.columns[records.columns.duplicated()]) & set(metadata):
            raise ValueError("Duplicate metadata columns.")
        available_metadata = [name for name in metadata if name in records.columns]
        results = []
        for start in range(0, len(records), self.batch_size):
            chunk = records.iloc[start:start + self.batch_size]
            started = perf_counter()
            values = self.preprocessor.transform(chunk)
            errors, anomalies, final, scores = hybrid_outputs(
                self.autoencoder, self.ann, values, self.threshold, len(self.classes))
            average_ms = (perf_counter() - started) * 1000 / len(chunk)
            timestamp = datetime.now(timezone.utc).isoformat()
            score_rows = iter(scores) if scores is not None else iter(())
            for offset, (error, anomaly, category, supplied) in enumerate(zip(
                    errors, anomalies, final, chunk[available_metadata].itertuples(index=False, name=None)
                    if available_metadata else [()] * len(chunk))):
                row_scores = next(score_rows).tolist() if anomaly else None
                if not anomaly:
                    status = "Normal"
                elif category == 0:
                    status = "Unclassified anomaly requiring investigation"
                else:
                    status = "Suspected intrusion"
                result = {
                    "record_id": start + offset, "traffic_status": "ANOMALY" if anomaly else "NORMAL",
                    "predicted_category": self.classes[category], "detection_status": status,
                    "reconstruction_error": float(error), "detection_threshold": self.threshold,
                    "ann_executed": bool(anomaly), "confidence": max(row_scores) if anomaly else None,
                    "class_probabilities": dict(zip(self.classes, row_scores)) if anomaly else None,
                    "inference_time_ms": average_ms, "timestamp": timestamp,
                }
                result.update({name: value for name, value in zip(available_metadata, supplied)
                               if pd.notna(value)})
                results.append(result)
        return results

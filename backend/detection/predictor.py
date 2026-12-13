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
# Category names used by bundles exported up to run final-02. The project's class list
# names these two categories MITM and MALWARE, so older bundles are translated when they
# are loaded and the application reports one set of names whichever bundle is installed.
LEGACY_CLASS_NAMES = {"SPOOFING": "MITM", "MIRAI": "MALWARE"}


def reconstruction_errors(original, reconstructed, scale=None):
    """Anomaly score of each row: how badly the autoencoder rebuilt it.

    Without ``scale`` this is the mean squared error over the features. With it,
    each feature's squared error is first divided by that feature's typical
    squared error on benign traffic. A feature the autoencoder always rebuilds
    roughly (large benign error) then counts for less, and a feature it rebuilds
    precisely counts for more, so one noisy feature cannot hide a real deviation.
    """
    reconstructed = np.asarray(reconstructed)
    if original.ndim != 2 or reconstructed.shape != original.shape:
        raise ValueError("Autoencoder reconstruction shape differs from the input batch.")
    # Float64 arithmetic prevents overflow when squaring large float32 residuals.
    with np.errstate(over="ignore", invalid="ignore"):
        squared = np.square(original.astype(np.float64) - reconstructed)
        if scale is not None:
            squared = squared / np.asarray(scale, dtype=np.float64)
        errors = np.mean(squared, axis=1)
    if not np.isfinite(errors).all():
        raise ValueError("Autoencoder returned a non-finite reconstruction error.")
    return errors


def saved_error_scale(threshold, features):
    """Per-feature error scale a bundle was exported with, or None for the plain error."""
    scale = threshold.get("feature_error_scale")
    if scale is None:
        return None
    values = np.asarray(scale, dtype=np.float64)
    if values.shape != (features,) or not np.isfinite(values).all() or (values <= 0).any():
        raise ValueError("Saved feature error scale must hold one positive number per feature.")
    return values


def probabilities(ann, values, n_classes):
    scores = np.asarray(ann(values))
    if (scores.shape != (len(values), n_classes) or not np.isfinite(scores).all()
            or (scores < 0).any() or (scores > 1).any()
            or not np.allclose(scores.sum(axis=1), 1, atol=1e-5)):
        raise ValueError("ANN did not return valid probabilities in the expected shape.")
    return scores


def decide_categories(scores, attack_threshold=None):
    """Turn ANN probabilities into one category per row.

    The highest score names the category. An optional calibrated threshold adds one
    condition for attacks: the total attack probability, 1 - P(BENIGN), must be
    strictly above it, otherwise the row is reported BENIGN. The threshold can
    therefore only remove attack labels, never add one the highest score did not
    give. Bundles without one (the default) use the highest score alone.
    """
    categories = scores.argmax(axis=1)
    if attack_threshold is None:
        return categories
    attack_probability = 1.0 - scores[:, 0].astype(np.float64)
    return np.where(attack_probability > attack_threshold, categories, 0)


def saved_attack_threshold(metadata):
    """Read the calibrated alert threshold a bundle was exported with, if any.

    Bundles up to final-02 carry none and keep the plain highest-score rule.
    """
    decision = metadata.get("model_training_config", {}).get("ann", {}).get("decision")
    if not decision or decision.get("rule") == "argmax":
        return None
    value = decision.get("attack_threshold")
    if (decision.get("rule") != "attack_probability_threshold" or decision.get("comparison") != ">"
            or not isinstance(value, (int, float)) or not 0 <= value <= 1):
        raise ValueError("Unsupported or invalid saved ANN decision rule.")
    return float(value)


def hybrid_outputs(autoencoder, ann, values, threshold, n_classes, attack_threshold=None,
                   error_scale=None):
    """The two-stage rule: the autoencoder finds anomalies, the ANN names them.

    Stage 1. A row is an anomaly when its reconstruction error is strictly above
    the frozen threshold; every other row is normal and is reported BENIGN.
    Stage 2. Only the anomalous rows are passed to the ANN, and its highest score
    names their category. An anomaly the ANN calls BENIGN stays an anomaly without
    a named attack.

    Returns the errors, the anomaly mask, one category index per row and the ANN
    probabilities of the anomalous rows in their order (None when there are none).
    """
    if len(values) == 0:
        raise ValueError("Provide at least one row to score.")
    errors = reconstruction_errors(values, autoencoder(values), error_scale)
    anomaly = errors > threshold
    final = np.zeros(len(values), dtype=np.int64)
    gated_scores = None
    if anomaly.any():
        gated_scores = probabilities(ann, values[anomaly], n_classes)
        final[anomaly] = decide_categories(gated_scores, attack_threshold)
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
    # "value" is the threshold optimized for the autoencoder on validation rows. It is the
    # stage-1 decision for every bundle, including the runs that recorded it for reference
    # only while the ANN classified every row (final-02).
    value = threshold.get("value")
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not np.isfinite(value) or value < 0:
        raise ValueError("Saved detection threshold must be finite and nonnegative.")
    return names, classes, float(value)


def keras_models(directory, dimensions, n_classes):
    import tensorflow as tf

    autoencoder = tf.keras.models.load_model(directory / "autoencoder.keras", compile=False)
    ann = tf.keras.models.load_model(directory / "ann.keras", compile=False)
    for model, output_width in ((autoencoder, dimensions), (ann, n_classes)):
        if model.input_shape != (None, dimensions) or model.output_shape != (None, output_width):
            raise ValueError(f"{model.name} dimensions do not match the saved feature or class schema.")
    return autoencoder, ann


class Predictor:
    def __init__(self, preprocessor, autoencoder, ann, classes, threshold, batch_size=256,
                 attack_threshold=None, error_scale=None):
        self.preprocessor = preprocessor
        self.autoencoder = autoencoder
        self.ann = ann
        self.classes = tuple(classes)
        # Stage 1: a reconstruction error strictly above this is an anomaly.
        self.threshold = float(threshold)
        # Stage 2: optional threshold on 1 - P(BENIGN); None keeps the highest-score rule.
        self.attack_threshold = None if attack_threshold is None else float(attack_threshold)
        if self.attack_threshold is not None and not 0 <= self.attack_threshold <= 1:
            raise ValueError("The ANN alert threshold must lie between 0 and 1.")
        # Per-feature scale of the autoencoder error; None keeps the plain mean squared error.
        self.error_scale = None if error_scale is None else np.asarray(error_scale, dtype=np.float64)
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
        # Bundles up to final-02 have no "transform" entry and were standardized directly.
        transform = load_json(directory / "feature_schema.json").get("transform", "standard")
        processor = Preprocessor(names, joblib.load(directory / "scaler.joblib"), transform)

        import tensorflow as tf

        with tf.device("/CPU:0"):
            autoencoder, ann = keras_models(directory, len(names), len(classes))

        def on_cpu(model):
            def predict(values):
                with tf.device("/CPU:0"):
                    return model(values, training=False).numpy()
            return predict

        return cls(processor, on_cpu(autoencoder), on_cpu(ann),
                   [LEGACY_CLASS_NAMES.get(name, name) for name in classes], threshold, batch_size,
                   attack_threshold=saved_attack_threshold(metadata),
                   error_scale=saved_error_scale(load_json(directory / "threshold.json"), len(names)))

    def predict(self, record):
        if not isinstance(record, Mapping):
            raise TypeError("predict expects one mapping of feature names to values.")
        return self.predict_batch(record)[0]

    def predict_batch(self, records, thresholds=None):
        """Read required features. Pass through only supplied metadata and ground truth.

        Timing is the chunk's shared preprocessing and model time, divided by its
        row count. A single-record call measures that one record's elapsed time.

        `thresholds` optionally gives one stage-1 threshold per record, in record
        order, in place of the bundle's own. Live monitoring uses it for limits
        learned from the monitored network's normal traffic. The two-stage rule
        is unchanged: a record is an anomaly when its reconstruction error is
        strictly above its threshold, and only anomalies reach the ANN.
        """
        if isinstance(records, Mapping):
            records = pd.DataFrame([records])
        elif not isinstance(records, pd.DataFrame):
            records = pd.DataFrame(list(records))
        if len(records) == 0:
            raise ValueError("Provide at least one record.")
        if thresholds is None:
            limits = np.full(len(records), self.threshold, dtype=np.float64)
        else:
            limits = np.asarray(thresholds, dtype=np.float64)
            if limits.shape != (len(records),) or not np.isfinite(limits).all() or (limits < 0).any():
                raise ValueError("Provide one finite, nonnegative threshold per record.")
        metadata = ("record_id", "actual_class", "source_ip", "destination_ip", "protocol")
        if set(records.columns[records.columns.duplicated()]) & set(metadata):
            raise ValueError("Duplicate metadata columns.")
        available_metadata = [name for name in metadata if name in records.columns]
        results = []
        for start in range(0, len(records), self.batch_size):
            chunk = records.iloc[start:start + self.batch_size]
            chunk_limits = limits[start:start + self.batch_size]
            started = perf_counter()
            values = self.preprocessor.transform(chunk)
            errors, anomalies, final, scores = hybrid_outputs(
                self.autoencoder, self.ann, values, chunk_limits, len(self.classes),
                self.attack_threshold, self.error_scale)
            average_ms = (perf_counter() - started) * 1000 / len(chunk)
            timestamp = datetime.now(timezone.utc).isoformat()
            # The ANN scored the anomalous rows only, in their order within the chunk.
            score_rows = iter(scores) if scores is not None else iter(())
            for offset, (error, anomaly, category, supplied) in enumerate(zip(
                    errors, anomalies, final,
                    chunk[available_metadata].itertuples(index=False, name=None)
                    if available_metadata else [()] * len(chunk))):
                row_scores = next(score_rows).tolist() if anomaly else None
                if not anomaly:
                    status = "Normal"
                elif category == 0:
                    status = "Unclassified anomaly requiring investigation"
                else:
                    status = "Suspected intrusion"
                result = {
                    "record_id": start + offset,
                    # Stage 1 (autoencoder): normal or anomaly.
                    "traffic_status": "ANOMALY" if anomaly else "NORMAL",
                    # Stage 2 (ANN, anomalies only): the category and its probability.
                    # Normal rows are reported BENIGN and have no ANN output.
                    "predicted_category": self.classes[category], "detection_status": status,
                    "reconstruction_error": float(error),
                    "detection_threshold": float(chunk_limits[offset]),
                    "ann_executed": bool(anomaly),
                    "confidence": float(row_scores[category]) if anomaly else None,
                    "class_probabilities": dict(zip(self.classes, row_scores)) if anomaly else None,
                    "inference_time_ms": average_ms, "timestamp": timestamp,
                }
                result.update({name: value for name, value in zip(available_metadata, supplied)
                               if pd.notna(value)})
                results.append(result)
        return results

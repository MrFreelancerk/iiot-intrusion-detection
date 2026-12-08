"""Shared prediction service used by both CSV upload and live monitoring.

The service owns exactly one loaded model bundle. Loading is lazy because
TensorFlow import and model deserialization are slow; a failure is remembered
until `reload()` is called so the dashboard can report it without retrying on
every request.
"""

import json
import threading
from time import perf_counter

import pandas as pd

from backend.database import db


class DetectionUnavailable(RuntimeError):
    """Raised when the exported model bundle cannot be used."""


class DetectionService:
    def __init__(self, settings, predictor=None):
        self.settings = settings
        self._predictor = predictor
        self._load_error = None
        self._attempted = predictor is not None
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ models
    def load(self):
        """Return the predictor, loading the bundle once on first use."""
        with self._lock:
            if self._predictor is not None:
                return self._predictor
            if self._attempted:
                raise DetectionUnavailable(self._load_error or "Model bundle unavailable.")
            self._attempted = True
            try:
                from backend.detection.predictor import Predictor

                self._predictor = Predictor.from_directory(self.settings.model_directory)
                self._load_error = None
            except Exception as error:  # surface the real cause to the UI
                self._load_error = f"{type(error).__name__}: {error}"
                raise DetectionUnavailable(
                    f"Could not load the model bundle in {self.settings.model_directory}. "
                    f"{self._load_error}"
                ) from error
            return self._predictor

    def reload(self):
        """Forget a failed load attempt so a newly copied bundle can be used."""
        with self._lock:
            self._predictor = None
            self._load_error = None
            self._attempted = False

    def status(self):
        try:
            predictor = self.load()
        except DetectionUnavailable as error:
            return {
                "available": False,
                "message": str(error),
                "model_directory": str(self.settings.model_directory),
            }
        return {
            "available": True,
            "message": "Model bundle loaded and verified.",
            "features": len(predictor.preprocessor.names),
            "classes": list(predictor.classes),
            "threshold": predictor.threshold,
            "model_directory": str(self.settings.model_directory),
        }

    # -------------------------------------------------------------- prediction
    def predict_frame(self, frame, user_id, mode, filename=None):
        """Predict every row, persist the batch and return a summary.

        Large uploads are pushed through the predictor in chunks so memory use
        stays bounded on the target laptop.
        """
        predictor = self.load()
        if not isinstance(frame, pd.DataFrame) or frame.empty:
            raise ValueError("The uploaded data contains no rows.")

        started = perf_counter()
        batch_id = db.create_batch(self.settings.database_path, user_id, mode, filename)
        results = []
        chunk_size = predictor.batch_size

        for start in range(0, len(frame), chunk_size):
            chunk = frame.iloc[start:start + chunk_size].copy()
            # A stable record number for the response; ignore any provided one.
            if "record_id" in chunk.columns:
                chunk = chunk.drop(columns=["record_id"])
            chunk.insert(0, "record_id", range(start, start + len(chunk)))
            predicted = predictor.predict_batch(chunk)
            if mode == "live":
                self._attach_live_metadata(predicted, chunk)
            results.extend(predicted)
            db.insert_detections(self.settings.database_path, batch_id, predicted)

        duration_ms = (perf_counter() - started) * 1000
        db.update_batch(self.settings.database_path, batch_id, len(results), duration_ms)
        return {
            "batch_id": batch_id,
            "rows": len(results),
            "duration_ms": round(duration_ms, 1),
            **summarise(results),
            "detections": results,
        }

    @staticmethod
    def _attach_live_metadata(results, chunk):
        """Copy capture metadata into results when the predictor omitted it."""
        for result, (_, row) in zip(results, chunk.iterrows()):
            for column in ("source_ip", "destination_ip", "protocol"):
                if column not in result and column in row and pd.notna(row[column]):
                    result[column] = row[column]

    def predict_records(self, records, user_id, mode="live", filename=None):
        return self.predict_frame(pd.DataFrame(records), user_id, mode, filename)

    # -------------------------------------------------------------- evaluation
    def evaluation(self):
        """Read real training/evaluation outputs; never synthesise metrics."""
        metrics, missing = {}, []
        for name in ("autoencoder_metrics.json", "ann_metrics.json", "hybrid_metrics.json"):
            path = self.settings.metrics_directory / name
            if path.is_file():
                metrics[name.removesuffix("_metrics.json")] = json.loads(
                    path.read_text(encoding="utf-8")
                )
            else:
                missing.append(f"metrics/{name}")
        graphs = []
        for folder in (self.settings.graph_directory, self.settings.dataset_graph_directory):
            for path in sorted(folder.glob("*.png")) if folder.is_dir() else []:
                graphs.append({"name": path.stem, "url": f"/api/graphs/{folder.name}/{path.name}"})
        metadata_path = self.settings.model_directory / "model_metadata.json"
        threshold_path = self.settings.model_directory / "threshold.json"
        metadata = (json.loads(metadata_path.read_text(encoding="utf-8"))
                    if metadata_path.is_file() else None)
        threshold = (json.loads(threshold_path.read_text(encoding="utf-8"))
                     if threshold_path.is_file() else None)
        return {
            "metrics": metrics,
            "graphs": graphs,
            "missing": missing,
            "model_metadata": metadata,
            "threshold": threshold,
        }


def summarise(results):
    """Counters shared by the upload response and the dashboard."""
    categories = {}
    for result in results:
        categories[result["predicted_category"]] = categories.get(result["predicted_category"], 0) + 1
    anomalies = sum(result["traffic_status"] == "ANOMALY" for result in results)
    attacks = sum(result["traffic_status"] == "ANOMALY"
                  and result["predicted_category"] != "BENIGN" for result in results)
    return {
        "normal": len(results) - anomalies,
        "anomalies": anomalies,
        "attacks": attacks,
        "category_counts": dict(sorted(categories.items(), key=lambda item: -item[1])),
    }


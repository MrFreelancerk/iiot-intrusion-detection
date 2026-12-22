"""Shared prediction service used by both CSV upload and live monitoring.

The service owns exactly one loaded model bundle. Loading is lazy because
TensorFlow import and model deserialization are slow; a failure is remembered
until `reload()` is called so the dashboard can report it without retrying on
every request.
"""

import json
import threading
from datetime import datetime, timezone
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
        self._identity = None
        # Dashboard queries are cached until the stored data changes, so many
        # open dashboards polling every second share one result.
        self._cache = {}
        self._cache_fingerprint = None
        self._cache_lock = threading.Lock()

    # ------------------------------------------------------------------- cache
    def cached(self, key, compute, max_entries=64):
        """Return a stored query result while the database is unchanged.

        The fingerprint (newest detection id, newest batch id, batch count) is
        read in well under a millisecond and changes on every insert or batch
        deletion by any writer, so results are never stale. Callers must treat
        the returned value as read-only.
        """
        fingerprint = db.data_fingerprint(self.settings.database_path)
        with self._cache_lock:
            if fingerprint != self._cache_fingerprint:
                self._cache.clear()
                self._cache_fingerprint = fingerprint
            elif key in self._cache:
                return self._cache[key]
        value = compute()
        with self._cache_lock:
            if self._cache_fingerprint == fingerprint and len(self._cache) < max_entries:
                self._cache[key] = value
        return value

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

                self._predictor = Predictor.from_directory(
                    self.settings.model_directory,
                    batch_size=getattr(self.settings, "inference_batch_size", 256))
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
            self._identity = None

    def model_identity(self):
        """Which model the loaded predictor is: run, autoencoder file and bundle threshold.

        Limits learned from local traffic are tied to it, because a score of one
        autoencoder says nothing about another. A predictor that was not loaded
        from a bundle (the tests) is identified by its threshold alone.
        """
        predictor = self.load()
        with self._lock:
            if self._identity is None:
                run_id = autoencoder = None
                try:
                    manifest = json.loads((self.settings.model_directory / "manifest.json")
                                          .read_text(encoding="utf-8"))
                    run_id, autoencoder = manifest["run_id"], manifest["sha256"]["autoencoder.keras"]
                except (OSError, ValueError, KeyError, TypeError):
                    pass
                self._identity = {"run_id": run_id, "autoencoder": autoencoder,
                                  "threshold": float(predictor.threshold)}
            return dict(self._identity)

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
            # Calibrated alert threshold on 1 - P(BENIGN); None for bundles without one.
            "attack_threshold": getattr(predictor, "attack_threshold", None),
            "model_directory": str(self.settings.model_directory),
        }

    # -------------------------------------------------------------- prediction
    def predict_frame(self, frame, user_id, mode, filename=None, keep_detections=None, origin=None,
                      thresholds=None, annotations=None, learning=False, review=None):
        """Predict every row, persist the batch and return a summary.

        Large uploads are pushed through the predictor in chunks so memory use
        stays bounded on the target laptop. `keep_detections` limits how many
        per-row results are kept for the response (None keeps all of them); the
        counters always cover every row and every row is stored in SQLite.

        `thresholds` gives one stage-1 threshold per row in place of the bundle's
        (live monitoring: limits learned from local normal traffic), and
        `annotations` is stored with the results, for example where a threshold
        came from: one dict for every row, or a list with one dict (or None) per
        row. Uploads pass neither. `learning` marks the batch as judged while normal
        traffic was being learned (no verdict; the dashboard leaves it out). `review`
        is called with the results of every chunk before they are stored and may change
        them (live monitoring: confirmation of suspected attacks).
        """
        predictor = self.load()
        if not isinstance(frame, pd.DataFrame) or frame.empty:
            raise ValueError("The uploaded data contains no rows.")
        if thresholds is not None and len(thresholds) != len(frame):
            raise ValueError("Provide one threshold per row.")
        if isinstance(annotations, (list, tuple)) and len(annotations) != len(frame):
            raise ValueError("Provide one annotation per row.")
        # Validate the whole file before anything is stored, so a bad value in a
        # late row cannot leave a half-written batch behind, and the reported row
        # position refers to the file rather than to one chunk.
        predictor.preprocessor.transform(frame)

        started = perf_counter()
        batch_id = db.create_batch(self.settings.database_path, user_id, mode, filename,
                                   origin=origin, learning=learning)
        kept, totals = [], Summary()
        chunk_size = predictor.batch_size
        try:
            for start in range(0, len(frame), chunk_size):
                chunk = frame.iloc[start:start + chunk_size].copy()
                # A stable record number for the response; ignore any provided one.
                if "record_id" in chunk.columns:
                    chunk = chunk.drop(columns=["record_id"])
                chunk.insert(0, "record_id", range(start, start + len(chunk)))
                if thresholds is None:
                    predicted = predictor.predict_batch(chunk)
                else:
                    predicted = predictor.predict_batch(
                        chunk, thresholds=list(thresholds[start:start + chunk_size]))
                if isinstance(annotations, (list, tuple)):
                    for result, note in zip(predicted, annotations[start:start + chunk_size]):
                        if note:
                            result.update(note)
                elif annotations:
                    for result in predicted:
                        result.update(annotations)
                if mode == "live":
                    self._attach_live_metadata(predicted, chunk)
                else:
                    self._attach_upload_protocol(predicted, chunk)
                if review is not None:
                    review(predicted)
                db.insert_detections(self.settings.database_path, batch_id, predicted)
                totals.add(predicted)
                if keep_detections is None:
                    kept.extend(predicted)
                elif len(kept) < keep_detections:
                    kept.extend(predicted[:keep_detections - len(kept)])
        except Exception:
            db.delete_batch(self.settings.database_path, batch_id)
            raise

        duration_ms = (perf_counter() - started) * 1000
        db.update_batch(self.settings.database_path, batch_id, totals.rows, duration_ms)
        return {
            "batch_id": batch_id,
            "rows": totals.rows,
            "duration_ms": round(duration_ms, 1),
            **totals.as_dict(),
            "detections": kept,
        }

    @staticmethod
    def _attach_live_metadata(results, chunk):
        """Copy capture metadata into results when the predictor omitted it."""
        for result, (_, row) in zip(results, chunk.iterrows()):
            for column in ("source_ip", "destination_ip", "protocol"):
                if column not in result and column in row and pd.notna(row[column]):
                    result[column] = row[column]

    # The protocol indicators of the dataset format that name a transport or link protocol.
    UPLOAD_PROTOCOLS = ("TCP", "UDP", "ICMP", "ARP")

    @classmethod
    def _attach_upload_protocol(cls, results, chunk):
        """Name the protocol of uploaded records, which carry indicators and no name.

        A record of the dataset format says how much of its flow was TCP, UDP, ICMP or
        ARP; the largest of the four is stored as its protocol, so the dashboard can
        show uploads by protocol like captured traffic. A record with none of them
        keeps no protocol.
        """
        columns = [name for name in cls.UPLOAD_PROTOCOLS if name in chunk.columns]
        if not columns:
            return
        shares = chunk[columns].apply(pd.to_numeric, errors="coerce").fillna(0.0)
        strongest = shares.idxmax(axis=1)
        present = shares.max(axis=1) > 0
        for result, name, found in zip(results, strongest, present):
            if found and not result.get("protocol"):
                result["protocol"] = name

    def predict_records(self, records, user_id, mode="live", filename=None, origin=None,
                        thresholds=None, annotations=None, learning=False, review=None):
        """Predict captured windows. `origin` records where a live batch came from."""
        return self.predict_frame(pd.DataFrame(records), user_id, mode, filename, origin=origin,
                                  thresholds=thresholds, annotations=annotations, learning=learning,
                                  review=review)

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
        metadata_path = self.settings.model_directory / "model_metadata.json"
        threshold_path = self.settings.model_directory / "threshold.json"
        latency_path = self.settings.metrics_directory / "local_cpu_latency.json"
        metadata = (json.loads(metadata_path.read_text(encoding="utf-8"))
                    if metadata_path.is_file() else None)
        # Where the graphs came from: the bundle that was installed, and when the training
        # notebook exported each of them (backend/artifacts.py records both at installation).
        from backend.artifacts import install_record
        record = install_record(self.settings.results_directory)
        bundle_exported = (record or {}).get("exported_utc") or (metadata or {}).get("exported_utc")
        graphs = []
        for folder in (self.settings.graph_directory, self.settings.dataset_graph_directory):
            for path in sorted(folder.glob("*.png")) if folder.is_dir() else []:
                modified = path.stat().st_mtime
                listed = record is not None and f"{folder.name}/{path.name}" in record["files"]
                if listed and record["files"][f"{folder.name}/{path.name}"]:
                    exported, time_source = record["files"][f"{folder.name}/{path.name}"], "file"
                elif record is not None and not listed:
                    # Not part of the bundle: made on this computer, at the time of the file.
                    exported = datetime.fromtimestamp(modified, timezone.utc).isoformat(timespec="seconds")
                    time_source = "local"
                else:
                    # No time of its own is known: the export time of the bundle as a whole.
                    exported, time_source = bundle_exported, "bundle"
                graphs.append({
                    "name": path.stem,
                    # The file time in the address makes a browser fetch the picture again
                    # after another bundle was installed under the same file names.
                    "url": f"/api/graphs/{folder.name}/{path.name}?v={int(modified)}",
                    "exported_utc": exported,
                    "time_source": time_source,
                })
        threshold = (json.loads(threshold_path.read_text(encoding="utf-8"))
                     if threshold_path.is_file() else None)
        local_cpu_latency = (json.loads(latency_path.read_text(encoding="utf-8"))
                             if latency_path.is_file() else None)
        return {
            "metrics": metrics,
            "graphs": graphs,
            "bundle": {
                "run_id": (record or {}).get("run_id") or (metadata or {}).get("run_id"),
                "exported_utc": bundle_exported,
                # None for a model installed before installations were recorded.
                "file": (record or {}).get("bundle"),
                "installed_utc": (record or {}).get("installed_utc"),
            },
            "missing": missing,
            "model_metadata": metadata,
            "threshold": threshold,
            "local_cpu_latency": local_cpu_latency,
        }


class Summary:
    """Running counters shared by the upload response and the dashboard."""

    def __init__(self):
        self.rows = 0
        self.anomalies = 0
        self.attacks = 0
        self.categories = {}

    def add(self, results):
        for result in results:
            category = result["predicted_category"]
            anomaly = result["traffic_status"] == "ANOMALY"
            self.rows += 1
            self.anomalies += anomaly
            self.attacks += anomaly and category != "BENIGN"
            self.categories[category] = self.categories.get(category, 0) + 1
        return self

    def as_dict(self):
        return {
            "normal": self.rows - self.anomalies,
            "anomalies": self.anomalies,
            "attacks": self.attacks,
            "category_counts": dict(sorted(self.categories.items(), key=lambda item: -item[1])),
        }


def summarise(results):
    """Counters for a list of results (kept for callers that hold every row)."""
    return Summary().add(results).as_dict()

"""Colab stages. All handoffs use files so each notebook can start in a fresh runtime."""

from collections import Counter
from contextlib import closing, contextmanager
from datetime import datetime, timezone
import csv
import hashlib
import importlib.metadata
import json
from pathlib import Path
import platform
import shutil
import sqlite3
import tempfile
import time

import joblib
import numpy as np
import pandas as pd
from sklearn.model_selection import GroupShuffleSplit, train_test_split
from sklearn.preprocessing import StandardScaler

from backend.detection.preprocessing import numeric_features, scale_features
from training.config import (
    BATCH_SIZE, CHUNK_SIZE, CLASSES, DATASET_SOURCE, DEVELOPMENT_EPOCHS,
    DEVELOPMENT_ROWS_PER_CLASS, EPOCHS, FEATURES, FEATURE_DEFINITIONS, LABEL,
    LABEL_MAP, LEARNING_RATE, PAPER, PATIENCE, SEED, TARGET_FALSE_POSITIVE_RATE,
    THRESHOLD_OBJECTIVE,
)


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def write_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(data, indent=2, allow_nan=False) + "\n", encoding="utf-8")
    temporary.replace(path)


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def now():
    return datetime.now(timezone.utc).isoformat()


def versions():
    packages = ("numpy", "pandas", "scikit-learn", "joblib", "tensorflow", "keras", "matplotlib")
    return {"python": platform.python_version(),
            **{name: importlib.metadata.version(name) for name in packages}}


def check_dependencies(repository):
    import sys

    if sys.version_info[:2] not in {(3, 11), (3, 12)}:
        raise RuntimeError("Use a Colab runtime with Python 3.11 or 3.12.")
    installed = versions()
    for path in (repository / "backend/requirements.txt", repository / "training/requirements.txt"):
        for line in path.read_text().splitlines():
            if "==" in line:
                name, expected = line.split("==")
                if installed[name] != expected:
                    raise RuntimeError(f"Install the pinned dependencies and restart. {name} requires {expected}.")
    return installed


def stage_path(run, stage):
    return run.processed / f"{stage}.json"


def require_stage(run, stage):
    path = stage_path(run, stage)
    if not path.is_file():
        raise FileNotFoundError(f"Complete the {stage} notebook for run {run.run_id!r} first.")
    state = read_json(path)
    if state["run_id"] != run.run_id or state["development"] != run.development:
        raise ValueError("Notebook run ID and development mode must match preceding notebooks.")
    return state


def finish_stage(run, stage, **state):
    write_json(stage_path(run, stage), {"run_id": run.run_id,
               "development": run.development, "completed_utc": now(), **state})


@contextmanager
def stage_work(run, stage, *prerequisites):
    if stage_path(run, stage).exists():
        raise FileExistsError(f"{stage} already completed. Use a new run ID to repeat completed stages.")
    for name in prerequisites:
        require_stage(run, name)
    with tempfile.TemporaryDirectory(prefix=f"iiot-{stage}-") as directory:
        yield Path(directory)


def copy_files(source, target):
    target.mkdir(parents=True, exist_ok=True)
    for path in source.iterdir():
        if path.is_file():
            shutil.copy2(path, target / path.name)


# Dataset discovery and audit

def discover_csvs(directory):
    if not directory.is_dir():
        raise FileNotFoundError(f"Dataset directory is not visible in this runtime: {directory}")
    paths = sorted(path for path in directory.rglob("*")
                   if path.is_file() and path.suffix.lower() == ".csv")
    if not paths:
        raise FileNotFoundError(f"No CSV files found in {directory}")
    return paths


def label_id(label):
    try:
        return CLASSES.index(LABEL_MAP[label])
    except KeyError as error:
        raise ValueError(f"Unknown original CICIoT2023 label: {label!r}") from error


def update_statistics(statistics, values, reasons):
    for column, entry in enumerate(statistics):
        for reason, mask in reasons.items():
            entry[reason] += int(mask[:, column].sum())
        valid = values[:, column]
        valid = valid[np.isfinite(valid)].astype(np.float64)
        if valid.size:
            # Merge batch means and squared deviations. Avoid cancellation in variance.
            old_count = entry["count"]
            count = old_count + valid.size
            mean = float(valid.mean())
            delta = mean - entry["mean"]
            entry["m2"] += float(np.square(valid - mean).sum() + delta**2 * old_count * valid.size / count)
            entry["mean"] += delta * valid.size / count
            entry["count"] = int(count)
            entry["min"] = min(entry["min"], float(valid.min()))
            entry["max"] = max(entry["max"], float(valid.max()))


def scan_dataset(directory, index_path, group_column=None):
    """Read CSVs in chunks and index valid, exactly equal float32 feature rows on disk."""
    files = []
    labels = Counter()
    row_reasons = Counter()
    statistics = [dict(count=0, mean=0.0, m2=0.0, min=np.inf, max=-np.inf,
                       missing=0, non_numeric=0, infinite=0, float32_overflow=0)
                  for _ in FEATURES]
    rejected = 0
    with closing(sqlite3.connect(index_path)) as index:
        index.execute("""
            CREATE TABLE vectors (id INTEGER PRIMARY KEY, features BLOB UNIQUE NOT NULL,
                label TEXT NOT NULL, source TEXT NOT NULL, row_number INTEGER NOT NULL,
                capture_group TEXT, copies INTEGER NOT NULL DEFAULT 1,
                conflict INTEGER NOT NULL DEFAULT 0)
        """)
        for path in discover_csvs(directory):
            source = path.relative_to(directory).as_posix()
            with path.open(newline="", encoding="utf-8-sig") as stream:
                columns = next(csv.reader(stream), [])
            required = (*FEATURES, LABEL)
            if group_column:
                if group_column in required:
                    raise ValueError("Group column must be metadata separate from features and labels.")
                required += (group_column,)
            if len(set(columns)) != len(columns) or not set(required).issubset(columns):
                raise ValueError(f"Invalid schema in {source}. Missing {sorted(set(required) - set(columns))}; "
                                 f"duplicate headers: {[name for name, n in Counter(columns).items() if n > 1]}")
            fingerprint = sha256(path)
            row_count = 0
            chunks = pd.read_csv(path, chunksize=CHUNK_SIZE, dtype=str, usecols=list(required),
                                 keep_default_na=False, skip_blank_lines=False, index_col=False)
            for chunk in chunks:
                values, reasons = numeric_features(chunk, FEATURES)
                labels.update(chunk[LABEL])
                invalid = ~np.isfinite(values).all(axis=1)
                rejected += int(invalid.sum())
                for reason, mask in reasons.items():
                    row_reasons[reason] += int(mask.any(axis=1).sum())
                update_statistics(statistics, values, reasons)
                source_labels = chunk[LABEL].tolist()
                groups = chunk[group_column].tolist() if group_column else [None] * len(chunk)
                if group_column and any(not group.strip() for group in groups):
                    raise ValueError(f"Blank capture/session group in {source}")
                index.executemany("""
                    INSERT INTO vectors (features, label, source, row_number, capture_group)
                    VALUES (?, ?, ?, ?, ?) ON CONFLICT(features) DO UPDATE SET
                    copies = copies + 1, conflict = conflict OR label != excluded.label
                """, ((values[row].tobytes(), source_labels[row], source, row_count + int(row) + 1,
                       groups[row]) for row in np.flatnonzero(~invalid)))
                index.commit()
                row_count += len(chunk)
            if sha256(path) != fingerprint:
                raise ValueError(f"Dataset file changed during audit: {source}")
            files.append({"file": source, "bytes": path.stat().st_size, "sha256": fingerprint,
                          "rows": row_count, "columns": columns,
                          "extra_columns": [name for name in columns if name not in (*FEATURES, LABEL)],
                          "parsed_types": {"features": "float32 numeric or invalid",
                                           "label": "original CSV string"}})
        unique, duplicate_rows, duplicate_groups, conflicts, conflict_rows = index.execute("""
            SELECT COUNT(*), COALESCE(SUM(copies - 1), 0), COUNT(CASE WHEN copies > 1 THEN 1 END),
                   COALESCE(SUM(conflict), 0), COALESCE(SUM(copies * conflict), 0) FROM vectors
        """).fetchone()
    if not sum(file["rows"] for file in files):
        raise ValueError("The discovered CSV files contain no data records.")
    for name, entry in zip(FEATURES, statistics):
        entry["feature"] = name
        count = entry["count"]
        entry["std_population"] = float(np.sqrt(entry.pop("m2") / count)) if count else None
        entry["constant"] = bool(count and entry["min"] == entry["max"])
        if not count:
            entry.update(mean=None, min=None, max=None)
    present = {LABEL_MAP[label] for label in labels if label in LABEL_MAP}
    summary = {
        "dataset_source": DATASET_SOURCE, "dataset_release": "CICIoT2023 (user-supplied CSV subset)",
        "input_directory": str(directory),
        "files": files, "bytes": sum(file["bytes"] for file in files),
        "rows": sum(file["rows"] for file in files), "invalid_rows": rejected,
        "row_reasons_may_overlap": dict(row_reasons), "original_label_counts": dict(sorted(labels.items())),
        "unknown_labels": sorted(labels.keys() - LABEL_MAP.keys()),
        "missing_categories": [name for name in CLASSES if name not in present],
        "valid_unique_vectors": unique, "duplicate_rows_after_first": duplicate_rows,
        "duplicate_vector_groups": duplicate_groups, "conflicting_vectors": conflicts,
        "rows_in_conflicting_vectors": conflict_rows, "group_column": group_column,
        "duplicate_scope": "Exact equality on finite parsed float32 vectors after signed zero normalization. "
                           "Includes cross-file matches. Excludes invalid rows and near matches. "
                           "Conflicts use original labels, even within one canonical category.",
    }
    return summary, statistics


def audit_dataset(run, group_column=None, *, dataset_dir=None):
    directory = Path(dataset_dir) if dataset_dir is not None else run.root / "dataset"
    with stage_work(run, "audit") as work:
        index = work / "audit_index.sqlite3"
        summary, statistics = scan_dataset(directory, index, group_column)
        summary.update(run_id=run.run_id, development=run.development)
        reports = run.results / "dataset"
        write_json(reports / "audit_summary.json", summary)
        pd.DataFrame(statistics).to_csv(reports / "feature_statistics.csv", index=False)
        counts = pd.Series(summary["original_label_counts"], dtype="int64", name="count")
        distribution = counts.rename_axis("original_label").to_frame()
        distribution["percent"] = counts / summary["rows"] * 100
        distribution.to_csv(reports / "class_distribution.csv")
        plot = distribution["count"].plot.barh(figsize=(10, max(4, len(counts) * 0.23)),
                                               title="Original CICIoT2023 label counts")
        plot.set_xlabel("CSV records")
        save_plot(plot.figure, reports / "class_distribution.png")
        (reports / "audit_report.md").write_text(
            f"# CICIoT2023 dataset audit\n\nRun `{run.run_id}` (development mode: {run.development})\n\n"
            f"Input directory: `{directory}`.\n\n"
            f"Found {len(summary['files'])} CSV files, {summary['bytes']:,} bytes and {summary['rows']:,} rows.\n\n"
            f"Invalid feature rows: {summary['invalid_rows']:,}. Duplicate rows beyond the first: "
            f"{summary['duplicate_rows_after_first']:,}. Conflicting vectors: {summary['conflicting_vectors']:,}.\n\n"
            f"{summary['duplicate_scope']}\n\n"
            f"Unknown labels: {summary['unknown_labels']}. Missing categories: {summary['missing_categories']}.\n\n"
            "Keep all approved features. Review constants and scale differences in the feature report. "
            "Discard invalid rows and all copies of label-conflicting vectors, deduplicate the rest and fit "
            "the scaler on training only. Review class coverage after cleaning.\n\n"
            f"[CICIoT2023 dataset documentation]({DATASET_SOURCE})\n", encoding="utf-8")
        if summary["unknown_labels"] or summary["missing_categories"]:
            raise ValueError("Eight-class preprocessing blocked. See dataset/audit_summary.json for labels.")
        run.processed.mkdir(parents=True, exist_ok=True)
        digest = sha256(index)
        shutil.copy2(index, run.processed / index.name)
        finish_stage(run, "audit", summary=summary, index_sha256=digest)
        return summary


# Split, fit and persist preprocessing

def split_indices(targets, groups=None):
    indices = np.arange(len(targets))
    expected = set(range(len(CLASSES)))
    if set(targets) != expected:
        raise ValueError("All eight classes must survive cleaning before splitting.")
    if groups is None:
        try:
            train, held_out = train_test_split(indices, test_size=0.30, stratify=targets, random_state=SEED)
            validation, test = train_test_split(held_out, test_size=0.50, stratify=targets[held_out],
                                                random_state=SEED)
        except ValueError as error:
            raise ValueError("Too few records for an eight-class stratified split.") from error
        split = train, validation, test
    else:
        # Among group-isolated candidates with full class coverage, minimize the
        # average class-wise deviation from the desired proportions.
        totals = np.bincount(targets, minlength=len(CLASSES))
        desired = np.array([[0.70], [0.15], [0.15]])
        best_loss, split = np.inf, None
        group_count = len(np.unique(groups))
        if group_count < 3:
            raise ValueError("Group-isolated splitting requires at least three distinct groups.")
        held_out_groups = max(2, int(np.ceil(0.30 * group_count)))
        outer = GroupShuffleSplit(n_splits=32, test_size=held_out_groups, random_state=SEED)
        for train, held_out in outer.split(indices, groups=groups):
            inner = GroupShuffleSplit(n_splits=8, test_size=0.50, random_state=SEED)
            for val, tst in inner.split(held_out, groups=groups[held_out]):
                candidate = train, held_out[val], held_out[tst]
                counts = np.array([np.bincount(targets[part], minlength=len(CLASSES)) for part in candidate])
                loss = np.abs(counts / totals - desired).mean()
                if counts.min() > 0 and loss < best_loss:
                    best_loss, split = loss, candidate
        if split is None:
            raise ValueError("Could not find a group-isolated split containing all eight classes.")
    if any(set(targets[part]) != expected for part in split):
        raise ValueError("A split lacks required categories. Review rare-class support after cleaning.")
    return dict(zip(("train", "validation", "test"), map(np.sort, split)))


def index_batches(index):
    cursor = index.execute("SELECT id, features, label, source, row_number, capture_group "
                           "FROM vectors WHERE conflict = 0 ORDER BY id")
    while rows := cursor.fetchmany(CHUNK_SIZE):
        yield rows


def feature_schema():
    return {
        "names": list(FEATURES), "dtype": "float32", "target": LABEL,
        "features": [{"name": name, "dtype": "float32", "definition": description}
                     for name, description in zip(FEATURES, FEATURE_DEFINITIONS)],
        "definitions_source": PAPER,
        "selection": "All 46 approved original CSV numeric features retained as the baseline.",
        "aggregation": "Published CSV averages packet features in 10- or 100-packet windows depending on traffic type. "
                       "Consume existing CSV aggregates. Extractor units, ordering and live parity are unverified.",
        "transformation": "Numeric parsing, float32 conversion and training-only StandardScaler.",
    }


def prepare_data(run):
    audit = require_stage(run, "audit")
    with stage_work(run, "preprocessing", "audit") as work:
        source_index = run.processed / "audit_index.sqlite3"
        local_index = work / source_index.name
        shutil.copy2(source_index, local_index)
        if sha256(local_index) != audit["index_sha256"]:
            raise ValueError("Audit index checksum mismatch.")
        output = work / "arrays"
        output.mkdir()
        with closing(sqlite3.connect(local_index)) as index:
            metadata = index.execute("SELECT label, capture_group FROM vectors WHERE conflict = 0 ORDER BY id")
            # Retain only numeric target IDs and (if present) group IDs in memory.
            group_ids = {}
            if audit["summary"]["group_column"]:
                rows = np.fromiter(
                    ((label_id(label), group_ids.setdefault(group, len(group_ids)))
                     for label, group in metadata),
                    dtype=[("target", "int8"), ("group", "int32")],
                )
                targets, groups = rows["target"], rows["group"]
            else:
                targets = np.fromiter((label_id(label) for label, _ in metadata), dtype=np.int8)
                groups = None
            selected = np.arange(len(targets))
            if run.development and targets.size:
                rng = np.random.default_rng(SEED)
                selected = np.sort(np.concatenate([
                    rng.choice(class_rows, min(len(class_rows), DEVELOPMENT_ROWS_PER_CLASS), replace=False)
                    for category in range(len(CLASSES)) if (class_rows := np.flatnonzero(targets == category)).size
                ]))
            partitions = split_indices(targets[selected], None if groups is None else groups[selected])
            assignments = np.full(len(targets), -1, dtype=np.int8)
            for partition_id, positions in enumerate(partitions.values()):
                assignments[selected[positions]] = partition_id

            scaler = StandardScaler()
            offset = 0
            for rows in index_batches(index):
                train_mask = assignments[offset:offset + len(rows)] == 0
                if train_mask.any():
                    values = np.frombuffer(b"".join(row[1] for row, keep in zip(rows, train_mask) if keep),
                                           dtype="<f4").reshape(-1, len(FEATURES))
                    scaler.partial_fit(values)
                offset += len(rows)
            if int(scaler.n_samples_seen_) != len(partitions["train"]):
                raise ValueError("Scaler fitting count differs from training membership.")

            arrays = {}
            offsets = dict.fromkeys(partitions, 0)
            label_width = max(map(len, LABEL_MAP))
            for name, positions in partitions.items():
                count = len(positions)
                arrays[name] = {
                    "x": np.lib.format.open_memmap(output / f"{name}_x.npy", mode="w+", dtype="float32",
                                                  shape=(count, len(FEATURES))),
                    "y": np.lib.format.open_memmap(output / f"{name}_y.npy", mode="w+", dtype="int8",
                                                  shape=(count,)),
                    "id": np.lib.format.open_memmap(output / f"{name}_id.npy", mode="w+", dtype="int64",
                                                   shape=(count,)),
                    "label": np.lib.format.open_memmap(output / f"{name}_label.npy", mode="w+",
                                                      dtype=f"S{label_width}", shape=(count,)),
                }
            with (output / "split_membership.csv").open("w", newline="", encoding="utf-8") as stream:
                writer = csv.writer(stream)
                writer.writerow(["record_id", "partition", "source_file", "source_row", "capture_group",
                                 "original_label", "actual_class"])
                offset = 0
                for rows in index_batches(index):
                    for partition_id, name in enumerate(partitions):
                        positions = np.flatnonzero(assignments[offset:offset + len(rows)] == partition_id)
                        if not positions.size:
                            continue
                        records = [rows[position] for position in positions]
                        ids, vectors, labels, files, numbers, capture_groups = zip(*records)
                        values = np.frombuffer(b"".join(vectors), dtype="<f4").reshape(-1, len(FEATURES))
                        answers = targets[offset + positions]
                        destination = slice(offsets[name], offsets[name] + len(records))
                        arrays[name]["x"][destination] = scale_features(values, scaler)
                        arrays[name]["y"][destination] = answers
                        arrays[name]["id"][destination] = ids
                        arrays[name]["label"][destination] = labels
                        writer.writerows((rid, name, file, row, group, label, CLASSES[target])
                                         for rid, file, row, group, label, target in
                                         zip(ids, files, numbers, capture_groups, labels, answers))
                        offsets[name] += len(records)
                    offset += len(rows)
            for partition in arrays.values():
                for array in partition.values():
                    array.flush()
            counts = {name: np.bincount(targets[selected[positions]], minlength=len(CLASSES)).tolist()
                      for name, positions in partitions.items()}
        training_counts = np.array(counts["train"])
        weights = np.sqrt(len(partitions["train"]) / (len(CLASSES) * training_counts))
        split = {
            "seed": SEED, "target_proportions": [0.70, 0.15, 0.15],
            "strategy": "group-isolated seeded split" if groups is not None else "duplicate-aware stratified row split",
            "group_column": audit["summary"]["group_column"],
            "limitations": "Within-benchmark evaluation. Capture/session overlap is unknown for merged CSVs "
                           "without verified group IDs. Unseen-attack and deployment generalization are untested.",
            "cleaning": "Remove invalid rows, exclude conflicting vectors, keep the first row of all other vectors.",
            "sampling": (f"Up to {DEVELOPMENT_ROWS_PER_CLASS} deduplicated rows per class before splitting. "
                         "Development metrics are for workflow checks only." if run.development else
                         "No sampling or synthetic balancing. Validation and test follow the split distribution."),
            "counts": {name: dict(zip(CLASSES, class_counts)) for name, class_counts in counts.items()},
            "actual_proportions": {name: count / len(selected) for name, count in offsets.items()},
            "class_weights": dict(zip(CLASSES, weights.tolist())),
            "weights_policy": ("Square root of inverse training frequency: rare classes are up-weighted "
                              "without letting a 300-row class dominate the loss."),
            "scaler_fit_rows": int(scaler.n_samples_seen_),
        }
        joblib.dump(scaler, output / "scaler.joblib")
        write_json(output / "feature_schema.json", feature_schema())
        write_json(output / "class_mapping.json", {"classes": list(CLASSES), "original_to_category": LABEL_MAP})
        write_json(output / "split_metadata.json", split)
        copy_files(output, run.processed)
        finish_stage(run, "preprocessing", split=split,
                     files={path.name: sha256(path) for path in output.iterdir() if path.is_file()})
        return split


def save_plot(figure, path):
    from matplotlib import pyplot as plt

    path.parent.mkdir(parents=True, exist_ok=True)
    figure.tight_layout()
    figure.savefig(path, dpi=140)
    plt.close(figure)


@contextmanager
def load_partitions(run, work, *names):
    """Stage verified arrays on local SSD before memory mapping them."""
    state = require_stage(run, "preprocessing")
    loaded = {}
    for name in names:
        arrays = {}
        for kind in ("x", "y", "id", "label"):
            filename = f"{name}_{kind}.npy"
            destination = work / filename
            shutil.copy2(run.processed / filename, destination)
            if sha256(destination) != state["files"][filename]:
                raise ValueError(f"Processed data checksum mismatch: {filename}")
            arrays[kind] = np.load(destination, mmap_mode="r", allow_pickle=False)
        length = sum(state["split"]["counts"][name].values())
        if arrays["x"].shape != (length, len(FEATURES)) or any(
                arrays[kind].shape != (length,) for kind in ("y", "id", "label")):
            raise ValueError(f"Invalid {name} split dimensions.")
        loaded[name] = arrays
    yield loaded


def check_preprocessed_file(run, name):
    path = run.processed / name
    if sha256(path) != require_stage(run, "preprocessing")["files"][name]:
        raise ValueError(f"Preprocessing artifact checksum mismatch: {name}")
    return path


# Model training and validation calibration

def seed_tensorflow(tf):
    tf.keras.utils.set_random_seed(SEED)
    tf.config.experimental.enable_op_determinism()


def make_model(tf, kind):
    layers = tf.keras.layers
    if kind == "autoencoder":
        structure = [layers.Dense(width, activation="relu") for width in (32, 16, 8, 16, 32)]
        output = layers.Dense(len(FEATURES), activation="linear")
        loss, metrics = "mse", []
    elif kind == "ann":
        structure = [layers.Dense(128, activation="relu"), layers.Dropout(0.2),
                     layers.Dense(64, activation="relu"), layers.Dropout(0.2),
                     layers.Dense(32, activation="relu")]
        output = layers.Dense(len(CLASSES), activation="softmax")
        loss, metrics = "sparse_categorical_crossentropy", ["accuracy"]
    else:
        raise ValueError(f"Unsupported model: {kind}")
    model = tf.keras.Sequential([layers.Input(shape=(len(FEATURES),)), *structure, output], name=kind)
    model.compile(optimizer=tf.keras.optimizers.Adam(learning_rate=LEARNING_RATE), loss=loss, metrics=metrics)
    return model


def model_dataset(tf, partition, autoencoder, training, weights=None):
    indices = np.flatnonzero(partition["y"] == 0) if autoencoder else np.arange(len(partition["y"]))
    rng = np.random.default_rng(SEED)
    feature_spec = tf.TensorSpec((None, len(FEATURES)), tf.float32)
    target_spec = feature_spec if autoencoder else tf.TensorSpec((None,), tf.int32)
    signature = (feature_spec, target_spec)

    def batches():
        order = rng.permutation(indices) if training else indices
        for start in range(0, len(order), BATCH_SIZE):
            positions = order[start:start + BATCH_SIZE]
            x = partition["x"][positions]
            if autoencoder:
                yield x, x
            else:
                y = partition["y"][positions].astype(np.int32)
                if weights is None:
                    yield x, y
                else:
                    yield x, y, weights[y]

    if weights is not None:
        signature += (tf.TensorSpec((None,), tf.float32),)
    dataset = tf.data.Dataset.from_generator(batches, output_signature=signature)
    steps = (len(indices) + BATCH_SIZE - 1) // BATCH_SIZE
    return dataset.apply(tf.data.experimental.assert_cardinality(steps)).prefetch(1)


def threshold_candidates(errors, attacks, objective=THRESHOLD_OBJECTIVE,
                         target_false_positive_rate=TARGET_FALSE_POSITIVE_RATE):
    """Compare actual benign quantiles and all unique-score boundaries in O(n log n).

    Two operating points are always reported: the anomaly-F1 maximiser and the
    lowest threshold that keeps the benign false-positive rate inside
    ``target_false_positive_rate``. ``objective`` selects which one becomes the
    frozen ``value``, so the application and the report cannot disagree.
    """
    if (errors.ndim != 1 or errors.shape != attacks.shape or attacks.dtype != bool
            or not np.isfinite(errors).all() or (errors < 0).any() or not attacks.any() or attacks.all()):
        raise ValueError("Threshold calibration requires finite errors and both validation groups.")
    if objective not in ("f1", "target_fpr"):
        raise ValueError("Threshold objective must be 'f1' or 'target_fpr'.")
    if not 0 < target_false_positive_rate < 1:
        raise ValueError("Target false-positive rate must lie strictly between 0 and 1.")
    ordered = np.argsort(errors, kind="stable")
    sorted_errors, sorted_attacks = errors[ordered], attacks[ordered]
    attack_count = int(attacks.sum())
    benign_count = len(errors) - attack_count
    tail_attack_counts = np.r_[np.cumsum(sorted_attacks[::-1])[::-1], 0]
    quantiles = (90, 95, 97.5, 99, 99.5)
    baselines = np.percentile(errors[~attacks], quantiles)
    # A zero threshold also considers flagging all positive scores. Zero errors
    # can never be anomalous under a nonnegative threshold and the strict rule.
    candidates = np.unique(np.r_[0.0, sorted_errors, baselines])
    rejected = np.searchsorted(sorted_errors, candidates, side="right")
    tp = tail_attack_counts[rejected]
    fp = len(errors) - rejected - tp
    fn = attack_count - tp
    f1 = 2 * tp / (2 * tp + fp + fn)
    f1_winner = int(np.lexsort((-candidates, fp, -f1))[0])

    # The false-positive rate only falls as the threshold rises, so the first
    # candidate inside the target keeps the most attacks without exceeding it.
    inside_target = np.flatnonzero(fp / benign_count <= target_false_positive_rate)
    fpr_winner = int(inside_target[0]) if inside_target.size else len(candidates) - 1

    def report(index):
        predicted = tp[index] + fp[index]
        return {
            "value": float(candidates[index]), "f1": float(f1[index]),
            "precision": float(tp[index] / predicted) if predicted else None,
            "recall": float(tp[index] / attack_count),
            "false_positive_rate": float(fp[index] / benign_count),
            "missed_attack_rate": float(fn[index] / attack_count),
        }

    operating_points = {
        "f1_max": report(f1_winner),
        "target_fpr": {**report(fpr_winner), "target_false_positive_rate": target_false_positive_rate},
    }
    methods = {
        "f1_max": "Maximize anomaly F1; ties favor fewer false positives, then higher threshold.",
        "target_fpr": ("Lowest threshold with a benign false-positive rate at or below the target; "
                       "ties favor fewer false positives."),
    }
    chosen = "f1_max" if objective == "f1" else "target_fpr"
    return {**operating_points[chosen], "comparison": ">", "calibration_partition": "validation",
            "objective": objective, "operating_points": operating_points,
            "method": methods[chosen],
            "validation_rows": len(errors), "attack_rows": attack_count,
            "candidate_count": len(candidates),
            "benign_percentiles": {str(percentile): report(np.searchsorted(candidates, score))
                                    for percentile, score in zip(quantiles, baselines)}}


def reconstruction_scores(model, values):
    from backend.detection.predictor import reconstruction_errors

    errors = np.empty(len(values), dtype=np.float64)
    for start in range(0, len(values), BATCH_SIZE):
        batch = slice(start, start + BATCH_SIZE)
        errors[batch] = reconstruction_errors(values[batch], model(values[batch]))
    return errors


def train_model(run, kind):
    import tensorflow as tf

    if kind not in ("autoencoder", "ann"):
        raise ValueError(f"Unsupported model: {kind}")
    with stage_work(run, kind, "preprocessing") as work, load_partitions(
            run, work, "train", "validation") as partitions:
        seed_tensorflow(tf)
        run.checkpoints.mkdir(parents=True, exist_ok=True)
        run.models.mkdir(parents=True, exist_ok=True)
        checkpoint = run.checkpoints / f"best_{kind}.keras"
        checkpoint.unlink(missing_ok=True)
        autoencoder = kind == "autoencoder"
        model = make_model(tf, kind)
        weights_by_name = require_stage(run, "preprocessing")["split"]["class_weights"]
        weights = None if autoencoder else np.array([weights_by_name[name] for name in CLASSES],
                                                      dtype=np.float32)
        training = model_dataset(tf, partitions["train"], autoencoder, training=True, weights=weights)
        validation = model_dataset(tf, partitions["validation"], autoencoder, training=False)
        history = model.fit(
            training, validation_data=validation, shuffle=False,
            epochs=DEVELOPMENT_EPOCHS if run.development else EPOCHS,
            callbacks=[
                tf.keras.callbacks.TerminateOnNaN(),
                tf.keras.callbacks.ModelCheckpoint(checkpoint, monitor="val_loss", save_best_only=True),
                tf.keras.callbacks.ReduceLROnPlateau(monitor="val_loss", factor=0.5, patience=2,
                                                    min_lr=1e-5, verbose=1),
                tf.keras.callbacks.EarlyStopping(monitor="val_loss", patience=PATIENCE, restore_best_weights=True),
            ],
        ).history
        if (not history.get("val_loss") or not checkpoint.is_file()
                or not all(np.isfinite(values).all() for values in history.values())):
            raise ValueError(f"{kind} training did not produce a finite validated checkpoint.")
        # Copy the actual lowest-validation-loss checkpoint into the frozen model set.
        model_path = run.models / f"{kind}.keras"
        shutil.copy2(checkpoint, model_path)
        history_path = run.results / "training_history" / f"{kind}_history.json"
        write_json(history_path, history)

        artifacts = {model_path.name: sha256(model_path)}
        if autoencoder:
            best = tf.keras.models.load_model(model_path, compile=False)
            errors = reconstruction_scores(lambda x: best(x, training=False).numpy(),
                                           partitions["validation"]["x"])
            threshold = threshold_candidates(errors, partitions["validation"]["y"] != 0)
            threshold["calibrated_utc"] = now()
            write_json(run.models / "threshold.json", threshold)
            artifacts["threshold.json"] = sha256(run.models / "threshold.json")
        config = {
            "seed": SEED, "optimizer": "Adam", "learning_rate": LEARNING_RATE, "batch_size": BATCH_SIZE,
            "maximum_epochs": DEVELOPMENT_EPOCHS if run.development else EPOCHS,
            "patience": PATIENCE, "monitor": "val_loss", "best_epoch": int(np.argmin(history["val_loss"]) + 1),
            "epochs_completed": len(history["val_loss"]), "model": json.loads(model.to_json()),
            "training_rows": "BENIGN only" if autoencoder else "All eight classes; weighted training loss",
            "validation_rows": "BENIGN only" if autoencoder else "All eight classes; unweighted validation loss",
            "tensorflow_visible_gpus": [gpu.name for gpu in tf.config.list_physical_devices("GPU")],
        }
        finish_stage(run, kind, config=config, files=artifacts,
                     history_sha256=sha256(history_path), versions=versions())
        return config


# Held-out evaluation and reporting

def classification_metrics(matrix, categories):
    matrix = np.asarray(matrix)
    expected = matrix.sum(axis=1)
    predicted = matrix.sum(axis=0)
    correct = matrix.diagonal()

    def ratio(numerator, denominator):
        return float(numerator / denominator) if denominator else None

    rows = [
        {"category": name, "precision": ratio(c, p), "recall": ratio(c, n),
         "f1": ratio(2 * c, p + n), "support": int(n)}
        for name, c, p, n in zip(categories, correct, predicted, expected)
    ]
    result = {
        "accuracy": float(correct.sum() / matrix.sum()),
        **{f"macro_{key}": float(np.mean([row[key] or 0 for row in rows]))
           for key in ("precision", "recall", "f1")},
        "weighted_f1": float(sum((row["f1"] or 0) * row["support"] for row in rows) / matrix.sum()),
        "classes": list(categories), "confusion_matrix": matrix.tolist(), "class_wise": rows,
        "metric_policy": "Undefined class ratios are null and contribute zero to averages. "
                         "Confusion matrices use actual rows and predicted columns.",
    }
    if len(categories) == 2:
        tn, fp, fn, tp = matrix.ravel()
        result.update(false_positive_rate=ratio(fp, tn + fp), false_negative_rate=ratio(fn, fn + tp))
    return result


def benchmark_models(autoencoder, ann, values, threshold, repetitions=20):
    """Time in-memory scaled-input model calls, including conversion and hybrid gating."""
    from backend.detection.predictor import hybrid_outputs, probabilities, reconstruction_errors

    operations = {
        "autoencoder": lambda x: reconstruction_errors(x, autoencoder(x)) > threshold,
        "ann": lambda x: probabilities(ann, x, len(CLASSES)).argmax(axis=1),
        "hybrid": lambda x: hybrid_outputs(autoencoder, ann, x, threshold, len(CLASSES)),
    }
    measurements = []
    for size in sorted({1, min(BATCH_SIZE, len(values))}):
        # Spread starts over the supplied sample. The same batches go to all models.
        starts = np.linspace(0, len(values) - size, repetitions, dtype=int)
        for name, operation in operations.items():
            for _ in range(3):
                operation(values[:size])
            elapsed = []
            for start in starts:
                before = time.perf_counter()
                operation(values[start:start + size])
                elapsed.append((time.perf_counter() - before) * 1000)
            measurements.append({"model": name, "batch_size": size, "repetitions": repetitions,
                                 "batch_ms": elapsed, "median_batch_ms": float(np.median(elapsed)),
                                 "p95_batch_ms": float(np.percentile(elapsed, 95)),
                                 "median_batch_ms_per_row": float(np.median(elapsed) / size)})
    cpu = platform.processor() or platform.machine()
    if Path("/proc/cpuinfo").is_file():
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                cpu = line.split(":", 1)[1].strip()
                break
    return {"device": "CPU", "cpu": cpu, "platform": platform.platform(),
            "available_sample_rows": len(values), "warmup_batches_per_model_and_size": 3,
            "scope": "Warmed eager model execution, NumPy result conversion and decisions on scaled in-memory data. "
                     "Excludes scaling, model loading, capture, feature extraction, file I/O and UI.",
            "measurements": measurements}


def plot_evaluation(run, binary, multiclass, latencies, errors, truth, anomaly, final, confidence, curves, threshold):
    from matplotlib import pyplot as plt

    graphs = run.results / "graphs"
    numbers = {}

    for kind, metric in (("autoencoder", "loss"), ("ann", "accuracy"), ("ann", "loss")):
        history = read_json(run.results / "training_history" / f"{kind}_history.json")
        figure, axis = plt.subplots()
        epoch = np.arange(1, len(history[metric]) + 1)
        for key, label in ((metric, "Training"), ("val_" + metric, "Validation")):
            axis.plot(epoch, history[key], label=label)
        axis.set(title=f"{kind.title()} {metric}", xlabel="Epoch", ylabel=metric.title())
        axis.legend()
        save_plot(figure, graphs / f"{kind}_{metric}.png")

    # The transform makes small errors visible while keeping zero and large tails in the display.
    log_errors = np.log1p(errors)
    bins = np.histogram_bin_edges(log_errors, bins=60)
    populations = {"Benign": log_errors[truth == 0], "Attack": log_errors[truth != 0]}
    numbers["reconstruction_error_histogram"] = {
        "log1p_bin_edges": bins.tolist(),
        **{label: np.histogram(values, bins=bins)[0].tolist() for label, values in populations.items()},
    }
    for show_threshold in (False, True):
        figure, axis = plt.subplots()
        for label, values in populations.items():
            axis.hist(values, bins=bins, histtype="step", label=label)
        if show_threshold:
            axis.axvline(np.log1p(threshold), color="black", linestyle="--", label="Frozen validation threshold")
        axis.set(title="Held-out reconstruction errors", xlabel="log(1 + scaled-space MSE)", ylabel="Records")
        axis.legend()
        save_plot(figure, graphs / ("threshold.png" if show_threshold else "reconstruction_errors.png"))

    for filename, labels, counts, title in (
            ("normal_anomaly", ("NORMAL", "ANOMALY"), np.bincount(anomaly.astype(int), minlength=2),
             "Autoencoder gate on held-out records"),
            ("predicted_categories", CLASSES, np.bincount(final, minlength=len(CLASSES)),
             "Hybrid predicted categories on held-out records")):
        numbers[filename] = dict(zip(labels, counts.tolist()))
        figure, axis = plt.subplots(figsize=(8, 4))
        axis.bar(labels, counts)
        axis.tick_params(axis="x", rotation=30)
        axis.set(title=title, ylabel="Records")
        save_plot(figure, graphs / f"{filename}.png")

    from sklearn.metrics import ConfusionMatrixDisplay

    for name, metrics in multiclass.items():
        figure, axis = plt.subplots(figsize=(9, 7))
        ConfusionMatrixDisplay(np.array(metrics["confusion_matrix"]), display_labels=list(CLASSES)).plot(
            ax=axis, cmap="Blues", xticks_rotation=40, values_format="d", colorbar=False)
        axis.set_title(f"{name.upper()} eight-class confusion matrix")
        save_plot(figure, graphs / f"{name}_confusion_matrix.png")

    figure, axes = plt.subplots(2, 1, figsize=(10, 8), sharex=True)
    for axis, (name, metrics) in zip(axes, multiclass.items()):
        frame = pd.DataFrame(metrics["class_wise"]).set_index("category")
        frame[["precision", "recall", "f1"]].plot.bar(ax=axis)
        axis.set(title=name.upper(), ylim=(0, 1), ylabel="Score")
        axis.tick_params(axis="x", rotation=30)
    save_plot(figure, graphs / "class_wise_scores.png")

    figure, axis = plt.subplots(figsize=(7, 6))
    for category, (fpr, tpr, _) in curves.items():
        axis.plot(fpr, tpr, label=f"{category} ({multiclass['ann']['roc_auc_ovr_by_class'][category]:.3f})")
    axis.plot([0, 1], [0, 1], "--", color="grey")
    axis.set(title="ANN one-vs-rest ROC on held-out records", xlabel="False positive rate",
             ylabel="True positive rate")
    axis.legend()
    save_plot(figure, graphs / "ann_roc.png")

    figure, axis = plt.subplots(figsize=(8, 4))
    pd.DataFrame({model: {key: scores[key] for key in ("accuracy", "macro_f1", "weighted_f1")}
                  for model, scores in binary.items()}).T.plot.bar(ax=axis, rot=0)
    axis.set(title="Common binary task on identical test rows", ylabel="Score", ylim=(0, 1))
    save_plot(figure, graphs / "binary_comparison.png")

    figure, axis = plt.subplots()
    counts, bins = np.histogram(confidence, bins=np.linspace(0, 1, 31))
    axis.stairs(counts, bins, fill=True)
    numbers["ann_confidence_histogram"] = {"bin_edges": bins.tolist(), "counts": counts.tolist(),
                                           "population": "ANN-only scores on all untouched held-out rows"}
    axis.set(title="ANN maximum probability on all held-out records", xlabel="Maximum probability",
             ylabel="Records")
    save_plot(figure, graphs / "ann_confidence.png")

    plot_latency(latencies, graphs / "inference_time.png", "Colab CPU inference")
    write_json(graphs / "plot_values.json", numbers)


def plot_latency(latencies, path, title):
    from matplotlib import pyplot as plt

    figure, axis = plt.subplots()
    frame = pd.DataFrame(latencies["measurements"])
    frame.pivot(index="model", columns="batch_size", values="median_batch_ms").plot.bar(ax=axis, rot=0)
    axis.set(title=title, ylabel="Median milliseconds per batch")
    save_plot(figure, path)


def check_frozen_models(run):
    checksums = {}
    for kind in ("autoencoder", "ann"):
        state = require_stage(run, kind)
        for name, expected in state["files"].items():
            if sha256(run.models / name) != expected:
                raise ValueError(f"Frozen model artifact checksum mismatch: {name}")
        history = run.results / "training_history" / f"{kind}_history.json"
        if sha256(history) != state["history_sha256"]:
            raise ValueError(f"Training history checksum mismatch: {kind}")
        checksums.update(state["files"])
    return checksums


def evaluate_models(run):
    import tensorflow as tf
    from sklearn.metrics import auc, confusion_matrix, roc_curve

    from backend.detection.predictor import hybrid_outputs, keras_models, probabilities

    with stage_work(run, "evaluation", "preprocessing", "autoencoder", "ann") as work, load_partitions(
            run, work, "test") as partitions:
        seed_tensorflow(tf)
        frozen = check_frozen_models(run)
        threshold = read_json(run.models / "threshold.json")["value"]
        if not np.isfinite(threshold) or threshold < 0:
            raise ValueError("Frozen threshold must be finite and nonnegative.")
        test = partitions["test"]
        n = len(test["y"])
        errors = np.empty(n, dtype=np.float64)
        anomaly = np.empty(n, dtype=bool)
        ann_scores = np.empty((n, len(CLASSES)), dtype=np.float32)
        hybrid_classes = np.empty(n, dtype=np.int8)
        truth = test["y"]
        predictions_dir = run.results / "predictions"
        predictions_dir.mkdir(parents=True, exist_ok=True)
        with tf.device("/CPU:0"):
            ae_model, ann_model = keras_models(run.models, len(FEATURES), len(CLASSES))
            autoencoder = lambda values: ae_model(values, training=False).numpy()
            ann = lambda values: ann_model(values, training=False).numpy()
            with (predictions_dir / "test_predictions.csv").open("w", newline="", encoding="utf-8") as stream:
                writer = csv.writer(stream)
                writer.writerow(["record_id", "original_label", "actual_class", "ae_status", "reconstruction_error",
                                 "detection_threshold", "ann_category", "ann_confidence", "hybrid_category",
                                 "hybrid_detection_status", "hybrid_ann_executed", "hybrid_confidence",
                                 *[f"ann_p_{name}" for name in CLASSES],
                                 *[f"hybrid_p_{name}" for name in CLASSES]])
                for start in range(0, n, BATCH_SIZE):
                    batch = slice(start, start + BATCH_SIZE)
                    values = test["x"][batch]
                    scores = probabilities(ann, values, len(CLASSES))
                    err, flag, final, gated = hybrid_outputs(autoencoder, ann, values, threshold, len(CLASSES))
                    errors[batch], anomaly[batch], ann_scores[batch], hybrid_classes[batch] = err, flag, scores, final
                    gated_rows = iter(gated) if gated is not None else iter(())
                    for rid, label, actual, error, alerted, score, category in zip(
                            test["id"][batch], test["label"][batch], truth[batch], err, flag, scores, final):
                        gated_score = next(gated_rows).tolist() if alerted else [None] * len(CLASSES)
                        status = ("Normal" if not alerted else "Suspected intrusion" if category else
                                  "Unclassified anomaly requiring investigation")
                        writer.writerow([rid, label.decode("ascii"), CLASSES[actual],
                                         "ANOMALY" if alerted else "NORMAL", error, threshold,
                                         CLASSES[score.argmax()], float(score.max()), CLASSES[category],
                                         status, bool(alerted), max(gated_score) if alerted else None,
                                         *score.tolist(), *gated_score])

            sample = test["x"][np.linspace(0, n - 1, min(n, 2048), dtype=int)]
            latencies = benchmark_models(autoencoder, ann, sample, threshold)

        ann_classes = ann_scores.argmax(axis=1)
        attacked = truth != 0
        labels = np.arange(len(CLASSES))
        binary = {
            name: classification_metrics(confusion_matrix(attacked, result, labels=[0, 1]), ("BENIGN", "ATTACK"))
            for name, result in (("autoencoder", anomaly), ("ann", ann_classes != 0),
                                 ("hybrid", hybrid_classes != 0))
        }
        metrics_dir = run.results / "metrics"
        metrics_dir.mkdir(parents=True, exist_ok=True)
        fpr, tpr, ae_thresholds = roc_curve(attacked, errors)
        binary["autoencoder"]["roc_auc"] = float(auc(fpr, tpr))
        ann_fpr, ann_tpr, ann_thresholds = roc_curve(attacked, 1 - ann_scores[:, 0])
        binary["ann"]["roc_auc"] = float(auc(ann_fpr, ann_tpr))
        binary["hybrid"]["roc_auc"] = None
        binary["hybrid"]["roc_auc_reason"] = "The final hybrid emits no continuous attack score for all rows."
        multiclass = {name: classification_metrics(confusion_matrix(truth, predicted, labels=labels), CLASSES)
                      for name, predicted in (("ann", ann_classes), ("hybrid", hybrid_classes))}
        curves = {name: roc_curve(truth == index, ann_scores[:, index]) for index, name in enumerate(CLASSES)}
        by_class = {name: float(auc(fpr, tpr)) for name, (fpr, tpr, _) in curves.items()}
        multiclass["ann"].update(roc_auc_ovr_by_class=by_class,
                                 roc_auc_ovr_macro=float(np.mean(list(by_class.values()))))
        multiclass["hybrid"].update(roc_auc_ovr_macro=None,
                                    roc_auc_reason="ANN probabilities are unavailable for gate-normal rows.")
        diagnostics = {
            "threshold": threshold, "gate_missed_attacks": int((attacked & ~anomaly).sum()),
            "gate_benign_false_alarms": int((~attacked & anomaly).sum()),
            "anomalies_classified_benign": int((anomaly & (hybrid_classes == 0)).sum()),
            "attack_anomalies_classified_benign": int((attacked & anomaly & (hybrid_classes == 0)).sum()),
        }
        binary_rules = {"autoencoder": "Reconstruction error > frozen threshold",
                        "ann": "ANN argmax is a non-BENIGN class",
                        "hybrid": "Final gated prediction is a non-BENIGN class"}
        split = require_stage(run, "preprocessing")["split"]
        reports = []
        for name, values in binary.items():
            report = {"run_id": run.run_id, "development": run.development, "test_rows": n,
                      "evaluation_partition": "test", "binary_attack_rule": binary_rules[name],
                      "binary": values, "gate_diagnostics": diagnostics if name != "ann" else None,
                      "test_class_counts": split["counts"]["test"], "limitations": split["limitations"],
                      "sampling": split["sampling"],
                      "latency": [row for row in latencies["measurements"] if row["model"] == name]}
            reports.extend({"model": name, "task": "binary", **row} for row in values["class_wise"])
            if name in multiclass:
                report["multiclass"] = multiclass[name]
                reports.extend({"model": name, "task": "multiclass", **row}
                               for row in multiclass[name]["class_wise"])
            write_json(metrics_dir / f"{name}_metrics.json", report)
        pd.DataFrame(reports).to_csv(metrics_dir / "classification_report.csv", index=False)
        write_json(metrics_dir / "colab_latency.json", latencies)

        # Threshold infinity in the first ROC point is the standard no-positive boundary.
        roc_values = {"AE_BINARY": (fpr, tpr, ae_thresholds),
                      "ANN_BINARY": (ann_fpr, ann_tpr, ann_thresholds), **curves}
        roc_rows = ((name, float(x), float(y), float(c) if np.isfinite(c) else None)
                    for name, series in roc_values.items() for x, y, c in zip(*series))
        with (metrics_dir / "roc_curves.csv").open("w", newline="", encoding="utf-8") as stream:
            writer = csv.writer(stream)
            writer.writerow(["population", "false_positive_rate", "true_positive_rate", "threshold"])
            writer.writerows(roc_rows)
        plot_evaluation(run, binary, multiclass, latencies, errors, truth, anomaly,
                        hybrid_classes, ann_scores.max(axis=1), curves, threshold)
        finish_stage(run, "evaluation", files=frozen, evaluation_rows=n, versions=versions(),
                     predictions_sha256=sha256(predictions_dir / "test_predictions.csv"),
                     gate_diagnostics=diagnostics)
        return diagnostics


# Export and local CPU verification

def evaluated_fixture(run, work, test):
    """Recover raw feature rows and reference outputs for a fixed test subset."""
    audit = require_stage(run, "audit")
    sample = np.unique(np.r_[
        np.linspace(0, len(test["y"]) - 1, min(24, len(test["y"])), dtype=int),
        [int(np.argmax(test["y"] == code)) for code in range(len(CLASSES))],
    ])
    record_ids = set(map(int, test["id"][sample]))
    records, expected = [], []
    source = run.processed / "audit_index.sqlite3"
    local_index = work / source.name
    shutil.copy2(source, local_index)
    if sha256(local_index) != audit["index_sha256"]:
        raise ValueError("Audit index checksum mismatch.")
    with closing(sqlite3.connect(local_index)) as index, (
            run.results / "predictions" / "test_predictions.csv").open(newline="", encoding="utf-8") as stream:
        for result in csv.DictReader(stream):
            record_id = int(result["record_id"])
            if record_id not in record_ids:
                continue
            vector, = index.execute("SELECT features FROM vectors WHERE id = ?", (record_id,)).fetchone()
            values = np.frombuffer(vector, dtype="<f4").tolist()
            records.append({"record_id": record_id, "actual_class": result["actual_class"],
                            **dict(zip(FEATURES, values))})
            gate = result["hybrid_ann_executed"] == "True"
            expected.append({
                "record_id": record_id, "reconstruction_error": float(result["reconstruction_error"]),
                "ann_executed": gate, "predicted_category": result["hybrid_category"],
                "detection_status": result["hybrid_detection_status"],
                "class_probabilities": [float(result[f"hybrid_p_{name}"]) for name in CLASSES] if gate else None,
                "ann_only_probabilities": [float(result[f"ann_p_{name}"]) for name in CLASSES],
            })
            if len(records) == len(record_ids):
                break
    if {row["record_id"] for row in records} != record_ids:
        raise ValueError("Could not find all fixed fixture rows in evaluated predictions.")
    return {"records": records, "expected": expected, "rtol": 1e-4, "atol": 1e-6,
            "source": "Fixed evenly spaced test positions plus the first row of each actual class."}


def verify_export(directory):
    from backend.detection.predictor import Predictor, probabilities

    predictor = Predictor.from_directory(directory)
    fixture = read_json(directory / "reload_fixture.json")
    records = fixture["records"]
    expected_rows = fixture["expected"]
    tolerance = {"rtol": fixture["rtol"], "atol": fixture["atol"]}
    batch = predictor.predict_batch(records)
    if len(batch) != len(expected_rows) or not batch:
        raise ValueError("Reload fixture has inconsistent lengths.")
    for actual, expected, record in zip(batch, expected_rows, records):
        for result in (actual, predictor.predict(record)):
            for key in ("record_id", "ann_executed", "predicted_category", "detection_status"):
                if result[key] != expected[key]:
                    raise ValueError(f"Reloaded prediction differs for record {record['record_id']}: {key}")
            np.testing.assert_allclose(result["reconstruction_error"], expected["reconstruction_error"], **tolerance)
            scores = result["class_probabilities"]
            if scores is None and expected["class_probabilities"] is not None:
                raise ValueError("Reloaded predictor skipped expected ANN scores.")
            if scores is not None:
                if tuple(scores) != predictor.classes:
                    raise ValueError("Reloaded probability ordering differs from saved class order.")
                np.testing.assert_allclose(list(scores.values()), expected["class_probabilities"], **tolerance)
    values = predictor.preprocessor.transform(records)
    np.testing.assert_allclose(
        probabilities(predictor.ann, values, len(predictor.classes)),
        [row["ann_only_probabilities"] for row in expected_rows], **tolerance)
    return predictor, values


def export_models(run):
    from backend.detection.predictor import ARTIFACT_FILES

    with stage_work(run, "export", "evaluation") as work, load_partitions(
            run, work, "test") as partitions:
        evaluation = require_stage(run, "evaluation")
        frozen = check_frozen_models(run)
        if evaluation["files"] != frozen:
            raise ValueError("Evaluation was produced using different model files.")
        if sha256(run.results / "predictions" / "test_predictions.csv") != evaluation["predictions_sha256"]:
            raise ValueError("The held-out prediction report changed after evaluation.")
        bundle = work / "bundle"
        bundle.mkdir()
        for name in frozen:
            shutil.copy2(run.models / name, bundle / name)
        for name in ("scaler.joblib", "feature_schema.json", "class_mapping.json"):
            shutil.copy2(check_preprocessed_file(run, name), bundle / name)

        audit = require_stage(run, "audit")["summary"]
        split = require_stage(run, "preprocessing")["split"]
        metadata = {
            "run_id": run.run_id, "development": run.development, "exported_utc": now(),
            "dataset_release": audit["dataset_release"], "dataset_source": audit["dataset_source"],
            "dataset_files": audit["files"], "split": split, "features": list(FEATURES), "classes": list(CLASSES),
            "model_training_config": {kind: require_stage(run, kind)["config"] for kind in ("autoencoder", "ann")},
            "versions": {kind: require_stage(run, kind)["versions"] for kind in ("autoencoder", "ann", "evaluation")},
            "export_versions": versions(),
            "limitations": [split["limitations"], "Dataset aggregation windows differ by ground-truth traffic type.",
                            "Feature extraction parity, unknown-attack generalization and production use unverified.",
                            "Seeded deterministic TensorFlow operations do not guarantee cross-device equality."],
        }
        write_json(bundle / "model_metadata.json", metadata)
        write_json(bundle / "reload_fixture.json", evaluated_fixture(run, work, partitions["test"]))
        manifest = {"format_version": 1, "run_id": run.run_id, "development": run.development,
                    "sha256": {name: sha256(bundle / name) for name in ARTIFACT_FILES}}
        write_json(bundle / "manifest.json", manifest)
        _, values = verify_export(bundle)
        copy_files(bundle, run.models)
        finish_stage(run, "export", manifest=manifest, reload_fixture_rows=len(values))
        return manifest


def verify_local(directory, results):
    predictor, sample = verify_export(directory)
    report = benchmark_models(predictor.autoencoder, predictor.ann, sample, predictor.threshold)
    report.update(run_id=read_json(directory / "manifest.json")["run_id"], fixture_verified=True,
                  versions=versions(), verification_date=now())
    write_json(results / "metrics" / "local_cpu_latency.json", report)
    plot_latency(report, results / "graphs" / "local_cpu_inference_time.png", "Local CPU inference")
    return len(sample)


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Verify an exported model bundle on the local CPU.")
    parser.add_argument("--models", type=Path, default=Path("backend/models"))
    parser.add_argument("--results", type=Path, default=Path("results"))
    arguments = parser.parse_args()
    print(f"Verified {verify_local(arguments.models, arguments.results)} held-out fixture rows on CPU.")

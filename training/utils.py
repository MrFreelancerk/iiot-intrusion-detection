"""Colab stages. All handoffs use files so each notebook can start in a fresh runtime."""

from array import array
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
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

from backend.detection.preprocessing import compress_features, numeric_features, scale_features
from training.config import (
    BATCH_SIZE, CAPTURE_BLOCK_ROWS, CHUNK_SIZE, CLASSES, DATASET_FEATURES, DATASET_SOURCE,
    DEVELOPMENT_EPOCHS, DEVELOPMENT_ROWS_PER_CLASS, EPOCHS, FEATURES,
    FEATURE_DEFINITIONS, LABEL, LABEL_MAP, LEARNING_RATE, PAPER, PATIENCE, REMOVED_FEATURES, SEED,
    SPLIT_POLICY, TARGET_FALSE_POSITIVE_RATE,
    AUTOENCODER_EPOCHS,
    DECISION_RULE,
    THRESHOLD_OBJECTIVE,
    ANN_BATCH_SIZE, ANN_CLASS_BALANCE, ANN_DECISION, ANN_DROPOUT, ANN_OPERATING_POINTS,
    ANN_PATIENCE, ANN_SELECTION_METRIC, ANN_STEPS_PER_EPOCH, ANN_TARGET_FALSE_POSITIVE_RATE,
    ANN_TARGETS, ANN_UNITS, FEATURE_TRANSFORM,
    AUTOENCODER_CANDIDATES, AUTOENCODER_ERROR_FLOOR, AUTOENCODER_SCORES,
    UNKNOWN_ATTACK_EPOCHS, UNKNOWN_ATTACK_FAMILIES,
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
    # Windows keeps memory-mapped arrays locked until they are garbage collected, so the
    # working folder cannot always be deleted the moment a stage ends. A leftover scratch
    # folder must not fail a stage whose outputs are already written and checksummed.
    with tempfile.TemporaryDirectory(prefix=f"iiot-{stage}-", ignore_cleanup_errors=True) as directory:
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


# The audit index is a throwaway working file that is checksummed before use,
# so commits only batch rows for speed; crash-safety would buy nothing here.
AUDIT_COMMIT_CHUNKS = 32


def scan_dataset(directory, index_path, group_column=None, supplements=()):
    """Read CSVs in chunks and index valid, exactly equal float32 feature rows on disk.

    ``supplements`` adds real rows of chosen categories from further CSV folders,
    for example the rare classes from a fuller CICIoT2023 release. Each entry is
    ``(directory, categories)``; rows of any other category in those files are
    skipped before parsing. Supplement rows pass the same validation, exact
    de-duplication and conflict checks as every other row, so a row already
    present in the main dataset is counted once.
    """
    files = []
    labels = Counter()
    row_reasons = Counter()
    statistics = [dict(count=0, mean=0.0, m2=0.0, min=np.inf, max=-np.inf,
                       missing=0, non_numeric=0, infinite=0, float32_overflow=0)
                  for _ in FEATURES]
    rejected = 0
    with closing(sqlite3.connect(index_path)) as index:
        # The index lives in a temporary directory and is only promoted after a
        # successful checksum, so skip per-commit fsyncs on the slow audit path.
        index.execute("PRAGMA synchronous = OFF")
        index.execute("""
            CREATE TABLE vectors (id INTEGER PRIMARY KEY, features BLOB UNIQUE NOT NULL,
                label TEXT NOT NULL, source TEXT NOT NULL, row_number INTEGER NOT NULL,
                capture_group TEXT, copies INTEGER NOT NULL DEFAULT 1,
                conflict INTEGER NOT NULL DEFAULT 0)
        """)
        inputs = [(path, directory, None, "") for path in discover_csvs(directory)]
        for number, (extra_directory, categories) in enumerate(supplements, start=1):
            categories = set(categories)
            if not categories or not categories.issubset(CLASSES):
                raise ValueError(f"Supplement categories must be chosen from {CLASSES}.")
            if group_column:
                raise ValueError("A supplement cannot be combined with a session identifier column.")
            inputs += [(path, Path(extra_directory), categories, f"supplement{number}/")
                       for path in discover_csvs(Path(extra_directory))]
        for path, base, keep_categories, prefix in inputs:
            source = prefix + path.relative_to(base).as_posix()
            print(f"Auditing {source}...", flush=True)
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
            kept_rows = 0
            uncommitted_chunks = 0
            chunks = pd.read_csv(path, chunksize=CHUNK_SIZE, dtype=str, usecols=list(required),
                                 keep_default_na=False, skip_blank_lines=False, index_col=False)
            for chunk in chunks:
                # Position of each row inside this chunk, so source row numbers stay
                # correct when a supplement keeps only some of the rows.
                chunk_rows = len(chunk)
                positions = np.arange(chunk_rows)
                if keep_categories is not None:
                    wanted = chunk[LABEL].map(LABEL_MAP).isin(keep_categories).to_numpy()
                    if not wanted.any():
                        row_count += chunk_rows
                        continue
                    positions, chunk = positions[wanted], chunk[wanted]
                kept_rows += len(chunk)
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
                """, ((values[row].tobytes(), source_labels[row], source, row_count + int(positions[row]) + 1,
                       groups[row]) for row in np.flatnonzero(~invalid)))
                uncommitted_chunks += 1
                if uncommitted_chunks >= AUDIT_COMMIT_CHUNKS:
                    index.commit()
                    uncommitted_chunks = 0
                row_count += chunk_rows
            index.commit()
            if sha256(path) != fingerprint:
                raise ValueError(f"Dataset file changed during audit: {source}")
            files.append({"file": source, "bytes": path.stat().st_size, "sha256": fingerprint,
                          # For a supplement, "rows" counts the rows taken from the file.
                          "rows": kept_rows, "rows_scanned": row_count, "columns": columns,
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
        "dataset_source": DATASET_SOURCE,
        "dataset_release": "CICIoT2023 (user-supplied CSV subset)"
                           + (" extended with rows of selected categories from a second CSV release"
                              if supplements else ""),
        "input_directory": str(directory),
        "supplements": [{"directory": str(extra_directory), "categories": sorted(categories),
                         "rows_added": sum(file["rows"] for file in files
                                           if file["file"].startswith(f"supplement{number}/"))}
                        for number, (extra_directory, categories) in enumerate(supplements, start=1)],
        "files": files, "bytes": sum(file["bytes"] for file in files),
        "rows": sum(file["rows"] for file in files), "invalid_rows": rejected,
        "row_reasons_may_overlap": dict(row_reasons), "original_label_counts": dict(sorted(labels.items())),
        "unknown_labels": sorted(labels.keys() - LABEL_MAP.keys()),
        "missing_categories": [name for name in CLASSES if name not in present],
        "valid_unique_vectors": unique, "duplicate_rows_after_first": duplicate_rows,
        "duplicate_vector_groups": duplicate_groups, "conflicting_vectors": conflicts,
        "rows_in_conflicting_vectors": conflict_rows, "group_column": group_column,
        "duplicate_scope": f"Exact equality on the finite parsed float32 vectors of the {len(FEATURES)} model "
                           "features after signed zero normalization; other CSV columns are not compared. "
                           "Includes cross-file matches. Excludes invalid rows and near matches. "
                           "Conflicts use original labels, even within one canonical category.",
    }
    return summary, statistics


def audit_dataset(run, group_column=None, *, dataset_dir=None, supplements=()):
    directory = Path(dataset_dir) if dataset_dir is not None else run.root / "dataset"
    with stage_work(run, "audit") as work:
        index = work / "audit_index.sqlite3"
        summary, statistics = scan_dataset(directory, index, group_column, supplements)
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
            f"{summary['duplicate_rows_after_first']:,}. Conflicting vectors: {summary['conflicting_vectors']:,} "
            f"({summary['rows_in_conflicting_vectors']:,} rows, all excluded).\n\n"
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
PARTITIONS = ("train", "validation", "test")
SPLIT_PROPORTIONS = (0.70, 0.15, 0.15)


def read_membership(index):
    """Read the ordered cleaned records once as small integer codes.

    Class targets, original labels, source files, capture groups and row numbers
    are retained as compact arrays; the feature blobs stay on disk. Codes are
    assigned in first-seen order, so the arrays are deterministic for a given
    index and label/source spellings are available for reporting.
    """
    tables = {"labels": {}, "sources": {}, "groups": {}}
    codes = {name: array("i") for name in ("targets", "labels", "sources", "groups", "rows")}
    for label, group, source, number in index.execute(
            "SELECT label, capture_group, source, row_number FROM vectors WHERE conflict = 0 ORDER BY id"):
        codes["targets"].append(label_id(label))
        codes["labels"].append(tables["labels"].setdefault(label, len(tables["labels"])))
        codes["sources"].append(tables["sources"].setdefault(source, len(tables["sources"])))
        codes["groups"].append(-1 if group is None else tables["groups"].setdefault(group, len(tables["groups"])))
        codes["rows"].append(number)
    resolved = {name: np.frombuffer(values, dtype=np.int32) for name, values in codes.items()}
    provided = resolved.pop("groups")
    if (provided >= 0).all():
        provided = provided.copy()
    elif (provided >= 0).any():
        raise ValueError("Some records have a capture group and others do not; the session column is incomplete.")
    else:
        provided = None
    resolved["targets"] = resolved["targets"].astype(np.int8)
    resolved["label_names"] = list(tables["labels"])
    resolved["source_names"] = list(tables["sources"])
    return resolved, provided


def capture_groups(labels, sources, targets, rows, block_rows=CAPTURE_BLOCK_ROWS):
    """Group records into capture units without relying on row adjacency.

    ``labels`` are original CSV label codes, ``sources`` source-file codes,
    ``targets`` category ids and ``rows`` one-based row numbers. A source CSV is
    treated as one capture, which is how CICIoT2023 publishes the data. A file
    carrying several original labels is a merged extract whose capture
    boundaries are gone; grouping it would be fiction, so it is rejected.

    A class captured in only one session is divided into ordered row blocks,
    because a single session cannot otherwise reach train, validation and test.
    That exception is recorded in the returned report rather than hidden.
    """
    if block_rows < 1:
        raise ValueError("Capture block size must be at least one row.")
    pairs = np.unique(np.stack([sources, labels], axis=1), axis=0)
    labels_per_source = np.bincount(pairs[:, 0], minlength=int(sources.max()) + 1)
    merged = np.flatnonzero(labels_per_source > 1)
    if merged.size:
        raise ValueError(
            f"{merged.size} CSV file(s) mix several original labels, so capture sessions cannot be "
            "identified and a session-isolated split is impossible. Use the original per-attack "
            "CICIoT2023 CSVs (one capture per file), import a session identifier column, or set "
            "SPLIT_POLICY = 'row' for an explicitly non-reportable development run.")
    groups = sources.astype(np.int32)
    next_group = int(sources.max()) + 1
    single_session = []
    for category in np.unique(targets):
        in_class = targets == category
        if np.unique(sources[in_class]).size > 1:
            continue
        block = (rows[in_class].astype(np.int64) - 1) // block_rows
        groups[in_class] = next_group + block
        next_group += int(block.max()) + 1
        single_session.append(CLASSES[category])
    report = {
        "mode": "one source CSV per capture",
        "group_count": int(np.unique(groups).size),
        "single_session_classes": single_session,
        "limitation": ("Capture sessions are inferred from the CSV layout. Classes captured in one "
                       "session are divided into ordered row blocks inside that session, so their "
                       "evaluation is not fully session-isolated."),
    }
    return groups, report


def assign_groups(targets, groups, proportions=SPLIT_PROPORTIONS, seed=SEED):
    """Place whole groups into train/validation/test with per-class coverage.

    Within each class the largest remaining group goes to the partition furthest
    below its target share. Taking whole groups keeps every capture on one side
    of a partition boundary, and reserving one group each for train and test
    keeps every class measurable. The result is deterministic for a fixed seed.
    """
    targets = np.asarray(targets)
    groups = np.asarray(groups)
    if targets.ndim != 1 or targets.shape != groups.shape:
        raise ValueError("Targets and groups must be equally sized one-dimensional arrays.")
    shares = np.asarray(proportions, dtype=np.float64)
    if shares.shape != (len(PARTITIONS),) or np.any(shares <= 0) or not np.isclose(shares.sum(), 1):
        raise ValueError("Split proportions must be three positive shares summing to one.")
    _, inverse = np.unique(groups, return_inverse=True)
    inverse = inverse.reshape(-1)
    order = np.argsort(inverse, kind="stable")
    ordered_groups, ordered_targets = inverse[order], targets[order]
    starts = np.flatnonzero(np.r_[True, ordered_groups[1:] != ordered_groups[:-1]])
    ends = np.r_[starts[1:], len(order)]
    group_class = ordered_targets[starts]
    if np.any(group_class != ordered_targets[ends - 1]):
        raise ValueError("A capture group mixes categories; sessions must not be merged across labels.")
    sizes = (ends - starts).astype(np.float64)
    rng = np.random.default_rng(seed)
    assignment = np.full(len(starts), -1, dtype=np.int8)
    for category in np.unique(group_class):
        members = np.flatnonzero(group_class == category)
        if members.size < 2:
            raise ValueError(
                f"{CLASSES[category]} occupies a single capture session, so it cannot appear in both "
                "train and test. Supply session identifiers that divide the capture, or exclude the "
                "class from the reported evaluation.")
        placement = members[rng.permutation(members.size)]
        placement = placement[np.argsort(-sizes[placement], kind="stable")]
        totals = np.zeros(len(PARTITIONS))
        for group in placement:
            deficit = shares * sizes[members].sum() - totals
            chosen = int(np.argmax(deficit))
            assignment[group] = chosen
            totals[chosen] += sizes[group]
        for required in (0, len(PARTITIONS) - 1):
            if not np.any(assignment[members] == required):
                movable = [group for group in placement
                           if np.sum(assignment[members] == assignment[group]) > 1]
                if not movable:
                    raise ValueError(f"Could not place {CLASSES[category]} in both train and test.")
                assignment[min(movable, key=lambda group: sizes[group])] = required
    memberships = assignment[inverse]
    if any(not (memberships == index).any() for index in range(len(PARTITIONS))):
        raise ValueError("Group assignment left a partition empty. A three-way session-isolated split "
                         "needs more than two sessions in total per class.")
    return {name: np.sort(np.flatnonzero(memberships == index))
            for index, name in enumerate(PARTITIONS)}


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
        split = dict(zip(PARTITIONS, map(np.sort, (train, validation, test))))
    else:
        split = assign_groups(targets, groups)
    # Validation only calibrates the reconstruction threshold, so a class held
    # entirely inside a single session may be absent there; train and test must
    # still contain every category for the reported metrics.
    required = PARTITIONS if groups is None else ("train", "test")
    missing = [name for name in required if set(targets[split[name]]) != expected]
    if missing:
        raise ValueError(f"Split partition(s) {missing} lack required categories. "
                         "Review rare-class support after cleaning.")
    return split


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
        "selection": f"{len(FEATURES)} of the {len(DATASET_FEATURES)} original CSV numeric features. "
                     "A column is kept only if a window of captured packets can reproduce it; "
                     "the removed columns are listed with their reasons.",
        # Dataset columns the models do not read. A CSV file may still contain them.
        "removed": [{"name": name, "reason": REMOVED_FEATURES[name]}
                    for name in DATASET_FEATURES if name in REMOVED_FEATURES],
        "aggregation": "Published CSV averages packet features in 10- or 100-packet windows depending on traffic type. "
                       "Consume existing CSV aggregates. Extractor units, ordering and live parity are unverified.",
        # Read by the application so inference repeats exactly this preparation.
        "transform": FEATURE_TRANSFORM,
        "transformation": "Numeric parsing and float32 conversion, then "
                          + ("sign(x) * log(1 + |x|) to compress heavy-tailed features, then "
                             if FEATURE_TRANSFORM == "signed_log1p_standard" else "")
                          + "a StandardScaler fitted on training rows only.",
    }


def prepare_data(run, policy=SPLIT_POLICY, block_rows=CAPTURE_BLOCK_ROWS):
    audit = require_stage(run, "audit")
    if policy not in ("capture", "row"):
        raise ValueError("Split policy must be 'capture' or 'row'.")
    with stage_work(run, "preprocessing", "audit") as work:
        source_index = run.processed / "audit_index.sqlite3"
        local_index = work / source_index.name
        shutil.copy2(source_index, local_index)
        if sha256(local_index) != audit["index_sha256"]:
            raise ValueError("Audit index checksum mismatch.")
        output = work / "arrays"
        output.mkdir()
        with closing(sqlite3.connect(local_index)) as index:
            # Keep only compact integer codes in memory; the feature blobs stay on disk.
            codes, provided = read_membership(index)
            targets, row_numbers = codes["targets"], codes["rows"]
            groups, group_report = None, {"mode": "none"}
            if policy == "capture":
                if provided is not None:
                    groups = provided
                    group_report = {"mode": "session identifier column",
                                    "group_count": int(np.unique(groups).size),
                                    "single_session_classes": [],
                                    "limitation": "Sessions come from the supplied identifier column; "
                                                  "their independence is the dataset's claim, not verified here."}
                else:
                    groups, group_report = capture_groups(
                        codes["labels"], codes["sources"], targets, row_numbers, block_rows)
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
            if groups is not None:
                chosen = groups[selected]
                memberships = np.empty(len(chosen), dtype=np.int8)
                for partition_id, positions in enumerate(partitions.values()):
                    memberships[positions] = partition_id
                torn = (np.unique(np.stack([chosen, memberships], axis=1), axis=0)[:, 0].size
                        - np.unique(chosen).size)
                if torn:
                    raise ValueError("A capture session crossed partition boundaries.")

            scaler = StandardScaler()
            offset = 0
            for rows in index_batches(index):
                train_mask = assignments[offset:offset + len(rows)] == 0
                if train_mask.any():
                    values = np.frombuffer(b"".join(row[1] for row, keep in zip(rows, train_mask) if keep),
                                           dtype="<f4").reshape(-1, len(FEATURES))
                    # The scaler learns the mean and spread of the transformed training values.
                    scaler.partial_fit(compress_features(values, FEATURE_TRANSFORM))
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
                        ids, vectors, labels, files, numbers, listed = zip(*records)
                        values = np.frombuffer(b"".join(vectors), dtype="<f4").reshape(-1, len(FEATURES))
                        answers = targets[offset + positions]
                        # Derived sessions replace the (empty) database column.
                        row_groups = groups[offset + positions] if groups is not None else listed
                        destination = slice(offsets[name], offsets[name] + len(records))
                        arrays[name]["x"][destination] = scale_features(values, scaler, FEATURE_TRANSFORM)
                        arrays[name]["y"][destination] = answers
                        arrays[name]["id"][destination] = ids
                        arrays[name]["label"][destination] = labels
                        writer.writerows((rid, name, file, number, group, label, CLASSES[target])
                                         for rid, file, number, group, label, target in
                                         zip(ids, files, numbers, row_groups, labels, answers))
                        offsets[name] += len(records)
                    offset += len(rows)
            for partition in arrays.values():
                for array in partition.values():
                    array.flush()
            counts = {name: np.bincount(targets[selected[positions]], minlength=len(CLASSES)).tolist()
                      for name, positions in partitions.items()}
        split = {
            "seed": SEED, "target_proportions": list(SPLIT_PROPORTIONS),
            "policy": policy,
            "strategy": "capture-session-isolated split" if groups is not None
                        else "duplicate-aware stratified row split",
            # A row split cannot prove that records from one capture stay on one
            # side of a boundary, so its metrics must never be reported.
            "reportable": groups is not None and policy == "capture",
            "group_column": audit["summary"]["group_column"],
            "group_source": group_report["mode"],
            "group_count": group_report.get("group_count"),
            "single_session_classes": group_report.get("single_session_classes", []),
            "isolation_check": {"sessions_spanning_partitions": 0 if groups is not None else None},
            "limitations": "Within-benchmark evaluation with whole capture sessions held out where the "
                           "data identifies them. Unseen-attack and deployment generalization are untested. "
                           + (group_report.get("limitation", "") if groups is not None else
                              "No session information was used, so near-duplicate records from one "
                              "capture may cross partitions; these metrics are for development only."),
            "cleaning": "Remove invalid rows, exclude conflicting vectors, keep the first row of all other vectors.",
            "sampling": (f"Up to {DEVELOPMENT_ROWS_PER_CLASS} deduplicated rows per class before splitting. "
                         "Development metrics are for workflow checks only." if run.development else
                         "No sampling or synthetic balancing. Validation and test follow the split distribution.")
                        + ("".join(
                            f" Real rows of {', '.join(extra['categories'])} were added from a second CSV "
                            f"release ({extra['rows_added']:,} rows before de-duplication), so those classes "
                            "are more frequent here than in the first source."
                            for extra in audit["summary"].get("supplements", []))),
            "counts": {name: dict(zip(CLASSES, class_counts)) for name, class_counts in counts.items()},
            "actual_proportions": {name: count / len(selected) for name, count in offsets.items()},
            "feature_transform": FEATURE_TRANSFORM,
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


def ann_target_names():
    """What the ANN is trained to tell apart: the original labels or the eight categories."""
    if ANN_TARGETS == "original_labels":
        return tuple(LABEL_MAP)
    if ANN_TARGETS == "categories":
        return CLASSES
    raise ValueError("ANN_TARGETS must be 'original_labels' or 'categories'.")


def category_membership():
    """One row per training target, one column per category: 1 where the target belongs."""
    names = ann_target_names()
    membership = np.zeros((len(names), len(CLASSES)), dtype=np.float32)
    for row, name in enumerate(names):
        membership[row, CLASSES.index(LABEL_MAP.get(name, name))] = 1.0
    return membership


def training_targets(partition):
    """Integer training target of every row (see ``ann_target_names``)."""
    if ANN_TARGETS == "categories":
        return np.asarray(partition["y"]).astype(np.int32)
    position = {name.encode("ascii"): code for code, name in enumerate(ann_target_names())}
    present, inverse = np.unique(np.asarray(partition["label"]), return_inverse=True)
    return np.array([position[label] for label in present], dtype=np.int32)[inverse]


def category_scores(scores):
    """Category probabilities from model outputs (sums label probabilities when needed)."""
    if scores.shape[1] == len(CLASSES):
        return scores
    return np.clip(scores @ category_membership(), 0.0, 1.0)


def make_model(tf, kind, bottleneck=8, noise=0.0):
    """The network that is trained. For the ANN see also ``deployable_ann``.

    ``bottleneck`` and ``noise`` describe an autoencoder candidate: the width of
    its narrowest layer and the standard deviation of the random noise added to
    its inputs while training (0 for a plain autoencoder).
    """
    layers = tf.keras.layers
    if kind == "autoencoder":
        structure = [layers.Dense(width, activation="relu") for width in (32, 16, bottleneck, 16, 32)]
        if noise:
            # Active during training only; the saved model passes inputs through unchanged.
            structure.insert(0, layers.GaussianNoise(noise))
        output = layers.Dense(len(FEATURES), activation="linear")
        loss, metrics = "mse", []
    elif kind == "ann":
        # Dense layers of ANN_UNITS with dropout between them (none after the last one).
        structure = []
        for position, width in enumerate(ANN_UNITS):
            structure.append(layers.Dense(width, activation="relu"))
            if position < len(ANN_UNITS) - 1:
                structure.append(layers.Dropout(ANN_DROPOUT))
        output = layers.Dense(len(ann_target_names()), activation="softmax")
        loss, metrics = "sparse_categorical_crossentropy", ["accuracy"]
    else:
        raise ValueError(f"Unsupported model: {kind}")
    model = tf.keras.Sequential([layers.Input(shape=(len(FEATURES),)), *structure, output], name=kind)
    model.compile(optimizer=tf.keras.optimizers.Adam(learning_rate=LEARNING_RATE), loss=loss, metrics=metrics)
    return model


def deployable_ann(tf, trained):
    """The eight-category model the application loads.

    A network trained on the eight categories is already in that form. One trained
    on the original labels gets two fixed, untrained layers: a sum of the label
    probabilities of each category, and a clip to [0, 1] against rounding. Both
    are standard Keras layers, so the saved file loads without custom code.
    """
    if trained.output_shape[-1] == len(CLASSES):
        return trained
    layers = tf.keras.layers
    total = layers.Dense(len(CLASSES), use_bias=False, trainable=False, name="category_sum")
    model = tf.keras.Sequential([layers.Input(shape=(len(FEATURES),)), *trained.layers, total,
                                 layers.ReLU(max_value=1.0, name="category")], name="ann")
    total.set_weights([category_membership()])
    return model


def class_sampling_probabilities(labels, balance=ANN_CLASS_BALANCE, classes=len(CLASSES)):
    """Chance that one training example is drawn from each class.

    A class with n rows gets a share proportional to n ** (1 - balance): 0 keeps
    the natural class mix, 1 gives every class the same share and 0.5 (square
    root) sits between. Classes with no rows get no share. ``classes`` is the
    number of training targets (eight categories or the original labels).
    """
    if not 0 <= balance <= 1:
        raise ValueError("Class balance must lie between 0 and 1.")
    counts = np.bincount(np.asarray(labels).astype(np.int64), minlength=classes).astype(np.float64)
    shares = np.where(counts > 0, np.power(np.maximum(counts, 1.0), 1.0 - balance), 0.0)
    if not shares.sum():
        raise ValueError("Class-balanced sampling needs at least one training row.")
    return shares / shares.sum()


def model_dataset(tf, partition, autoencoder, training, batch_size=BATCH_SIZE,
                  class_balance=None, steps=None, targets=None, skip=None):
    """Batches for Keras.

    The autoencoder and every validation pass read each row once. ANN training
    passes ``class_balance`` and ``steps``: every batch is then drawn class by
    class (see ``class_sampling_probabilities``), with rows picked at random
    inside each class, so rare attack types appear in every batch instead of
    once in thousands of rows. ``targets`` holds the training target of each row
    (``training_targets``); it defaults to the eight-category codes. ``skip`` marks
    rows that balanced batches must never draw (a category held out on purpose).
    """
    answers = np.asarray(partition["y"] if targets is None else targets)
    indices = np.flatnonzero(partition["y"] == 0) if autoencoder else np.arange(len(partition["y"]))
    rng = np.random.default_rng(SEED)
    feature_spec = tf.TensorSpec((None, len(FEATURES)), tf.float32)
    target_spec = feature_spec if autoencoder else tf.TensorSpec((None,), tf.int32)
    balanced = class_balance is not None
    if balanced and (autoencoder or not training or not steps):
        raise ValueError("Class-balanced batches are for ANN training with a fixed number of steps.")

    def sequential_batches():
        order = rng.permutation(indices) if training else indices
        for start in range(0, len(order), batch_size):
            positions = order[start:start + batch_size]
            x = partition["x"][positions]
            if autoencoder:
                yield x, x
            else:
                yield x, answers[positions].astype(np.int32)

    if balanced:
        labels = answers
        usable = np.ones(len(labels), dtype=bool) if skip is None else ~np.asarray(skip, dtype=bool)
        target_count = max(len(CLASSES), int(labels.max()) + 1)
        rows_by_class = [np.flatnonzero((labels == code) & usable) for code in range(target_count)]
        shares = class_sampling_probabilities(labels[usable], class_balance, target_count)

    def balanced_batches():
        for _ in range(steps):
            per_class = rng.multinomial(batch_size, shares)
            # Sorted positions keep the memory-mapped reads close together on disk.
            positions = np.sort(np.concatenate([
                rows[rng.integers(0, len(rows), size=count)]
                for rows, count in zip(rows_by_class, per_class) if count]))
            yield partition["x"][positions], labels[positions].astype(np.int32)

    dataset = tf.data.Dataset.from_generator(balanced_batches if balanced else sequential_batches,
                                             output_signature=(feature_spec, target_spec))
    if not balanced:
        steps = (len(indices) + batch_size - 1) // batch_size
    return dataset.apply(tf.data.experimental.assert_cardinality(steps)).prefetch(1)


def class_scores(model, values, batch_size=8192):
    """Category probabilities for every row, computed in large batches.

    Works for the deployable eight-category model and for a network still being
    trained on the original labels (its label probabilities are summed).
    """
    scores = np.empty((len(values), len(CLASSES)), dtype=np.float32)
    for start in range(0, len(values), batch_size):
        batch = slice(start, start + batch_size)
        scores[batch] = category_scores(model(np.asarray(values[batch]), training=False).numpy())
    return scores


def f1_by_class(truth, predicted):
    """Per-class F1 from two integer label arrays; a class nobody has or predicts scores 0."""
    matrix = np.zeros((len(CLASSES), len(CLASSES)), dtype=np.int64)
    np.add.at(matrix, (np.asarray(truth).astype(np.int64), np.asarray(predicted).astype(np.int64)), 1)
    hits = np.diag(matrix).astype(np.float64)
    totals = (matrix.sum(axis=0) + matrix.sum(axis=1)).astype(np.float64)
    return np.divide(2 * hits, totals, out=np.zeros(len(CLASSES)), where=totals > 0)


def validation_report(scores, truth):
    """Validation measures logged after every ANN epoch (natural class mix)."""
    truth = np.asarray(truth).astype(np.int64)
    predicted = scores.argmax(axis=1)
    benign = truth == 0
    own = np.clip(scores[np.arange(len(truth)), truth].astype(np.float64), 1e-12, 1.0)
    return {
        "val_loss": float(-np.log(own).mean()),
        "val_accuracy": float((predicted == truth).mean()),
        "val_macro_f1": float(f1_by_class(truth, predicted).mean()),
        "val_benign_false_positive_rate": float((predicted[benign] != 0).mean()) if benign.any() else 0.0,
    }


def validation_monitor(tf, validation):
    """Keras callback: score the validation rows once per epoch and log the results.

    It must be listed before the checkpoint, early-stopping and learning-rate
    callbacks, which read ``val_macro_f1`` from the same log dictionary.
    """
    truth = np.asarray(validation["y"]).astype(np.int64)

    class ValidationMonitor(tf.keras.callbacks.Callback):
        def on_epoch_end(self, epoch, logs=None):
            report = validation_report(class_scores(self.model, validation["x"]), truth)
            if logs is not None:
                logs.update(report)
            print("  validation: " + ", ".join(f"{name[4:]} {value:.4f}" for name, value in report.items()),
                  flush=True)

    return ValidationMonitor()


def attack_threshold_for(benign_attack_probability, target_false_positive_rate):
    """Lowest threshold whose alerts (score strictly above it) cover at most the target share."""
    ordered = np.sort(np.asarray(benign_attack_probability, dtype=np.float64))
    allowed = int(np.floor(target_false_positive_rate * len(ordered)))
    if allowed >= len(ordered):
        return 0.0
    return float(ordered[len(ordered) - allowed - 1])


def operating_point(scores, truth, attack_threshold):
    """Measured behaviour of one decision rule on labelled rows."""
    from backend.detection.predictor import decide_categories

    truth = np.asarray(truth).astype(np.int64)
    predicted = decide_categories(scores, attack_threshold)
    attack, alert = truth != 0, predicted != 0
    scores_by_class = f1_by_class(truth, predicted)
    return {
        "attack_threshold": attack_threshold,
        "false_positive_rate": float(alert[~attack].mean()),
        "missed_attack_rate": float((~alert[attack]).mean()),
        "macro_f1": float(scores_by_class.mean()),
        "f1_by_class": dict(zip(CLASSES, scores_by_class.tolist())),
        # Share of each attack class that raised an alert of any attack type.
        "alerted_by_class": {name: float(alert[truth == code].mean())
                             for code, name in enumerate(CLASSES) if code and (truth == code).any()},
    }


def ann_decision(scores, truth, rule=ANN_DECISION, target=ANN_TARGET_FALSE_POSITIVE_RATE,
                 candidates=ANN_OPERATING_POINTS):
    """Freeze the ANN's category decision on validation rows and record every candidate point.

    ``argmax`` lets the highest score name the category. ``target_fpr`` keeps an
    attack label only when 1 - P(BENIGN) is above the lowest threshold that holds
    the benign false-positive rate at or below ``target``; it removes attack
    labels and never adds any. Both, and the other candidate rates, are measured
    for the ANN on its own on the same rows so the trade-off can be reported.
    """
    truth = np.asarray(truth).astype(np.int64)
    if rule not in ("target_fpr", "argmax"):
        raise ValueError("ANN decision must be 'target_fpr' or 'argmax'.")
    rates = sorted({*candidates, target})
    if any(not 0 < rate < 1 for rate in rates):
        raise ValueError("False-positive-rate targets must lie strictly between 0 and 1.")
    if scores.shape != (len(truth), len(CLASSES)) or not (truth == 0).any() or not (truth != 0).any():
        raise ValueError("ANN calibration requires class scores for benign and attack validation rows.")
    benign_attack_probability = 1.0 - scores[truth == 0, 0].astype(np.float64)
    points = {"argmax": operating_point(scores, truth, None)}
    for rate in rates:
        threshold = attack_threshold_for(benign_attack_probability, rate)
        points[f"target_fpr_{rate:g}"] = {"target_false_positive_rate": rate,
                                          **operating_point(scores, truth, threshold)}
    selected = "argmax" if rule == "argmax" else f"target_fpr_{target:g}"
    return {
        "rule": "argmax" if rule == "argmax" else "attack_probability_threshold",
        "attack_threshold": points[selected]["attack_threshold"],
        "comparison": ">", "score": "1 - P(BENIGN)",
        "target_false_positive_rate": None if rule == "argmax" else target,
        "calibration_partition": "validation", "validation_rows": int(len(truth)),
        "selected_point": selected, "operating_points": points,
        "population": "The ANN on its own, on every validation row (before the autoencoder decision).",
        "method": ("Highest ANN score decides the category." if rule == "argmax" else
                   "Highest ANN score decides the category; an attack is reported only when "
                   "1 - P(BENIGN) is also strictly above the lowest threshold whose benign "
                   "false-positive rate on validation rows stays at or below the target. The "
                   "threshold only removes attack labels."),
    }


def threshold_candidates(errors, attacks, objective=THRESHOLD_OBJECTIVE,
                         target_false_positive_rate=TARGET_FALSE_POSITIVE_RATE, categories=None):
    """Compare every unique-score boundary in O(n log n) and freeze one threshold.

    Three operating points are always reported: the balanced-accuracy maximiser,
    the anomaly-F1 maximiser and the lowest threshold that keeps the benign
    false-positive rate inside ``target_false_positive_rate``. ``objective``
    selects which one becomes the frozen ``value``, so the application and the
    report cannot disagree.

    ``categories`` holds the class code of every row (0 is BENIGN). With it, the
    attack side of the balanced accuracy is the detection rate averaged over the
    attack categories, so a category with few rows counts as much as DDoS.
    Without it all attack rows are pooled.
    """
    if (errors.ndim != 1 or errors.shape != attacks.shape or attacks.dtype != bool
            or not np.isfinite(errors).all() or (errors < 0).any() or not attacks.any() or attacks.all()):
        raise ValueError("Threshold calibration requires finite errors and both validation groups.")
    if objective not in ("balanced", "f1", "target_fpr"):
        raise ValueError("Threshold objective must be 'balanced', 'f1' or 'target_fpr'.")
    if not 0 < target_false_positive_rate < 1:
        raise ValueError("Target false-positive rate must lie strictly between 0 and 1.")
    if categories is None:
        groups = {"ATTACK": attacks}
    else:
        categories = np.asarray(categories)
        if categories.shape != errors.shape or not np.array_equal(categories != 0, attacks):
            raise ValueError("Category codes must describe the same rows as the attack mask.")
        groups = {name: categories == code for code, name in enumerate(CLASSES)
                  if code and (categories == code).any()}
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

    # Share of each attack group whose error is strictly above each candidate threshold.
    detected = {name: 1 - np.searchsorted(np.sort(errors[members]), candidates, side="right") / members.sum()
                for name, members in groups.items()}
    balanced = (1 - fp / benign_count + np.mean(list(detected.values()), axis=0)) / 2
    balanced_winner = int(np.lexsort((-candidates, fp, -balanced))[0])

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
            "balanced_accuracy": float(balanced[index]),
            "detected_by_category": {name: float(rates[index]) for name, rates in detected.items()},
        }

    operating_points = {
        "balanced": report(balanced_winner),
        "f1_max": report(f1_winner),
        "target_fpr": {**report(fpr_winner), "target_false_positive_rate": target_false_positive_rate},
    }
    methods = {
        "balanced": ("Maximize balanced accuracy: the mean of the share of benign rows called normal and the "
                     "detection rate averaged over the attack categories; ties favor fewer false positives, "
                     "then higher threshold."),
        "f1_max": "Maximize anomaly F1; ties favor fewer false positives, then higher threshold.",
        "target_fpr": ("Lowest threshold with a benign false-positive rate at or below the target; "
                       "ties favor fewer false positives."),
    }
    chosen = {"balanced": "balanced", "f1": "f1_max", "target_fpr": "target_fpr"}[objective]
    percentiles = {str(percentile): report(np.searchsorted(candidates, score))
                   for percentile, score in zip(quantiles, baselines)}
    return {**operating_points[chosen], "comparison": ">", "calibration_partition": "validation",
            "objective": objective, "selected_point": chosen, "operating_points": operating_points,
            "method": methods[chosen],
            # Stage 1 of the two-stage rule: an error strictly above "value" is an anomaly.
            "role": "gate", "decision_rule": DECISION_RULE,
            "validation_rows": len(errors), "attack_rows": attack_count,
            "candidate_count": len(candidates),
            "benign_percentiles": percentiles}


def reconstruction_scores(model, values, scale=None):
    from backend.detection.predictor import reconstruction_errors

    errors = np.empty(len(values), dtype=np.float64)
    for start in range(0, len(values), BATCH_SIZE):
        batch = slice(start, start + BATCH_SIZE)
        errors[batch] = reconstruction_errors(values[batch], model(values[batch]), scale)
    return errors


def feature_error_scale(model, benign_values, floor=AUTOENCODER_ERROR_FLOOR):
    """Typical squared reconstruction error of each feature on benign training rows.

    Dividing by it (``normalized_mse``) puts every feature's error on the same
    footing. The floor keeps features that never vary in benign traffic from
    receiving an unbounded weight.
    """
    if not len(benign_values):
        raise ValueError("The feature error scale needs benign rows.")
    total = np.zeros(benign_values.shape[1], dtype=np.float64)
    for start in range(0, len(benign_values), BATCH_SIZE):
        batch = np.asarray(benign_values[start:start + BATCH_SIZE])
        total += np.square(batch.astype(np.float64) - np.asarray(model(batch))).sum(axis=0)
    return np.maximum(total / len(benign_values), floor)


def separation_by_category(errors, truth):
    """ROC-AUC of the anomaly score for benign rows against each attack category.

    1.0 means every row of the category scores above every benign row; 0.5 means
    the score cannot tell the two groups apart.
    """
    from sklearn.metrics import roc_auc_score

    truth = np.asarray(truth).astype(np.int64)
    benign = truth == 0
    if not benign.any():
        raise ValueError("Separation is measured against benign rows.")
    separation = {}
    for code, name in enumerate(CLASSES):
        members = truth == code
        if code and members.any():
            rows = benign | members
            separation[name] = float(roc_auc_score(members[rows], errors[rows]))
    return separation


def select_autoencoder(candidates, without=None):
    """Pick the autoencoder design and score that separate attacks from benign traffic best.

    The measure is the ROC-AUC of benign rows against each attack category,
    averaged over the categories so that DDoS cannot outvote Web. ``without``
    leaves one category out of the average; the unknown-attack test uses it so
    the held-out category has no say in the choice. Ties keep the earlier
    candidate, which is the simpler design.
    """
    best = None
    for candidate in candidates:
        for score, entry in candidate["scores"].items():
            values = [value for name, value in entry["auc_by_category"].items() if name != without]
            if not values:
                continue
            value = float(np.mean(values))
            if best is None or value > best["selection"]:
                best = {"name": candidate["name"], "score": score, "selection": value}
    if best is None:
        raise ValueError("No autoencoder candidate could be compared.")
    return best


def training_callbacks(tf, checkpoint, monitor, mode, patience, plateau_patience, scoring=()):
    """Checkpoint, learning-rate schedule and early stopping on one monitored measure."""
    return [
        tf.keras.callbacks.TerminateOnNaN(),
        *scoring,
        tf.keras.callbacks.ModelCheckpoint(checkpoint, monitor=monitor, mode=mode, save_best_only=True),
        tf.keras.callbacks.ReduceLROnPlateau(monitor=monitor, mode=mode, factor=0.5,
                                            patience=plateau_patience, min_lr=1e-5, verbose=1),
        tf.keras.callbacks.EarlyStopping(monitor=monitor, mode=mode, patience=patience,
                                         restore_best_weights=True),
    ]


def checked_history(history, monitor, checkpoint, name):
    if (not history.get(monitor) or not checkpoint.is_file()
            or not all(np.isfinite(values).all() for values in history.values())):
        raise ValueError(f"{name} training did not produce a finite validated checkpoint.")
    return history


def fit_autoencoder(tf, partitions, checkpoint, epoch_limit, bottleneck=8, noise=0.0):
    """Train one autoencoder design on benign rows; the best checkpoint has the lowest
    benign validation loss."""
    checkpoint.unlink(missing_ok=True)
    model = make_model(tf, "autoencoder", bottleneck, noise)
    history = model.fit(
        model_dataset(tf, partitions["train"], True, training=True), shuffle=False, epochs=epoch_limit,
        validation_data=model_dataset(tf, partitions["validation"], True, training=False),
        callbacks=training_callbacks(tf, checkpoint, "val_loss", "min", PATIENCE, 2),
    ).history
    return checked_history(history, "val_loss", checkpoint, "autoencoder")


def fit_ann(tf, train, validation, checkpoint, epoch_limit, exclude=None):
    """Train the ANN on class-balanced batches and keep the best validation macro-F1.

    ``exclude`` is a category code to leave out of training and out of the
    validation scoring, as if that attack had never been seen (the unknown-attack
    test). Returns the history, the steps per epoch and the training targets.
    """
    checkpoint.unlink(missing_ok=True)
    mode = "min" if ANN_SELECTION_METRIC == "val_loss" else "max"
    targets = training_targets(train)
    skip = None
    if exclude is not None:
        skip = np.asarray(train["y"]) == exclude
        seen = np.flatnonzero(np.asarray(validation["y"]) != exclude)
        validation = {"x": np.asarray(validation["x"][seen]), "y": np.asarray(validation["y"][seen])}
    rows = len(targets) if skip is None else int((~skip).sum())
    steps = max(1, min(ANN_STEPS_PER_EPOCH, (rows + ANN_BATCH_SIZE - 1) // ANN_BATCH_SIZE))
    model = make_model(tf, "ann")
    history = model.fit(
        model_dataset(tf, train, False, training=True, batch_size=ANN_BATCH_SIZE,
                      class_balance=ANN_CLASS_BALANCE, steps=steps, targets=targets, skip=skip),
        shuffle=False, epochs=epoch_limit,
        callbacks=training_callbacks(tf, checkpoint, ANN_SELECTION_METRIC, mode, ANN_PATIENCE, 3,
                                     scoring=[validation_monitor(tf, validation)]),
    ).history
    return checked_history(history, ANN_SELECTION_METRIC, checkpoint, "ann"), steps, targets


def training_summary(tf, history, monitor, mode, patience, batch_size, steps, epoch_limit, model):
    return {
        "seed": SEED, "optimizer": "Adam", "learning_rate": LEARNING_RATE, "batch_size": batch_size,
        "steps_per_epoch": steps, "maximum_epochs": epoch_limit, "patience": patience, "monitor": monitor,
        "best_epoch": int((np.argmin if mode == "min" else np.argmax)(history[monitor]) + 1),
        "epochs_completed": len(history[monitor]), "model": json.loads(model.to_json()),
        "tensorflow_visible_gpus": [gpu.name for gpu in tf.config.list_physical_devices("GPU")],
    }


def train_autoencoders(tf, run, partitions):
    """Train every autoencoder candidate, compare them on validation rows and freeze the best.

    Returns the stage configuration, the frozen files and the chosen candidate's history.
    """
    validation = partitions["validation"]
    truth = np.asarray(validation["y"])
    # The per-feature error scale comes from benign TRAINING rows and the threshold from
    # validation rows, so the threshold is never calibrated on the rows that shaped the score.
    train_truth = np.asarray(partitions["train"]["y"])
    benign = np.asarray(partitions["train"]["x"][np.flatnonzero(train_truth == 0)])
    epoch_limit = DEVELOPMENT_EPOCHS if run.development else AUTOENCODER_EPOCHS
    candidates, kept = [], {}
    for name, bottleneck, noise in AUTOENCODER_CANDIDATES:
        print(f"Autoencoder candidate {name} (bottleneck {bottleneck}, input noise {noise})", flush=True)
        checkpoint = run.checkpoints / f"best_autoencoder_{name}.keras"
        history = fit_autoencoder(tf, partitions, checkpoint, epoch_limit, bottleneck, noise)
        model = tf.keras.models.load_model(checkpoint, compile=False)
        predict = lambda values, model=model: model(values, training=False).numpy()
        scores = {}
        for score in AUTOENCODER_SCORES:
            if score not in ("mse", "normalized_mse"):
                raise ValueError("Autoencoder scores must be 'mse' or 'normalized_mse'.")
            scale = feature_error_scale(predict, benign) if score == "normalized_mse" else None
            errors = reconstruction_scores(predict, validation["x"], scale)
            separation = separation_by_category(errors, truth)
            scores[score] = {"feature_error_scale": None if scale is None else scale.tolist(),
                             "auc_by_category": separation,
                             "mean_auc": float(np.mean(list(separation.values())))}
            kept[name, score] = (errors, history, model, checkpoint)
        candidates.append({
            "name": name, "bottleneck": bottleneck, "noise": noise,
            "checkpoint": checkpoint.name, "checkpoint_sha256": sha256(checkpoint),
            "best_epoch": int(np.argmin(history["val_loss"]) + 1), "epochs_completed": len(history["val_loss"]),
            "best_validation_loss": float(np.min(history["val_loss"])), "scores": scores,
        })
    selected = select_autoencoder(candidates)
    errors, history, model, checkpoint = kept[selected["name"], selected["score"]]
    chosen = next(entry for entry in candidates if entry["name"] == selected["name"])
    model_path = run.models / "autoencoder.keras"
    shutil.copy2(checkpoint, model_path)

    # Stage 1 of the two-stage rule: the threshold that separates normal from anomaly.
    threshold = threshold_candidates(errors, truth != 0, categories=truth)
    threshold.update(
        # Read by the application: which anomaly score the threshold refers to.
        score=selected["score"],
        feature_error_scale=chosen["scores"][selected["score"]]["feature_error_scale"],
        calibrated_utc=now())
    write_json(run.models / "threshold.json", threshold)
    benign_training_rows = len(benign)
    config = training_summary(tf, history, "val_loss", "min", PATIENCE, BATCH_SIZE,
                              (benign_training_rows + BATCH_SIZE - 1) // BATCH_SIZE, epoch_limit, model)
    config.update(
        training_rows="BENIGN only", validation_rows="BENIGN only",
        selected=selected, candidates=candidates,
        selection_rule=("Highest ROC-AUC of benign validation rows against each attack category, averaged "
                        "over the attack categories; ties keep the earlier candidate."),
    )
    files = {model_path.name: sha256(model_path),
             "threshold.json": sha256(run.models / "threshold.json")}
    print(f"Selected autoencoder: {selected['name']} with the {selected['score']} score "
          f"(mean ROC-AUC over the attack categories: {selected['selection']:.4f})")
    print(f"Frozen threshold ({threshold['selected_point']}): {threshold['value']:.6g}. On validation rows "
          f"{threshold['false_positive_rate']:.4f} of benign rows and {threshold['recall']:.4f} of attack rows "
          "are called anomalous.")
    return config, files, history


def train_ann(tf, run, partitions):
    """Train the ANN, freeze its eight-category form and record its category decision."""
    checkpoint = run.checkpoints / "best_ann.keras"
    epoch_limit = DEVELOPMENT_EPOCHS if run.development else EPOCHS
    history, steps, targets = fit_ann(tf, partitions["train"], partitions["validation"], checkpoint, epoch_limit)
    # Save the eight-category form the application loads (see deployable_ann).
    model_path = run.models / "ann.keras"
    deployable_ann(tf, tf.keras.models.load_model(checkpoint, compile=False)).save(model_path)
    best = tf.keras.models.load_model(model_path, compile=False)

    mode = "min" if ANN_SELECTION_METRIC == "val_loss" else "max"
    config = training_summary(tf, history, ANN_SELECTION_METRIC, mode, ANN_PATIENCE, ANN_BATCH_SIZE,
                              steps, epoch_limit, best)
    names = ann_target_names()
    shares = class_sampling_probabilities(targets, ANN_CLASS_BALANCE, len(names))
    scores = class_scores(best, partitions["validation"]["x"])
    truth = np.asarray(partitions["validation"]["y"])
    decision = ann_decision(scores, truth)
    decision["calibrated_utc"] = now()
    config.update(
        training_rows="All eight classes in class-balanced batches; unweighted loss",
        validation_rows="All eight classes in their natural proportions",
        training_targets=ANN_TARGETS, training_target_count=len(names),
        class_balance=ANN_CLASS_BALANCE,
        # Share of a training batch drawn from each target and, summed, each category.
        target_sampling_shares=dict(zip(names, shares.tolist())),
        class_sampling_shares=dict(zip(CLASSES, (shares @ category_membership()).tolist())),
        units=list(ANN_UNITS), dropout=ANN_DROPOUT,
        best_validation=validation_report(scores, truth),
        # Read by evaluation and exported in model_metadata.json for the application.
        decision=decision,
    )
    selected = decision["operating_points"][decision["selected_point"]]
    print(f"ANN on its own, every validation row ({decision['selected_point']}): "
          f"false-positive rate {selected['false_positive_rate']:.4f}, "
          f"missed attacks {selected['missed_attack_rate']:.4f}, macro-F1 {selected['macro_f1']:.4f}")
    return config, {model_path.name: sha256(model_path)}, history


def train_model(run, kind):
    import tensorflow as tf

    if kind not in ("autoencoder", "ann"):
        raise ValueError(f"Unsupported model: {kind}")
    with stage_work(run, kind, "preprocessing") as work, load_partitions(
            run, work, "train", "validation") as partitions:
        seed_tensorflow(tf)
        run.checkpoints.mkdir(parents=True, exist_ok=True)
        run.models.mkdir(parents=True, exist_ok=True)
        trainer = train_autoencoders if kind == "autoencoder" else train_ann
        config, artifacts, history = trainer(tf, run, partitions)
        history_path = run.results / "training_history" / f"{kind}_history.json"
        write_json(history_path, history)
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


def benchmark_models(autoencoder, ann, values, threshold, repetitions=20,
                     attack_threshold=None, error_scale=None):
    """Time in-memory scaled-input model calls, including conversion and the two-stage path."""
    from backend.detection.predictor import hybrid_outputs, probabilities, reconstruction_errors

    operations = {
        "autoencoder": lambda x: reconstruction_errors(x, autoencoder(x), error_scale) > threshold,
        "ann": lambda x: probabilities(ann, x, len(CLASSES)).argmax(axis=1),
        "hybrid": lambda x: hybrid_outputs(autoencoder, ann, x, threshold, len(CLASSES),
                                           attack_threshold, error_scale),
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
                     "The hybrid runs the autoencoder on every row and the ANN only on the rows it calls "
                     "anomalous. Excludes scaling, model loading, capture, feature extraction, file I/O and UI.",
            "measurements": measurements}


def plot_evaluation(run, binary, multiclass, latencies, errors, truth, anomaly, final, confidence, curves,
                    threshold):
    from matplotlib import pyplot as plt

    graphs = run.results / "graphs"
    numbers = {}

    for kind, metric in (("autoencoder", "loss"), ("ann", "accuracy"), ("ann", "loss")):
        history = read_json(run.results / "training_history" / f"{kind}_history.json")
        figure, axis = plt.subplots()
        epoch = np.arange(1, len(history[metric]) + 1)
        # ANN training numbers come from class-balanced batches and the training targets;
        # its validation numbers are category-level on the natural class mix.
        names = (("Training batches (class-balanced)", "Validation (natural mix)") if kind == "ann"
                 else ("Training", "Validation"))
        for key, label in zip((metric, "val_" + metric), names):
            axis.plot(epoch, history[key], label=label)
        axis.set(title=f"{kind.title()} {metric}", xlabel="Epoch", ylabel=metric.title())
        axis.legend()
        save_plot(figure, graphs / f"{kind}_{metric}.png")

    # The measure that selects the ANN checkpoint. Training accuracy and loss above come
    # from class-balanced batches, so only the validation curves reflect natural traffic.
    ann_history = read_json(run.results / "training_history" / "ann_history.json")
    if "val_macro_f1" in ann_history:
        figure, axis = plt.subplots()
        epoch = np.arange(1, len(ann_history["val_macro_f1"]) + 1)
        axis.plot(epoch, ann_history["val_macro_f1"], label="Validation macro-F1")
        best = int(np.argmax(ann_history["val_macro_f1"]))
        axis.axvline(best + 1, color="black", linestyle="--", label=f"Selected epoch {best + 1}")
        axis.set(title="ANN validation macro-F1", xlabel="Epoch", ylabel="Macro-F1", ylim=(0, 1))
        axis.legend()
        save_plot(figure, graphs / "ann_macro_f1.png")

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
            axis.axvline(np.log1p(threshold), color="black", linestyle="--",
                         label="Frozen threshold: errors to the right are anomalies")
        axis.set(title="Held-out reconstruction errors", xlabel="log(1 + reconstruction error)", ylabel="Records")
        axis.legend()
        save_plot(figure, graphs / ("threshold.png" if show_threshold else "reconstruction_errors.png"))

    for filename, labels, counts, title in (
            ("normal_anomaly", ("NORMAL", "ANOMALY"), np.bincount(anomaly.astype(int), minlength=2),
             "Autoencoder decision on held-out records"),
            ("predicted_categories", CLASSES, np.bincount(final, minlength=len(CLASSES)),
             "Two-stage predicted categories on held-out records")):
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


def outcome_table(truth, final, anomaly):
    """How each actual class ended: attack, unclassified anomaly or normal.

    ``normal`` is a row the autoencoder called normal. ``attack`` is an anomaly the
    ANN assigned to an attack category and ``unclassified_anomaly`` an anomaly the
    ANN called BENIGN. Unclassified anomalies are shown for investigation and are
    never counted as detected attacks.
    """
    truth = np.asarray(truth).astype(np.int64)
    anomaly = np.asarray(anomaly, dtype=bool)
    attack = anomaly & (np.asarray(final) != 0)
    unclassified = anomaly & ~attack

    def shares(members):
        return {"rows": int(members.sum()), "attack": float(attack[members].mean()),
                "unclassified_anomaly": float(unclassified[members].mean()),
                "normal": float((~anomaly)[members].mean())}

    table = {"by_class": {name: shares(truth == code) for code, name in enumerate(CLASSES)
                          if (truth == code).any()}}
    if (truth == 0).any():
        table["benign_not_normal"] = float(anomaly[truth == 0].mean())
    if (truth != 0).any():
        table["all_attacks"] = shares(truth != 0)
    return table


def two_stage_point(errors, ann_categories, truth, threshold):
    """Measured outcome of the two-stage rule at one autoencoder threshold.

    ``ann_categories`` is the ANN's category for every row; rows at or below the
    threshold are reported BENIGN whatever the ANN would have said.
    """
    truth = np.asarray(truth).astype(np.int64)
    anomaly = errors > threshold
    final = np.where(anomaly, ann_categories, 0)
    attacked, reported = truth != 0, final != 0
    return {
        "threshold": float(threshold),
        "benign_called_anomalous": float(anomaly[~attacked].mean()),
        "benign_reported_as_attack": float(reported[~attacked].mean()),
        "attacks_called_normal": float((~anomaly)[attacked].mean()),
        "attacks_not_reported": float((~reported)[attacked].mean()),
        "accuracy": float((final == truth).mean()),
        "macro_f1": float(f1_by_class(truth, final).mean()),
    }


def report_evaluation(run, truth, errors, anomaly, ann_scores, hybrid_classes, calibration, decision,
                      latencies, split):
    """Write every held-out metric, report and graph from the per-row results.

    ``anomaly`` and ``hybrid_classes`` are the two-stage results of every row and
    ``ann_scores`` the probabilities the ANN gives every row on its own.
    ``calibration`` is the frozen ``threshold.json`` and ``decision`` the ANN's
    frozen category decision. Returns the diagnostics of the two stages.
    """
    from sklearn.metrics import auc, confusion_matrix, roc_curve

    from backend.detection.predictor import decide_categories, saved_attack_threshold

    truth = np.asarray(truth).astype(np.int64)
    n = len(truth)
    threshold = calibration["value"]
    attack_threshold = saved_attack_threshold({"model_training_config": {"ann": {"decision": decision}}})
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
    # The two-stage output as scores: a row the autoencoder calls normal is BENIGN with
    # certainty and an anomalous row keeps the probabilities the ANN gave it.
    hybrid_scores = np.where(anomaly[:, None], ann_scores, np.eye(len(CLASSES), dtype=np.float32)[0])
    roc_note = ("Two-stage scores: rows the autoencoder calls normal score BENIGN = 1, "
                "anomalous rows keep their ANN probabilities.")
    binary["hybrid"]["roc_auc"] = float(auc(*roc_curve(attacked, 1 - hybrid_scores[:, 0])[:2]))
    binary["hybrid"]["roc_auc_note"] = roc_note
    multiclass = {name: classification_metrics(confusion_matrix(truth, predicted, labels=labels), CLASSES)
                  for name, predicted in (("ann", ann_classes), ("hybrid", hybrid_classes))}
    curves = {name: roc_curve(truth == index, ann_scores[:, index]) for index, name in enumerate(CLASSES)}
    by_class = {name: float(auc(fpr, tpr)) for name, (fpr, tpr, _) in curves.items()}
    multiclass["ann"].update(roc_auc_ovr_by_class=by_class,
                             roc_auc_ovr_macro=float(np.mean(list(by_class.values()))))
    hybrid_by_class = {name: float(auc(*roc_curve(truth == index, hybrid_scores[:, index])[:2]))
                       for index, name in enumerate(CLASSES)}
    multiclass["hybrid"].update(roc_auc_ovr_by_class=hybrid_by_class,
                                roc_auc_ovr_macro=float(np.mean(list(hybrid_by_class.values()))),
                                roc_auc_note=roc_note)
    # The ANN's category for every row, used to report what stage 1 kept from it.
    ann_decided = decide_categories(ann_scores, attack_threshold)
    diagnostics = {
        "decision_rule": DECISION_RULE, "threshold": threshold, "ann_attack_threshold": attack_threshold,
        "anomalous_rows": int(anomaly.sum()),
        "gate_missed_attacks": int((attacked & ~anomaly).sum()),
        "gate_benign_false_alarms": int((~attacked & anomaly).sum()),
        "anomalies_classified_benign": int((anomaly & (hybrid_classes == 0)).sum()),
        "attack_anomalies_classified_benign": int((attacked & anomaly & (hybrid_classes == 0)).sum()),
        # Attacks the ANN would have named on its own, in rows the autoencoder called normal.
        "ann_detections_outside_gate": int((attacked & ~anomaly & (ann_decided != 0)).sum()),
    }
    binary_rules = {"autoencoder": "Reconstruction error > frozen threshold",
                    "ann": "ANN argmax is a non-BENIGN class (the ANN on its own, on every row)",
                    "hybrid": "The autoencoder calls the row anomalous and the ANN assigns an attack category"}
    # The ANN's frozen category decision and every recorded candidate, re-measured for the
    # ANN on its own on the held-out rows. Thresholds come from validation rows.
    decision_report = None
    if decision:
        decision_report = {
            **{key: value for key, value in decision.items() if key != "operating_points"},
            "validation_operating_points": decision["operating_points"],
            "test_operating_points": {
                name: {**({"target_false_positive_rate": point["target_false_positive_rate"]}
                          if "target_false_positive_rate" in point else {}),
                       **operating_point(ann_scores, truth, point["attack_threshold"])}
                for name, point in decision["operating_points"].items()},
        }
    # The two-stage outcome at every threshold recorded on validation rows, measured on the
    # held-out rows for the report. The frozen threshold stays the validation choice.
    recorded = {**{name: point["value"] for name, point in calibration.get("operating_points", {}).items()},
                **{f"benign_p{name}": point["value"]
                   for name, point in calibration.get("benign_percentiles", {}).items()}}
    sensitivity = {
        "frozen_point": calibration.get("selected_point"),
        "note": ("Every threshold was fixed on validation rows; these are its results on the held-out rows. "
                 "Choosing a threshold from this table would tune on the test partition."),
        "points": {name: two_stage_point(errors, ann_decided, truth, value)
                   for name, value in recorded.items()},
    }
    reports = []
    for name, values in binary.items():
        report = {"run_id": run.run_id, "development": run.development, "test_rows": n,
                  "evaluation_partition": "test", "decision_rule": DECISION_RULE,
                  "binary_attack_rule": binary_rules[name],
                  "binary": values, "gate_diagnostics": diagnostics if name != "ann" else None,
                  "test_class_counts": split["counts"]["test"], "limitations": split["limitations"],
                  "sampling": split["sampling"],
                  "latency": [row for row in latencies["measurements"] if row["model"] == name]}
        reports.extend({"model": name, "task": "binary", **row} for row in values["class_wise"])
        if name == "ann":
            report["decision"] = decision_report
        if name == "hybrid":
            # Attack, unclassified anomaly or normal for every actual class.
            report["outcomes"] = outcome_table(truth, hybrid_classes, anomaly)
            report["threshold_sensitivity"] = sensitivity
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
    return diagnostics


def evaluate_models(run):
    import tensorflow as tf

    from backend.detection.predictor import (hybrid_outputs, keras_models, probabilities,
                                             saved_attack_threshold, saved_error_scale)

    # Reported metrics must come from a split that keeps whole capture sessions on
    # one side of every boundary; a row split could leak near-duplicate traffic.
    split = require_stage(run, "preprocessing")["split"]
    if not split.get("reportable", False) and not run.development:
        raise ValueError("Reported metrics require a capture-aware split. Re-run preprocessing with "
                         "SPLIT_POLICY = 'capture' and session-aware input data.")
    with stage_work(run, "evaluation", "preprocessing", "autoencoder", "ann") as work, load_partitions(
            run, work, "test") as partitions:
        seed_tensorflow(tf)
        frozen = check_frozen_models(run)
        calibration = read_json(run.models / "threshold.json")
        threshold = calibration["value"]
        if calibration.get("role") != "gate" or calibration.get("decision_rule") != DECISION_RULE:
            raise ValueError("Frozen threshold was not calibrated for the two-stage decision rule.")
        if not np.isfinite(threshold) or threshold < 0:
            raise ValueError("Frozen threshold must be finite and nonnegative.")
        # The anomaly score the threshold was calibrated for (None = plain mean squared error).
        error_scale = saved_error_scale(calibration, len(FEATURES))
        # The category decision frozen when the ANN was trained (None = highest score).
        decision = require_stage(run, "ann")["config"].get("decision") or {}
        attack_threshold = saved_attack_threshold({"model_training_config": {"ann": {"decision": decision}}})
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
                    # The ANN on every row is kept for its own report. The two-stage result comes from
                    # the function the application runs, which passes only the anomalies to the ANN.
                    scores = probabilities(ann, values, len(CLASSES))
                    err, flag, final, gated = hybrid_outputs(
                        autoencoder, ann, values, threshold, len(CLASSES), attack_threshold, error_scale)
                    errors[batch], anomaly[batch], ann_scores[batch], hybrid_classes[batch] = err, flag, scores, final
                    gated_rows = iter(gated) if gated is not None else iter(())
                    for rid, label, actual, error, flagged, score, category in zip(
                            test["id"][batch], test["label"][batch], truth[batch], err, flag, scores, final):
                        gated_score = next(gated_rows).tolist() if flagged else [None] * len(CLASSES)
                        status = ("Normal" if not flagged else "Suspected intrusion" if category else
                                  "Unclassified anomaly requiring investigation")
                        writer.writerow([rid, label.decode("ascii"), CLASSES[actual],
                                         "ANOMALY" if flagged else "NORMAL", error, threshold,
                                         CLASSES[score.argmax()], float(score.max()), CLASSES[category],
                                         status, bool(flagged), gated_score[category] if flagged else None,
                                         *score.tolist(), *gated_score])

            sample = test["x"][np.linspace(0, n - 1, min(n, 2048), dtype=int)]
            latencies = benchmark_models(autoencoder, ann, sample, threshold,
                                         attack_threshold=attack_threshold, error_scale=error_scale)

        diagnostics = report_evaluation(run, truth, errors, anomaly, ann_scores, hybrid_classes, calibration,
                                        decision, latencies, split)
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


def unknown_attack_experiment(run, families=UNKNOWN_ATTACK_FAMILIES, epochs=UNKNOWN_ATTACK_EPOCHS):
    """Leave one attack category out of training and follow it through the two stages.

    For every category in ``families`` an ANN is trained without it (training and
    validation rows), and the autoencoder design and its threshold are chosen on
    validation rows without it, so the held-out attack influences nothing before
    it is scored. Its test rows then show how many the autoencoder still calls
    anomalous (stage 1 noticed the unknown attack) and what the ANN makes of them:
    named as one of the attacks it knows, or left as an unclassified anomaly.
    Benign test rows give the false alarms of the same pair of models, and the
    ANN on its own is reported for comparison.
    """
    import tensorflow as tf
    from backend.detection.predictor import decide_categories

    unknown = [name for name in families if name not in CLASSES[1:]]
    if unknown:
        raise ValueError(f"Unknown attack categories: {unknown}")
    with stage_work(run, "unknown_attacks", "preprocessing", "autoencoder") as work, load_partitions(
            run, work, "train", "validation", "test") as partitions:
        seed_tensorflow(tf)
        run.checkpoints.mkdir(parents=True, exist_ok=True)
        train, validation, test = (partitions[name] for name in ("train", "validation", "test"))
        train_truth, validation_truth, test_truth = (np.asarray(part["y"]) for part in (train, validation, test))
        stage = require_stage(run, "autoencoder")["config"]
        candidates = {entry["name"]: entry for entry in stage.get("candidates", [])}
        epoch_limit = DEVELOPMENT_EPOCHS if run.development else epochs
        best_position = np.argmin if ANN_SELECTION_METRIC == "val_loss" else np.argmax
        benign_rows = np.flatnonzero(test_truth == 0)
        error_cache = {}

        def autoencoder_errors(choice):
            """Validation and test errors of one candidate design and score."""
            key = choice["name"], choice["score"]
            if key not in error_cache:
                entry = candidates[choice["name"]]
                checkpoint = run.checkpoints / entry["checkpoint"]
                if not checkpoint.is_file() or sha256(checkpoint) != entry["checkpoint_sha256"]:
                    raise FileNotFoundError(
                        f"Autoencoder candidate checkpoint is missing or changed: {checkpoint}. "
                        "Run this stage in the same session as the autoencoder stage.")
                model = tf.keras.models.load_model(checkpoint, compile=False)
                predict = lambda values: model(values, training=False).numpy()
                scale = entry["scores"][choice["score"]]["feature_error_scale"]
                scale = None if scale is None else np.asarray(scale)
                error_cache[key] = (reconstruction_scores(predict, validation["x"], scale),
                                    reconstruction_scores(predict, test["x"], scale))
            return error_cache[key]

        if not candidates:
            raise ValueError("The autoencoder stage recorded no candidates; re-run it with this notebook version.")

        results, skipped = {}, {}
        for family in families:
            code = CLASSES.index(family)
            unseen_rows = np.flatnonzero(test_truth == code)
            known = np.flatnonzero(validation_truth != code)
            if not unseen_rows.size or not (train_truth == code).any() or not (validation_truth == code).any():
                skipped[family] = "No rows of this category in one of the partitions."
                continue
            if not (validation_truth[known] != 0).any():
                skipped[family] = "No other attack category is left to calibrate the threshold."
                continue
            print(f"Unknown-attack test: training the ANN without {family}", flush=True)
            checkpoint = run.checkpoints / f"best_ann_without_{family}.keras"
            history, _, _ = fit_ann(tf, train, validation, checkpoint, epoch_limit, exclude=code)
            model = deployable_ann(tf, tf.keras.models.load_model(checkpoint, compile=False))
            decision = ann_decision(class_scores(model, np.asarray(validation["x"][known])), validation_truth[known])

            # Stage 1 chosen and calibrated as if the held-out category did not exist.
            choice = select_autoencoder(candidates.values(), family)
            validation_errors, test_errors = autoencoder_errors(choice)
            threshold = threshold_candidates(validation_errors[known], validation_truth[known] != 0,
                                             categories=validation_truth[known])["value"]

            # The held-out category's test rows followed by the benign test rows.
            rows = np.concatenate([unseen_rows, benign_rows])
            unseen = np.arange(len(rows)) < len(unseen_rows)
            anomaly = test_errors[rows] > threshold
            ann_alone = decide_categories(class_scores(model, np.asarray(test["x"][rows])),
                                          decision["attack_threshold"])
            final = np.where(anomaly, ann_alone, 0)
            named = final != 0
            assigned = np.bincount(final[unseen & anomaly], minlength=len(CLASSES)) / unseen.sum()
            results[family] = {
                "test_rows": int(unseen.sum()),
                # Shares of the unseen attack's test rows. anomaly_rate = attack_rate + unclassified_rate.
                "anomaly_rate": float(anomaly[unseen].mean()),
                "attack_rate": float(named[unseen].mean()),
                "unclassified_rate": float((anomaly & ~named)[unseen].mean()),
                "normal_rate": float((~anomaly)[unseen].mean()),
                "ann_alone_attack_rate": float((ann_alone != 0)[unseen].mean()),
                # Which known category the ANN gave the anomalous rows (share of all the unseen rows).
                "assigned": {name: float(share) for name, share in zip(CLASSES, assigned) if share >= 0.005},
                "benign": {"rows": int((~unseen).sum()),
                           "anomaly_rate": float(anomaly[~unseen].mean()),
                           "attack_rate": float(named[~unseen].mean()),
                           "ann_alone_attack_rate": float((ann_alone != 0)[~unseen].mean())},
                "ann": {"best_epoch": int(best_position(history[ANN_SELECTION_METRIC]) + 1),
                        "epochs_completed": len(history[ANN_SELECTION_METRIC]),
                        "attack_threshold": decision["attack_threshold"]},
                "autoencoder": {**choice, "threshold": float(threshold)},
            }
        if not results:
            raise ValueError(f"No category could be tested: {skipped}")

        summary = {name: float(np.mean([entry[name] for entry in results.values()]))
                   for name in ("anomaly_rate", "attack_rate", "unclassified_rate", "ann_alone_attack_rate")}
        report = {
            "run_id": run.run_id, "development": run.development, "evaluation_partition": "test",
            "decision_rule": DECISION_RULE,
            "method": ("For each category, the ANN was trained without it, and the autoencoder design and its "
                       "threshold were chosen on validation rows without it. Rates are shares of that "
                       "category's test rows: 'anomaly_rate' is what the autoencoder still noticed, "
                       "'attack_rate' the part the ANN named as an attack it knows, 'unclassified_rate' the "
                       "part left as an unclassified anomaly. 'ann_alone_attack_rate' is the ANN on every row."),
            "maximum_epochs": epoch_limit, "families": results, "skipped": skipped,
            "mean_over_families": summary,
            "limitations": ("A held-out category of this benchmark stands in for an unknown attack. It shares "
                            "the capture environment and the feature extractor with the training data, so real "
                            "unknown attacks may be harder. " + require_stage(run, "preprocessing")["split"]["limitations"]),
        }
        write_json(run.results / "metrics" / "unknown_attack_detection.json", report)

        from matplotlib import pyplot as plt

        names = list(results)
        figure, axis = plt.subplots(figsize=(max(6, 1.2 * len(names)), 4))
        attack_rates = np.array([results[name]["attack_rate"] for name in names])
        unclassified = np.array([results[name]["unclassified_rate"] for name in names])
        axis.bar(names, attack_rates, label="Anomaly, named as an attack the ANN knows")
        axis.bar(names, unclassified, bottom=attack_rates, label="Anomaly, left unclassified")
        axis.plot(names, [results[name]["ann_alone_attack_rate"] for name in names], "k_", markersize=18,
                  label="ANN on its own")
        axis.set(title="Attack categories left out of ANN training: share of test rows noticed",
                 ylabel="Share of the category's test rows", ylim=(0, 1))
        axis.tick_params(axis="x", rotation=30)
        axis.legend()
        save_plot(figure, run.results / "graphs" / "unknown_attack_detection.png")

        finish_stage(run, "unknown_attacks", summary=summary, families=list(results), skipped=skipped,
                     report_sha256=sha256(run.results / "metrics" / "unknown_attack_detection.json"))
        return report


def verify_local(directory, results):
    predictor, sample = verify_export(directory)
    report = benchmark_models(predictor.autoencoder, predictor.ann, sample, predictor.threshold,
                              attack_threshold=predictor.attack_threshold, error_scale=predictor.error_scale)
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

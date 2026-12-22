"""Install an exported training bundle into the folders the application reads.

The training notebook exports `models/<run-id>/` and `results/<run-id>/`. The
application reads a flat bundle from `IIOT_MODEL_DIR` (default `backend/models`)
and metrics, graphs, predictions and training history from `IIOT_RESULTS_DIR`.

Use this instead of copying files by hand: it verifies the manifest checksums,
refuses development runs unless explicitly allowed, and never copies the audit
database cache that makes an exported zip large.

    python -m backend.artifacts --bundle ~/Downloads/ciciot2023_artifacts_final-01.zip

The start scripts use `--setup`: it installs the newest `ciciot*.zip` placed in the
application folder unless exactly that bundle is already installed, so a client receives
the application and the trained model separately and only has to drop the zip in:

    python -m backend.artifacts --setup

Every installation writes a record beside the results (`installed_bundle.json`): which
bundle was installed, when, and when each graph and metrics file was exported by the
training notebook. Those times are taken from the bundle itself, so the Model Evaluation
page shows the export times of the zip that was installed, whenever that happened.
"""

import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile
import zipfile

from backend.config import DEFAULT_MODEL_DIR, RESULTS_DIR
from backend.detection.predictor import ARTIFACT_FILES, verify_bundle

MANIFEST = "manifest.json"
BUNDLE_FILES = (*ARTIFACT_FILES, MANIFEST)
RESULT_FOLDERS = ("metrics", "graphs", "dataset", "predictions", "training_history")
# What the application itself reads (the Model Evaluation page). The predictions of the test
# split are several hundred megabytes and only serve the report, so --setup leaves them out.
APP_RESULT_FOLDERS = ("metrics", "graphs", "dataset")
BUNDLE_PATTERN = "ciciot*.zip"
# The record of the last installation, written into the results folder.
INSTALL_RECORD = "installed_bundle.json"
# A file of a bundle was exported around the moment the bundle was: the dataset graphs
# some hours before (they are drawn first), the unknown-attack test up to an hour after.
# A file time outside this window says something else (a folder that was copied later).
EXPORT_WINDOW = (timedelta(hours=-24), timedelta(hours=12))


def _manifest_under(root, depth=3):
    """Return bundle folders holding a manifest, searching a few levels only."""
    candidates, frontier = [], [root]
    for _ in range(depth + 1):
        found = [path for path in frontier if (path / MANIFEST).is_file()]
        candidates.extend(found)
        if candidates:
            break
        frontier = [child for path in frontier for child in path.iterdir() if child.is_dir()]
    return candidates


def _run_root(bundle_directory):
    """Return the folder holding `models/<run-id>`, or None for a bare bundle."""
    models = bundle_directory.parent
    return models.parent if models.name == "models" else None


def _from_directory(source):
    candidates = _manifest_under(source)
    if not candidates:
        raise FileNotFoundError(f"No {MANIFEST} found in or under {source}")
    if len(candidates) > 1:
        listed = ", ".join(str(path) for path in candidates)
        raise ValueError(f"More than one bundle found ({listed}); pass the run folder directly.")
    return candidates[0]


def _exported_moment(text):
    """The export time of a bundle (`exported_utc` of its metadata) as an aware datetime, or None."""
    try:
        moment = datetime.fromisoformat(str(text))
    except ValueError:
        return None
    return moment.astimezone(timezone.utc) if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def _archive_clock_offset(archive, metadata_member):
    """Seconds by which the clock times stored in a zip are ahead of UTC, or None.

    A zip stores the local clock time of the computer that packed it, without the zone.
    The model metadata is written at the moment of export, which the metadata itself
    gives in UTC, so the difference between the two, rounded to a quarter of an hour as
    time zones are, is that computer's offset (0 on the notebook services, which run on
    UTC). None when the two do not fit: the archive was packed again later and its times
    say nothing about the export.
    """
    try:
        stored = datetime(*archive.getinfo(metadata_member).date_time)
        exported = _exported_moment(json.loads(archive.read(metadata_member)).get("exported_utc"))
    except (KeyError, ValueError, TypeError):
        return None
    if exported is None:
        return None
    difference = (stored - exported.replace(tzinfo=None)).total_seconds()
    offset = round(difference / 900) * 900
    if abs(offset) > 14 * 3600 or abs(difference - offset) > 600:
        return None
    return offset


def _from_archive(source, directory, result_folders=RESULT_FOLDERS):
    """Extract only the model bundle and that run's results, never the audit cache.

    Each extracted file is given the time it was written by the training notebook (the
    time stored in the zip, brought to UTC), so the installation can record it. Returns
    the bundle folder and whether those times could be established.
    """
    with zipfile.ZipFile(source) as archive:
        manifests = [name for name in archive.namelist() if name.endswith(MANIFEST)]
        if len(manifests) != 1:
            raise ValueError(f"Expected exactly one {MANIFEST} in {source}, found {len(manifests)}.")
        member = manifests[0]
        run_id = json.loads(archive.read(member))["run_id"]
        prefix = member[: -len(MANIFEST)]
        wanted = [name for name in archive.namelist()
                  if name.startswith(prefix) or f"/models/{run_id}/" in f"/{name}"
                  or any(f"/results/{run_id}/{folder}/" in f"/{name}" for folder in result_folders)]
        offset = _archive_clock_offset(archive, prefix + "model_metadata.json")
        for name in wanted:
            extracted = Path(archive.extract(name, directory))
            if offset is not None and extracted.is_file():
                stored = datetime(*archive.getinfo(name).date_time, tzinfo=timezone.utc)
                written = (stored - timedelta(seconds=offset)).timestamp()
                os.utime(extracted, (written, written))
    # Without an offset the files keep the time of this extraction, which is no export time.
    return _from_directory(directory), offset is not None


def _exported_time(path, exported):
    """When a file of a bundle was exported (UTC ISO text), from its file time; None when unknown."""
    if exported is None:
        return None
    written = datetime.fromtimestamp(path.stat().st_mtime, timezone.utc)
    earliest, latest = (exported + limit for limit in EXPORT_WINDOW)
    return written.isoformat(timespec="seconds") if earliest <= written <= latest else None


def install_record(results_directory=RESULTS_DIR):
    """The record of the last installation into `results_directory`, or None."""
    try:
        record = json.loads((Path(results_directory) / INSTALL_RECORD).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return record if isinstance(record, dict) and isinstance(record.get("files"), dict) else None


def _split_metadata(path):
    """Return the run's split description, or {} when the metadata cannot be read."""
    try:
        metadata = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    split = metadata.get("split") if isinstance(metadata, dict) else None
    return split if isinstance(split, dict) else {}


def _copy(source, target):
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source, target)
    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    if digest != hashlib.sha256(source.read_bytes()).hexdigest():
        raise ValueError(f"Copy verification failed for {target}")
    return target


def install_bundle(source, model_directory=DEFAULT_MODEL_DIR, results_directory=RESULTS_DIR,
                   allow_development=False, result_folders=RESULT_FOLDERS, replace_results=False,
                   install_model=True):
    """Install one exported run and return a summary of what was written.

    `result_folders` limits which result folders are installed. With `replace_results`
    each of them is emptied first, so graphs of an earlier run never mix with this one.
    `install_model=False` leaves the model files alone and installs the results only
    (the same model is installed already). The installed files keep the times they were
    exported at, and the installation is recorded in `INSTALL_RECORD`.
    """
    source = Path(source).expanduser()
    if not source.exists():
        raise FileNotFoundError(f"Nothing to install at {source}")
    with tempfile.TemporaryDirectory(prefix="iiot-import-") as directory:
        times_known = True
        if source.is_dir():
            bundle_directory = _from_directory(source)
        elif source.suffix.lower() == ".zip":
            bundle_directory, times_known = _from_archive(source, Path(directory), result_folders)
        else:
            raise ValueError("Pass the exported .zip or the folder that contains models/<run-id>.")

        run_root = _run_root(bundle_directory)
        manifest = verify_bundle(bundle_directory)
        if manifest["development"] and not allow_development:
            raise ValueError(
                f"Run {manifest['run_id']!r} is a development run: its metrics come from a "
                "short workflow check and must not be presented as results. Re-run the notebook "
                "with DEVELOPMENT = False, or pass --allow-development to test the application."
            )

        model_directory, results_directory = Path(model_directory), Path(results_directory)
        if install_model:
            for name in BUNDLE_FILES:
                _copy(bundle_directory / name, model_directory / name)

        try:
            exported_text = json.loads(
                (bundle_directory / "model_metadata.json").read_text(encoding="utf-8")).get("exported_utc")
        except (OSError, ValueError, AttributeError):
            exported_text = None
        exported = _exported_moment(exported_text) if times_known else None
        copied, exported_files = {}, {}
        if run_root is not None:
            run_id = manifest["run_id"]
            for folder in result_folders:
                origin = run_root / "results" / run_id / folder
                if not origin.is_dir():
                    continue
                if replace_results and (results_directory / folder).is_dir():
                    shutil.rmtree(results_directory / folder)
                for path in sorted(item for item in origin.rglob("*") if item.is_file()):
                    relative = path.relative_to(origin)
                    _copy(path, results_directory / folder / relative)
                    copied[folder] = copied.get(folder, 0) + 1
                    exported_files[f"{folder}/{relative.as_posix()}"] = _exported_time(path, exported)
        if copied:
            # What the Model Evaluation page says about where its graphs came from.
            record = {
                "run_id": manifest["run_id"],
                "exported_utc": exported_text,
                "installed_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "bundle": source.name,
                "bundle_bytes": source.stat().st_size if source.is_file() else None,
                "sha256": manifest["sha256"],
                "files": exported_files,
            }
            results_directory.mkdir(parents=True, exist_ok=True)
            (results_directory / INSTALL_RECORD).write_text(json.dumps(record, indent=2), encoding="utf-8")

        split = _split_metadata(bundle_directory / "model_metadata.json")
        return {"run_id": manifest["run_id"], "development": manifest["development"],
                "reportable": split.get("reportable"), "split_policy": split.get("policy"),
                "bundle": str(bundle_directory), "model_directory": str(model_directory),
                "results_directory": str(results_directory), "model_files": len(BUNDLE_FILES),
                "result_files": copied, "results_found": bool(copied)}


def bundle_manifest(source):
    """The manifest inside a bundle .zip, read without extracting anything else."""
    with zipfile.ZipFile(source) as archive:
        manifests = [name for name in archive.namelist() if name.endswith(MANIFEST)]
        if len(manifests) != 1:
            raise ValueError(f"it holds {len(manifests)} {MANIFEST} files instead of one, "
                             "so it is not a model bundle exported by the training notebook")
        manifest = json.loads(archive.read(manifests[0]))
    if not isinstance(manifest.get("sha256"), dict) or "run_id" not in manifest:
        raise ValueError("its manifest is incomplete")
    return manifest


def installed_manifest(model_directory=DEFAULT_MODEL_DIR):
    """The manifest of the installed model when every file matches it; otherwise None."""
    try:
        return verify_bundle(Path(model_directory))
    except (OSError, ValueError, KeyError):
        return None


def setup(folder, bundle=None, model_directory=DEFAULT_MODEL_DIR, results_directory=RESULTS_DIR):
    """Install the model bundle the client placed in `folder`; return a process exit code.

    The newest `ciciot*.zip` in `folder` (or `bundle`) is installed unless exactly that
    bundle is installed already. When its model is installed but the results were not
    recorded from this bundle (an installation by an earlier version, or another export
    of the same model), only the evaluation results are read again, so the Model
    Evaluation page shows the graphs and export times of the zip in the folder.
    0: a verified model is installed. 1: the bundle could not be installed and no usable
    model is installed. 3: there is no model and no bundle.
    """
    folder = Path(folder)
    current = installed_manifest(model_directory)
    if bundle:
        candidates = [Path(bundle).expanduser()]
    else:
        candidates = sorted(folder.glob(BUNDLE_PATTERN), key=lambda path: path.stat().st_mtime, reverse=True)
    if not candidates:
        if current:
            print(f"Model {current['run_id']} is installed.")
            return 0
        print("No trained model is installed yet.")
        print(f"Put the model bundle you received (a file named like ciciot2023_artifacts_final-03.zip)")
        print(f"into {folder.resolve()} and start again. It is installed automatically.")
        return 3
    chosen = candidates[0]
    if len(candidates) > 1:
        print(f"Found {len(candidates)} model bundles; using the newest, {chosen.name}.")
    try:
        manifest = bundle_manifest(chosen)
        same_model = bool(current) and current["sha256"] == manifest["sha256"]
        record = install_record(results_directory)
        recorded = (record is not None and record.get("sha256") == manifest["sha256"]
                    and record.get("bundle") == chosen.name
                    and record.get("bundle_bytes") == chosen.stat().st_size)
        if same_model and recorded:
            print(f"Model {current['run_id']} is installed ({chosen.name}).")
            return 0
        if same_model:
            # The model stays as it is; files made on this computer beside the results stay too.
            print(f"Model {current['run_id']} is installed. Reading its evaluation results from {chosen.name} ...")
            report = install_bundle(chosen, model_directory, results_directory,
                                    result_folders=APP_RESULT_FOLDERS, install_model=False)
            print(f"Updated {sum(report['result_files'].values())} result files and their export times."
                  if report["results_found"] else "The bundle has no evaluation results.")
            return 0
        print(f"Installing model {manifest['run_id']} from {chosen.name} ...")
        report = install_bundle(chosen, model_directory, results_directory,
                                result_folders=APP_RESULT_FOLDERS, replace_results=True)
    except (OSError, ValueError, KeyError, zipfile.BadZipFile) as error:
        print(f"Could not install the model from {chosen.name}: {error}")
        if current:
            print(f"The installed model {current['run_id']} stays in use.")
            return 0
        print("Ask for a new copy of the model bundle and start again.")
        return 1
    print(f"Installed model {report['run_id']}: {report['model_files']} model files"
          + (f" and {sum(report['result_files'].values())} result files." if report["results_found"]
             else "; the bundle has no evaluation results, so Model Evaluation stays empty."))
    if report["reportable"] is False:
        print(f"Note: model {report['run_id']} was evaluated on a {report['split_policy']!r} split "
              "without capture-session isolation; its accuracy figures are development figures.")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description="Install an exported bundle for the web application.")
    parser.add_argument("--bundle", type=Path,
                        help="exported .zip, the run folder, or the models/<run-id> folder")
    parser.add_argument("--setup", action="store_true",
                        help="install the newest ciciot*.zip in --folder unless it is installed already")
    parser.add_argument("--folder", type=Path, default=Path("."),
                        help="where --setup looks for the bundle (default: the current folder)")
    parser.add_argument("--models", type=Path, default=DEFAULT_MODEL_DIR)
    parser.add_argument("--results", type=Path, default=RESULTS_DIR)
    parser.add_argument("--allow-development", action="store_true",
                        help="accept a development run for a workflow check only")
    arguments = parser.parse_args(argv)
    if arguments.setup:
        return setup(arguments.folder, arguments.bundle, arguments.models, arguments.results)
    if arguments.bundle is None:
        parser.error("--bundle is required (or use --setup)")
    report = install_bundle(arguments.bundle, arguments.models, arguments.results,
                            arguments.allow_development)
    print(f"Installed run {report['run_id']} (development: {report['development']})")
    print(f"  model bundle: {report['model_files']} files -> {report['model_directory']}")
    if report["results_found"]:
        totals = ", ".join(f"{name} {count}" for name, count in report["result_files"].items())
        print(f"  results: {totals or 'none'} -> {report['results_directory']}")
    else:
        print("  results: not in this source, so the evaluation page stays empty")
    if report["development"]:
        print("Development run installed: use it to check the application, never for the report.")
    elif report["reportable"] is False:
        print(f"WARNING: run {report['run_id']} used a {report['split_policy']!r} split without "
              "capture-session isolation (reportable: false). Its metrics are for development "
              "only; label them that way in any report.")
    print("Next: python -m backend.app")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Install an exported training bundle into the folders the application reads.

The training notebook exports `models/<run-id>/` and `results/<run-id>/`. The
application reads a flat bundle from `IIOT_MODEL_DIR` (default `backend/models`)
and metrics, graphs, predictions and training history from `IIOT_RESULTS_DIR`.

Use this instead of copying files by hand: it verifies the manifest checksums,
refuses development runs unless explicitly allowed, and never copies the audit
database cache that makes an exported zip large.

    python -m backend.artifacts --bundle ~/Downloads/ciciot2023_artifacts_final-01.zip
"""

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import tempfile
import zipfile

from backend.config import DEFAULT_MODEL_DIR, RESULTS_DIR
from backend.detection.predictor import ARTIFACT_FILES, verify_bundle

MANIFEST = "manifest.json"
BUNDLE_FILES = (*ARTIFACT_FILES, MANIFEST)
RESULT_FOLDERS = ("metrics", "graphs", "dataset", "predictions", "training_history")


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


def _from_archive(source, directory):
    """Extract only the model bundle and that run's results, never the audit cache."""
    with zipfile.ZipFile(source) as archive:
        manifests = [name for name in archive.namelist() if name.endswith(MANIFEST)]
        if len(manifests) != 1:
            raise ValueError(f"Expected exactly one {MANIFEST} in {source}, found {len(manifests)}.")
        member = manifests[0]
        run_id = json.loads(archive.read(member))["run_id"]
        prefix = member[: -len(MANIFEST)]
        wanted = [name for name in archive.namelist()
                  if name.startswith(prefix) or f"/models/{run_id}/" in f"/{name}"
                  or f"/results/{run_id}/" in f"/{name}"]
        for name in wanted:
            archive.extract(name, directory)
    return _from_directory(directory)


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
                   allow_development=False):
    """Install one exported run and return a summary of what was written."""
    source = Path(source).expanduser()
    if not source.exists():
        raise FileNotFoundError(f"Nothing to install at {source}")
    with tempfile.TemporaryDirectory(prefix="iiot-import-") as directory:
        if source.is_dir():
            bundle_directory = _from_directory(source)
        elif source.suffix.lower() == ".zip":
            bundle_directory = _from_archive(source, Path(directory))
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
        for name in BUNDLE_FILES:
            _copy(bundle_directory / name, model_directory / name)

        copied = {}
        if run_root is not None:
            run_id = manifest["run_id"]
            for folder in RESULT_FOLDERS:
                origin = run_root / "results" / run_id / folder
                if not origin.is_dir():
                    continue
                for path in sorted(item for item in origin.rglob("*") if item.is_file()):
                    _copy(path, results_directory / folder / path.relative_to(origin))
                    copied[folder] = copied.get(folder, 0) + 1

        split = _split_metadata(bundle_directory / "model_metadata.json")
        return {"run_id": manifest["run_id"], "development": manifest["development"],
                "reportable": split.get("reportable"), "split_policy": split.get("policy"),
                "bundle": str(bundle_directory), "model_directory": str(model_directory),
                "results_directory": str(results_directory), "model_files": len(BUNDLE_FILES),
                "result_files": copied, "results_found": bool(copied)}


def main(argv=None):
    parser = argparse.ArgumentParser(description="Install an exported bundle for the web application.")
    parser.add_argument("--bundle", type=Path, required=True,
                        help="exported .zip, the run folder, or the models/<run-id> folder")
    parser.add_argument("--models", type=Path, default=DEFAULT_MODEL_DIR)
    parser.add_argument("--results", type=Path, default=RESULTS_DIR)
    parser.add_argument("--allow-development", action="store_true",
                        help="accept a development run for a workflow check only")
    arguments = parser.parse_args(argv)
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

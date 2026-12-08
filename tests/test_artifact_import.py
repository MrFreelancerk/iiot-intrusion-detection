"""Artifact installation tests. Synthetic files only: no training and no TensorFlow."""

import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from zipfile import ZipFile

from backend.artifacts import BUNDLE_FILES, install_bundle
from backend.detection.predictor import ARTIFACT_FILES


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_run(root, run_id="final-01", development=False):
    """Create the folder layout the training notebook exports."""
    models = root / "models" / run_id
    models.mkdir(parents=True)
    for name in ARTIFACT_FILES:
        (models / name).write_text(f"synthetic {name} for {run_id}\n", encoding="utf-8")
    results = root / "results" / run_id
    for folder, filename in (("metrics", "ann_metrics.json"), ("graphs", "confusion_matrix.png"),
                             ("predictions", "test_predictions.csv"),
                             ("training_history", "ann_history.json")):
        (results / folder).mkdir(parents=True)
        (results / folder / filename).write_text("synthetic\n", encoding="utf-8")
    # The cache that makes a naive zip enormous; it must never be installed.
    (root / "processed" / run_id).mkdir(parents=True)
    (root / "processed" / run_id / "audit_index.sqlite3").write_text("cache\n", encoding="utf-8")
    manifest = {"format_version": 1, "run_id": run_id, "development": development,
                "sha256": {name: digest(models / name) for name in ARTIFACT_FILES}}
    (models / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return root


class ImportTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.models = self.root / "app" / "models"
        self.results = self.root / "app" / "results"

    def tearDown(self):
        self.temporary.cleanup()

    def test_directory_install_flattens_bundle_and_results(self):
        source = build_run(self.root / "export")
        report = install_bundle(source, self.models, self.results)
        self.assertEqual(report["run_id"], "final-01")
        self.assertFalse(report["development"])
        self.assertTrue(report["results_found"])
        self.assertEqual(sorted(path.name for path in self.models.iterdir()), sorted(BUNDLE_FILES))
        for name in BUNDLE_FILES:
            self.assertTrue((self.models / name).is_file())
        self.assertTrue((self.results / "metrics" / "ann_metrics.json").is_file())
        self.assertTrue((self.results / "graphs" / "confusion_matrix.png").is_file())
        self.assertTrue((self.results / "predictions" / "test_predictions.csv").is_file())
        installed = [*self.models.rglob("*"), *self.results.rglob("*")]
        self.assertFalse(any("audit_index" in path.name for path in installed))

    def test_development_run_is_refused_unless_allowed(self):
        source = build_run(self.root / "export", development=True)
        with self.assertRaisesRegex(ValueError, "development run"):
            install_bundle(source, self.models, self.results)
        self.assertFalse(self.models.exists())
        report = install_bundle(source, self.models, self.results, allow_development=True)
        self.assertTrue(report["development"])

    def test_checksum_mismatch_stops_installation(self):
        source = build_run(self.root / "export")
        (source / "models" / "final-01" / "ann.keras").write_text("tampered\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "checksum mismatch"):
            install_bundle(source, self.models, self.results)
        self.assertFalse(self.models.exists())

    def test_zip_install_extracts_models_and_results_only(self):
        source = build_run(self.root / "export")
        archive = self.root / "ciciot2023_artifacts_final-01.zip"
        with ZipFile(archive, "w") as bundle:
            for path in sorted(source.rglob("*")):
                if path.is_file():
                    bundle.write(path, path.relative_to(source).as_posix())
        report = install_bundle(archive, self.models, self.results)
        self.assertEqual(report["run_id"], "final-01")
        self.assertEqual(len(list(self.models.iterdir())), len(BUNDLE_FILES))
        self.assertEqual(report["result_files"], {"graphs": 1, "metrics": 1, "predictions": 1,
                                                  "training_history": 1})

    def test_bundle_without_results_installs_models_only(self):
        source = build_run(self.root / "export")
        bundle_only = self.root / "bundle"
        bundle_only.mkdir()
        for path in (source / "models" / "final-01").iterdir():
            (bundle_only / path.name).write_bytes(path.read_bytes())
        report = install_bundle(bundle_only, self.models, self.results)
        self.assertFalse(report["results_found"])
        self.assertEqual(len(list(self.models.iterdir())), len(BUNDLE_FILES))

    def test_missing_source_is_reported(self):
        with self.assertRaises(FileNotFoundError):
            install_bundle(self.root / "absent", self.models, self.results)


if __name__ == "__main__":
    unittest.main()

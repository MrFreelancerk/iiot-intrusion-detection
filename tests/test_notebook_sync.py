"""The training notebook is self-contained: it repeats the pipeline code inline.

Kaggle and Colab run only the notebook, while the unit tests exercise
``training/`` and ``backend/detection/``. This test keeps the two from drifting
apart: every function, class or constant the notebook shares with those modules
must be textually identical (apart from the ``from backend...`` imports the
notebook does not need). It reads files only; no TensorFlow and no dataset.
"""

import ast
import json
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parent.parent
NOTEBOOK = ROOT / "training" / "notebooks" / "CICIoT2023_Colab_Training.ipynb"
MODULES = ("training/config.py", "training/utils.py",
           "backend/detection/preprocessing.py", "backend/detection/predictor.py")
# Function-level imports from the backend, on one line or wrapped in parentheses.
BACKEND_IMPORT = re.compile(r"^[ \t]+from backend\.[\w.]+ import (?:\([^)]*\)|[^\n]+)\n(?:[ \t]*\n)?",
                            flags=re.M)

# Deliberate notebook differences.
#   SPLIT_POLICY     the Kaggle CSVs are merged, so the notebook uses the row split.
#   evaluate_models  the notebook warns about a non-reportable split instead of refusing it.
NOTEBOOK_ONLY_VALUES = {"SPLIT_POLICY"}
REPORTABLE_CHECK = '''    # Reported metrics must come from a split that keeps whole capture sessions on
    # one side of every boundary; a row split could leak near-duplicate traffic.
    split = require_stage(run, "preprocessing")["split"]
    if not split.get("reportable", False) and not run.development:
        raise ValueError("Reported metrics require a capture-aware split. Re-run preprocessing with "
                         "SPLIT_POLICY = 'capture' and session-aware input data.")
'''
REPORTABLE_WARNING = '''    split = require_stage(run, "preprocessing")["split"]
    if not split.get("reportable", False) and not run.development:
        print("Warning: evaluating a non-reportable split; these metrics are not "
              "session-isolated and must be labeled as development-grade in any report.")
'''


def definitions(source):
    """Top-level functions, classes and simple assignments, by name."""
    lines = source.splitlines(keepends=True)
    found = {}
    for node in ast.parse(source).body:
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            first = min([node.lineno] + [decorator.lineno for decorator in node.decorator_list]) - 1
            found[node.name] = "".join(lines[first:node.end_lineno])
        elif (isinstance(node, ast.Assign) and len(node.targets) == 1
              and isinstance(node.targets[0], ast.Name)):
            found[node.targets[0].id] = "".join(lines[node.lineno - 1:node.end_lineno])
    return found


class NotebookSyncTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.module_definitions = {}
        for name in MODULES:
            cls.module_definitions.update(definitions((ROOT / name).read_text(encoding="utf-8")))
        notebook = json.loads(NOTEBOOK.read_text(encoding="utf-8"))
        cls.code_cells = ["".join(cell["source"]) for cell in notebook["cells"] if cell["cell_type"] == "code"]
        cls.notebook_definitions = {}
        for source in cls.code_cells:
            cls.notebook_definitions.update(definitions(source))

    def test_every_code_cell_is_valid_python(self):
        for source in self.code_cells:
            ast.parse(source)

    def test_shared_definitions_match_the_python_modules(self):
        shared = sorted(set(self.notebook_definitions) & set(self.module_definitions) - NOTEBOOK_ONLY_VALUES)
        self.assertGreater(len(shared), 60)
        different = []
        for name in shared:
            expected = BACKEND_IMPORT.sub("", self.module_definitions[name])
            if name == "evaluate_models":
                self.assertIn(REPORTABLE_CHECK, expected)
                expected = expected.replace(REPORTABLE_CHECK, REPORTABLE_WARNING)
            if self.notebook_definitions[name].strip() != expected.strip():
                different.append(name)
        self.assertEqual(different, [], "Copy these definitions from the Python modules into the notebook.")

    def test_notebook_defines_the_training_and_inference_logic_it_calls(self):
        for name in ("FEATURE_TRANSFORM", "ANN_CLASS_BALANCE", "ANN_SELECTION_METRIC", "ANN_DECISION",
                     "ANN_TARGET_FALSE_POSITIVE_RATE", "compress_features", "decide_categories",
                     "saved_attack_threshold", "class_sampling_probabilities", "validation_monitor",
                     "ann_decision", "operating_point", "train_model", "evaluate_models", "export_models",
                     "AUTOENCODER_CANDIDATES", "AUTOENCODER_SCORES", "UNKNOWN_ATTACK_FAMILIES",
                     "saved_error_scale", "feature_error_scale", "select_autoencoder", "train_autoencoders",
                     "fit_ann", "outcome_table", "unknown_attack_experiment",
                     "DECISION_RULE", "THRESHOLD_OBJECTIVE", "hybrid_outputs", "threshold_candidates",
                     "separation_by_category", "two_stage_point", "report_evaluation"):
            self.assertIn(name, self.notebook_definitions, name)


if __name__ == "__main__":
    unittest.main()

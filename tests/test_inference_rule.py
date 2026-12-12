"""The two-stage rule: the autoencoder decides normal or anomaly, the ANN names anomalies only.

These are pure-function tests with stand-in callables, so they run without
TensorFlow or the exported bundle.
"""

import unittest

import numpy as np

from backend.detection.predictor import hybrid_outputs


CLASSES = 8


def benign_scores(count):
    scores = np.full((count, CLASSES), 0.01)
    scores[:, 0] = 1 - 0.01 * (CLASSES - 1)
    return scores


def attack_scores(category, probability=0.93):
    scores = np.full(CLASSES, (1 - probability) / (CLASSES - 1))
    scores[category] = probability
    return scores


def rebuilds_zeros(values):
    """An autoencoder that rebuilds nothing: the error is the mean squared input."""
    return np.zeros_like(values)


class TwoStageRuleTests(unittest.TestCase):

    def test_rows_the_autoencoder_calls_normal_never_reach_the_ann(self):
        def ann(values):
            raise AssertionError("the ANN must not run when no row is anomalous")

        errors, anomaly, final, scores = hybrid_outputs(
            rebuilds_zeros, ann, np.zeros((2, 3)), threshold=0.5, n_classes=CLASSES)

        np.testing.assert_array_equal(errors, [0.0, 0.0])
        self.assertFalse(anomaly.any())
        self.assertEqual(final.tolist(), [0, 0], "a normal row is reported BENIGN")
        self.assertIsNone(scores)

    def test_only_anomalous_rows_are_classified(self):
        values = np.array([[0.0, 0.0], [10.0, 10.0], [0.0, 0.0], [6.0, 6.0]])
        received = []

        def ann(rows):
            received.append(rows.copy())
            scores = benign_scores(len(rows))
            scores[0] = attack_scores(2)  # the first anomalous row looks like DOS
            return scores

        errors, anomaly, final, scores = hybrid_outputs(
            rebuilds_zeros, ann, values, threshold=0.5, n_classes=CLASSES)

        np.testing.assert_array_equal(errors, [0.0, 100.0, 0.0, 36.0])
        self.assertEqual(anomaly.tolist(), [False, True, False, True])
        self.assertEqual(len(received), 1)
        np.testing.assert_array_equal(received[0], values[[1, 3]])
        # Row 1 is a named attack. Row 3 is an anomaly the ANN calls BENIGN: it stays an
        # anomaly without a category, which the application reports as unclassified.
        self.assertEqual(final.tolist(), [0, 2, 0, 0])
        self.assertEqual(scores.shape, (2, CLASSES))
        np.testing.assert_allclose(scores.sum(axis=1), 1, atol=1e-6)

    def test_an_error_equal_to_the_threshold_is_normal(self):
        values = np.ones((1, 2))  # error exactly 1.0
        ann = lambda rows: np.tile(attack_scores(3), (len(rows), 1))
        _, anomaly, final, scores = hybrid_outputs(rebuilds_zeros, ann, values, 1.0, CLASSES)
        self.assertEqual((anomaly.tolist(), final.tolist(), scores), ([False], [0], None))
        _, anomaly, final, _ = hybrid_outputs(rebuilds_zeros, ann, values, 0.999, CLASSES)
        self.assertEqual((anomaly.tolist(), final.tolist()), ([True], [3]))

    def test_optional_attack_threshold_only_removes_attack_labels(self):
        values = np.full((2, 2), 5.0)
        scores = np.vstack([attack_scores(2, 0.60), attack_scores(2, 0.95)])
        ann = lambda rows: scores

        _, anomaly, final, _ = hybrid_outputs(rebuilds_zeros, ann, values, 0.5, CLASSES)
        self.assertEqual(final.tolist(), [2, 2])
        # 1 - P(BENIGN) is about 0.943 and 0.993: only the second row stays above 0.97.
        _, anomaly, final, _ = hybrid_outputs(rebuilds_zeros, ann, values, 0.5, CLASSES, attack_threshold=0.97)
        self.assertEqual(final.tolist(), [0, 2])
        self.assertTrue(anomaly.all(), "the ANN decision never changes the autoencoder's result")

    def test_empty_batch_is_rejected(self):
        with self.assertRaises(ValueError):
            hybrid_outputs(lambda x: x, lambda x: x, np.zeros((0, 3)), 0.5, CLASSES)


if __name__ == "__main__":
    unittest.main()

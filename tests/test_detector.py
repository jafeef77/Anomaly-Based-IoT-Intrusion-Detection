import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from detector import classify_text


class FakeTokenizer:
    def __call__(self, text, **kwargs):
        import numpy as np
        return {"input_ids": np.array([[1, 2, 3]]), "attention_mask": np.array([[1, 1, 1]])}


class FakeInput:
    def __init__(self, name):
        self.name = name


class FakeSession:
    def __init__(self, scores):
        self.scores = scores
    def get_inputs(self):
        return [FakeInput("input_ids"), FakeInput("attention_mask")]
    def run(self, output_names, inputs):
        assert set(inputs) == {"input_ids", "attention_mask"}
        return [self.scores]


class DetectorTests(unittest.TestCase):
    def test_attack_class_selected(self):
        import numpy as np
        label, confidence = classify_text(
            "sample packet", FakeTokenizer(), FakeSession(np.array([[0.1, 3.0]])), 1
        )
        self.assertEqual(label, 1)
        self.assertGreater(confidence, 0.5)

    def test_normal_class_selected(self):
        import numpy as np
        label, confidence = classify_text(
            "sample packet", FakeTokenizer(), FakeSession(np.array([[3.0, 0.1]])), 1
        )
        self.assertEqual(label, 0)
        self.assertGreater(confidence, 0.5)

    def test_empty_text_rejected(self):
        with self.assertRaises(ValueError):
            classify_text("   ", FakeTokenizer(), FakeSession([[0.0, 1.0]]), 1)

    def test_invalid_class_index_rejected(self):
        import numpy as np
        with self.assertRaises(ValueError):
            classify_text(
                "sample packet", FakeTokenizer(), FakeSession(np.array([[0.0, 1.0]])), 2
            )


if __name__ == "__main__":
    unittest.main()

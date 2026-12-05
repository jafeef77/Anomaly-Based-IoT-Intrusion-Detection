"""ONNX text classifier wrapper for the IoT IDS."""
from pathlib import Path
import os

MODEL_DIR = Path(__file__).resolve().parent / "ids_model_v2_onnx"


def load_detector():
    """Load tokenizer and ONNX session. Raises a clear error if dependencies/model are missing."""
    try:
        import onnxruntime as ort
        from transformers import AutoTokenizer
    except ImportError as exc:
        raise RuntimeError(
            "Model dependencies are missing. Install requirements.txt in the active environment."
        ) from exc

    model_path = MODEL_DIR / "model.onnx"
    if not model_path.is_file():
        raise FileNotFoundError(f"ONNX model not found: {model_path}")

    tokenizer = AutoTokenizer.from_pretrained(str(MODEL_DIR), local_files_only=True)
    session = ort.InferenceSession(str(model_path), providers=["CPUExecutionProvider"])
    input_names = {item.name for item in session.get_inputs()}
    if not input_names:
        raise RuntimeError("ONNX model exposes no inputs.")
    return tokenizer, session


def classify_text(text, tokenizer, session, attack_class_index=1):
    """Return (predicted_class, confidence). Label mapping must match model training."""
    import numpy as np

    if not isinstance(text, str) or not text.strip():
        raise ValueError("Classification input must be a non-empty string.")

    encoded = tokenizer(
        text,
        return_tensors="np",
        truncation=True,
        padding="max_length",
        max_length=128,
    )
    required_names = {item.name for item in session.get_inputs()}
    model_inputs = {name: encoded[name] for name in required_names if name in encoded}
    missing = required_names - model_inputs.keys()
    if missing:
        raise RuntimeError(
            "Tokenizer output does not provide required ONNX input(s): "
            + ", ".join(sorted(missing))
        )

    outputs = session.run(None, model_inputs)
    if not outputs:
        raise RuntimeError("ONNX model returned no outputs.")

    logits = np.asarray(outputs[0])
    if logits.ndim == 1:
        logits = logits.reshape(1, -1)
    if logits.ndim != 2 or logits.shape[0] < 1:
        raise RuntimeError(f"Unexpected model output shape: {logits.shape}")
    scores = logits[0]
    if not 0 <= int(attack_class_index) < len(scores):
        raise ValueError(
            f"IDS_ATTACK_CLASS_INDEX={attack_class_index} is invalid for "
            f"{len(scores)} output classes."
        )

    # Stable softmax for a confidence estimate from classification logits.
    shifted = scores - np.max(scores)
    probabilities = np.exp(shifted) / np.sum(np.exp(shifted))
    predicted_class = int(np.argmax(scores))
    confidence = float(probabilities[predicted_class])
    return predicted_class, confidence

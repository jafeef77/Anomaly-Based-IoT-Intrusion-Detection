# Anomaly-Based Intrusion Detection System for IoT Devices Using an LLM

A prototype network-monitoring project that captures packet summaries, classifies text with a local DistilBERT sequence-classification model exported to ONNX, displays monitoring statistics in a Flask dashboard, and can send optional email alerts.

> **Research/prototype status:** This repository is a prototype, not a production security appliance. A model prediction is not proof of an attack. Validate the model against a held-out dataset and controlled traffic before making accuracy or detection claims.

## Architecture

1. Scapy captures a bounded packet batch.
2. Each packet is converted to a packet summary string.
3. The local tokenizer converts text to model inputs.
4. ONNX Runtime performs sequence classification.
5. The dashboard displays packet counts, rate, status, and potential detections.
6. Optional SMTP email alerts are rate-limited.

## Important model-label requirement

The supplied model configuration identifies a DistilBERT classifier but does **not** include `id2label` / `label2id`. The code uses `IDS_ATTACK_CLASS_INDEX` (default `1`) as the attack class. Verify that this index matches the exact label mapping used during training. Do not rely on the default until verified.

Also verify that packet summaries are representative of the training text. The model may execute successfully while still producing poor or meaningless security predictions if the training data format differs.

## Setup

Python 3.10–3.12 is recommended. Create a virtual environment:

```bash
python -m venv .venv
# Linux/macOS
source .venv/bin/activate
# Windows PowerShell
# .venv\Scripts\Activate.ps1

python -m pip install --upgrade pip
pip install -r requirements.txt
```

The model and tokenizer files are expected in `ids_model_v2_onnx/` beside `main.py`.

## Run

Packet capture may require elevated privileges on Linux. Start with a trusted lab network and only monitor networks/devices you are authorized to test.

```bash
python main.py
```

Open `http://127.0.0.1:5000`.

On Linux, Scapy capture permissions may require running with appropriate capabilities or using a dedicated capture account. Avoid running the entire dashboard as root if a safer capability-based setup is available.

## Email alerts (optional)

Set the environment variables from `.env.example` in your shell or deployment environment. Do not commit `.env` or any real credential. Use a newly generated app password and revoke any credential that was previously hardcoded in a shared or uploaded source file.

## GitHub model file size

The included ONNX model is larger than GitHub's regular 100 MB file limit. Use Git LFS for `ids_model_v2_onnx/model.onnx`, or publish the model as a GitHub Release / external artifact and document how to obtain it. Do not attempt to push the 268 MB model as an ordinary Git blob.

Example Git LFS setup:

```bash
git lfs install
git lfs track "ids_model_v2_onnx/model.onnx"
git add .gitattributes ids_model_v2_onnx/model.onnx
```

## Known limitations / validation still required

- Confirm model class-index mapping and training preprocessing.
- Test inference with the exact ONNX Runtime version and CPU architecture used for deployment.
- Evaluate precision, recall, F1, false-positive rate, and confusion matrix on a held-out dataset.
- Validate packet capture on the intended Raspberry Pi and network interface.
- The dashboard defaults to localhost and has no login. Do not expose it publicly or on an untrusted network without authentication and network controls.
- The project detects and alerts; it does not block traffic or provide intrusion prevention.

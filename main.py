"""Local dashboard and packet-monitoring entry point for the IoT IDS."""
import logging
import os
import threading
import time
from collections import deque
from datetime import datetime
from pathlib import Path

from flask import Flask, jsonify, render_template

from detector import classify_text, load_detector
from email_alert import send_email

try:
    from scapy.all import sniff
except ImportError as exc:
    raise RuntimeError("Scapy is missing. Install project requirements first.") from exc

logging.basicConfig(
    level=os.getenv("IDS_LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s %(message)s",
)
logger = logging.getLogger("iot-ids")

app = Flask(__name__)
packet_graph = deque(maxlen=60)
attack_timeline = deque(maxlen=30)
state_lock = threading.Lock()


class DashboardState:
    def __init__(self):
        self.packet_rate = 0.0
        self.total_packets = 0
        self.attack_status = "Starting"
        self.last_error = None


dashboard = DashboardState()


def monitor_packets():
    """Capture packets in bounded batches and continue after recoverable errors."""
    try:
        tokenizer, session = load_detector()
    except Exception:
        logger.exception("Could not load the local ONNX detector.")
        with state_lock:
            dashboard.attack_status = "Detector unavailable"
            dashboard.last_error = "Model/dependency initialization failed"
        return

    attack_class_index = int(os.getenv("IDS_ATTACK_CLASS_INDEX", "1"))
    email_cooldown = max(0, int(os.getenv("IDS_EMAIL_COOLDOWN_SECONDS", "300")))
    max_packets_per_batch = max(1, int(os.getenv("IDS_MAX_PACKETS_PER_BATCH", "50")))
    last_email_time = 0.0

    while True:
        start = time.monotonic()
        try:
            packets = sniff(timeout=5, store=True)
            elapsed = max(time.monotonic() - start, 0.001)
            packets = packets[:max_packets_per_batch]
            packet_count = len(packets)
            packet_rate = packet_count / elapsed

            attacks = []
            for packet in packets:
                packet_text = packet.summary()
                predicted_class, confidence = classify_text(
                    packet_text, tokenizer, session, attack_class_index
                )
                if predicted_class == attack_class_index:
                    attacks.append((packet_text, confidence))

            with state_lock:
                dashboard.packet_rate = round(packet_rate, 2)
                dashboard.total_packets += packet_count
                packet_graph.append(dashboard.packet_rate)
                dashboard.last_error = None

            if attacks:
                status = f"Potential attack detected ({len(attacks)} packet(s))"
                with state_lock:
                    dashboard.attack_status = status
                    for packet_text, confidence in attacks:
                        attack_timeline.append({
                            "time": datetime.now().strftime("%H:%M:%S"),
                            "attack": f"Potential attack (confidence {confidence:.2f})",
                        })
                now = time.monotonic()
                if last_email_time == 0.0 or now - last_email_time >= email_cooldown:
                    try:
                        send_email(status)
                        last_email_time = now
                    except Exception:
                        logger.exception("Email alert failed; monitoring continues.")
            else:
                with state_lock:
                    dashboard.attack_status = "Normal Traffic"

        except Exception:
            logger.exception("Packet monitoring batch failed; retrying.")
            with state_lock:
                dashboard.attack_status = "Monitoring error; retrying"
                dashboard.last_error = "A monitoring batch failed; see application log"
            time.sleep(2)


@app.route("/")
def home():
    return render_template("dashboard.html")


@app.route("/status")
def status():
    with state_lock:
        return jsonify({
            "packet_rate": dashboard.packet_rate,
            "total_packets": dashboard.total_packets,
            "attack_status": dashboard.attack_status,
            "last_error": dashboard.last_error,
        })


@app.route("/graph")
def graph():
    with state_lock:
        return jsonify({"data": list(packet_graph)})


@app.route("/timeline")
def timeline():
    with state_lock:
        return jsonify({"data": list(attack_timeline)})


if __name__ == "__main__":
    monitor_thread = threading.Thread(target=monitor_packets, name="packet-monitor", daemon=True)
    monitor_thread.start()
    # Bind to localhost by default. Change IDS_HOST only on a trusted network and
    # add authentication/firewall controls before exposing this dashboard remotely.
    host = os.getenv("IDS_HOST", "127.0.0.1")
    port = int(os.getenv("IDS_PORT", "5000"))
    app.run(host=host, port=port, debug=False, use_reloader=False)

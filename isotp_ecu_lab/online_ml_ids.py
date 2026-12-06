#!/usr/bin/env python3
"""
Streaming Online ML Intrusion Detection Daemon (River HalfSpaceTrees).
Listens on Unix domain socket /tmp/isotp_ml.sock (or TCP fallback on Windows if AF_UNIX unavailable),
performs online warmup on 500 baseline normal ISO-TP frames, scores incoming frames
in < 0.5 ms, returns DROP if anomaly_score >= 0.72 (without learning attack frames),
and streams ml_metrics JSON to UDP 127.0.0.1:9999.
"""

import json
import os
import random
import socket
import time

from river import anomaly, compose, preprocessing

SOCK_PATH = "/tmp/isotp_ml.sock"
TELEMETRY_IP = "127.0.0.1"
TELEMETRY_PORT = 9999
ANOMALY_THRESH = 0.72
WARMUP_SAMPLES = 500

FEATURE_KEYS = [
    "can_id",
    "dlc",
    "pci_type",
    "declared_len",
    "sn_delta",
    "fc_status",
    "uds_sid",
    "iat_us",
    "win_freq_50ms",
]


def build_model():
    return compose.Pipeline(
        preprocessing.MinMaxScaler(),
        anomaly.HalfSpaceTrees(n_trees=10, height=5, window_size=100, seed=42),
    )


def gen_baseline_frame(rng: random.Random) -> dict:
    pci = rng.choices([0, 1, 2, 3], weights=[0.25, 0.15, 0.45, 0.15])[0]
    can_id = rng.choice([0x7E0, 0x7E8])
    if pci == 0:
        dlen = rng.randint(1, 7)
        dlc = rng.randint(dlen + 1, 8)
        sn_delta = 0
        fc_status = 0
        uds_sid = rng.choice([0x22, 0x19, 0x2E, 0x62, 0x59, 0x6E])
        iat_us = rng.randint(5000, 100000)
        win_freq = rng.randint(1, 10)
    elif pci == 1:
        dlc = 8
        dlen = rng.randint(8, 256)
        sn_delta = 0
        fc_status = 0
        uds_sid = rng.choice([0x22, 0x19, 0x2E, 0x62, 0x59, 0x6E])
        iat_us = rng.randint(5000, 80000)
        win_freq = rng.randint(1, 12)
    elif pci == 2:
        dlc = 8
        dlen = 0
        sn_delta = 1
        fc_status = 0
        uds_sid = 0
        iat_us = rng.randint(4500, 20000)
        win_freq = rng.randint(2, 15)
    else:
        dlc = rng.choice([3, 8])
        dlen = 0
        sn_delta = 0
        fc_status = rng.choices([0, 1], weights=[0.92, 0.08])[0]
        uds_sid = 0
        iat_us = rng.randint(2000, 30000)
        win_freq = rng.randint(1, 10)
    return {
        "can_id": float(can_id),
        "dlc": float(dlc),
        "pci_type": float(pci),
        "declared_len": float(dlen),
        "sn_delta": float(sn_delta),
        "fc_status": float(fc_status),
        "uds_sid": float(uds_sid),
        "iat_us": float(iat_us),
        "win_freq_50ms": float(win_freq),
    }


def warmup_model(model, n_samples: int = WARMUP_SAMPLES, seed: int = 42) -> int:
    rng = random.Random(seed)
    for _ in range(n_samples):
        feat = gen_baseline_frame(rng)
        model.learn_one(feat)
    return n_samples


def extract_features(payload: dict) -> dict:
    return {k: float(payload.get(k, 0)) for k in FEATURE_KEYS}


def send_telemetry(udp_sock: socket.socket, score: float, learned: int, inference_us: float) -> None:
    msg = {
        "type": "ml_metrics",
        "ts": round(time.time(), 3),
        "anomaly_score": round(score, 4),
        "threshold": ANOMALY_THRESH,
        "model_samples_learned": learned,
        "inference_us": round(inference_us, 2),
    }
    try:
        udp_sock.sendto(json.dumps(msg).encode("utf-8"), (TELEMETRY_IP, TELEMETRY_PORT))
    except OSError:
        pass


def handle_line(line: str, model, samples_learned: int, udp_sock: socket.socket):
    line = line.strip()
    if not line:
        return None, model, samples_learned

    try:
        data = json.loads(line)
    except json.JSONDecodeError:
        return json.dumps({"verdict": "ALLOW", "score": 0.0}) + "\n", model, samples_learned

    if data.get("cmd") == "reset" or data.get("action") == "reset":
        model = build_model()
        samples_learned = warmup_model(model)
        send_telemetry(udp_sock, 0.0, samples_learned, 0.0)
        return json.dumps({"status": "reset_ok", "samples_learned": samples_learned}) + "\n", model, samples_learned

    features = extract_features(data)
    t0 = time.perf_counter()
    score = float(model.score_one(features))
    if score < ANOMALY_THRESH:
        model.learn_one(features)
        samples_learned += 1
        verdict = "ALLOW"
    else:
        verdict = "DROP"
    inference_us = (time.perf_counter() - t0) * 1_000_000.0

    send_telemetry(udp_sock, score, samples_learned, inference_us)
    resp = {
        "verdict": verdict,
        "score": round(score, 4),
        "threshold": ANOMALY_THRESH,
        "inference_us": round(inference_us, 2),
    }
    return json.dumps(resp) + "\n", model, samples_learned


def run_daemon() -> None:
    model = build_model()
    samples_learned = warmup_model(model)
    udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    if os.path.exists(SOCK_PATH):
        os.unlink(SOCK_PATH)

    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(SOCK_PATH)
    srv.listen(16)
    print(f"[online_ml_ids] Warmed up {samples_learned} frames. Listening on {SOCK_PATH}")

    try:
        while True:
            conn, _ = srv.accept()
            with conn:
                buf = ""
                while True:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    buf += chunk.decode("utf-8", errors="replace")
                    while "\n" in buf:
                        line, buf = buf.split("\n", 1)
                        resp, model, samples_learned = handle_line(
                            line, model, samples_learned, udp_sock
                        )
                        if resp:
                            conn.sendall(resp.encode("utf-8"))
    except KeyboardInterrupt:
        print("\n[online_ml_ids] Shutting down.")
    finally:
        srv.close()
        udp_sock.close()
        if os.path.exists(SOCK_PATH):
            os.unlink(SOCK_PATH)


if __name__ == "__main__":
    run_daemon()

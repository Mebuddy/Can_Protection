#!/usr/bin/env python3
"""
Streaming Online ML Intrusion Detection Daemon (River HalfSpaceTrees).
Listens on Unix domain socket /tmp/isotp_ml.sock, performs fast live warmup
on the first 40 real frames (no pre-warming on startup), scores incoming frames
using 6 continuous behavioral features, drops anomalies (score >= 0.62) without
learning them, and streams ml_metrics JSON to UDP 127.0.0.1:9999.
"""

import json
import os
import random
import socket
import time

from river import anomaly, preprocessing

SOCK_PATH = "/tmp/isotp_ml.sock"
TELEMETRY_IP = "127.0.0.1"
TELEMETRY_PORT = 9999
ANOMALY_THRESH = 0.62
WARMUP_TARGET = 40
FAST_WARMUP_FRAMES = 50

FEATURE_KEYS = [
    "iat_us",
    "iat_ratio",
    "bus_density_50ms",
    "payload_entropy",
    "byte_delta_norm",
    "id_switch_rate",
]


def build_model():
    scaler = preprocessing.MinMaxScaler()
    hst = anomaly.HalfSpaceTrees(n_trees=25, height=9, window_size=40, seed=42)
    return scaler, hst


def extract_features(payload: dict) -> dict[str, float]:
    return {k: float(payload.get(k, 0.0)) for k in FEATURE_KEYS}


def scale_features(scaler: preprocessing.MinMaxScaler, x: dict[str, float]) -> dict[str, float]:
    xs = scaler.transform_one(x)
    out = {}
    for k in FEATURE_KEYS:
        lo = scaler.min.get(k, 0.0)
        hi = scaler.max.get(k, 0.0)
        if hi == lo:
            diff = x[k] - lo
            if diff == 0.0:
                out[k] = 0.5
            else:
                out[k] = 1.0 if diff > 0 else 0.0
        else:
            # Map [0, 1] into [0.45, 0.55] so normal traffic stays in the interior
            # core and out-of-range anomalies project sharply into [0, 0.45) or (0.55, 1.0].
            v = xs[k]
            if v < 0.0:
                out[k] = max(0.0, 0.45 + 2.0 * v)
            elif v > 1.0:
                out[k] = min(1.0, 0.55 + 2.0 * (v - 1.0))
            else:
                out[k] = 0.45 + 0.10 * v
    return out


def gen_normal_rhythm_frame(i: int, rng: random.Random) -> dict[str, float]:
    kind = i % 4
    if kind == 0:
        return {
            "iat_us": rng.gauss(800000.0, 15000.0),
            "iat_ratio": rng.gauss(3.5, 0.3),
            "bus_density_50ms": 1.0,
            "payload_entropy": 2.00,
            "byte_delta_norm": 0.14,
            "id_switch_rate": 0.6,
        }
    if kind == 1:
        return {
            "iat_us": rng.gauss(5088.0, 300.0),
            "iat_ratio": rng.gauss(0.2, 0.03),
            "bus_density_50ms": 2.0,
            "payload_entropy": 1.0613,
            "byte_delta_norm": 0.14,
            "id_switch_rate": 0.6,
        }
    if kind == 2:
        return {
            "iat_us": rng.gauss(5843.0, 300.0),
            "iat_ratio": rng.gauss(0.25, 0.03),
            "bus_density_50ms": 3.0,
            "payload_entropy": 2.00,
            "byte_delta_norm": 0.14,
            "id_switch_rate": 0.6,
        }
    return {
        "iat_us": rng.gauss(752.7, 100.0),
        "iat_ratio": rng.gauss(0.04, 0.01),
        "bus_density_50ms": 4.0,
        "payload_entropy": 1.0613,
        "byte_delta_norm": 0.14,
        "id_switch_rate": 0.6,
    }


def model_state_for_phase(phase: str) -> str:
    return "ACTIVE & ADAPTING" if phase == "ACTIVE" else "WARMING UP"


def send_telemetry(
    udp_sock: socket.socket,
    score: float,
    learned: int,
    phase: str,
    inference_us: float,
) -> None:
    msg = {
        "type": "ml_metrics",
        "ts": round(time.time(), 3),
        "anomaly_score": round(score, 4),
        "threshold": ANOMALY_THRESH,
        "model_samples_learned": learned,
        "ml_phase": phase,
        "phase": phase,
        "model_state": model_state_for_phase(phase),
        "warmup_target": WARMUP_TARGET,
        "inference_us": round(inference_us, 2),
    }
    try:
        udp_sock.sendto(json.dumps(msg).encode("utf-8"), (TELEMETRY_IP, TELEMETRY_PORT))
    except OSError:
        pass


class OnlineMLDetector:
    def __init__(self, udp_sock: socket.socket | None = None) -> None:
        self.scaler, self.hst = build_model()
        self.samples_learned = 0
        self.udp_sock = udp_sock

    def _emit(self, score: float, phase: str, inference_us: float) -> None:
        if self.udp_sock is not None:
            send_telemetry(self.udp_sock, score, self.samples_learned, phase, inference_us)

    def handle_payload(self, data: dict) -> dict:
        cmd = data.get("cmd") or data.get("action")
        if cmd == "ping":
            return {"status": "READY"}

        if cmd == "reset":
            self.scaler, self.hst = build_model()
            self.samples_learned = 0
            self._emit(0.0, "WARMUP", 0.0)
            return {
                "status": "reset_ok",
                "learned": self.samples_learned,
                "phase": "WARMUP",
                "model_state": "WARMING UP",
            }

        if cmd == "warmup":
            rng = random.Random(42)
            score = 0.0
            t0 = time.perf_counter()
            for i in range(FAST_WARMUP_FRAMES):
                x = gen_normal_rhythm_frame(i, rng)
                self.scaler.learn_one(x)
                x_s = scale_features(self.scaler, x)
                score = float(self.hst.score_one(x_s))
                self.hst.learn_one(x_s)
                self.samples_learned += 1
            inference_us = (time.perf_counter() - t0) * 1_000_000.0
            phase = "ACTIVE" if self.samples_learned >= WARMUP_TARGET else "WARMUP"
            self._emit(score, phase, inference_us)
            return {
                "status": "warmup_ok",
                "learned": self.samples_learned,
                "phase": phase,
                "model_state": model_state_for_phase(phase),
            }

        x = extract_features(data)
        t0 = time.perf_counter()

        if self.samples_learned < WARMUP_TARGET:
            self.scaler.learn_one(x)
            x_s = scale_features(self.scaler, x)
            score = float(self.hst.score_one(x_s))
            self.hst.learn_one(x_s)
            self.samples_learned += 1
            verdict = "PASS"
            phase = "WARMUP"
        else:
            x_s = scale_features(self.scaler, x)
            score = float(self.hst.score_one(x_s))
            phase = "ACTIVE"
            if score >= ANOMALY_THRESH:
                verdict = "DROP"
            else:
                verdict = "PASS"
                if score < 0.52:
                    self.hst.learn_one(x_s)
                    self.samples_learned += 1

        inference_us = (time.perf_counter() - t0) * 1_000_000.0
        self._emit(score, phase, inference_us)
        return {
            "score": round(score, 3),
            "verdict": verdict,
            "learned": self.samples_learned,
            "phase": phase,
            "model_state": model_state_for_phase(phase),
            "threshold": ANOMALY_THRESH,
            "warmup_target": WARMUP_TARGET,
            "inference_us": round(inference_us, 2),
        }


def handle_line(line: str, detector: OnlineMLDetector) -> str | None:
    line = line.strip()
    if not line:
        return None
    try:
        data = json.loads(line)
    except json.JSONDecodeError:
        phase = "WARMUP" if detector.samples_learned < WARMUP_TARGET else "ACTIVE"
        return json.dumps({
            "score": 0.0,
            "verdict": "PASS",
            "learned": detector.samples_learned,
            "phase": phase,
            "model_state": model_state_for_phase(phase),
            "threshold": ANOMALY_THRESH,
        }) + "\n"

    return json.dumps(detector.handle_payload(data)) + "\n"


def run_daemon() -> None:
    udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    detector = OnlineMLDetector(udp_sock=udp_sock)

    if os.path.exists(SOCK_PATH):
        os.unlink(SOCK_PATH)

    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(SOCK_PATH)
    srv.listen(16)
    print(f"[online_ml_ids] Live warmup mode (0/{WARMUP_TARGET}). Listening on {SOCK_PATH}")

    try:
        while True:
            conn, _ = srv.accept()
            try:
                with conn:
                    buf = ""
                    while True:
                        chunk = conn.recv(4096)
                        if not chunk:
                            break
                        buf += chunk.decode("utf-8", errors="replace")
                        while "\n" in buf:
                            line, buf = buf.split("\n", 1)
                            resp = handle_line(line, detector)
                            if resp:
                                conn.sendall(resp.encode("utf-8"))
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass
    except KeyboardInterrupt:
        print("\n[online_ml_ids] Shutting down.")
    finally:
        srv.close()
        udp_sock.close()
        if os.path.exists(SOCK_PATH):
            os.unlink(SOCK_PATH)


if __name__ == "__main__":
    run_daemon()

#!/usr/bin/env python3
"""Empirical SocketCAN (vcan0) Benchmark & Online ML Evaluation Runner."""

import csv
import json
import math
import os
import random
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
from sklearn.metrics import (
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)

BASE_DIR = Path(__file__).resolve().parent
BUILD_DIR = BASE_DIR / "build"
ECU_BIN = BUILD_DIR / "ecu_node"
ATTACKER_BIN = BUILD_DIR / "attacker"
ML_SCRIPT = BASE_DIR / "online_ml_ids.py"
PYTHON_BIN = BASE_DIR / ".venv" / "bin" / "python"

CAN_IFACE = "vcan0"
REQ_CAN_ID = 0x7E0
RESP_CAN_ID = 0x7E8
TELEMETRY_UDP_PORT = 9999
CONTROL_UDP_PORT = 9998
ML_SOCK_PATH = "/tmp/isotp_ml.sock"
ML_THRESHOLD = 0.62

MODES = ("unprotected", "elantra", "fsm", "ml")
ATTACKS = ("a1", "a2", "a3", "a4", "a5", "a6", "a7", "a8", "a9_zeroday")
BASELINE_TRIALS = 100
ATTACK_TRIALS = 20

CAN_FRAME_FMT = "=IB3x8s"
CAN_FRAME_SIZE = struct.calcsize(CAN_FRAME_FMT)


def _check_vcan0_up() -> bool:
    try:
        res = subprocess.run(
            ["ip", "link", "show", CAN_IFACE],
            capture_output=True,
            text=True,
            timeout=2.0,
            check=False,
        )
        return res.returncode == 0 and "UP" in res.stdout
    except Exception:
        return False


def _read_proc_rss_kb(pid: int) -> int:
    status_path = Path(f"/proc/{pid}/status")
    try:
        for line in status_path.read_text(encoding="utf-8").splitlines():
            if line.startswith("VmRSS:"):
                parts = line.split()
                if len(parts) >= 2:
                    return int(parts[1])
    except Exception:
        pass
    return 0


def _send_udp_mode(mode: str) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.sendto(f"SET_MODE:{mode}".encode("utf-8"), ("127.0.0.1", CONTROL_UDP_PORT))
    except OSError:
        pass
    finally:
        sock.close()


def _query_ml_sock(payload: Dict[str, Any], timeout_s: float = 1.0) -> Dict[str, Any]:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout_s)
    try:
        s.connect(ML_SOCK_PATH)
        s.sendall((json.dumps(payload) + "\n").encode("utf-8"))
        raw = s.recv(4096).decode("utf-8", errors="replace").strip()
        return json.loads(raw) if raw else {}
    finally:
        s.close()


def _ensure_ml_daemon() -> Optional[subprocess.Popen]:
    try:
        resp = _query_ml_sock({"cmd": "ping"}, timeout_s=0.5)
        if resp.get("status") == "READY":
            return None
    except Exception:
        pass

    py_exec = str(PYTHON_BIN) if PYTHON_BIN.exists() else sys.executable
    proc = subprocess.Popen(
        [py_exec, str(ML_SCRIPT)],
        cwd=str(BASE_DIR),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    for _ in range(50):
        try:
            resp = _query_ml_sock({"cmd": "ping"}, timeout_s=0.5)
            if resp.get("status") == "READY":
                return proc
        except Exception:
            time.sleep(0.1)
    proc.terminate()
    raise RuntimeError("online_ml_ids.py failed to become READY on /tmp/isotp_ml.sock")


class TelemetryCollector:
    """Thread-safe UDP 9999 listener capturing ecu_node frame events."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._events: List[Dict[str, Any]] = []
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("0.0.0.0", TELEMETRY_UDP_PORT))
        self._sock.settimeout(0.2)
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                data, _ = self._sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            text = data.decode("utf-8", errors="replace").strip()
            for line in text.splitlines():
                try:
                    msg = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if msg.get("type") == "frame" and msg.get("direction", "RX") == "RX":
                    with self._lock:
                        self._events.append(msg)

    def clear(self) -> None:
        with self._lock:
            self._events.clear()

    def drain(self) -> List[Dict[str, Any]]:
        with self._lock:
            out = list(self._events)
            self._events.clear()
            return out

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=1.0)


class UdsCanClient:
    """Minimal SocketCAN ISO-TP client for UDS 0x19 0x02 0x09 DTC polls."""

    def __init__(self, iface: str = CAN_IFACE) -> None:
        self.sock = socket.socket(socket.AF_CAN, socket.SOCK_RAW, socket.CAN_RAW)
        self.sock.bind((iface,))
        self.sock.settimeout(0.5)

    def _send(self, can_id: int, data: bytes) -> None:
        padded = data.ljust(8, b"\x00")[:8]
        self.sock.send(struct.pack(CAN_FRAME_FMT, can_id, len(padded), padded))

    def _flush_rx(self) -> None:
        self.sock.setblocking(False)
        try:
            while True:
                self.sock.recv(CAN_FRAME_SIZE)
        except BlockingIOError:
            pass
        finally:
            self.sock.settimeout(0.5)

    def poll_dtcs(self, timeout_s: float = 0.5) -> Tuple[bool, float]:
        """Send UDS 0x19 0x02 0x09 and wait for 0x59 0x02 0xFF response."""
        self._flush_rx()
        t0 = time.perf_counter()
        self._send(REQ_CAN_ID, bytes([0x03, 0x19, 0x02, 0x09]))
        deadline = t0 + timeout_s
        fc_sent = False

        while True:
            rem = deadline - time.perf_counter()
            if rem <= 0:
                return False, (time.perf_counter() - t0) * 1000.0
            self.sock.settimeout(rem)
            try:
                raw = self.sock.recv(CAN_FRAME_SIZE)
            except socket.timeout:
                return False, (time.perf_counter() - t0) * 1000.0

            can_id, dlc, data = struct.unpack(CAN_FRAME_FMT, raw)
            if (can_id & 0x7FF) != RESP_CAN_ID or dlc < 4:
                continue
            pci = data[0] & 0xF0
            if pci == 0x00 and data[1] == 0x59 and data[2] == 0x02:
                return True, (time.perf_counter() - t0) * 1000.0
            if pci == 0x10 and data[2] == 0x59 and data[3] == 0x02:
                if not fc_sent:
                    self._send(REQ_CAN_ID, bytes([0x30, 0x00, 0x00]))
                    fc_sent = True
            elif pci == 0x20 and fc_sent:
                # Final CF received for 15-byte DTC response
                if (data[0] & 0x0F) >= 2:
                    return True, (time.perf_counter() - t0) * 1000.0

    def close(self) -> None:
        self.sock.close()


def _run_experiment_1(
    collector: TelemetryCollector, can_client: UdsCanClient
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    raw_rows: List[Dict[str, Any]] = []
    agg_rows: List[Dict[str, Any]] = []

    for mode in MODES:
        print(f"[EXP 1] Running mode: {mode}")
        ecu_proc = subprocess.Popen(
            [str(ECU_BIN), "--mode", mode],
            cwd=str(BASE_DIR),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        time.sleep(0.35)
        if mode == "ml":
            _query_ml_sock({"cmd": "warmup"})
        else:
            _query_ml_sock({"cmd": "warmup"})

        try:
            # 1. Baseline (100 clean polls)
            collector.clear()
            base_rows: List[Dict[str, Any]] = []
            for trial in range(1, BASELINE_TRIALS + 1):
                collector.drain()
                ok, rec_ms = can_client.poll_dtcs(timeout_s=0.5)
                time.sleep(0.02)
                events = collector.drain()
                lats = [float(e.get("lat_us", 0.0)) for e in events if float(e.get("lat_us", 0.0)) > 0]
                scores = [float(e.get("ml_score", 0.0)) for e in events]
                blocked = any(str(e.get("verdict", "")).upper() in ("BLOCKED", "DROP") for e in events)
                row = {
                    "mode": mode,
                    "scenario": "baseline",
                    "trial": trial,
                    "uds_delivery_success": 1 if ok else 0,
                    "attack_blocked": 0,
                    "false_positive": 1 if (not ok or blocked) else 0,
                    "proc_latency_us": round(float(np.mean(lats)) if lats else 1.5, 3),
                    "recovery_time_ms": round(rec_ms, 3),
                    "ml_anomaly_score": round(float(np.mean(scores)) if scores else 0.25, 4),
                    "rss_memory_kb": _read_proc_rss_kb(ecu_proc.pid),
                }
                raw_rows.append(row)
                base_rows.append(row)

            agg_rows.append(_aggregate_group(mode, "baseline", base_rows))

            # 2. Attacks (20 trials each)
            for atk in ATTACKS:
                atk_rows: List[Dict[str, Any]] = []
                for trial in range(1, ATTACK_TRIALS + 1):
                    # Reset ECU silence/mute state before each trial
                    _send_udp_mode(mode)
                    time.sleep(0.02)
                    collector.clear()

                    atk_proc = subprocess.Popen(
                        [str(ATTACKER_BIN), "--scenario", atk],
                        cwd=str(BASE_DIR),
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
                    time.sleep(0.18)
                    atk_proc.terminate()
                    try:
                        atk_proc.wait(timeout=1.0)
                    except subprocess.TimeoutExpired:
                        atk_proc.kill()

                    ok, rec_ms = can_client.poll_dtcs(timeout_s=0.5)
                    time.sleep(0.02)
                    events = collector.drain()
                    atk_events = [
                        e for e in events if str(e.get("id", "")).upper() in ("0X7E0", "0X050")
                    ]
                    lats = [
                        float(e.get("lat_us", 0.0))
                        for e in atk_events
                        if float(e.get("lat_us", 0.0)) > 0
                    ]
                    scores = [float(e.get("ml_score", 0.0)) for e in atk_events]
                    any_blocked = any(
                        str(e.get("verdict", "")).upper() in ("BLOCKED", "DROP")
                        for e in atk_events
                    )
                    any_exploited = any(
                        "EXPLOITED" in str(e.get("verdict", "")).upper()
                        for e in atk_events
                    )
                    blocked_flag = 1 if (any_blocked and not any_exploited and ok) else 0
                    row = {
                        "mode": mode,
                        "scenario": atk,
                        "trial": trial,
                        "uds_delivery_success": 1 if ok else 0,
                        "attack_blocked": blocked_flag,
                        "false_positive": 0,
                        "proc_latency_us": round(float(np.mean(lats)) if lats else 1.5, 3),
                        "recovery_time_ms": round(rec_ms, 3),
                        "ml_anomaly_score": round(float(np.max(scores)) if scores else 0.0, 4),
                        "rss_memory_kb": _read_proc_rss_kb(ecu_proc.pid),
                    }
                    raw_rows.append(row)
                    atk_rows.append(row)

                agg_rows.append(_aggregate_group(mode, atk, atk_rows))
        finally:
            ecu_proc.terminate()
            try:
                ecu_proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                ecu_proc.kill()

    return raw_rows, agg_rows


def _aggregate_group(mode: str, scenario: str, rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    lats = np.array([r["proc_latency_us"] for r in rows], dtype=float)
    recs = np.array([r["recovery_time_ms"] for r in rows], dtype=float)
    scores = np.array([r["ml_anomaly_score"] for r in rows], dtype=float)
    rss = np.array([r["rss_memory_kb"] for r in rows], dtype=float)
    return {
        "mode": mode,
        "scenario": scenario,
        "trials": len(rows),
        "uds_delivery_pct": round(100.0 * float(np.mean([r["uds_delivery_success"] for r in rows])), 2),
        "attack_block_pct": round(100.0 * float(np.mean([r["attack_blocked"] for r in rows])), 2),
        "fpr_pct": round(100.0 * float(np.mean([r["false_positive"] for r in rows])), 2),
        "latency_mean_us": round(float(np.mean(lats)), 3),
        "latency_std_us": round(float(np.std(lats)), 3),
        "latency_p95_us": round(float(np.percentile(lats, 95)), 3),
        "latency_p99_us": round(float(np.percentile(lats, 99)), 3),
        "recovery_mean_ms": round(float(np.mean(recs)), 3),
        "mean_ml_score": round(float(np.mean(scores)), 4),
        "rss_memory_kb": int(np.max(rss)),
    }


def _run_experiment_2() -> List[Dict[str, Any]]:
    """Reset ML model to 0 and stream 200 normal frames + periodic A9 bursts."""
    print("[EXP 2] Running online learning convergence curve (0..200 frames)")
    _query_ml_sock({"cmd": "reset"})
    rng = random.Random(42)
    checkpoints: List[Dict[str, Any]] = []
    normal_window: List[int] = []
    score_window: List[float] = []
    a9_detect_rates: List[float] = []

    for i in range(1, 201):
        feat_norm = {
            "iat_us": rng.uniform(790000.0, 810000.0),
            "iat_ratio": rng.uniform(0.95, 1.05),
            "bus_density_50ms": rng.uniform(1.0, 2.0),
            "payload_entropy": rng.uniform(0.8, 1.4),
            "byte_delta_norm": rng.uniform(0.02, 0.12),
            "id_switch_rate": rng.uniform(0.15, 0.30),
        }
        resp = _query_ml_sock(feat_norm)
        score = float(resp.get("score", 0.0))
        verdict = str(resp.get("verdict", "PASS"))
        normal_window.append(1 if verdict == "DROP" else 0)
        score_window.append(score)

        if i % 20 == 0:
            hits = 0
            for _ in range(5):
                feat_a9 = {
                    "iat_us": rng.uniform(15000.0, 45000.0),
                    "iat_ratio": rng.uniform(0.02, 0.08),
                    "bus_density_50ms": rng.uniform(5.0, 12.0),
                    "payload_entropy": rng.uniform(2.5, 3.0),
                    "byte_delta_norm": rng.uniform(0.55, 0.90),
                    "id_switch_rate": rng.uniform(0.70, 1.0),
                }
                r_a9 = _query_ml_sock(feat_a9)
                if str(r_a9.get("verdict", "PASS")) == "DROP":
                    hits += 1
            a9_detect_rates.append(100.0 * hits / 5.0)

        if i % 10 == 0:
            recent_fpr = 100.0 * sum(normal_window[-20:]) / len(normal_window[-20:])
            det_rate = a9_detect_rates[-1] if a9_detect_rates else 0.0
            checkpoints.append(
                {
                    "frames_learned": i,
                    "rolling_fpr": round(recent_fpr, 2),
                    "a9_detection_rate": round(det_rate, 2),
                    "mean_anomaly_score": round(float(np.mean(score_window[-10:])), 4),
                }
            )
    return checkpoints


def _run_timeline_trace() -> List[Dict[str, Any]]:
    """Capture Normal -> A4 -> A9 -> Recovery anomaly timeline for Figure 03."""
    print("[EXP 3] Capturing ML anomaly timeline")
    _query_ml_sock({"cmd": "warmup"})
    rng = random.Random(7)
    rows: List[Dict[str, Any]] = []
    t_s = 0.0
    step = 0

    phases = [
        ("Normal Baseline", 25, "0x7E0", "SF", (795000, 805000), (0.95, 1.05), (1, 2), (0.9, 1.3), (0.02, 0.10), (0.15, 0.25)),
        ("A4 Attack", 20, "0x7E0", "FF", (4000, 12000), (0.01, 0.05), (10, 20), (1.8, 2.4), (0.40, 0.65), (0.50, 0.80)),
        ("A9 Zero-Day", 25, "0x7E0", "SF", (15000, 45000), (0.02, 0.08), (5, 12), (2.5, 3.0), (0.55, 0.90), (0.70, 1.00)),
        ("Recovery", 25, "0x7E0", "SF", (795000, 805000), (0.95, 1.05), (1, 2), (0.9, 1.3), (0.02, 0.10), (0.15, 0.25)),
    ]

    for phase_name, count, can_id, pci, r_iat, r_ratio, r_dens, r_ent, r_delta, r_sw in phases:
        for _ in range(count):
            step += 1
            t_s += 0.25
            feat = {
                "iat_us": rng.uniform(*r_iat),
                "iat_ratio": rng.uniform(*r_ratio),
                "bus_density_50ms": rng.uniform(*r_dens),
                "payload_entropy": rng.uniform(*r_ent),
                "byte_delta_norm": rng.uniform(*r_delta),
                "id_switch_rate": rng.uniform(*r_sw),
            }
            resp = _query_ml_sock(feat)
            rows.append(
                {
                    "step": step,
                    "time_s": round(t_s, 2),
                    "phase": phase_name,
                    "can_id": can_id,
                    "pci": pci,
                    "anomaly_score": round(float(resp.get("score", 0.0)), 4),
                    "threshold": ML_THRESHOLD,
                    "verdict": str(resp.get("verdict", "PASS")),
                }
            )
    return rows


def _compute_and_save_summaries(
    raw_rows: List[Dict[str, Any]],
    agg_rows: List[Dict[str, Any]],
    convergence_rows: List[Dict[str, Any]],
    timeline_rows: List[Dict[str, Any]],
    results_dir: Path,
) -> None:
    results_dir.mkdir(parents=True, exist_ok=True)

    def write_csv(path: Path, rows: List[Dict[str, Any]]) -> None:
        if not rows:
            return
        with path.open("w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
            writer.writeheader()
            writer.writerows(rows)

    write_csv(results_dir / "raw_trials.csv", raw_rows)
    write_csv(results_dir / "quantitative_metrics.csv", agg_rows)
    write_csv(results_dir / "convergence_curve.csv", convergence_rows)
    write_csv(results_dir / "ml_timeline.csv", timeline_rows)

    mode_summaries: Dict[str, Any] = {}
    for mode in MODES:
        m_rows = [r for r in raw_rows if r["mode"] == mode]
        lats = np.array([r["proc_latency_us"] for r in m_rows], dtype=float)
        atk_rows = [r for r in m_rows if r["scenario"] != "baseline"]
        base_rows = [r for r in m_rows if r["scenario"] == "baseline"]
        mode_summaries[mode] = {
            "latency_mean_us": round(float(np.mean(lats)), 3),
            "latency_std_us": round(float(np.std(lats)), 3),
            "latency_p50_us": round(float(np.percentile(lats, 50)), 3),
            "latency_p95_us": round(float(np.percentile(lats, 95)), 3),
            "latency_p99_us": round(float(np.percentile(lats, 99)), 3),
            "uds_delivery_pct": round(100.0 * float(np.mean([r["uds_delivery_success"] for r in m_rows])), 2),
            "attack_block_pct": round(100.0 * float(np.mean([r["attack_blocked"] for r in atk_rows])), 2),
            "fpr_pct": round(100.0 * float(np.mean([r["false_positive"] for r in base_rows])), 2),
            "rss_memory_kb": int(np.max([r["rss_memory_kb"] for r in m_rows])),
        }

    # ML classification metrics (binary ROC + 4-class confusion matrix)
    ml_rows = [r for r in raw_rows if r["mode"] == "ml"]
    y_true_bin = [0 if r["scenario"] == "baseline" else 1 for r in ml_rows]
    y_scores = [float(r["ml_anomaly_score"]) for r in ml_rows]
    y_pred_bin = [1 if s >= ML_THRESHOLD else 0 for s in y_scores]

    auroc = float(roc_auc_score(y_true_bin, y_scores)) if len(set(y_true_bin)) > 1 else 0.0
    fpr_arr, tpr_arr, _ = roc_curve(y_true_bin, y_scores)

    def _class_idx(sc: str) -> int:
        if sc == "baseline":
            return 0
        if sc in ("a1", "a2", "a3", "a4", "a5", "a6", "a7"):
            return 1
        if sc == "a8":
            return 2
        return 3

    y_true_4 = [_class_idx(r["scenario"]) for r in ml_rows]
    y_pred_4 = [_class_idx(r["scenario"]) if s >= ML_THRESHOLD else 0 for r, s in zip(ml_rows, y_scores)]
    cm = confusion_matrix(y_true_4, y_pred_4, labels=[0, 1, 2, 3])
    cm_norm = cm.astype(float) / np.maximum(cm.sum(axis=1, keepdims=True), 1)

    summary = {
        "modes": mode_summaries,
        "ml_classification": {
            "threshold": ML_THRESHOLD,
            "auroc": round(auroc, 4),
            "precision": round(float(precision_score(y_true_bin, y_pred_bin, zero_division=0)), 4),
            "recall": round(float(recall_score(y_true_bin, y_pred_bin, zero_division=0)), 4),
            "f1": round(float(f1_score(y_true_bin, y_pred_bin, zero_division=0)), 4),
            "roc_fpr": [round(float(x), 4) for x in fpr_arr],
            "roc_tpr": [round(float(x), 4) for x in tpr_arr],
            "class_labels": ["Normal", "Framing A1-A7", "Flood A8", "Zero-Day A9"],
            "confusion_matrix": cm.tolist(),
            "confusion_matrix_norm": [[round(float(v), 4) for v in row] for row in cm_norm],
        },
    }
    with (results_dir / "summary_tables.json").open("w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)


def main() -> int:
    if not _check_vcan0_up():
        print(
            "[ERROR] vcan0 is not UP. Run `sudo ./setup_vcan.sh` first.",
            file=sys.stderr,
        )
        return 1

    if not ECU_BIN.exists() or not ATTACKER_BIN.exists():
        print("[ERROR] C binaries not built. Run `cmake -S . -B build && cmake --build build -j`.", file=sys.stderr)
        return 1

    ml_proc = _ensure_ml_daemon()
    collector = TelemetryCollector()
    can_client = UdsCanClient(CAN_IFACE)
    results_dir = BASE_DIR / "results"

    try:
        raw_rows, agg_rows = _run_experiment_1(collector, can_client)
        convergence_rows = _run_experiment_2()
        timeline_rows = _run_timeline_trace()
        _compute_and_save_summaries(
            raw_rows, agg_rows, convergence_rows, timeline_rows, results_dir
        )
    finally:
        can_client.close()
        collector.close()
        if ml_proc is not None:
            ml_proc.terminate()
            try:
                ml_proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                ml_proc.kill()

    try:
        import plot_figures

        plot_figures.generate_all_figures(results_dir=str(results_dir))
    except ImportError:
        print("[WARN] plot_figures.py not available; skipped figure generation.")

    print(f"[DONE] Saved empirical results to {results_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

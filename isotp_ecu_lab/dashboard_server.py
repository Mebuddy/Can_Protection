#!/usr/bin/env python3
"""Lightweight FastAPI + SSE Dashboard Server for ISO-TP ECU Lab."""

import asyncio
import json
import os
import socket
import subprocess
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any, Deque, Dict, Optional

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse, StreamingResponse
from pydantic import BaseModel
import uvicorn

TELEMETRY_UDP_PORT = 9999
CONTROL_UDP_PORT = 9998
CONTROL_HOST = "127.0.0.1"
BASE_DIR = Path(__file__).resolve().parent
TEMPLATE_PATH = BASE_DIR / "templates" / "index.html"
ATTACKER_BIN = BASE_DIR / "build" / "attacker"

app = FastAPI(title="Elantra CN7 / MG EV Bench — ISO-TP IDS Dashboard")

state_lock = threading.Lock()
frame_history: Deque[Dict[str, Any]] = deque(maxlen=150)
ml_scores: Deque[float] = deque(maxlen=80)
scan_history: Deque[bool] = deque(maxlen=10)
latency_history: Deque[float] = deque(maxlen=50)

DEFAULT_DTC_DESCS: Dict[str, str] = {
    "P0300": "Random/Multiple Cylinder Misfire",
    "P0420": "Catalyst System Efficiency Below Threshold",
    "U0100": "Lost Communication With ECM/PCM",
    "C0034": "Right Front Wheel Speed Sensor Circuit",
}

DEFAULT_DTCS = [
    {"code": "P0300", "desc": DEFAULT_DTC_DESCS["P0300"], "status": "ACTIVE"},
    {"code": "P0420", "desc": DEFAULT_DTC_DESCS["P0420"], "status": "ACTIVE"},
    {"code": "U0100", "desc": DEFAULT_DTC_DESCS["U0100"], "status": "ACTIVE"},
    {"code": "C0034", "desc": DEFAULT_DTC_DESCS["C0034"], "status": "ACTIVE"},
]

VALID_MODES = ("unprotected", "elantra", "fsm", "ml")
CURRENT_MODE = "unprotected"

state: Dict[str, Any] = {
    "vehicle": "Elantra CN7 / MG EV Bench",
    "vcan_up": False,
    "mode": CURRENT_MODE,
    "vin": "KMHLN4AJ2PU041928",
    "under_attack": False,
    "scan_ok": True,
    "ecu_healthy": True,
    "ml_phase": "WARMUP",
    "model_state": "WARMING UP",
    "warmup_target": 40,
    "dtcs": [dict(d) for d in DEFAULT_DTCS],
    "metrics": {
        "uds_delivery_pct": 100.0,
        "blocked_attacks": 0,
        "false_positives": 0,
        "avg_latency_us": 0.0,
        "anomaly_score": 0.0,
        "threshold": 0.62,
        "model_samples_learned": 0,
        "ml_phase": "WARMUP",
        "model_state": "WARMING UP",
        "warmup_target": 40,
        "inference_us": 0.0,
    },
    "last_telemetry_ts": 0.0,
    "active_attack": None,
}

attacker_proc: Optional[subprocess.Popen] = None


class ModeRequest(BaseModel):
    mode: str


class AttackRequest(BaseModel):
    scenario: str


def _check_vcan0() -> bool:
    try:
        res = subprocess.run(
            ["ip", "link", "show", "vcan0"],
            capture_output=True,
            text=True,
            timeout=1.0,
            check=False,
        )
        return res.returncode == 0 and "UP" in res.stdout
    except Exception:
        return False


def _normalize_dtcs(raw_dtcs: Any, prev_dtcs: list, scan_ok: bool) -> list:
    default_status = "ACTIVE" if scan_ok else "TIMEOUT"
    base = prev_dtcs if (isinstance(prev_dtcs, list) and len(prev_dtcs) == 4) else DEFAULT_DTCS

    if not isinstance(raw_dtcs, list) or len(raw_dtcs) == 0:
        return [
            {
                "code": str(item.get("code") or DEFAULT_DTCS[i]["code"]),
                "desc": str(item.get("desc") or DEFAULT_DTC_DESCS.get(item.get("code", ""), DEFAULT_DTCS[i]["desc"])),
                "status": default_status,
            }
            for i, item in enumerate(base[:4])
        ]

    normalized = []
    for i, item in enumerate(raw_dtcs[:4]):
        fallback = base[i] if i < len(base) else DEFAULT_DTCS[i]
        if isinstance(item, dict):
            code = str(item.get("code") or fallback["code"])
            desc = str(item.get("desc") or DEFAULT_DTC_DESCS.get(code, fallback["desc"]))
            status = str(item.get("status") or default_status).upper()
            if status not in ("ACTIVE", "TIMEOUT"):
                status = default_status
            normalized.append({"code": code, "desc": desc, "status": status})
        elif isinstance(item, str) and item:
            code = item.strip()
            normalized.append({
                "code": code,
                "desc": DEFAULT_DTC_DESCS.get(code, fallback["desc"]),
                "status": default_status,
            })

    while len(normalized) < 4:
        idx = len(normalized)
        fallback = base[idx] if idx < len(base) else DEFAULT_DTCS[idx]
        normalized.append({
            "code": str(fallback.get("code") or DEFAULT_DTCS[idx]["code"]),
            "desc": str(fallback.get("desc") or DEFAULT_DTCS[idx]["desc"]),
            "status": default_status,
        })
    return normalized


def _format_hex_bytes(raw: Any) -> str:
    if not raw:
        return ""
    s = str(raw).strip().upper()
    if " " in s:
        return " ".join(s.split())
    clean = "".join(ch for ch in s if ch in "0123456789ABCDEF")
    return " ".join(clean[i : i + 2] for i in range(0, len(clean), 2))


def _format_time_ms(ts_val: Any) -> tuple[int, str]:
    now_wall = time.time()
    if isinstance(ts_val, (int, float)) and ts_val > 0:
        time_ms = int(ts_val * 1000) if ts_val < 1_000_000_000_000 else int(ts_val)
    else:
        time_ms = int(now_wall * 1000)
    wall_ms = int(now_wall * 1000) % 1000
    t_str = f"{time.strftime('%H:%M:%S', time.localtime(now_wall))}.{wall_ms:03d}"
    return time_ms, t_str


def _udp_listener() -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", TELEMETRY_UDP_PORT))
    sock.settimeout(1.0)

    while True:
        try:
            data, _ = sock.recvfrom(4096)
        except socket.timeout:
            with state_lock:
                if time.time() - state["last_telemetry_ts"] > 5.0:
                    state["vcan_up"] = _check_vcan0()
            continue
        except Exception:
            continue

        text = data.decode("utf-8", errors="replace").strip()
        if not text:
            continue

        try:
            payload = json.loads(text)
        except json.JSONDecodeError:
            payload = {
                "type": "frame",
                "ts": int(time.time() * 1000),
                "id": "0x7E0",
                "pci": "RAW",
                "data": text[:48],
                "verdict": "INFO",
                "reason": "raw_udp",
            }

        with state_lock:
            state["last_telemetry_ts"] = time.time()
            state["vcan_up"] = True

            if "vin" in payload and payload["vin"]:
                state["vin"] = payload["vin"]
            if "under_attack" in payload:
                state["under_attack"] = bool(payload["under_attack"])

            metrics = state["metrics"]
            for k in (
                "blocked_attacks",
                "false_positives",
                "anomaly_score",
                "threshold",
                "model_samples_learned",
                "warmup_target",
                "inference_us",
            ):
                if k in payload:
                    metrics[k] = payload[k]

            if "learned" in payload and "model_samples_learned" not in payload:
                metrics["model_samples_learned"] = int(payload["learned"])
            if "warmup_target" in payload:
                state["warmup_target"] = int(payload["warmup_target"])
            phase_val = payload.get("ml_phase", payload.get("phase"))
            if phase_val in ("WARMUP", "ACTIVE"):
                state["ml_phase"] = phase_val
                metrics["ml_phase"] = phase_val
                ms_val = payload.get("model_state") or (
                    "ACTIVE & ADAPTING" if phase_val == "ACTIVE" else "WARMING UP"
                )
                state["model_state"] = ms_val
                metrics["model_state"] = ms_val
            elif "model_state" in payload and payload["model_state"]:
                state["model_state"] = str(payload["model_state"])
                metrics["model_state"] = str(payload["model_state"])

            pkt_type = payload.get("type", "")

            if pkt_type == "scanner":
                if "scan_ok" in payload:
                    scan_ok = bool(payload["scan_ok"])
                else:
                    scan_ok = str(payload.get("status", "")).upper() == "OK"

                scan_history.append(scan_ok)
                metrics["uds_delivery_pct"] = round(
                    (sum(1 for ok in scan_history if ok) / len(scan_history)) * 100.0,
                    1,
                )
                state["scan_ok"] = scan_ok
                state["ecu_healthy"] = scan_ok
                state["dtcs"] = _normalize_dtcs(payload.get("dtcs"), state["dtcs"], scan_ok)
                continue

            if pkt_type == "ml_metrics":
                if "anomaly_score" in payload:
                    ml_scores.append(float(payload["anomaly_score"]))
                continue

            if "lat_us" in payload:
                try:
                    lat_val = float(payload["lat_us"])
                    if lat_val >= 0.0:
                        latency_history.append(lat_val)
                        metrics["avg_latency_us"] = round(
                            sum(latency_history) / len(latency_history), 2
                        )
                except (TypeError, ValueError):
                    pass
            elif "avg_latency_us" in payload:
                try:
                    metrics["avg_latency_us"] = round(float(payload["avg_latency_us"]), 2)
                except (TypeError, ValueError):
                    pass

            if any(k in payload for k in ("id", "can_id", "data", "bytes", "raw_hex", "pci", "frame_type")):
                can_id = str(payload.get("can_id", payload.get("id", "0x7E0")))
                direction = str(
                    payload.get("direction")
                    or ("TX" if can_id.upper() == "0X7E8" else "RX")
                ).upper()
                pci = str(payload.get("frame_type", payload.get("pci", "ISO-TP")))
                raw_hex = _format_hex_bytes(
                    payload.get("raw_hex", payload.get("bytes", payload.get("data", "")))
                )
                verdict = str(payload.get("verdict", payload.get("action", "ALLOW")))
                if verdict.upper() in ("DROP", "BLOCKED") and "blocked_attacks" not in payload:
                    metrics["blocked_attacks"] = int(metrics.get("blocked_attacks", 0)) + 1

                score_val = payload.get(
                    "anomaly_score",
                    payload.get("ml_score", metrics.get("anomaly_score", 0.0)),
                )
                try:
                    score_float = round(float(score_val), 4)
                except (TypeError, ValueError):
                    score_float = 0.0

                time_ms, time_str = _format_time_ms(payload.get("ts", payload.get("time_ms")))
                frame_history.appendleft(
                    {
                        "time": time_str,
                        "time_ms": time_ms,
                        "timestamp": time_ms,
                        "id": can_id,
                        "can_id": can_id,
                        "direction": direction,
                        "pci": pci,
                        "frame_type": pci,
                        "bytes": raw_hex,
                        "raw_hex": raw_hex,
                        "anomaly_score": score_float,
                        "ml_score": score_float,
                        "verdict": verdict,
                        "reason": str(payload.get("reason", "")),
                        "active_attack": payload.get("active_attack", state.get("active_attack")),
                    }
                )


def _send_control_mode(mode: str) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.sendto(f"SET_MODE:{mode}".encode("utf-8"), (CONTROL_HOST, CONTROL_UDP_PORT))
    except OSError:
        pass
    finally:
        sock.close()


def _mode_sync_loop() -> None:
    while True:
        with state_lock:
            mode = CURRENT_MODE
        _send_control_mode(mode)
        time.sleep(0.5)


@app.on_event("startup")
def startup_event() -> None:
    threading.Thread(target=_udp_listener, daemon=True).start()
    threading.Thread(target=_mode_sync_loop, daemon=True).start()


@app.get("/", response_class=HTMLResponse)
def index() -> HTMLResponse:
    if not TEMPLATE_PATH.exists():
        raise HTTPException(status_code=404, detail="templates/index.html not found")
    return HTMLResponse(TEMPLATE_PATH.read_text(encoding="utf-8"))


@app.post("/api/mode")
def set_mode(req: ModeRequest) -> Dict[str, Any]:
    global CURRENT_MODE
    mode = req.mode.strip().lower()
    if mode not in VALID_MODES:
        raise HTTPException(status_code=400, detail="Invalid mode")

    with state_lock:
        CURRENT_MODE = mode
        state["mode"] = mode
        latency_history.clear()

    _send_control_mode(mode)
    return {"ok": True, "mode": mode}


@app.post("/api/attack")
def launch_attack(req: AttackRequest) -> Dict[str, Any]:
    global attacker_proc
    scenario = req.scenario.strip().lower()

    if attacker_proc is not None and attacker_proc.poll() is None:
        attacker_proc.terminate()
        attacker_proc = None

    if scenario == "stop":
        with state_lock:
            state["active_attack"] = None
            state["under_attack"] = False
        return {"ok": True, "scenario": "stopped"}

    valid = {"a1", "a2", "a3", "a4", "a5", "a6", "a7", "a8", "a9_zeroday", "elantra_demo"}
    if scenario not in valid:
        raise HTTPException(status_code=400, detail="Invalid scenario")

    if not ATTACKER_BIN.exists():
        with state_lock:
            state["active_attack"] = scenario
            state["under_attack"] = True
        return {"ok": True, "scenario": scenario, "note": "attacker binary not built; simulated state"}

    attacker_proc = subprocess.Popen(
        [str(ATTACKER_BIN), "--scenario", scenario],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    with state_lock:
        state["active_attack"] = scenario
        state["under_attack"] = True
    return {"ok": True, "scenario": scenario}


def _send_ml_cmd(cmd: str) -> tuple[bool, Dict[str, Any]]:
    ml_sock_path = "/tmp/isotp_ml.sock"
    if not (hasattr(socket, "AF_UNIX") and os.path.exists(ml_sock_path)):
        return False, {}
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(2.0)
        s.connect(ml_sock_path)
        s.sendall((json.dumps({"cmd": cmd}) + "\n").encode("utf-8"))
        raw = s.recv(4096).decode("utf-8", errors="replace").strip()
        s.close()
        parsed = json.loads(raw) if raw else {}
        return True, parsed if isinstance(parsed, dict) else {}
    except Exception:
        return False, {}


@app.post("/api/ml/reset")
def reset_ml_baseline() -> Dict[str, Any]:
    sent, resp = _send_ml_cmd("reset")
    with state_lock:
        ml_scores.clear()
        state["ml_phase"] = "WARMUP"
        state["model_state"] = "WARMING UP"
        state["metrics"]["ml_phase"] = "WARMUP"
        state["metrics"]["model_state"] = "WARMING UP"
        state["metrics"]["anomaly_score"] = 0.0
        state["metrics"]["model_samples_learned"] = int(resp.get("learned", 0))
    return {"ok": True, "socket_notified": sent, "phase": "WARMUP", "model_state": "WARMING UP"}


@app.post("/api/ml/warmup")
def warmup_ml_baseline() -> Dict[str, Any]:
    sent, resp = _send_ml_cmd("warmup")
    learned = int(resp.get("learned", 40)) if sent else state["metrics"].get("model_samples_learned", 0)
    phase = str(resp.get("phase", "ACTIVE")) if sent else state["ml_phase"]
    model_state = str(resp.get("model_state", "ACTIVE & ADAPTING" if phase == "ACTIVE" else "WARMING UP"))
    with state_lock:
        state["ml_phase"] = phase
        state["model_state"] = model_state
        state["metrics"]["ml_phase"] = phase
        state["metrics"]["model_state"] = model_state
        state["metrics"]["model_samples_learned"] = learned
    return {"ok": True, "socket_notified": sent, "learned": learned, "phase": phase, "model_state": model_state}


@app.get("/events")
async def sse_events() -> StreamingResponse:
    async def event_generator():
        while True:
            with state_lock:
                snapshot = {
                    **state,
                    "ml_scores": list(ml_scores),
                    "frames": list(frame_history)[:50],
                }
            yield f"data: {json.dumps(snapshot)}\n\n"
            await asyncio.sleep(0.25)

    return StreamingResponse(event_generator(), media_type="text/event-stream")


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8080)

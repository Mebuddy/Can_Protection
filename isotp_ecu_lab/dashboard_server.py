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
state: Dict[str, Any] = {
    "vehicle": "Elantra CN7 / MG EV Bench",
    "vcan_up": False,
    "mode": "vulnerable",
    "vin": "KMHLN4AJ2PU041928",
    "under_attack": False,
    "dtcs": [
        {"code": "P0300", "desc": "Random/Multiple Cylinder Misfire", "status": "ACTIVE"},
        {"code": "P0420", "desc": "Catalyst System Efficiency Below Threshold", "status": "ACTIVE"},
        {"code": "U0100", "desc": "Lost Communication With ECM/PCM", "status": "PENDING"},
        {"code": "C0034", "desc": "Right Front Wheel Speed Sensor", "status": "STORED"},
    ],
    "metrics": {
        "uds_delivery_pct": 100.0,
        "blocked_attacks": 0,
        "false_positives": 0,
        "avg_latency_us": 0.0,
        "anomaly_score": 0.0,
        "threshold": 0.72,
        "model_samples_learned": 0,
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
                "time": time.strftime("%H:%M:%S"),
                "id": "0x7E0",
                "type": "RAW",
                "data": text[:48],
                "action": "INFO",
                "reason": "raw_udp",
            }

        with state_lock:
            state["last_telemetry_ts"] = time.time()
            state["vcan_up"] = True

            if "mode" in payload and payload["mode"] in ("vulnerable", "protocol", "ml"):
                state["mode"] = payload["mode"]
            if "vin" in payload and payload["vin"]:
                state["vin"] = payload["vin"]
            if "under_attack" in payload:
                state["under_attack"] = bool(payload["under_attack"])
            if "dtcs" in payload and isinstance(payload["dtcs"], list):
                state["dtcs"] = payload["dtcs"]

            metrics = state["metrics"]
            for k in (
                "uds_delivery_pct",
                "blocked_attacks",
                "false_positives",
                "avg_latency_us",
                "anomaly_score",
                "threshold",
                "model_samples_learned",
                "inference_us",
            ):
                if k in payload:
                    metrics[k] = payload[k]

            if payload.get("type") == "ml_metrics" and "anomaly_score" in payload:
                ml_scores.append(float(payload["anomaly_score"]))

            if any(k in payload for k in ("id", "data", "bytes", "action", "verdict", "type", "pci")):
                frame_history.appendleft(
                    {
                        "time": payload.get("time", payload.get("ts", time.strftime("%H:%M:%S"))),
                        "id": payload.get("id", "0x7E0"),
                        "pci": payload.get("pci", payload.get("type", "ISO-TP")),
                        "bytes": payload.get("bytes", payload.get("data", "")),
                        "anomaly_score": payload.get("anomaly_score", metrics.get("anomaly_score", 0.0)),
                        "verdict": payload.get("verdict", payload.get("action", "ALLOW")),
                    }
                )


@app.on_event("startup")
def startup_event() -> None:
    t = threading.Thread(target=_udp_listener, daemon=True)
    t.start()


@app.get("/", response_class=HTMLResponse)
def index() -> HTMLResponse:
    if not TEMPLATE_PATH.exists():
        raise HTTPException(status_code=404, detail="templates/index.html not found")
    return HTMLResponse(TEMPLATE_PATH.read_text(encoding="utf-8"))


@app.post("/api/mode")
def set_mode(req: ModeRequest) -> Dict[str, Any]:
    mode = req.mode.strip().lower()
    if mode not in ("vulnerable", "protocol", "ml"):
        raise HTTPException(status_code=400, detail="Invalid mode")

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.sendto(mode.encode("utf-8"), (CONTROL_HOST, CONTROL_UDP_PORT))
    finally:
        sock.close()

    with state_lock:
        state["mode"] = mode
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


@app.post("/api/ml/reset")
def reset_ml_baseline() -> Dict[str, Any]:
    sent = False
    ml_sock_path = "/tmp/isotp_ml.sock"
    if hasattr(socket, "AF_UNIX") and os.path.exists(ml_sock_path):
        try:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.connect(ml_sock_path)
            s.sendall(b'{"cmd":"reset"}\n')
            s.close()
            sent = True
        except Exception:
            pass
    with state_lock:
        ml_scores.clear()
        state["metrics"]["anomaly_score"] = 0.0
        state["metrics"]["model_samples_learned"] = 0
    return {"ok": True, "socket_notified": sent}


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
    uvicorn.run(app, host="0.0.0.0", port=8000)

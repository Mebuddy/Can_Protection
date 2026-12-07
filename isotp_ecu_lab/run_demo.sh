#!/usr/bin/env bash
set -e

LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$LAB_DIR"

PYTHON_BIN="python3"
if [ -x "$LAB_DIR/.venv/bin/python" ]; then
    PYTHON_BIN="$LAB_DIR/.venv/bin/python"
fi

mkdir -p logs build
PIDS=()

cleanup() {
    echo -e "\n[SHUTDOWN] Stopping all CAN lab processes..."
    for pid in "${PIDS[@]}"; do
        kill "$pid" 2>/dev/null || true
    done
    rm -f /tmp/isotp_ml.sock
    echo "[SHUTDOWN] Clean exit."
}
trap cleanup EXIT INT TERM

echo "=================================================="
echo "   ELANTRA CN7 / MG EV ISO-TP SECURITY LAB"
echo "=================================================="

# 1. Bring up vcan0 if not already active
if ! ip link show vcan0 >/dev/null 2>&1; then
    echo "[1/5] Configuring virtual CAN interface (vcan0)..."
    sudo modprobe vcan
    sudo ip link add dev vcan0 type vcan
    sudo ip link set up vcan0
else
    sudo ip link set up vcan0 2>/dev/null || true
    echo "[1/5] vcan0 is UP."
fi

# 2. Build C binaries if missing or outdated
echo "[2/5] Building C binaries..."
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release >/dev/null
cmake --build build -j >/dev/null

# 3. Start Real-Time Online ML Engine (River)
echo "[3/5] Starting Active Online ML Daemon (river)..."
rm -f /tmp/isotp_ml.sock
"$PYTHON_BIN" online_ml_ids.py > logs/ml_ids.log 2>&1 &
PIDS+=($!)

for i in {1..20}; do
    if [ -S /tmp/isotp_ml.sock ]; then
        break
    fi
    sleep 0.2
done
if [ ! -S /tmp/isotp_ml.sock ]; then
    echo "[ERROR] online_ml_ids.py failed to start. Check logs/ml_ids.log"
    exit 1
fi

# 4. Start Simulated ECU & Diagnostic Scan Tool
echo "[4/5] Starting Elantra ECU & UDS Diagnostic Scanner..."
./build/ecu_node --mode unprotected > logs/ecu.log 2>&1 &
PIDS+=($!)
sleep 0.3

./build/diag_scanner > logs/scanner.log 2>&1 &
PIDS+=($!)
sleep 0.3

# 5. Start OEM Web Dashboard
echo "[5/5] Starting OEM Diagnostic Dashboard..."
"$PYTHON_BIN" dashboard_server.py > logs/dashboard.log 2>&1 &
PIDS+=($!)
sleep 0.8

echo "=================================================="
echo " ALL SYSTEMS READY!"
echo " Open Dashboard: http://localhost:8080"
echo " Logs saved in : $LAB_DIR/logs/"
echo " Press Ctrl+C once to stop everything cleanly."
echo "=================================================="

# Auto-open browser if desktop session is available
xdg-open http://localhost:8080 >/dev/null 2>&1 || true

# Keep script alive and tail critical alerts until Ctrl+C
tail -f logs/ecu.log logs/ml_ids.log

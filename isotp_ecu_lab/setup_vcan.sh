#!/usr/bin/env bash
set -euo pipefail

IFACE="vcan0"

if ! lsmod | grep -q "^vcan"; then
    echo "[setup_vcan] Loading vcan kernel module..."
    sudo modprobe vcan
fi

if ! ip link show "$IFACE" >/dev/null 2>&1; then
    echo "[setup_vcan] Creating $IFACE interface..."
    sudo ip link add dev "$IFACE" type vcan
fi

echo "[setup_vcan] Bringing $IFACE up..."
sudo ip link set up "$IFACE"

ip -details link show "$IFACE"
echo "[setup_vcan] $IFACE is ready."

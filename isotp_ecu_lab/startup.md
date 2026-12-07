# ISO-TP ECU Lab — Startup & Demo Guide

## Do I Need to Start From Scratch?

- **If you already ran setup & build earlier in this session:** **No.** `vcan0`, `.venv`, and the rebuilt `build/ecu_node`, `build/diag_scanner`, and `build/attacker` binaries are already in place. Stop any old running processes (`Ctrl+C`), run the commands at the bottom, and open `http://localhost:8080`.
- **After a reboot:** Re-run `sudo ./setup_vcan.sh` once (virtual CAN interfaces do not persist across reboots). You do **not** need to recreate `.venv` or rebuild unless you edit C files.

---

## First-Time Setup (From Scratch)

```bash
cd /home/sudhanvar/Can_Protection/isotp_ecu_lab
chmod +x setup_vcan.sh run_demo.sh
sudo ./setup_vcan.sh
cmake -S . -B build && cmake --build build -j
python3 -m venv .venv
./.venv/bin/pip install river fastapi uvicorn pydantic
```

---

## Verification Checklist (http://localhost:8080)

1. **Step 1 — Baseline:**
   - Ensure attack is **Stopped**.
   - Green banner displays: `ECU HEALTHY — ALL 4 DIAGNOSTIC FAULT CODES READ SUCCESSFULLY`.
   - DTC table shows `P0300`, `P0420`, `U0100`, `C0034` as `ACTIVE`.
   - `ML MODEL STATUS` warms up over 40 frames (`WARMING UP` -> `ACTIVE & ADAPTING`).
2. **Step 2 — Elantra Framing Attack (`A4`/`A5`):**
   - Switch mode to `ELANTRA STOCK` and trigger `A4` or `A5` -> Car goes **SICK** (`EXPLOITED ECU!`).
   - Switch to `FSM GUARD` -> Blocked in `~1.5 us`.
3. **Step 3 — Zero-Day Behavioral Attack (`A9`):**
   - Keep `FSM GUARD` active and click `Launch Unseen Zero-Day (A9)`.
   - FSM guard is bypassed (`A9` uses valid ISO-TP framing) -> `Valid UDS Delivery` drops toward `0%`, DTCs switch to `TIMEOUT`, and the red `VEHICLE SICK` banner appears.
4. **Step 4 — Active ML Saves the Car:**
   - Switch to `ACTIVE ML (RIVER)` while `A9` is still attacking.
   - `HalfSpaceTrees` anomaly score spikes `>= 0.62`, `A9` frames are blocked (`BLOCKED BY ML`), `Valid UDS Delivery` recovers to `100%`, and all 4 DTCs return to `ACTIVE`.

---

## Commands to Run (Single Command)

```bash
cd /home/sudhanvar/Can_Protection/isotp_ecu_lab
./run_demo.sh
```

## Commands to Run (4 Terminals)

Terminal 1:
```bash
cd /home/sudhanvar/Can_Protection/isotp_ecu_lab
./.venv/bin/python online_ml_ids.py
```

Terminal 2:
```bash
cd /home/sudhanvar/Can_Protection/isotp_ecu_lab
./.venv/bin/python dashboard_server.py
```

Terminal 3:
```bash
cd /home/sudhanvar/Can_Protection/isotp_ecu_lab
./build/ecu_node --mode unprotected --log demo.csv
```

Terminal 4:
```bash
cd /home/sudhanvar/Can_Protection/isotp_ecu_lab
./build/diag_scanner
```

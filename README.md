# Penetration Testing and Hybrid Intrusion Detection for Automotive ISO-TP (ISO 15765-2)

A Linux SocketCAN (`vcan0`) digital twin, penetration-testing harness, and hybrid Intrusion Detection System (IDS) for **ISO 15765-2 (ISO-TP)** and **Unified Diagnostic Services (UDS, ISO 14229-1)** diagnostic communication. Developed at the **MG--RVCE Center of Excellence in Electric Vehicle Technology (CoE--EV)**.

---

## System Architecture

```text
+-----------------------+       vcan0 (PF_CAN, SOCK_RAW)       +-----------------------+
|   diag_scanner (C11)  | <==================================> |    ecu_node (C11)     |
|   CAN ID: 0x7E0 (TX)  |       UDS 0x19 / 0x22 Polling        |   CAN ID: 0x7E8 (TX)  |
+-----------------------+                  ^                   +-----------+-----------+
                                           |                               |
                            +--------------+--------------+                | Unix Socket
                            |       attacker (C11)        |                | /tmp/isotp_ml.sock
                            |  Scenarios A1-A8 + A9 0-Day |                v
                            +-----------------------------+    +-----------------------+
                                                               |  online_ml_ids.py     |
                                                               |  River MinMaxScaler + |
                                                               |  HalfSpaceTrees       |
                                                               +-----------+-----------+
                                                                           |
   UDP 9998 (SET_MODE:<mode>)                                              | UDP 9999 (JSON)
+--------------------------------------------------------------------------+
v
+--------------------------------------------------------------------------+
|  dashboard_server.py (FastAPI + SSE :8080)  --->  templates/index.html   |
|  4-Mode Selector | GDS VIN/DTC Panel | 5-Column Decoded Frame Analyzer   |
+--------------------------------------------------------------------------+
```

---

## Security Modes & Defense Layers

1. **`unprotected` (UNPROTECTED)**: Zero transport-layer validation; vulnerable to all framing, flow-control, flood, and behavioral attacks (`A1`–`A9`).
2. **`elantra` (ELANTRA STOCK)**: Replicates the 2021 Hyundai Elantra CN7 ISO-TP stack behavior (Baek et al., 2026) — ignores unsolicited Flow Control (`A1`–`A3`, `A7`) and bus floods (`A8`), but stalls on `A4`, `A5`, `A6`, and `A9`.
3. **`fsm` (FSM GUARD)**: Deterministic ISO 15765-2 Finite State Machine (`IDLE`, `RX_ACTIVE`, `TX_WAIT_FC`) enforcing bounded PDU lengths (`MAX_VALID_PDU_LEN = 256`), Sequence Number continuity without session abort, RX session locking, `WFTmax = 3`, and `STmin` clamping. Deterministically blocks `A1`–`A8` in `~1.5 us` in-process validation time, but passes well-formed `A9` Single Frames.
4. **`ml` (ACTIVE ML — RIVER)**: Pure behavioral streaming anomaly detector (`MinMaxScaler` + `HalfSpaceTrees(n_trees=15, height=5, window_size=40, seed=42)`, threshold `0.62`) operating over six continuous features (`iat_us`, `iat_ratio`, `bus_density_50ms`, `payload_entropy`, `byte_delta_norm`, `id_switch_rate`) with zero hardcoded protocol signatures. Catches zero-day `A9` bursts (`100%` recall, `0.9986` AUROC, `0.9570` F1) while learning continuously in the background across all modes.

---

## Attack Taxonomy (`A1`–`A9`)

| ID | Attack Name | Mechanism / Payload |
| :--- | :--- | :--- |
| `A1` | FC Hijack (CTS) | Unsolicited Flow Control Clear-To-Send (`30 00 00 ...`) |
| `A2` | FC Wait Flood (WT) | Repeated Flow Control Wait (`31 00 00 ...`) exceeding `WFTmax` |
| `A3` | FC Overflow (OVFLW) | Unsolicited Flow Control Overflow (`32 00 00 ...`) |
| `A4` | Oversized FF Length | First Frame declaring `4095 B` (`1F FF ...`) to stall RX buffer |
| `A5` | Wrong Sequence Number | Injected Consecutive Frame with invalid SN (`25 DE AD ...`) |
| `A6` | Mid-RX Session Overwrite | Rogue Single/First Frame during active multi-frame reception |
| `A7` | FC Parameter Tampering | Spoofed `STmin = 127 ms` (`30 FF 7F ...`) causing scanner timeout |
| `A8` | High-Rate CAN Flood | High-priority bus flood on CAN ID `0x050` |
| `A9` | Zero-Day Behavioral | Valid ISO-TP Single Frames (`0x28 03 01` / `0x10 02`) silencing ECU |

---

## Quickstart

### 1. Configure Virtual CAN (`vcan0`) & Install Python Dependencies

```bash
sudo modprobe vcan
sudo ip link add dev vcan0 type vcan
sudo ip link set up vcan0

cd isotp_ecu_lab
python3 -m venv .venv
./.venv/bin/pip install -r requirements.txt
```

### 2. Launch the Interactive 4-Mode Digital Twin & Dashboard

```bash
cd isotp_ecu_lab
./start.sh
```

Open **`http://localhost:8080`** in your browser to use the Hyundai GDS / CANalyzer-inspired dashboard and 5-column Frame Analyzer.

### 3. Run Quantitative Empirical Benchmarks & Plot Figures

```bash
cd isotp_ecu_lab
./.venv/bin/python evaluate_and_plot.py
```

Outputs are written to `isotp_ecu_lab/results/` (`raw_trials.csv`, `quantitative_metrics.csv`, `convergence_curve.csv`, `summary_tables.json`, and `results/figures/*.png`).

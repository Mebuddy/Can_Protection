# ISO-TP ECU Lab

ISO 15765-2 (ISO-TP) ECU security testbed over Linux SocketCAN (`vcan0`), comparing a **vulnerable** ECU implementation against a **hardened** implementation across baseline UDS diagnostics and 8 attack scenarios (`a1`–`a8`).

## Prerequisites & Build

1. Set up the virtual CAN interface:
   ```bash
   sudo ./setup_vcan.sh
   ```

2. Build all three executables (`ecu_node`, `diag_scanner`, `attacker`):
   ```bash
   cmake -S . -B build && cmake --build build -j
   ```

## 3-Terminal Live Demo Runbook

### Part 1: Vulnerable Mode

- **Terminal 1 (ECU):**
  ```bash
  ./build/ecu_node --mode vulnerable --log vuln.csv
  ```
- **Terminal 2 (Diagnostic Scanner):**
  ```bash
  ./build/diag_scanner
  ```
- **Terminal 3 (Attacker — e.g. `a1`..`a8`):**
  ```bash
  ./build/attacker a1
  ```

### Part 2: Hardened Mode

Stop Terminal 1 & 3, then restart with `--mode hardened`:

- **Terminal 1 (ECU):**
  ```bash
  ./build/ecu_node --mode hardened --log hardened.csv
  ```
- **Terminal 2 (Diagnostic Scanner):**
  ```bash
  ./build/diag_scanner
  ```
- **Terminal 3 (Attacker — e.g. `a1`..`a8`):**
  ```bash
  ./build/attacker a1
  ```

## Automated Benchmark

Run 20 trials per scenario (`baseline`, `a1`–`a8`) across both `vulnerable` and `hardened` modes:

```bash
python3 benchmark.py
```

This outputs a Markdown summary table to stdout and writes `benchmark_results.csv` with:
1. Attack Detection Rate (%)
2. False Positive Rate (%)
3. Valid UDS Delivery Success Rate (% Vulnerable vs. % Hardened)
4. Mean Processing Overhead (us)
5. Mean Recovery Time (ms)

#!/usr/bin/env python3
"""Automated evaluation runner for isotp_ecu_lab."""

import argparse
import csv
import os
import statistics
import subprocess
import sys
import tempfile
import time
from typing import Dict, List, Optional, Tuple

SCENARIOS = ["baseline", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "a8", "a9_zeroday"]
MODES = ["vulnerable", "protocol", "ml"]
DEFAULT_TRIALS = 20

ECU_BIN = "./build/ecu_node"
SCANNER_BIN = "./build/diag_scanner"
ATTACKER_BIN = "./build/attacker"
RESULTS_CSV = "benchmark_results.csv"


def check_vcan0() -> None:
    """Verify that vcan0 exists and is UP, or exit with a clear error."""
    try:
        res = subprocess.run(
            ["ip", "link", "show", "vcan0"],
            capture_output=True,
            text=True,
            check=False,
        )
    except FileNotFoundError:
        print("Error: 'ip' command not found. Run on Linux with iproute2.", file=sys.stderr)
        sys.exit(1)

    if res.returncode != 0:
        print(
            "Error: Interface 'vcan0' not found. Run 'sudo ./setup_vcan.sh' first.",
            file=sys.stderr,
        )
        sys.exit(1)

    if "UP" not in res.stdout:
        print(
            "Error: Interface 'vcan0' is down. Run 'sudo ./setup_vcan.sh' to bring it up.",
            file=sys.stderr,
        )
        sys.exit(1)


def check_binaries() -> None:
    """Verify required compiled binaries exist."""
    for path in (ECU_BIN, SCANNER_BIN, ATTACKER_BIN):
        if not os.path.isfile(path) or not os.access(path, os.X_OK):
            print(
                f"Error: Missing executable '{path}'. Build first with: "
                "cmake -S . -B build && cmake --build build -j",
                file=sys.stderr,
            )
            sys.exit(1)


def parse_ecu_csv(csv_path: str) -> List[Dict[str, str]]:
    """Read telemetry rows from ecu_node CSV log if present."""
    if not os.path.isfile(csv_path):
        return []
    with open(csv_path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def _extract_float(row: Dict[str, str], keys: Tuple[str, ...]) -> Optional[float]:
    for k in keys:
        if k in row and row[k] not in ("", None):
            try:
                return float(row[k])
            except ValueError:
                pass
    return None


def _extract_bool(row: Dict[str, str], keys: Tuple[str, ...]) -> bool:
    for k in keys:
        if k in row and row[k] not in ("", None):
            val = row[k].strip().lower()
            return val in ("1", "true", "yes", "y")
    return False


def run_trial(mode: str, scenario: str, log_path: str) -> Dict[str, float]:
    """Run a single trial of ecu_node + optional attacker + diag_scanner --once."""
    if os.path.exists(log_path):
        os.remove(log_path)

    ecu_proc = subprocess.Popen(
        [ECU_BIN, "--mode", mode, "--log", log_path],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    attacker_proc = None
    try:
        time.sleep(0.15)

        if scenario != "baseline":
            attacker_proc = subprocess.Popen(
                [ATTACKER_BIN, scenario],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            time.sleep(0.1)

        scanner_res = subprocess.run(
            [SCANNER_BIN, "--once"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
            check=False,
        )
        uds_ok = 1.0 if scanner_res.returncode == 0 else 0.0
    except subprocess.TimeoutExpired:
        uds_ok = 0.0
    finally:
        if attacker_proc is not None and attacker_proc.poll() is None:
            attacker_proc.terminate()
            try:
                attacker_proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                attacker_proc.kill()
        if ecu_proc.poll() is None:
            ecu_proc.terminate()
            try:
                ecu_proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                ecu_proc.kill()

    rows = parse_ecu_csv(log_path)
    detected = 0.0
    false_pos = 0.0
    overheads: List[float] = []
    recoveries: List[float] = []

    for r in rows:
        is_det = _extract_bool(r, ("attack_detected", "detected", "alert", "blocked"))
        if scenario != "baseline" and is_det:
            detected = 1.0
        if scenario == "baseline" and is_det:
            false_pos = 1.0

        ov = _extract_float(r, ("overhead_us", "proc_time_us", "processing_us", "latency_us"))
        if ov is not None:
            overheads.append(ov)

        rec = _extract_float(r, ("recovery_ms", "recovery_time_ms", "recover_ms"))
        if rec is not None:
            recoveries.append(rec)

    return {
        "uds_ok": uds_ok,
        "detected": detected,
        "false_pos": false_pos,
        "overhead_us": statistics.mean(overheads) if overheads else 0.0,
        "recovery_ms": statistics.mean(recoveries) if recoveries else 0.0,
    }


def evaluate(trials: int) -> List[Dict[str, object]]:
    """Run all scenarios for both modes and aggregate metrics."""
    results: List[Dict[str, object]] = []

    with tempfile.TemporaryDirectory() as tmpdir:
        for scenario in SCENARIOS:
            mode_metrics: Dict[str, List[Dict[str, float]]] = {m: [] for m in MODES}
            for mode in MODES:
                log_path = os.path.join(tmpdir, f"{mode}_{scenario}.csv")
                for _ in range(trials):
                    mode_metrics[mode].append(run_trial(mode, scenario, log_path))

            vuln = mode_metrics["vulnerable"]
            proto = mode_metrics["protocol"]
            ml = mode_metrics["ml"]

            if scenario == "baseline":
                proto_det = 0.0
                ml_det = 0.0
                proto_fp = 100.0 * statistics.mean(r["false_pos"] for r in proto)
                ml_fp = 100.0 * statistics.mean(r["false_pos"] for r in ml)
            else:
                proto_det = 100.0 * statistics.mean(r["detected"] for r in proto)
                ml_det = 100.0 * statistics.mean(r["detected"] for r in ml)
                proto_fp = 0.0
                ml_fp = 0.0

            vuln_uds = 100.0 * statistics.mean(r["uds_ok"] for r in vuln)
            proto_uds = 100.0 * statistics.mean(r["uds_ok"] for r in proto)
            ml_uds = 100.0 * statistics.mean(r["uds_ok"] for r in ml)

            proto_ov = statistics.mean(r["overhead_us"] for r in proto)
            ml_ov = statistics.mean(r["overhead_us"] for r in ml)
            proto_rec = statistics.mean(r["recovery_ms"] for r in proto)
            ml_rec = statistics.mean(r["recovery_ms"] for r in ml)

            results.append(
                {
                    "scenario": scenario,
                    "trials": trials,
                    "uds_vulnerable_pct": round(vuln_uds, 2),
                    "uds_protocol_pct": round(proto_uds, 2),
                    "uds_ml_pct": round(ml_uds, 2),
                    "det_protocol_pct": round(proto_det, 2),
                    "det_ml_pct": round(ml_det, 2),
                    "fp_protocol_pct": round(proto_fp, 2),
                    "fp_ml_pct": round(ml_fp, 2),
                    "overhead_protocol_us": round(proto_ov, 2),
                    "overhead_ml_us": round(ml_ov, 2),
                    "recovery_protocol_ms": round(proto_rec, 2),
                    "recovery_ml_ms": round(ml_rec, 2),
                }
            )
    return results


def write_results_csv(results: List[Dict[str, object]], path: str) -> None:
    """Write aggregated benchmark results to CSV."""
    if not results:
        return
    fieldnames = list(results[0].keys())
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(results)


def print_markdown_table(results: List[Dict[str, object]]) -> None:
    """Print formatted Markdown side-by-side comparison table across all 3 modes."""
    print(
        "| Scenario | UDS Delivery (Vuln / Proto / ML) | Detection (Proto / ML) | "
        "False Pos (Proto / ML) | Overhead us (Proto / ML) | Recovery ms (Proto / ML) |"
    )
    print("|---|---|---|---|---|---|")
    for r in results:
        uds_cmp = f"{r['uds_vulnerable_pct']:.1f}% / {r['uds_protocol_pct']:.1f}% / {r['uds_ml_pct']:.1f}%"
        det_cmp = f"{r['det_protocol_pct']:.1f}% / {r['det_ml_pct']:.1f}%"
        fp_cmp = f"{r['fp_protocol_pct']:.1f}% / {r['fp_ml_pct']:.1f}%"
        ov_cmp = f"{r['overhead_protocol_us']:.2f} / {r['overhead_ml_us']:.2f}"
        rec_cmp = f"{r['recovery_protocol_ms']:.2f} / {r['recovery_ml_ms']:.2f}"
        print(
            f"| {r['scenario']} | {uds_cmp} | {det_cmp} | {fp_cmp} | {ov_cmp} | {rec_cmp} |"
        )


def main() -> None:
    parser = argparse.ArgumentParser(description="ISO-TP ECU Lab Benchmark Runner")
    parser.add_argument(
        "--trials",
        type=int,
        default=DEFAULT_TRIALS,
        help=f"Number of trials per scenario/mode (default: {DEFAULT_TRIALS})",
    )
    args = parser.parse_args()

    check_vcan0()
    check_binaries()

    results = evaluate(args.trials)
    write_results_csv(results, RESULTS_CSV)
    print_markdown_table(results)
    print(f"\nSaved detailed results to {RESULTS_CSV}")


if __name__ == "__main__":
    main()

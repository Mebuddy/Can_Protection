#!/usr/bin/env python3
"""
Publication-grade 300 DPI figure generator for the ISO-TP / UDS Security Lab.
Reads empirical outputs from results/ (raw_trials.csv, quantitative_metrics.csv,
convergence_curve.csv, ml_timeline.csv, summary_tables.json) and writes 5 PNGs
to results/figures/ for an RVCE LaTeX technical report.
"""

import argparse
import json
import os
from pathlib import Path

os.environ.setdefault("MPLCONFIGDIR", "/tmp/matplotlib")

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

MODE_ORDER = ["unprotected", "elantra", "fsm", "ml"]
MODE_LABELS = {
    "unprotected": "Unprotected",
    "elantra": "Elantra Stock",
    "fsm": "FSM Guard",
    "ml": "Active ML",
}
MODE_COLORS = {
    "unprotected": "#64748b",
    "elantra": "#f59e0b",
    "fsm": "#2563eb",
    "ml": "#059669",
}

SCENARIO_ORDER = [
    "baseline",
    "a1",
    "a2",
    "a3",
    "a4",
    "a5",
    "a6",
    "a7",
    "a8",
    "a9_zeroday",
]
SCENARIO_LABELS = {
    "baseline": "Baseline",
    "a1": "A1",
    "a2": "A2",
    "a3": "A3",
    "a4": "A4",
    "a5": "A5",
    "a6": "A6",
    "a7": "A7",
    "a8": "A8",
    "a9_zeroday": "A9\nZero-Day",
}


def _configure_style() -> None:
    plt.rcParams.update(
        {
            "font.family": "serif",
            "font.size": 10,
            "axes.titlesize": 12,
            "axes.titleweight": "bold",
            "axes.labelsize": 10.5,
            "axes.edgecolor": "#334155",
            "axes.linewidth": 0.9,
            "xtick.labelsize": 9,
            "ytick.labelsize": 9,
            "legend.fontsize": 9,
            "figure.facecolor": "white",
            "axes.facecolor": "white",
            "savefig.dpi": 300,
            "savefig.bbox": "tight",
        }
    )


def plot_mode_comparison(results_path: Path, figures_path: Path) -> Path:
    df = pd.read_csv(results_path / "quantitative_metrics.csv")
    fig, ax = plt.subplots(figsize=(11.5, 5.0))

    x = np.arange(len(SCENARIO_ORDER))
    width = 0.2

    for idx, mode in enumerate(MODE_ORDER):
        sub = df[df["mode"] == mode].set_index("scenario")
        vals = [
            float(sub.loc[s, "uds_delivery_pct"]) if s in sub.index else 0.0
            for s in SCENARIO_ORDER
        ]
        offset = (idx - 1.5) * width
        bars = ax.bar(
            x + offset,
            vals,
            width=width,
            label=MODE_LABELS[mode],
            color=MODE_COLORS[mode],
            edgecolor="#1e293b",
            linewidth=0.45,
            zorder=3,
        )
        for bar, val in zip(bars, vals):
            if val < 15.0 or val > 95.0:
                ax.text(
                    bar.get_x() + bar.get_width() / 2.0,
                    val + 1.5,
                    f"{val:.0f}",
                    ha="center",
                    va="bottom",
                    fontsize=6.5,
                    color="#1e293b",
                )

    ax.set_xticks(x)
    ax.set_xticklabels([SCENARIO_LABELS[s] for s in SCENARIO_ORDER])
    ax.set_ylim(0, 112)
    ax.set_ylabel("UDS Diagnostic Delivery Rate (%)")
    ax.set_title("UDS Diagnostic Delivery Rate Across Security Modes and Attack Scenarios")
    ax.grid(axis="y", linestyle="--", alpha=0.45, zorder=0)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.legend(loc="upper right", ncol=4, frameon=True, framealpha=0.95)

    out = figures_path / "02_mode_comparison_delivery.png"
    fig.savefig(out, dpi=300)
    plt.close(fig)
    return out


def plot_ml_timeline(results_path: Path, figures_path: Path) -> Path:
    df = pd.read_csv(results_path / "ml_timeline.csv")
    fig, ax = plt.subplots(figsize=(11.0, 4.6))

    x_vals = df["time_s"].to_numpy(dtype=float) if "time_s" in df.columns else df["step"].to_numpy(dtype=float)
    scores = df["anomaly_score"].to_numpy(dtype=float)
    thresh = float(df["threshold"].iloc[0]) if "threshold" in df.columns and len(df) else 0.62

    phase_colors = {
        "Normal Baseline": "#dcfce7",
        "A4 Attack": "#fee2e2",
        "A9 Zero-Day": "#fef3c7",
        "Recovery": "#dbeafe",
    }

    if "phase" in df.columns and len(df) > 0:
        phases = df["phase"].tolist()
        start_idx = 0
        for i in range(1, len(phases) + 1):
            if i == len(phases) or phases[i] != phases[start_idx]:
                ph = phases[start_idx]
                x0 = x_vals[start_idx]
                x1 = x_vals[i - 1]
                ax.axvspan(x0, x1, color=phase_colors.get(ph, "#f1f5f9"), alpha=0.55, zorder=1)
                mid = 0.5 * (x0 + x1)
                ax.text(
                    mid,
                    0.96,
                    ph,
                    ha="center",
                    va="top",
                    fontsize=8.5,
                    fontweight="bold",
                    color="#1e293b",
                    bbox=dict(boxstyle="round,pad=0.22", facecolor="white", edgecolor="#cbd5e1", alpha=0.85),
                )
                start_idx = i

    ax.plot(x_vals, scores, color="#0f172a", linewidth=1.6, label="HalfSpaceTrees Anomaly Score", zorder=3)
    ax.axhline(thresh, color="#dc2626", linestyle="--", linewidth=1.4, label=f"Decision Threshold ({thresh:.2f})", zorder=4)

    dropped = df[df["verdict"].isin(["DROP", "BLOCKED"])] if "verdict" in df.columns else df.iloc[0:0]
    if len(dropped) > 0:
        dx = dropped["time_s"].to_numpy(dtype=float) if "time_s" in dropped.columns else dropped["step"].to_numpy(dtype=float)
        dy = dropped["anomaly_score"].to_numpy(dtype=float)
        ax.scatter(dx, dy, color="#dc2626", s=22, zorder=5, label="Dropped / Blocked Frame")

    ax.set_ylim(0.0, 1.05)
    ax.set_xlabel("Elapsed Time (s)" if "time_s" in df.columns else "Frame Step")
    ax.set_ylabel("Anomaly Score")
    ax.set_title("Online HalfSpaceTrees Anomaly Score Timeline Across Attack Phases")
    ax.grid(True, linestyle="--", alpha=0.4, zorder=0)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.legend(loc="lower right", frameon=True, framealpha=0.95)

    out = figures_path / "03_ml_anomaly_timeline.png"
    fig.savefig(out, dpi=300)
    plt.close(fig)
    return out


def plot_convergence_curve(results_path: Path, figures_path: Path) -> Path:
    df = pd.read_csv(results_path / "convergence_curve.csv")
    fig, ax = plt.subplots(figsize=(9.5, 4.6))

    frames = df["frames_learned"].to_numpy(dtype=float)
    fpr = df["rolling_fpr"].to_numpy(dtype=float)
    det = df["a9_detection_rate"].to_numpy(dtype=float)

    # Normalize to percentages if provided in [0, 1]
    if np.nanmax(fpr) <= 1.05 and np.nanmax(det) <= 1.05:
        fpr_pct = fpr * 100.0
        det_pct = det * 100.0
    else:
        fpr_pct = fpr
        det_pct = det

    ax.plot(
        frames,
        det_pct,
        marker="o",
        markersize=4.5,
        linewidth=2.0,
        color="#059669",
        label="A9 Zero-Day Detection Rate (%)",
        zorder=4,
    )
    ax.plot(
        frames,
        fpr_pct,
        marker="s",
        markersize=4.5,
        linewidth=2.0,
        color="#dc2626",
        linestyle="-.",
        label="Rolling False Positive Rate (%)",
        zorder=4,
    )

    ax.axvline(40, color="#d97706", linestyle="--", linewidth=1.3, zorder=3)
    ax.text(
        43,
        52,
        "Live Warmup Complete\n(40 frames)",
        color="#b45309",
        fontsize=8.5,
        fontweight="bold",
        bbox=dict(boxstyle="round,pad=0.25", facecolor="#fffbeb", edgecolor="#f59e0b", alpha=0.9),
    )

    ax.set_xlim(left=0, right=max(200, float(np.max(frames)) + 5))
    ax.set_ylim(-3, 108)
    ax.set_xlabel("Frames Learned")
    ax.set_ylabel("Rate (%)")
    ax.set_title("Active ML Online Learning Convergence Over 0–200 Frames")
    ax.grid(True, linestyle="--", alpha=0.4, zorder=0)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.legend(loc="center right", frameon=True, framealpha=0.95)

    out = figures_path / "04_online_learning_convergence.png"
    fig.savefig(out, dpi=300)
    plt.close(fig)
    return out


def plot_latency_cdf(results_path: Path, figures_path: Path) -> Path:
    df = pd.read_csv(results_path / "raw_trials.csv")
    summary_file = results_path / "summary_tables.json"
    summary = json.loads(summary_file.read_text()) if summary_file.exists() else {}
    modes_summary = summary.get("modes", {})

    fig, ax = plt.subplots(figsize=(9.5, 4.8))
    cdf_modes = ["unprotected", "fsm", "ml"]
    callout_lines = []

    for mode in cdf_modes:
        vals = df.loc[df["mode"] == mode, "proc_latency_us"].dropna().to_numpy(dtype=float)
        vals = vals[vals > 0]
        if len(vals) == 0:
            continue
        sorted_v = np.sort(vals)
        y = np.arange(1, len(sorted_v) + 1) / float(len(sorted_v))
        ax.plot(
            sorted_v,
            y,
            linewidth=2.0,
            color=MODE_COLORS[mode],
            label=MODE_LABELS[mode],
            zorder=3,
        )

        mstat = modes_summary.get(mode, {})
        p50 = float(mstat.get("latency_p50_us", np.percentile(sorted_v, 50)))
        p95 = float(mstat.get("latency_p95_us", np.percentile(sorted_v, 95)))
        p99 = float(mstat.get("latency_p99_us", np.percentile(sorted_v, 99)))
        callout_lines.append(
            f"{MODE_LABELS[mode]:11s}  P50={p50:6.1f}  P95={p95:6.1f}  P99={p99:6.1f} µs"
        )

        for q, marker in [(0.50, "o"), (0.95, "^"), (0.99, "D")]:
            qv = float(np.percentile(sorted_v, q * 100.0))
            ax.scatter([qv], [q], color=MODE_COLORS[mode], marker=marker, s=36, zorder=5)

    if callout_lines:
        ax.text(
            0.98,
            0.06,
            "\n".join(callout_lines),
            transform=ax.transAxes,
            ha="right",
            va="bottom",
            family="monospace",
            fontsize=8.2,
            bbox=dict(boxstyle="round,pad=0.4", facecolor="#f8fafc", edgecolor="#94a3b8", alpha=0.95),
        )

    ax.set_xscale("log")
    ax.set_ylim(0.0, 1.03)
    ax.set_xlabel("Per-Frame Processing Latency (µs, log scale)")
    ax.set_ylabel("Cumulative Probability (CDF)")
    ax.set_title("Per-Frame Processing Latency CDF (P50 / P95 / P99 Callouts)")
    ax.grid(True, which="both", linestyle="--", alpha=0.35, zorder=0)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.legend(loc="upper left", frameon=True, framealpha=0.95)

    out = figures_path / "05_latency_cdf.png"
    fig.savefig(out, dpi=300)
    plt.close(fig)
    return out


def plot_confusion_and_roc(results_path: Path, figures_path: Path) -> Path:
    summary = json.loads((results_path / "summary_tables.json").read_text())
    ml_cls = summary["ml_classification"]

    roc_fpr = np.asarray(ml_cls["roc_fpr"], dtype=float)
    roc_tpr = np.asarray(ml_cls["roc_tpr"], dtype=float)
    auroc = float(ml_cls["auroc"])
    precision = float(ml_cls.get("precision", 0.0))
    recall = float(ml_cls.get("recall", 0.0))
    f1 = float(ml_cls.get("f1", 0.0))

    labels = ml_cls["class_labels"]
    cm_raw = np.asarray(ml_cls["confusion_matrix"], dtype=float)
    cm_norm = np.asarray(ml_cls["confusion_matrix_norm"], dtype=float)

    fig, (ax_roc, ax_cm) = plt.subplots(1, 2, figsize=(12.0, 4.9))

    # Left panel: ROC curve
    ax_roc.plot(
        roc_fpr,
        roc_tpr,
        color="#059669",
        linewidth=2.2,
        label=f"Active ML (AUROC = {auroc:.3f})",
        zorder=4,
    )
    ax_roc.plot([0, 1], [0, 1], color="#94a3b8", linestyle="--", linewidth=1.2, label="Random Baseline", zorder=2)
    ax_roc.fill_between(roc_fpr, roc_tpr, alpha=0.12, color="#059669", zorder=1)
    ax_roc.text(
        0.96,
        0.08,
        f"Precision: {precision:.3f}\nRecall:    {recall:.3f}\nF1-Score:  {f1:.3f}",
        ha="right",
        va="bottom",
        family="monospace",
        fontsize=8.8,
        bbox=dict(boxstyle="round,pad=0.38", facecolor="#f8fafc", edgecolor="#94a3b8", alpha=0.95),
    )
    ax_roc.set_xlim(-0.02, 1.02)
    ax_roc.set_ylim(-0.02, 1.04)
    ax_roc.set_xlabel("False Positive Rate")
    ax_roc.set_ylabel("True Positive Rate")
    ax_roc.set_title("Active ML ROC Curve")
    ax_roc.grid(True, linestyle="--", alpha=0.4, zorder=0)
    ax_roc.spines["top"].set_visible(False)
    ax_roc.spines["right"].set_visible(False)
    ax_roc.legend(loc="lower right", bbox_to_anchor=(0.98, 0.28), frameon=True, framealpha=0.95)

    # Right panel: Normalized Confusion Matrix
    im = ax_cm.imshow(cm_norm, cmap="Blues", vmin=0.0, vmax=1.0)
    cbar = fig.colorbar(im, ax=ax_cm, fraction=0.046, pad=0.04)
    cbar.set_label("Row-Normalized Proportion", fontsize=9)

    ticks = np.arange(len(labels))
    ax_cm.set_xticks(ticks)
    ax_cm.set_yticks(ticks)
    ax_cm.set_xticklabels(labels, rotation=22, ha="right")
    ax_cm.set_yticklabels(labels)
    ax_cm.set_xlabel("Predicted Class")
    ax_cm.set_ylabel("True Class")
    ax_cm.set_title("Normalized Confusion Matrix")

    for r in range(cm_norm.shape[0]):
        for c in range(cm_norm.shape[1]):
            val = cm_norm[r, c]
            cnt = int(cm_raw[r, c])
            txt_color = "white" if val > 0.55 else "#0f172a"
            ax_cm.text(
                c,
                r,
                f"{val * 100:.1f}%\n({cnt})",
                ha="center",
                va="center",
                fontsize=8.2,
                fontweight="bold" if r == c else "normal",
                color=txt_color,
            )

    fig.tight_layout(pad=1.8)
    out = figures_path / "06_ml_confusion_roc.png"
    fig.savefig(out, dpi=300)
    plt.close(fig)
    return out


def generate_all_figures(results_dir: str = "results") -> list[Path]:
    _configure_style()
    results_path = Path(results_dir)
    figures_path = results_path / "figures"
    figures_path.mkdir(parents=True, exist_ok=True)

    outputs = [
        plot_mode_comparison(results_path, figures_path),
        plot_ml_timeline(results_path, figures_path),
        plot_convergence_curve(results_path, figures_path),
        plot_latency_cdf(results_path, figures_path),
        plot_confusion_and_roc(results_path, figures_path),
    ]
    return outputs


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate 300 DPI evaluation figures.")
    parser.add_argument("--results-dir", default="results", help="Directory containing evaluation CSV/JSON files.")
    args = parser.parse_args()
    outputs = generate_all_figures(results_dir=args.results_dir)
    for path in outputs:
        print(f"Generated {path}")


if __name__ == "__main__":
    main()

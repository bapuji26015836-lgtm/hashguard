"""Forensic data analysis and matplotlib/numpy chart generation for hashguard."""

from __future__ import annotations

from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any

from hashguard.core.reporter import build_macb_timeline
from hashguard.core.storage import ForensicStore


def generate_forensic_charts(
    store: ForensicStore,
    out_dir: Path | str = "charts",
    baseline_id: str | None = None,
    scan_id: str | None = None,
) -> list[Path]:
    """Generate 3 forensic PNG charts using matplotlib + numpy from baseline & scan data."""
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import numpy as np

    loaded = store.get_baseline(baseline_id)
    if not loaded:
        raise ValueError("No baseline found in store. Run 'init' or 'demo' first.")
    meta, records = loaded
    scan = store.get_scan(scan_id)

    dest = Path(out_dir)
    dest.mkdir(parents=True, exist_ok=True)
    generated: list[Path] = []

    plt.style.use("dark_background")

    # ------------------------------------------------------------------
    # Chart 1: MACB Forensic Activity Timeline (Files vs. Timestamp + M/A/C/B)
    # ------------------------------------------------------------------
    events = build_macb_timeline(records)
    fig, ax = plt.subplots(figsize=(9.5, 4.5), dpi=150)
    if events:
        file_names = sorted({ev["rel_path"] for ev in events})
        y_map = {name: idx for idx, name in enumerate(file_names)}
        code_styles = {
            "M": ("#ef4444", "o", "Modified (M)"),
            "A": ("#38bdf8", "s", "Accessed (A)"),
            "C": ("#f59e0b", "^", "Changed (C)"),
            "B": ("#10b981", "D", "Born (B)"),
        }
        plotted_labels: set[str] = set()
        for ev in events:
            try:
                dt = datetime.fromisoformat(ev["timestamp"])
            except ValueError:
                continue
            y_val = y_map[ev["rel_path"]]
            for code in ev["macb"]:
                if code == ".":
                    continue
                color, marker, label = code_styles[code]
                lbl = label if label not in plotted_labels else None
                if lbl:
                    plotted_labels.add(label)
                ax.scatter(dt, y_val, c=color, marker=marker, s=70, alpha=0.9, label=lbl)

        # Also overlay any timestomp rollback timestamps from scan findings
        for f in (scan.get("findings", []) if scan else []):
            if f.get("finding_type") == "TIMESTOMP_DETECTED":
                live_m = f.get("details", {}).get("live_mtime")
                rp = f.get("rel_path", "")
                if live_m and rp in y_map:
                    try:
                        dt_ts = datetime.fromisoformat(live_m)
                        lbl = "Timestomp Rollback" if "Timestomp Rollback" not in plotted_labels else None
                        if lbl:
                            plotted_labels.add("Timestomp Rollback")
                        ax.scatter(dt_ts, y_map[rp], c="#f43f5e", marker="X", s=130, zorder=5, label=lbl)
                    except ValueError:
                        pass

        ax.set_yticks(np.arange(len(file_names)))
        ax.set_yticklabels([Path(p).name for p in file_names], fontsize=8.5)
        ax.invert_yaxis()
        ax.legend(loc="best", fontsize=8)
    ax.set_title(f"Chart 1: MACB Forensic Activity Timeline ({meta['name']})", fontsize=11, fontweight="bold")
    ax.set_xlabel("UTC Timestamp")
    ax.grid(alpha=0.25)
    fig.autofmt_xdate(rotation=25)
    fig.tight_layout()
    c1 = dest / "chart1_macb_timeline.png"
    fig.savefig(c1)
    plt.close(fig)
    generated.append(c1)

    # ------------------------------------------------------------------
    # Chart 2: Tamper Findings by Severity & Finding Type
    # ------------------------------------------------------------------
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10, 4.5), dpi=150)
    findings: list[dict[str, Any]] = scan.get("findings", []) if scan else []

    sev_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    sev_colors = ["#ef4444", "#f97316", "#f59e0b", "#38bdf8", "#94a3b8"]
    sev_counts = Counter(f.get("severity", "INFO") for f in findings)
    sev_vals = np.array([sev_counts.get(s, 0) for s in sev_order], dtype=float)
    y_pos = np.arange(len(sev_order))
    ax1.barh(y_pos, sev_vals, color=sev_colors)
    ax1.set_yticks(y_pos)
    ax1.set_yticklabels(sev_order, fontsize=9)
    ax1.invert_yaxis()
    ax1.set_xlabel("Count")
    ax1.set_title("Findings by Severity", fontsize=10, fontweight="bold")
    ax1.grid(axis="x", alpha=0.25)
    for i, v in enumerate(sev_vals):
        ax1.text(v + 0.08, i, f"{int(v)}", va="center", fontsize=8)

    type_counts = Counter(f.get("finding_type", "UNKNOWN") for f in findings)
    if type_counts:
        top_types = type_counts.most_common(8)
        t_labels = [t[0] for t in top_types]
        t_vals = np.array([t[1] for t in top_types], dtype=float)
        ty = np.arange(len(t_labels))
        ax2.barh(ty, t_vals, color="#22d3ee")
        ax2.set_yticks(ty)
        ax2.set_yticklabels(t_labels, fontsize=8)
        ax2.invert_yaxis()
        for i, v in enumerate(t_vals):
            ax2.text(v + 0.08, i, f"{int(v)}", va="center", fontsize=8)
    else:
        ax2.text(0.5, 0.5, "Zero Tamper Findings\n(Baseline Clean)", ha="center", va="center", fontsize=10, color="#10b981")
    ax2.set_xlabel("Occurrences")
    ax2.set_title("Tamper Breakdown by Category", fontsize=10, fontweight="bold")
    ax2.grid(axis="x", alpha=0.25)
    fig.suptitle("Chart 2: Tamper Detection Severity & Category Analysis", fontsize=11, fontweight="bold")
    fig.tight_layout()
    c2 = dest / "chart2_tamper_breakdown.png"
    fig.savefig(c2)
    plt.close(fig)
    generated.append(c2)

    # ------------------------------------------------------------------
    # Chart 3: File Entropy vs. Size Anomaly & Risk Heatmap Matrix
    # ------------------------------------------------------------------
    fig, (ax_scat, ax_heat) = plt.subplots(1, 2, figsize=(10.5, 4.5), dpi=150)
    live_entropy_override: dict[str, tuple[int, float]] = {}
    for f in findings:
        rp = f.get("rel_path", "")
        det = f.get("details", {})
        if f.get("finding_type") == "ENTROPY_ANOMALY" and "live_entropy" in det:
            prev_sz = live_entropy_override.get(rp, (1024, 0.0))[0]
            live_entropy_override[rp] = (prev_sz, float(det["live_entropy"]))
        elif f.get("finding_type") == "CONTENT_MODIFIED" and "live_size" in det:
            prev_ent = live_entropy_override.get(rp, (0, 0.0))[1]
            live_entropy_override[rp] = (int(det["live_size"]), prev_ent)

    sizes_list: list[float] = []
    ent_list: list[float] = []
    for r in records:
        if r.rel_path in live_entropy_override:
            ov_sz, ov_ent = live_entropy_override[r.rel_path]
            sizes_list.append(max(1.0, float(ov_sz or r.size)))
            ent_list.append(ov_ent if ov_ent > 0 else r.entropy)
        else:
            sizes_list.append(max(1.0, float(r.size)))
            ent_list.append(r.entropy)

    sizes = np.array(sizes_list, dtype=float)
    entropies = np.array(ent_list, dtype=float)
    flagged_paths = {f.get("rel_path") for f in findings}
    is_flagged = np.array([r.rel_path in flagged_paths for r in records], dtype=bool)

    if np.any(~is_flagged):
        ax_scat.scatter(
            np.log10(sizes[~is_flagged]),
            entropies[~is_flagged],
            c="#10b981",
            s=55,
            alpha=0.85,
            label="Baseline Clean",
        )
    if np.any(is_flagged):
        ax_scat.scatter(
            np.log10(sizes[is_flagged]),
            entropies[is_flagged],
            c="#ef4444",
            s=80,
            marker="^",
            label="Tamper / Flagged",
        )
    ax_scat.axhline(7.2, color="#f59e0b", linestyle="--", linewidth=1.2, label="High-Entropy Threshold (7.2)")
    ax_scat.set_xlabel("log10(File Size in Bytes)")
    ax_scat.set_ylabel("Shannon Entropy (bits/byte)")
    ax_scat.set_ylim(0, 8.3)
    ax_scat.set_title("Entropy vs. Size Anomaly Map", fontsize=10, fontweight="bold")
    ax_scat.grid(alpha=0.25)
    ax_scat.legend(loc="lower right", fontsize=7.5)

    # Build a File x Forensic-Signal heatmap matrix for top files
    categories = ["CONTENT", "TIMESTOMP", "MASQUERADE", "ENTROPY", "RULE_MATCH", "DELETED/MOVED"]
    top_files = sorted({r.rel_path for r in records[:10]} | {f.get("rel_path", "") for f in findings if f.get("rel_path")})
    top_files = [p for p in top_files if p and not p.startswith("<")][:8]
    matrix = np.zeros((max(1, len(top_files)), len(categories)), dtype=float)
    sev_weight = {"CRITICAL": 4.0, "HIGH": 3.0, "MEDIUM": 2.0, "LOW": 1.0, "INFO": 0.5}
    for f in findings:
        rp = f.get("rel_path", "")
        if rp not in top_files:
            continue
        r_idx = top_files.index(rp)
        ft = f.get("finding_type", "")
        w = sev_weight.get(f.get("severity", "INFO"), 1.0)
        if ft == "CONTENT_MODIFIED":
            matrix[r_idx, 0] = w
        elif ft == "TIMESTOMP_DETECTED":
            matrix[r_idx, 1] = w
        elif ft == "MASQUERADE_DETECTED":
            matrix[r_idx, 2] = w
        elif ft == "ENTROPY_ANOMALY":
            matrix[r_idx, 3] = w
        elif ft == "RULE_MATCH":
            matrix[r_idx, 4] = w
        elif ft in ("FILE_DELETED", "FILE_RENAMED", "FILE_CREATED"):
            matrix[r_idx, 5] = max(matrix[r_idx, 5], w)

    im = ax_heat.imshow(matrix, cmap="inferno", aspect="auto", vmin=0, vmax=4)
    ax_heat.set_xticks(np.arange(len(categories)))
    ax_heat.set_xticklabels(categories, rotation=30, ha="right", fontsize=7.5)
    ax_heat.set_yticks(np.arange(len(top_files)))
    ax_heat.set_yticklabels([Path(p).name for p in top_files], fontsize=8)
    ax_heat.set_title("File vs. Forensic Signal Heatmap", fontsize=10, fontweight="bold")
    fig.colorbar(im, ax=ax_heat, fraction=0.046, pad=0.04, label="Severity Score")

    fig.suptitle("Chart 3: Shannon Entropy & Forensic Tamper Heatmap", fontsize=11, fontweight="bold")
    fig.tight_layout()
    c3 = dest / "chart3_entropy_heatmap.png"
    fig.savefig(c3)
    plt.close(fig)
    generated.append(c3)

    return generated

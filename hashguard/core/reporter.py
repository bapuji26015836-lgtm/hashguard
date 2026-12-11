"""Forensic timeline builder and JSON / CSV / HTML report generators."""

from __future__ import annotations

import csv
import html
import io
import json
from pathlib import Path
from typing import Any

from hashguard.core.forensics import ns_to_iso
from hashguard.core.models import FileRecord
from hashguard.core.storage import ForensicStore


def build_macb_timeline(records: list[FileRecord]) -> list[dict[str, Any]]:
    """Construct a chronological MACB (Modified, Accessed, Changed, Born) forensic timeline."""
    events: list[dict[str, Any]] = []
    for rec in records:
        ts = rec.timestamps
        macb_pairs = [
            ("M", "Modified", ts.mtime_ns),
            ("A", "Accessed", ts.atime_ns),
            ("C", "Metadata Changed", ts.ctime_ns),
            ("B", "Born / Created", ts.birthtime_ns),
        ]
        # Group identical timestamps on the same file into a single MACB mask (e.g. MACB)
        by_ns: dict[int, list[str]] = {}
        for code, _, val in macb_pairs:
            if val is not None:
                by_ns.setdefault(val, []).append(code)

        for ns_val, codes in by_ns.items():
            mask = "".join(c if c in codes else "." for c in ["M", "A", "C", "B"])
            events.append(
                {
                    "timestamp_ns": ns_val,
                    "timestamp": ns_to_iso(ns_val) or "",
                    "macb": mask,
                    "rel_path": rec.rel_path,
                    "size": rec.size,
                    "sha256": rec.sha256,
                    "entropy": rec.entropy,
                    "magic_type": rec.magic_type or "-",
                    "timestomp_flags": rec.timestomp_indicators,
                }
            )

    events.sort(key=lambda e: e["timestamp_ns"], reverse=True)
    return events


def export_timeline_csv(events: list[dict[str, Any]]) -> str:
    """Render MACB timeline events as forensic CSV."""
    buf = io.StringIO()
    writer = csv.DictWriter(
        buf,
        fieldnames=[
            "timestamp",
            "macb",
            "rel_path",
            "size",
            "sha256",
            "entropy",
            "magic_type",
            "timestomp_flags",
        ],
    )
    writer.writeheader()
    for ev in events:
        row = dict(ev)
        row.pop("timestamp_ns", None)
        row["timestomp_flags"] = "; ".join(ev.get("timestomp_flags", []))
        writer.writerow(row)
    return buf.getvalue()


def export_scan_json(scan_summary: dict[str, Any]) -> str:
    """Serialize scan summary as pretty JSON."""
    return json.dumps(scan_summary, indent=2)


def export_scan_csv(scan_summary: dict[str, Any]) -> str:
    """Render tamper findings as CSV."""
    buf = io.StringIO()
    writer = csv.DictWriter(
        buf,
        fieldnames=[
            "finding_id",
            "detected_at",
            "severity",
            "finding_type",
            "rel_path",
            "summary",
            "details",
        ],
    )
    writer.writeheader()
    for f in scan_summary.get("findings", []):
        writer.writerow(
            {
                "finding_id": f["finding_id"],
                "detected_at": f["detected_at"],
                "severity": f["severity"],
                "finding_type": f["finding_type"],
                "rel_path": f["rel_path"],
                "summary": f["summary"],
                "details": json.dumps(f.get("details", {})),
            }
        )
    return buf.getvalue()


def export_scan_html(
    scan_summary: dict[str, Any],
    chain_status: tuple[bool, int, str | None] | None = None,
) -> str:
    """Render a self-contained forensic HTML report for investigators."""
    findings = scan_summary.get("findings", [])
    sev_counts = scan_summary.get("severity_counts", {})
    status = scan_summary.get("status", "UNKNOWN")
    status_color = "#10b981" if status == "INTEGRITY_VERIFIED" else "#ef4444"
    chain_ok = chain_status[0] if chain_status else scan_summary.get("chain_valid", True)
    chain_count = chain_status[1] if chain_status else "-"

    rows_html = []
    for f in findings:
        sev = html.escape(str(f.get("severity", "INFO")))
        sev_cls = sev.lower()
        details_pretty = html.escape(json.dumps(f.get("details", {}), indent=2))
        rows_html.append(
            f"""
            <tr>
              <td><span class="badge badge-{sev_cls}">{sev}</span></td>
              <td><code>{html.escape(str(f.get("finding_type", "")))}</code></td>
              <td><code>{html.escape(str(f.get("rel_path", "")))}</code></td>
              <td>{html.escape(str(f.get("summary", "")))}</td>
              <td><details><summary>Forensic Details</summary><pre>{details_pretty}</pre></details></td>
            </tr>
            """
        )

    findings_table = (
        "\n".join(rows_html)
        if rows_html
        else '<tr><td colspan="5" style="text-align:center;color:#94a3b8;">No tamper indicators detected. Baseline integrity verified.</td></tr>'
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>hashguard Forensic Report — {html.escape(str(scan_summary.get("scan_id", "")))}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, monospace; background:#0b1120; color:#e2e8f0; margin:0; padding:32px; }}
  .container {{ max-width:1200px; margin:0 auto; }}
  .header {{ display:flex; justify-content:space-between; align-items:center; border-bottom:1px solid #1e293b; padding-bottom:16px; margin-bottom:24px; }}
  .brand {{ font-size:24px; font-weight:700; color:#38bdf8; letter-spacing:0.5px; }}
  .subtitle {{ color:#94a3b8; font-size:13px; margin-top:4px; }}
  .status-pill {{ padding:8px 16px; border-radius:999px; font-weight:700; font-size:13px; background:{status_color}22; color:{status_color}; border:1px solid {status_color}; }}
  .grid {{ display:grid; grid-template-columns:repeat(auto-fit, minmax(180px, 1fr)); gap:16px; margin-bottom:24px; }}
  .card {{ background:#111827; border:1px solid #1e293b; border-radius:10px; padding:16px; }}
  .card-label {{ font-size:11px; text-transform:uppercase; color:#94a3b8; letter-spacing:0.8px; }}
  .card-val {{ font-size:22px; font-weight:700; margin-top:6px; color:#f8fafc; }}
  table {{ width:100%; border-collapse:collapse; background:#111827; border:1px solid #1e293b; border-radius:10px; overflow:hidden; }}
  th, td {{ text-align:left; padding:12px 14px; border-bottom:1px solid #1e293b; vertical-align:top; font-size:13px; }}
  th {{ background:#0f172a; color:#94a3b8; text-transform:uppercase; font-size:11px; letter-spacing:0.6px; }}
  code {{ color:#7dd3fc; background:#0f172a; padding:2px 6px; border-radius:4px; }}
  pre {{ background:#020617; padding:10px; border-radius:6px; overflow-x:auto; font-size:11px; color:#cbd5e1; max-width:420px; }}
  .badge {{ padding:3px 8px; border-radius:4px; font-size:11px; font-weight:700; }}
  .badge-critical {{ background:#7f1d1d; color:#fecaca; }}
  .badge-high {{ background:#7c2d12; color:#fed7aa; }}
  .badge-medium {{ background:#713f12; color:#fef08a; }}
  .badge-low {{ background:#1e3a8a; color:#bfdbfe; }}
  .badge-info {{ background:#1e293b; color:#cbd5e1; }}
</style>
</head>
<body>
<div class="container">
  <div class="header">
    <div>
      <div class="brand">hashguard // File System Forensics Report</div>
      <div class="subtitle">File Integrity Monitoring &amp; Tamper Detection — Scan {html.escape(str(scan_summary.get("scan_id", "")))}</div>
    </div>
    <div class="status-pill">{html.escape(status)}</div>
  </div>
  <div class="grid">
    <div class="card"><div class="card-label">Baseline</div><div class="card-val" style="font-size:15px;">{html.escape(str(scan_summary.get("baseline_name", "")))}</div></div>
    <div class="card"><div class="card-label">Files Verified Clean</div><div class="card-val">{scan_summary.get("verified_clean", 0)} / {scan_summary.get("total_baseline_files", 0)}</div></div>
    <div class="card"><div class="card-label">Critical / High</div><div class="card-val" style="color:#f87171;">{sev_counts.get("CRITICAL", 0)} / {sev_counts.get("HIGH", 0)}</div></div>
    <div class="card"><div class="card-label">Evidence Custody</div><div class="card-val" style="font-size:15px;">HMAC: {"VALID" if scan_summary.get("baseline_hmac_valid") else "FAILED"} | Chain: {"VALID" if chain_ok else "FAILED"} ({chain_count})</div></div>
    <div class="card"><div class="card-label">Scan Duration</div><div class="card-val">{scan_summary.get("duration_ms", 0)} ms</div></div>
  </div>
  <div class="card" style="margin-bottom:20px;">
    <div class="card-label">Target Scope</div>
    <div style="margin-top:6px;"><code>{html.escape(str(scan_summary.get("root_path", "")))}</code> &bull; Finished {html.escape(str(scan_summary.get("finished_at", "")))}</div>
  </div>
  <table>
    <thead>
      <tr><th>Severity</th><th>Finding Type</th><th>Path</th><th>Summary</th><th>Evidence</th></tr>
    </thead>
    <tbody>
      {findings_table}
    </tbody>
  </table>
</div>
</body>
</html>
"""


def write_report(
    store: ForensicStore,
    fmt: str,
    out_path: Path | str | None = None,
    scan_id: str | None = None,
) -> tuple[str, Path | None]:
    """Generate a report in json, csv, or html format and optionally write to disk."""
    scan = store.get_scan(scan_id)
    if scan is None:
        raise ValueError("No scan results found in store. Run 'hashguard scan' first.")

    fmt_lower = fmt.lower()
    if fmt_lower == "json":
        content = export_scan_json(scan)
    elif fmt_lower == "csv":
        content = export_scan_csv(scan)
    elif fmt_lower == "html":
        chain = store.verify_audit_chain()
        content = export_scan_html(scan, chain_status=chain)
    else:
        raise ValueError(f"Unsupported report format: {fmt}. Use json, csv, or html.")

    dest: Path | None = None
    if out_path:
        dest = Path(out_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(content, encoding="utf-8")

    return content, dest

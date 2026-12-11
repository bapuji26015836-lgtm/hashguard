"""Continuous real-time file integrity monitoring loop with forensic alert deduplication."""

from __future__ import annotations

import json
import signal
import time
from pathlib import Path
from typing import Callable

from hashguard.core.models import ScanSummary, TamperFinding
from hashguard.core.scanner import run_integrity_scan
from hashguard.core.storage import ForensicStore


def _finding_fingerprint(f: TamperFinding) -> str:
    return f"{f.finding_type.value}|{f.rel_path}|{f.summary}"


def watch_directory(
    store: ForensicStore,
    target_path: Path | str | None = None,
    baseline_id: str | None = None,
    interval_sec: float = 2.0,
    max_cycles: int | None = None,
    alert_log_path: Path | str | None = None,
    on_findings: Callable[[ScanSummary, list[TamperFinding]], None] | None = None,
    on_cycle: Callable[[int, ScanSummary], None] | None = None,
) -> list[ScanSummary]:
    """Poll target_path against baseline periodically and emit newly observed tamper events."""
    seen_fingerprints: set[str] = set()
    summaries: list[ScanSummary] = []
    stop_requested = False

    def _handle_sig(_signum: int, _frame: object) -> None:
        nonlocal stop_requested
        stop_requested = True

    old_sigint = signal.getsignal(signal.SIGINT)
    try:
        signal.signal(signal.SIGINT, _handle_sig)
    except ValueError:
        # Running inside a non-main thread
        pass

    alert_file = Path(alert_log_path) if alert_log_path else None
    if alert_file:
        alert_file.parent.mkdir(parents=True, exist_ok=True)

    cycle = 0
    try:
        while not stop_requested:
            cycle += 1
            summary = run_integrity_scan(
                store=store,
                target_path=target_path,
                baseline_id=baseline_id,
                persist=False,
            )
            new_findings: list[TamperFinding] = []
            current_fps: set[str] = set()
            for f in summary.findings:
                fp = _finding_fingerprint(f)
                current_fps.add(fp)
                if fp not in seen_fingerprints:
                    new_findings.append(f)

            seen_fingerprints = current_fps
            if new_findings:
                store.save_scan(summary)
                if alert_file:
                    with alert_file.open("a", encoding="utf-8") as af:
                        for nf in new_findings:
                            af.write(json.dumps(nf.to_dict()) + "\n")
                if on_findings:
                    on_findings(summary, new_findings)

            summaries.append(summary)
            if on_cycle:
                on_cycle(cycle, summary)

            if max_cycles is not None and cycle >= max_cycles:
                break

            time.sleep(max(0.1, interval_sec))
    finally:
        try:
            signal.signal(signal.SIGINT, old_sigint)
        except ValueError:
            pass

    return summaries

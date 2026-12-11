"""Interactive terminal menu entry point for hashguard (File Integrity Monitoring & Tamper Detection)."""

from __future__ import annotations

import hashlib
import os
import sys
from pathlib import Path

from hashguard import __app_name__, __domain__, __title__, __version__
from hashguard.cli import cmd_demo
from hashguard.core.charts import generate_forensic_charts
from hashguard.core.forensics import capture_file_record, ns_to_iso
from hashguard.core.reporter import build_macb_timeline, write_report
from hashguard.core.rules import RuleEngine
from hashguard.core.scanner import create_baseline, run_integrity_scan, walk_target_files
from hashguard.core.storage import DEFAULT_DB_PATH, ForensicStore


def _prompt_nonempty(label: str, default: str | None = None) -> str:
    suffix = f" [{default}]" if default else ""
    while True:
        val = input(f"{label}{suffix}: ").strip()
        if val:
            return val
        if default is not None:
            return default
        print("  [!] Input cannot be empty. Please try again.")


def _print_menu() -> None:
    print("\n" + "=" * 66)
    print(f"  {__app_name__} v{__version__} — {__title__}")
    print(f"  Domain: {__domain__}")
    print("=" * 66)
    print("  1. Seal cryptographic baseline (init)")
    print("  2. Verify integrity & detect tampering (scan)")
    print("  3. Deep forensic inspect of a single file")
    print("  4. Standalone YARA / IOC rule hunt")
    print("  5. View MACB forensic timeline")
    print("  6. Generate forensic charts (PNG via matplotlib + numpy)")
    print("  7. Export HTML / CSV / JSON forensic report")
    print("  8. Verify HMAC seals & hash-chained custody ledger")
    print("  9. Run isolated 6-attack tamper detection demo")
    print("  0. Exit")
    print("-" * 66)


def run_interactive_menu(db_path: Path | None = None) -> int:
    """Run the interactive terminal main menu with graceful forensic error handling."""
    store = ForensicStore(db_path=db_path or DEFAULT_DB_PATH)

    while True:
        _print_menu()
        choice = input("Select an option (0-9): ").strip()

        try:
            if choice == "0":
                print("Exiting hashguard. Stay vigilant.")
                return 0

            elif choice == "1":
                target = _prompt_nonempty("Target directory or file path")
                name = input("Optional baseline name (Enter for auto): ").strip() or None
                meta = create_baseline(store, target, name=name)
                print(
                    f"\n[OK] Baseline '{meta['name']}' ({meta['baseline_id']}) sealed: "
                    f"{meta['file_count']} file(s), HMAC={meta['manifest_hmac'][:20]}..."
                )

            elif choice == "2":
                target = input("Target path (Enter to use baseline root): ").strip() or None
                summary = run_integrity_scan(store, target_path=target)
                print(
                    f"\n[{summary.status}] Scan {summary.scan_id}: "
                    f"{summary.verified_clean}/{summary.total_baseline_files} clean, "
                    f"{len(summary.findings)} finding(s) in {summary.duration_ms:.1f} ms"
                )
                for f in summary.findings:
                    print(f"  [{f.severity.value:<8}] {f.finding_type.value:<20} {f.rel_path} — {f.summary}")

            elif choice == "3":
                fpath_str = _prompt_nonempty("File path to inspect")
                fpath = Path(fpath_str).expanduser().resolve()
                if not fpath.is_file():
                    raise FileNotFoundError(f"Evidence file not found: {fpath}")
                rec = capture_file_record(fpath, fpath.parent)
                matches = RuleEngine.with_builtin().scan_file(fpath)
                print(f"\nFile      : {rec.abs_path}")
                print(f"Size      : {rec.size} B | Entropy: {rec.entropy:.4f} bits/byte")
                print(f"SHA-256   : {rec.sha256}")
                print(f"BLAKE2b   : {rec.blake2b}")
                print(f"Magic     : {rec.magic_type or 'Plain/Unknown'} (Masquerade={rec.magic_mismatch})")
                print(f"Modified  : {ns_to_iso(rec.timestamps.mtime_ns)}")
                print(f"Created   : {ns_to_iso(rec.timestamps.birthtime_ns)}")
                print(f"Timestomp : {rec.timestomp_indicators or 'None'}")
                print(f"IOC Hits  : {[m.rule_name for m in matches] or 'None'}")

            elif choice == "4":
                target = _prompt_nonempty("Directory or file to hunt for YARA/IOC rules")
                tpath = Path(target).expanduser().resolve()
                if not tpath.exists():
                    raise FileNotFoundError(f"Target path not found: {tpath}")
                engine = RuleEngine.with_builtin()
                files, _ = walk_target_files(tpath)
                total_hits = 0
                for fp in files:
                    for m in engine.scan_file(fp):
                        total_hits += 1
                        print(f"  [{m.severity.value:<8}] {m.rule_name} -> {fp}")
                if total_hits == 0:
                    print(f"\n[OK] Scanned {len(files)} file(s): zero IOC rule matches.")

            elif choice == "5":
                loaded = store.get_baseline()
                if not loaded:
                    raise ValueError("No baseline found. Run option 1 first.")
                _, records = loaded
                events = build_macb_timeline(records)
                print(f"\nMACB Forensic Timeline ({len(events)} events, showing top 15):")
                for ev in events[:15]:
                    print(f"  {ev['timestamp']:<32} {ev['macb']} {ev['size']:>8} B  {ev['rel_path']}")

            elif choice == "6":
                out_dir = _prompt_nonempty("Output directory for PNG charts", default="charts")
                paths = generate_forensic_charts(store, out_dir=out_dir)
                print("\n[OK] Generated forensic charts:")
                for p in paths:
                    print(f"  - {p}")

            elif choice == "7":
                fmt = _prompt_nonempty("Report format (html/csv/json)", default="html").lower()
                out_file = _prompt_nonempty("Output file path", default=f"forensic_report.{fmt}")
                _, dest = write_report(store, fmt=fmt, out_path=out_file)
                print(f"\n[OK] Saved report to {dest}")

            elif choice == "8":
                chain_ok, total, err = store.verify_audit_chain()
                print(f"\nAudit Chain : {'VALID' if chain_ok else f'TAMPERED ({err})'} ({total} entries)")
                for b in store.list_baselines():
                    loaded = store.get_baseline(b["baseline_id"])
                    hmac_ok = store.verify_baseline_hmac(loaded[0], loaded[1]) if loaded else False
                    print(f"  Baseline {b['baseline_id']} ({b['name']}): HMAC={'VALID' if hmac_ok else 'TAMPERED'}")

            elif choice == "9":
                class _DemoArgs:
                    report_out = None

                cmd_demo(_DemoArgs())  # type: ignore[arg-type]

            else:
                print("  [!] Invalid selection. Choose a number between 0 and 9.")

        except (FileNotFoundError, PermissionError, ValueError, OSError) as exc:
            print(f"\n  [HANDLED ERROR] {type(exc).__name__}: {exc}")
        except KeyboardInterrupt:
            print("\nInterrupted. Returning to menu...")


def main() -> int:
    try:
        return run_interactive_menu()
    except KeyboardInterrupt:
        print("\nExiting hashguard.")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())

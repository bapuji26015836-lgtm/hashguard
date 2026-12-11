"""Command-line interface for hashguard File Integrity Monitoring & Tamper Detection."""

from __future__ import annotations

import argparse
import json
import os
import secrets
import shutil
import sys
import tempfile
import time
from pathlib import Path

from hashguard import __app_name__, __domain__, __title__, __version__
from hashguard.core.charts import generate_forensic_charts
from hashguard.core.forensics import capture_file_record, ns_to_iso
from hashguard.core.monitor import watch_directory
from hashguard.core.reporter import build_macb_timeline, export_timeline_csv, write_report
from hashguard.core.rules import RuleEngine
from hashguard.core.scanner import create_baseline, run_integrity_scan, walk_target_files
from hashguard.core.storage import DEFAULT_DB_PATH, ForensicStore


def _use_color() -> bool:
    return sys.stdout.isatty() and os.environ.get("NO_COLOR") is None


def _c(text: str, code: str) -> str:
    if not _use_color():
        return text
    return f"\033[{code}m{text}\033[0m"


def _sev_badge(sev: str) -> str:
    colors = {
        "CRITICAL": "91;1",
        "HIGH": "31;1",
        "MEDIUM": "33;1",
        "LOW": "36",
        "INFO": "37",
    }
    return _c(f"[{sev:<8}]", colors.get(sev, "37"))


def _print_banner() -> None:
    print(_c(f"{__app_name__} v{__version__}", "36;1") + f" — {__title__} ({__domain__})")


def _store_from_args(args: argparse.Namespace) -> ForensicStore:
    db = getattr(args, "db", None) or DEFAULT_DB_PATH
    key_str = getattr(args, "key", None)
    key_bytes = key_str.encode("utf-8") if key_str else None
    if key_bytes:
        import hashlib

        key_bytes = hashlib.sha256(key_bytes).digest()
    return ForensicStore(db_path=db, custody_key=key_bytes)


def cmd_init(args: argparse.Namespace) -> int:
    store = _store_from_args(args)
    meta = create_baseline(
        store=store,
        target_path=args.path,
        name=args.name,
        exclude_patterns=args.exclude,
    )
    if args.json:
        print(json.dumps(meta, indent=2))
        return 0

    _print_banner()
    print(_c("✓ Baseline sealed successfully", "32;1"))
    print(f"  Baseline ID   : {meta['baseline_id']}")
    print(f"  Name          : {meta['name']}")
    print(f"  Target Path   : {meta['root_path']}")
    print(f"  Files Sealed  : {meta['file_count']}")
    print(f"  Manifest HMAC : {meta['manifest_hmac'][:24]}...")
    print(f"  Forensic DB   : {store.db_path}")
    if meta.get("read_errors"):
        print(_c(f"  Read Warnings : {len(meta['read_errors'])}", "33"))
    return 0


def cmd_scan(args: argparse.Namespace) -> int:
    store = _store_from_args(args)
    engine = None if args.no_rules else RuleEngine.with_builtin(args.rules)
    summary = run_integrity_scan(
        store=store,
        target_path=args.path,
        baseline_id=args.baseline,
        persist=not args.no_save,
        rule_engine=engine,
        enable_rules=not args.no_rules,
        scan_rules_all=args.scan_all_rules,
    )
    if args.json:
        print(json.dumps(summary.to_dict(), indent=2))
        return 0 if not summary.findings else 2

    _print_banner()
    status_color = "32;1" if summary.status == "INTEGRITY_VERIFIED" else "91;1"
    print(f"Scan ID       : {summary.scan_id}")
    print(f"Baseline      : {summary.baseline_name} ({summary.baseline_id})")
    print(f"Target Scope  : {summary.root_path}")
    print(f"Status        : {_c(summary.status, status_color)}")
    print(
        f"Custody Check : HMAC={'VALID' if summary.baseline_hmac_valid else 'FAILED'} | "
        f"AuditChain={'VALID' if summary.chain_valid else 'FAILED'}"
    )
    print(
        f"Files         : {summary.verified_clean}/{summary.total_baseline_files} verified clean "
        f"({summary.total_scanned_files} scanned in {summary.duration_ms:.1f} ms)"
    )

    if not summary.findings:
        print(_c("\n✓ Zero tamper indicators detected.", "32;1"))
        return 0

    print(_c(f"\n! {len(summary.findings)} forensic finding(s) detected:", "33;1"))
    for f in summary.findings:
        print(f"  {_sev_badge(f.severity.value)} {f.finding_type.value:<20} {f.rel_path}")
        print(f"      {f.summary}")
        if f.details.get("changed_chunks"):
            chunks = f.details["changed_chunks"][:5]
            offsets = ", ".join(
                f"#{c['chunk_index']}@{c['offset_start']}-{c['offset_end']}({c['change']})"
                for c in chunks
            )
            print(f"      Localized byte ranges: {offsets}")
    return 2


def cmd_inspect(args: argparse.Namespace) -> int:
    fpath = Path(args.file).resolve()
    if not fpath.is_file():
        print(_c(f"Error: File not found: {fpath}", "31"), file=sys.stderr)
        return 1

    rec = capture_file_record(fpath, fpath.parent)
    engine = RuleEngine.with_builtin(getattr(args, "rules", None))
    rule_matches = [m.to_dict() for m in engine.scan_file(fpath)]
    data = rec.to_dict()
    data["rule_matches"] = rule_matches
    data["timestamps_iso"] = {
        "mtime": ns_to_iso(rec.timestamps.mtime_ns),
        "atime": ns_to_iso(rec.timestamps.atime_ns),
        "ctime": ns_to_iso(rec.timestamps.ctime_ns),
        "birthtime": ns_to_iso(rec.timestamps.birthtime_ns),
    }
    if args.json:
        print(json.dumps(data, indent=2))
        return 0

    _print_banner()
    print(f"File          : {rec.abs_path}")
    print(f"Size          : {rec.size} bytes ({len(rec.chunk_hashes)} chunk(s) @ {rec.chunk_size} B)")
    print(f"SHA-256       : {rec.sha256}")
    print(f"BLAKE2b       : {rec.blake2b}")
    print(f"SHA-512       : {rec.sha512[:48]}...")
    print(f"Entropy       : {rec.entropy:.4f} bits/byte")
    print(f"Magic Type    : {rec.magic_type or 'Plain/Unrecognized'} (Masquerade={rec.magic_mismatch})")
    print(f"Mode / Inode  : {oct(rec.mode)} / inode={rec.inode} / nlink={rec.nlink}")
    if rec.win_attributes:
        print(f"Win Attrs     : {', '.join(rec.win_attributes)}")
    if rec.ads_streams:
        print(_c(f"NTFS ADS      : {rec.ads_streams}", "33;1"))
    print("MACB Timestamps:")
    for k, v in data["timestamps_iso"].items():
        print(f"  {k:<10}  : {v}")
    if rec.timestomp_indicators:
        print(_c(f"Timestomp Flags: {', '.join(rec.timestomp_indicators)}", "91;1"))
    else:
        print(_c("Timestomp Flags: None detected", "32"))
    if rule_matches:
        print(_c(f"YARA/IOC Matches ({len(rule_matches)}):", "91;1"))
        for rm in rule_matches:
            ids = ", ".join(s["identifier"] for s in rm["matched_strings"])
            print(f"  {_sev_badge(rm['severity'])} {rm['rule_name']} ({ids})")
    else:
        print(_c("YARA/IOC Matches: None", "32"))
    return 0


def cmd_watch(args: argparse.Namespace) -> int:
    store = _store_from_args(args)
    _print_banner()
    print(f"Starting continuous integrity monitor (interval={args.interval}s). Press Ctrl+C to stop.")

    def _on_findings(summary, new_findings):
        print(_c(f"\n[{summary.finished_at}] ALERT: {len(new_findings)} new tamper event(s):", "91;1"))
        for f in new_findings:
            print(f"  {_sev_badge(f.severity.value)} {f.finding_type.value} -> {f.rel_path}: {f.summary}")

    def _on_cycle(cycle: int, summary) -> None:
        if not summary.findings and cycle == 1:
            print(_c(f"[{summary.finished_at}] Baseline verified clean ({summary.verified_clean} files). Watching...", "32"))

    watch_directory(
        store=store,
        target_path=args.path,
        baseline_id=args.baseline,
        interval_sec=args.interval,
        max_cycles=args.cycles,
        alert_log_path=args.alert_log,
        on_findings=_on_findings,
        on_cycle=_on_cycle,
    )
    return 0


def cmd_timeline(args: argparse.Namespace) -> int:
    store = _store_from_args(args)
    loaded = store.get_baseline(args.baseline)
    if not loaded:
        print(_c("No baseline found.", "31"), file=sys.stderr)
        return 1
    _, records = loaded
    events = build_macb_timeline(records)
    if args.format == "csv":
        output = export_timeline_csv(events)
        if args.out:
            Path(args.out).write_text(output, encoding="utf-8")
            print(f"Timeline written to {args.out}")
        else:
            print(output)
        return 0

    if args.format == "json":
        output = json.dumps(events, indent=2)
        if args.out:
            Path(args.out).write_text(output, encoding="utf-8")
            print(f"Timeline written to {args.out}")
        else:
            print(output)
        return 0

    _print_banner()
    print(f"MACB Forensic Timeline ({len(events)} events):")
    for ev in events[: args.limit]:
        flags = f"  [{', '.join(ev['timestomp_flags'])}]" if ev["timestomp_flags"] else ""
        print(f"  {ev['timestamp']:<32}  {ev['macb']}  {ev['size']:>9} B  {ev['rel_path']}{flags}")
    return 0


def cmd_verify_chain(args: argparse.Namespace) -> int:
    store = _store_from_args(args)
    chain_ok, total_entries, chain_err = store.verify_audit_chain()
    baselines = store.list_baselines()
    hmac_results = []
    for b in baselines:
        loaded = store.get_baseline(b["baseline_id"])
        if loaded:
            meta, recs = loaded
            ok = store.verify_baseline_hmac(meta, recs)
            hmac_results.append((b["baseline_id"], b["name"], ok))

    if args.json:
        print(
            json.dumps(
                {
                    "audit_chain_valid": chain_ok,
                    "audit_entries": total_entries,
                    "audit_error": chain_err,
                    "baselines": [
                        {"baseline_id": bid, "name": name, "hmac_valid": ok}
                        for bid, name, ok in hmac_results
                    ],
                },
                indent=2,
            )
        )
        return 0 if (chain_ok and all(ok for _, _, ok in hmac_results)) else 2

    _print_banner()
    if chain_ok:
        print(_c(f"✓ Audit ledger chain intact ({total_entries} sealed entries)", "32;1"))
    else:
        print(_c(f"✗ Audit ledger tampered: {chain_err}", "91;1"))

    for bid, name, ok in hmac_results:
        badge = _c("VALID", "32") if ok else _c("TAMPERED", "91;1")
        print(f"  Baseline {bid} ({name}): HMAC {badge}")

    return 0 if (chain_ok and all(ok for _, _, ok in hmac_results)) else 2


def cmd_report(args: argparse.Namespace) -> int:
    store = _store_from_args(args)
    content, dest = write_report(
        store=store,
        fmt=args.format,
        out_path=args.out,
        scan_id=args.scan_id,
    )
    if dest:
        print(f"Forensic report ({args.format}) saved to: {dest}")
    else:
        print(content)
    return 0


def cmd_baselines(args: argparse.Namespace) -> int:
    store = _store_from_args(args)
    baselines = store.list_baselines()
    if args.json:
        print(json.dumps(baselines, indent=2))
        return 0
    _print_banner()
    if not baselines:
        print("No baselines stored yet.")
        return 0
    for b in baselines:
        print(
            f"  {b['baseline_id']}  {b['name']:<24}  files={b['file_count']:<5}  "
            f"created={b['created_at']}  root={b['root_path']}"
        )
    return 0


def cmd_rules(args: argparse.Namespace) -> int:
    engine = RuleEngine.with_builtin(args.rules)
    if args.rules_action == "list":
        payload = [
            {
                "name": r.name,
                "severity": r.severity.value,
                "tags": r.tags,
                "strings": len(r.strings),
                "meta": r.meta,
                "source": r.source,
            }
            for r in engine.rules
        ]
        if args.json:
            print(json.dumps(payload, indent=2))
            return 0
        _print_banner()
        print(f"Loaded {len(payload)} YARA/IOC rule(s):")
        for r in payload:
            tags_str = f" [{', '.join(r['tags'])}]" if r["tags"] else ""
            print(f"  {_sev_badge(r['severity'])} {r['name']}{tags_str} ({r['strings']} string(s)) — {r['meta'].get('description', '')}")
        return 0

    if args.rules_action == "hunt":
        target = Path(args.path).resolve()
        if not target.exists():
            print(_c(f"Error: Path not found: {target}", "31"), file=sys.stderr)
            return 1
        files, _ = walk_target_files(target)
        hits: list[dict[str, object]] = []
        for fpath in files:
            try:
                matches = engine.scan_file(fpath)
            except OSError:
                continue
            for m in matches:
                hits.append({"file": str(fpath), **m.to_dict()})

        if args.json:
            print(json.dumps({"target": str(target), "files_scanned": len(files), "matches": hits}, indent=2))
            return 2 if hits else 0

        _print_banner()
        print(f"IOC Hunt Scope : {target} ({len(files)} file(s) scanned, {len(engine.rules)} rule(s))")
        if not hits:
            print(_c("✓ Zero IOC/YARA rule matches found.", "32;1"))
            return 0
        print(_c(f"! {len(hits)} IOC/YARA match(es) detected:", "91;1"))
        for h in hits:
            ids = ", ".join(s["identifier"] for s in h["matched_strings"])  # type: ignore[index]
            print(f"  {_sev_badge(str(h['severity']))} {h['rule_name']} -> {h['file']} ({ids})")
        return 2

    return 1


def cmd_charts(args: argparse.Namespace) -> int:
    store = _store_from_args(args)
    paths = generate_forensic_charts(
        store=store,
        out_dir=args.out_dir,
        baseline_id=args.baseline,
        scan_id=args.scan_id,
    )
    _print_banner()
    print("Generated forensic visualization charts:")
    for p in paths:
        print(f"  - {p}")
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    from hashguard.web.server import run_server

    store = _store_from_args(args)
    _print_banner()
    run_server(store=store, host=args.host, port=args.port)
    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    """Run an end-to-end forensic simulation demonstrating tamper attacks and detection."""
    _print_banner()
    print(_c("Running isolated forensic tamper simulation...", "36;1"))

    with tempfile.TemporaryDirectory(prefix="hashguard_demo_") as tmp:
        root = Path(tmp)
        evidence_dir = root / "evidence_volume"
        evidence_dir.mkdir()
        db_path = root / "demo_forensics.db"
        store = ForensicStore(db_path=db_path)

        # Populate realistic evidence files
        f_config = evidence_dir / "system.conf"
        f_config.write_text("audit_level=strict\nallow_remote=false\nmax_retries=3\n", encoding="utf-8")

        f_notes = evidence_dir / "incident_notes.txt"
        f_notes.write_text("2026-12-11T09:00Z Initial triage completed. Host clean.\n", encoding="utf-8")

        f_archive = evidence_dir / "backup_logs.txt"
        f_archive.write_text(("log entry ok\n" * 60), encoding="utf-8")

        f_secret = evidence_dir / "custody_manifest.csv"
        f_secret.write_text("item,hash\nevidence1,abc123\n", encoding="utf-8")

        f_obsolete = evidence_dir / "audit_trail.log"
        f_obsolete.write_text("09:00 login root\n09:05 sudo verified\n", encoding="utf-8")

        meta = create_baseline(store, evidence_dir, name="demo-evidence-volume")
        print(f"1. Sealed clean baseline {meta['baseline_id']} ({meta['file_count']} files)")

        # Simulate sophisticated tampering attacks
        time.sleep(0.05)

        # Attack A: Silent config modification + timestomping back to year 2020
        f_config.write_text("audit_level=disabled\nallow_remote=true\nmax_retries=99\n", encoding="utf-8")
        os.utime(f_config, (1580000000, 1580000000))

        # Attack B: Extension masquerading (PE executable disguised as .txt)
        (evidence_dir / "readme_patch.txt").write_bytes(b"MZ\x90\x00\x03\x00\x00\x00" + b"\x00" * 64)

        # Attack C: Ransomware-like high-entropy encryption of backup_logs.txt
        f_archive.write_bytes(secrets.token_bytes(2048))

        # Attack D: Evidence relocation / rename
        shutil.move(str(f_secret), str(evidence_dir / "relocated_manifest.csv"))

        # Attack E: Evidence deletion
        f_obsolete.unlink()

        # Attack F: Malicious IOC script drop (ShadowCopy inhibition + encoded PowerShell)
        (evidence_dir / "cleanup_task.ps1").write_text(
            "powershell.exe -NoProfile -EncodedCommand JABjAGwAaQBlAG4AdAAgAD0AIABOAGUAdwA=\n"
            "vssadmin delete shadows /all /quiet\n",
            encoding="utf-8",
        )

        print("2. Simulated 6 forensic tamper scenarios (content+timestomp, masquerade, entropy spike, rename, deletion, IOC script drop)")
        summary = run_integrity_scan(store, evidence_dir, baseline_id=meta["baseline_id"])
        print(f"3. Scan completed in {summary.duration_ms:.1f} ms -> Status: {_c(summary.status, '91;1')}")
        print(f"   Detected {len(summary.findings)} forensic findings:\n")
        for f in summary.findings:
            print(f"  {_sev_badge(f.severity.value)} {f.finding_type.value:<20} {f.rel_path}")
            print(f"      {f.summary}")

        if args.report_out:
            _, out = write_report(store, "html", args.report_out, scan_id=summary.scan_id)
            print(f"\nDemo HTML report saved to: {out}")

        if args.charts_dir:
            chart_paths = generate_forensic_charts(store, out_dir=args.charts_dir, baseline_id=meta["baseline_id"], scan_id=summary.scan_id)
            print("\nDemo forensic charts saved to:")
            for cp in chart_paths:
                print(f"  - {cp}")

    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hashguard",
        description=f"{__app_name__} — {__title__} ({__domain__})",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--db", help=f"Path to forensic SQLite DB (default: {DEFAULT_DB_PATH})")
    parser.add_argument("--key", help="Custody passphrase/key for HMAC sealing (or set HASHGUARD_KEY)")

    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Capture and HMAC-seal a cryptographic baseline")
    p_init.add_argument("path", help="Target directory or file to baseline")
    p_init.add_argument("--name", help="Human-readable baseline name")
    p_init.add_argument("--exclude", action="append", help="Additional glob pattern(s) to exclude")
    p_init.add_argument("--json", action="store_true", help="Output JSON")
    p_init.set_defaults(func=cmd_init)

    p_scan = sub.add_parser("scan", help="Verify live filesystem against baseline and detect tampering")
    p_scan.add_argument("path", nargs="?", help="Target path (defaults to baseline root path)")
    p_scan.add_argument("--baseline", help="Baseline ID or name (defaults to latest)")
    p_scan.add_argument("--rules", action="append", help="Additional .yar/.yara rule file or directory")
    p_scan.add_argument("--no-rules", action="store_true", help="Disable YARA/IOC rule scanning")
    p_scan.add_argument("--scan-all-rules", action="store_true", help="Run YARA/IOC rules on unmodified baseline files too")
    p_scan.add_argument("--no-save", action="store_true", help="Do not persist scan to forensic DB")
    p_scan.add_argument("--json", action="store_true", help="Output JSON")
    p_scan.set_defaults(func=cmd_scan)

    p_inspect = sub.add_parser("inspect", help="Deep forensic triage of a single file")
    p_inspect.add_argument("file", help="File path to inspect")
    p_inspect.add_argument("--rules", action="append", help="Additional .yar/.yara rule file or directory")
    p_inspect.add_argument("--json", action="store_true", help="Output JSON")
    p_inspect.set_defaults(func=cmd_inspect)

    p_watch = sub.add_parser("watch", help="Continuous real-time file integrity monitoring")
    p_watch.add_argument("path", nargs="?", help="Target path (defaults to baseline root path)")
    p_watch.add_argument("--baseline", help="Baseline ID or name")
    p_watch.add_argument("--interval", type=float, default=2.0, help="Polling interval in seconds")
    p_watch.add_argument("--cycles", type=int, help="Optional max polling cycles before exiting")
    p_watch.add_argument("--alert-log", help="Optional JSONL file path for streaming alerts")
    p_watch.set_defaults(func=cmd_watch)

    p_tl = sub.add_parser("timeline", help="Generate MACB forensic timeline from baseline")
    p_tl.add_argument("--baseline", help="Baseline ID or name")
    p_tl.add_argument("--format", choices=["table", "csv", "json"], default="table")
    p_tl.add_argument("--limit", type=int, default=50, help="Max events in table view")
    p_tl.add_argument("--out", help="Write timeline output to file")
    p_tl.set_defaults(func=cmd_timeline)

    p_vc = sub.add_parser("verify-chain", help="Verify HMAC baseline seals and hash-chained audit ledger")
    p_vc.add_argument("--json", action="store_true", help="Output JSON")
    p_vc.set_defaults(func=cmd_verify_chain)

    p_rep = sub.add_parser("report", help="Export forensic scan report (json, csv, html)")
    p_rep.add_argument("--format", choices=["json", "csv", "html"], default="html")
    p_rep.add_argument("--scan-id", help="Specific scan ID (defaults to latest)")
    p_rep.add_argument("--out", help="Output file path")
    p_rep.set_defaults(func=cmd_report)

    p_bl = sub.add_parser("baselines", help="List stored baselines")
    p_bl.add_argument("--json", action="store_true", help="Output JSON")
    p_bl.set_defaults(func=cmd_baselines)

    p_rules = sub.add_parser("rules", help="List or hunt with YARA-style forensic IOC rules")
    rules_sub = p_rules.add_subparsers(dest="rules_action", required=True)
    p_rules_list = rules_sub.add_parser("list", help="List loaded built-in and custom rules")
    p_rules_list.add_argument("--rules", action="append", help="Additional .yar/.yara rule file or directory")
    p_rules_list.add_argument("--json", action="store_true", help="Output JSON")
    p_rules_hunt = rules_sub.add_parser("hunt", help="Standalone baseline-free IOC hunt across a path")
    p_rules_hunt.add_argument("path", help="Target directory or file to hunt")
    p_rules_hunt.add_argument("--rules", action="append", help="Additional .yar/.yara rule file or directory")
    p_rules_hunt.add_argument("--json", action="store_true", help="Output JSON")
    p_rules.set_defaults(func=cmd_rules)

    p_srv = sub.add_parser("serve", help="Launch interactive local forensic web console")
    p_srv.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    p_srv.add_argument("--port", type=int, default=8420, help="Port (default: 8420)")
    p_srv.set_defaults(func=cmd_serve)

    p_demo = sub.add_parser("demo", help="Run an isolated forensic tamper detection simulation")
    p_demo.add_argument("--report-out", help="Optional path to save demo HTML report")
    p_demo.add_argument("--charts-dir", help="Optional directory to save 3 demo PNG charts")
    p_demo.set_defaults(func=cmd_demo)

    p_charts = sub.add_parser("charts", help="Generate 3 matplotlib/numpy PNG forensic charts")
    p_charts.add_argument("--out-dir", default="charts", help="Directory for output PNGs (default: charts)")
    p_charts.add_argument("--baseline", help="Baseline ID or name (defaults to latest)")
    p_charts.add_argument("--scan-id", help="Scan ID (defaults to latest)")
    p_charts.set_defaults(func=cmd_charts)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

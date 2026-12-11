"""Core baseline capture and differential forensic tamper detection scanner."""

from __future__ import annotations

import fnmatch
import os
import stat
import time
import uuid
from pathlib import Path
from typing import Any

from hashguard.core.forensics import capture_file_record, ns_to_iso, utc_now_iso
from hashguard.core.hashing import DEFAULT_CHUNK_SIZE, localize_modified_chunks
from hashguard.core.models import FileRecord, FindingType, ScanSummary, Severity, TamperFinding
from hashguard.core.rules import RuleEngine
from hashguard.core.storage import ForensicStore

DEFAULT_EXCLUDES = [
    ".git/*",
    ".git/**",
    "__pycache__/*",
    "**/__pycache__/*",
    "*.pyc",
    ".hashguard/*",
    "**/.hashguard/*",
]


def _should_exclude(rel_path: str, patterns: list[str]) -> bool:
    for pat in patterns:
        if fnmatch.fnmatch(rel_path, pat) or fnmatch.fnmatch(Path(rel_path).name, pat):
            return True
    return False


def walk_target_files(
    root_path: Path,
    exclude_patterns: list[str] | None = None,
) -> tuple[list[Path], list[tuple[str, str]]]:
    """Recursively enumerate regular files under root_path while safely skipping symlinks and exclusions."""
    root = root_path.resolve()
    patterns = exclude_patterns if exclude_patterns is not None else list(DEFAULT_EXCLUDES)
    files: list[Path] = []
    errors: list[tuple[str, str]] = []

    if root.is_file():
        return [root], []

    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        dp = Path(dirpath)
        # Prune excluded directories in-place
        kept_dirs: list[str] = []
        for d in sorted(dirnames):
            full_d = dp / d
            if full_d.is_symlink():
                continue
            rel_d = full_d.relative_to(root).as_posix()
            if _should_exclude(rel_d, patterns) or _should_exclude(f"{rel_d}/*", patterns):
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            full_f = dp / fname
            try:
                st = os.lstat(full_f)
                if not stat.S_ISREG(st.st_mode):
                    continue
                rel_f = full_f.relative_to(root).as_posix()
                if _should_exclude(rel_f, patterns):
                    continue
                files.append(full_f)
            except OSError as exc:
                errors.append((str(full_f), str(exc)))

    return files, errors


def create_baseline(
    store: ForensicStore,
    target_path: Path | str,
    name: str | None = None,
    exclude_patterns: list[str] | None = None,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> dict[str, Any]:
    """Scan target_path and seal a cryptographic baseline snapshot in the ForensicStore."""
    root = Path(target_path).resolve()
    if not root.exists():
        raise FileNotFoundError(f"Target path does not exist: {root}")

    patterns = list(DEFAULT_EXCLUDES)
    if exclude_patterns:
        patterns.extend(exclude_patterns)

    files, errors = walk_target_files(root, patterns)
    records: list[FileRecord] = []
    scan_root = root.parent if root.is_file() else root

    for fpath in files:
        try:
            records.append(capture_file_record(fpath, scan_root, chunk_size=chunk_size))
        except OSError as exc:
            errors.append((str(fpath), str(exc)))

    baseline_id = f"bl-{uuid.uuid4().hex[:12]}"
    baseline_name = name or f"{root.name}-{utc_now_iso()[:10]}"
    meta = store.save_baseline(
        baseline_id=baseline_id,
        name=baseline_name,
        root_path=str(root),
        records=records,
        exclude_patterns=patterns,
    )
    meta["read_errors"] = errors
    return meta


def _new_finding(
    finding_type: FindingType,
    severity: Severity,
    rel_path: str,
    summary: str,
    details: dict[str, Any] | None = None,
) -> TamperFinding:
    return TamperFinding(
        finding_id=f"fnd-{uuid.uuid4().hex[:10]}",
        finding_type=finding_type,
        severity=severity,
        rel_path=rel_path,
        summary=summary,
        details=details or {},
        detected_at=utc_now_iso(),
    )


def compare_records(baseline: FileRecord, live: FileRecord) -> list[TamperFinding]:
    """Perform multi-layered forensic comparison between a baseline FileRecord and a live FileRecord."""
    findings: list[TamperFinding] = []
    content_changed = baseline.sha256 != live.sha256 or baseline.blake2b != live.blake2b

    # 1. Cryptographic content modification + chunk localization
    if content_changed:
        changed_chunks = localize_modified_chunks(
            baseline.chunk_hashes, live.chunk_hashes, live.chunk_size
        )
        findings.append(
            _new_finding(
                FindingType.CONTENT_MODIFIED,
                Severity.CRITICAL,
                live.rel_path,
                f"Cryptographic hash mismatch (size {baseline.size} -> {live.size} bytes, {len(changed_chunks)} chunk(s) altered)",
                {
                    "baseline_sha256": baseline.sha256,
                    "live_sha256": live.sha256,
                    "baseline_blake2b": baseline.blake2b,
                    "live_blake2b": live.blake2b,
                    "baseline_size": baseline.size,
                    "live_size": live.size,
                    "changed_chunks": changed_chunks[:20],
                    "total_changed_chunks": len(changed_chunks),
                },
            )
        )

    # 2. Timestomping detection (static + differential)
    ts_reasons = list(live.timestomp_indicators)
    if live.timestamps.mtime_ns < baseline.timestamps.mtime_ns:
        ts_reasons.append(
            f"MTIME_ROLLED_BACK ({ns_to_iso(baseline.timestamps.mtime_ns)} -> {ns_to_iso(live.timestamps.mtime_ns)})"
        )
    if content_changed and live.timestamps.mtime_ns == baseline.timestamps.mtime_ns:
        ts_reasons.append("CONTENT_MODIFIED_WITH_FROZEN_MTIME")
    if (
        baseline.timestamps.birthtime_ns is not None
        and live.timestamps.birthtime_ns is not None
        and live.timestamps.birthtime_ns != baseline.timestamps.birthtime_ns
    ):
        ts_reasons.append(
            f"BIRTHTIME_ALTERED ({ns_to_iso(baseline.timestamps.birthtime_ns)} -> {ns_to_iso(live.timestamps.birthtime_ns)})"
        )

    if ts_reasons:
        findings.append(
            _new_finding(
                FindingType.TIMESTOMP_DETECTED,
                Severity.HIGH,
                live.rel_path,
                f"Timestomping indicator(s): {', '.join(ts_reasons)}",
                {
                    "indicators": ts_reasons,
                    "baseline_mtime": ns_to_iso(baseline.timestamps.mtime_ns),
                    "live_mtime": ns_to_iso(live.timestamps.mtime_ns),
                    "baseline_birthtime": ns_to_iso(baseline.timestamps.birthtime_ns),
                    "live_birthtime": ns_to_iso(live.timestamps.birthtime_ns),
                    "baseline_ctime": ns_to_iso(baseline.timestamps.ctime_ns),
                    "live_ctime": ns_to_iso(live.timestamps.ctime_ns),
                },
            )
        )

    # 3. Magic byte / extension masquerading detection
    if live.magic_mismatch and (not baseline.magic_mismatch or content_changed):
        findings.append(
            _new_finding(
                FindingType.MASQUERADE_DETECTED,
                Severity.HIGH,
                live.rel_path,
                f"File header magic ({live.magic_type}) mismatches extension '{Path(live.rel_path).suffix}'",
                {
                    "detected_magic": live.magic_type,
                    "extension": Path(live.rel_path).suffix,
                    "baseline_magic": baseline.magic_type,
                },
            )
        )

    # 4. Entropy spike / encryption / packing anomaly
    entropy_delta = round(live.entropy - baseline.entropy, 4)
    if (entropy_delta >= 1.5 and live.entropy >= 7.2) or (content_changed and live.entropy >= 7.75 and baseline.entropy < 7.5):
        findings.append(
            _new_finding(
                FindingType.ENTROPY_ANOMALY,
                Severity.HIGH,
                live.rel_path,
                f"Suspicious entropy spike ({baseline.entropy:.3f} -> {live.entropy:.3f} bits/byte, delta={entropy_delta:+.3f})",
                {
                    "baseline_entropy": baseline.entropy,
                    "live_entropy": live.entropy,
                    "entropy_delta": entropy_delta,
                },
            )
        )

    # 5. NTFS Alternate Data Streams (ADS) changes
    if live.ads_streams != baseline.ads_streams:
        findings.append(
            _new_finding(
                FindingType.ADS_DETECTED,
                Severity.HIGH,
                live.rel_path,
                f"NTFS Alternate Data Streams altered (baseline={len(baseline.ads_streams)}, live={len(live.ads_streams)})",
                {
                    "baseline_streams": baseline.ads_streams,
                    "live_streams": live.ads_streams,
                },
            )
        )

    # 6. Metadata tampering (permissions, inode, hardlinks, Windows attributes)
    meta_changes: dict[str, Any] = {}
    if live.mode != baseline.mode:
        meta_changes["mode"] = {"old": oct(baseline.mode), "new": oct(live.mode)}
    if live.inode != baseline.inode:
        meta_changes["inode"] = {"old": baseline.inode, "new": live.inode}
    if live.nlink != baseline.nlink:
        meta_changes["nlink"] = {"old": baseline.nlink, "new": live.nlink}
    if set(live.win_attributes) != set(baseline.win_attributes):
        meta_changes["win_attributes"] = {
            "old": baseline.win_attributes,
            "new": live.win_attributes,
        }
    if meta_changes:
        sev = Severity.MEDIUM if content_changed else Severity.HIGH
        findings.append(
            _new_finding(
                FindingType.METADATA_TAMPERED,
                sev,
                live.rel_path,
                f"Filesystem metadata altered: {', '.join(meta_changes.keys())}",
                meta_changes,
            )
        )

    return findings


def _scan_file_rules(
    engine: RuleEngine,
    rel_path: str,
    abs_path: Path,
) -> list[TamperFinding]:
    """Run YARA-style IOC rules against a single file and convert hits to TamperFindings."""
    rule_findings: list[TamperFinding] = []
    try:
        matches = engine.scan_file(abs_path)
    except OSError:
        return rule_findings

    for m in matches:
        matched_ids = ", ".join(s["identifier"] for s in m.matched_strings)
        desc = m.meta.get("description", f"Matched YARA rule {m.rule_name}")
        mitre = m.meta.get("mitre")
        mitre_suffix = f" [MITRE {mitre}]" if mitre else ""
        rule_findings.append(
            _new_finding(
                FindingType.RULE_MATCH,
                m.severity,
                rel_path,
                f"IOC/YARA rule '{m.rule_name}' matched ({matched_ids}){mitre_suffix}: {desc}",
                m.to_dict(),
            )
        )
    return rule_findings


def run_integrity_scan(
    store: ForensicStore,
    target_path: Path | str | None = None,
    baseline_id: str | None = None,
    persist: bool = True,
    rule_engine: RuleEngine | None = None,
    enable_rules: bool = True,
    scan_rules_all: bool = False,
) -> ScanSummary:
    """Verify live filesystem against a sealed baseline and detect all forensic tamper indicators."""
    t0 = time.perf_counter()
    started_at = utc_now_iso()

    loaded = store.get_baseline(baseline_id)
    if loaded is None:
        raise ValueError("No baseline found in forensic store. Run 'hashguard init <path>' first.")

    meta, baseline_records = loaded
    hmac_valid = store.verify_baseline_hmac(meta, baseline_records)
    chain_valid, _, chain_err = store.verify_audit_chain()

    root = Path(target_path or meta["root_path"]).resolve()
    scan_root = root.parent if root.is_file() else root
    patterns = meta.get("exclude_patterns") or list(DEFAULT_EXCLUDES)

    findings: list[TamperFinding] = []
    if not hmac_valid:
        findings.append(
            _new_finding(
                FindingType.BASELINE_TAMPERED,
                Severity.CRITICAL,
                "<baseline>",
                "Baseline HMAC verification failed — evidence database may have been tampered with!",
                {"baseline_id": meta["baseline_id"]},
            )
        )
    if not chain_valid:
        findings.append(
            _new_finding(
                FindingType.BASELINE_TAMPERED,
                Severity.CRITICAL,
                "<audit_ledger>",
                f"Audit ledger hash chain verification failed: {chain_err}",
                {"error": chain_err},
            )
        )

    live_files, walk_errors = walk_target_files(root, patterns) if root.exists() else ([], [])
    for err_path, err_msg in walk_errors:
        findings.append(
            _new_finding(
                FindingType.READ_ERROR,
                Severity.MEDIUM,
                err_path,
                f"Failed to stat path during scan: {err_msg}",
                {"error": err_msg},
            )
        )

    live_map: dict[str, FileRecord] = {}
    for fpath in live_files:
        try:
            rec = capture_file_record(fpath, scan_root)
            live_map[rec.rel_path] = rec
        except OSError as exc:
            findings.append(
                _new_finding(
                    FindingType.READ_ERROR,
                    Severity.MEDIUM,
                    str(fpath),
                    f"Failed to read file during scan: {exc}",
                    {"error": str(exc)},
                )
            )

    baseline_map = {r.rel_path: r for r in baseline_records}

    # Detect renames/moves by matching SHA-256 across missing & created paths
    missing_paths = set(baseline_map.keys()) - set(live_map.keys())
    created_paths = set(live_map.keys()) - set(baseline_map.keys())

    missing_by_hash: dict[str, list[str]] = {}
    for p in sorted(missing_paths):
        missing_by_hash.setdefault(baseline_map[p].sha256, []).append(p)

    matched_missing: set[str] = set()
    matched_created: set[str] = set()

    for cp in sorted(created_paths):
        h = live_map[cp].sha256
        candidates = [mp for mp in missing_by_hash.get(h, []) if mp not in matched_missing]
        if candidates:
            old_path = candidates[0]
            matched_missing.add(old_path)
            matched_created.add(cp)
            findings.append(
                _new_finding(
                    FindingType.FILE_RENAMED,
                    Severity.MEDIUM,
                    cp,
                    f"File moved/renamed from '{old_path}' to '{cp}' (identical SHA-256)",
                    {"old_path": old_path, "new_path": cp, "sha256": h},
                )
            )

    # Compare files present in both baseline and live
    engine = rule_engine or (RuleEngine.with_builtin() if enable_rules else None)
    verified_clean = 0
    for rel_path in sorted(set(baseline_map.keys()) & set(live_map.keys())):
        b_rec = baseline_map[rel_path]
        l_rec = live_map[rel_path]
        file_findings = compare_records(b_rec, l_rec)
        content_changed = b_rec.sha256 != l_rec.sha256 or b_rec.blake2b != l_rec.blake2b
        if engine and (scan_rules_all or content_changed):
            file_findings.extend(_scan_file_rules(engine, rel_path, Path(l_rec.abs_path)))

        if not file_findings:
            verified_clean += 1
        else:
            findings.extend(file_findings)

    # Deleted files (not matched as renames)
    for mp in sorted(missing_paths - matched_missing):
        b_rec = baseline_map[mp]
        findings.append(
            _new_finding(
                FindingType.FILE_DELETED,
                Severity.HIGH,
                mp,
                f"Baseline file deleted (expected SHA-256 {b_rec.sha256[:16]}...)",
                {"expected_sha256": b_rec.sha256, "expected_size": b_rec.size},
            )
        )

    # Newly created files (not matched as renames) + inspect them for static anomalies!
    for cp in sorted(created_paths - matched_created):
        l_rec = live_map[cp]
        findings.append(
            _new_finding(
                FindingType.FILE_CREATED,
                Severity.MEDIUM,
                cp,
                f"Unexpected new file detected ({l_rec.size} bytes, entropy={l_rec.entropy:.2f})",
                {
                    "sha256": l_rec.sha256,
                    "size": l_rec.size,
                    "entropy": l_rec.entropy,
                    "magic_type": l_rec.magic_type,
                },
            )
        )
        if l_rec.magic_mismatch:
            findings.append(
                _new_finding(
                    FindingType.MASQUERADE_DETECTED,
                    Severity.HIGH,
                    cp,
                    f"New file header magic ({l_rec.magic_type}) mismatches extension '{Path(cp).suffix}'",
                    {"detected_magic": l_rec.magic_type},
                )
            )
        if l_rec.timestomp_indicators:
            findings.append(
                _new_finding(
                    FindingType.TIMESTOMP_DETECTED,
                    Severity.HIGH,
                    cp,
                    f"New file has timestomping indicators: {', '.join(l_rec.timestomp_indicators)}",
                    {"indicators": l_rec.timestomp_indicators},
                )
            )
        if l_rec.ads_streams:
            findings.append(
                _new_finding(
                    FindingType.ADS_DETECTED,
                    Severity.HIGH,
                    cp,
                    f"New file contains {len(l_rec.ads_streams)} NTFS Alternate Data Stream(s)",
                    {"live_streams": l_rec.ads_streams},
                )
            )
        if engine:
            findings.extend(_scan_file_rules(engine, cp, Path(l_rec.abs_path)))

    duration_ms = (time.perf_counter() - t0) * 1000.0
    finished_at = utc_now_iso()
    summary = ScanSummary(
        scan_id=f"scn-{uuid.uuid4().hex[:12]}",
        baseline_id=meta["baseline_id"],
        baseline_name=meta["name"],
        root_path=str(root),
        started_at=started_at,
        finished_at=finished_at,
        duration_ms=duration_ms,
        total_baseline_files=len(baseline_records),
        total_scanned_files=len(live_map),
        verified_clean=verified_clean,
        findings=findings,
        baseline_hmac_valid=hmac_valid,
        chain_valid=chain_valid,
    )

    if persist:
        store.save_scan(summary)

    return summary

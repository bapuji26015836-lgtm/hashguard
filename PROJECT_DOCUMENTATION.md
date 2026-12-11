# Project Documentation: hashguard — File Integrity Monitoring and Tamper Detection

**Course / Program:** M.Sc. Digital Forensics and Information Security (Semester I)  
**Domain / Forensic Area:** File System Forensics  
**Group:** 1  
**Guide / Examiner:** Om Prakash Chaurasia  
**Submission / Presentation Date:** 2026-12-14 (Monday)  
**Repository:** https://github.com/bapuji26015836-lgtm/hashguard  
**Software Version:** `hashguard` v1.0.0 (Python 3.10+)

### Group Members & Responsibilities
| # | Member Name | Register No. | Component Owned | Primary Modules |
| --- | --- | --- | --- | --- |
| 1 | Vadlamudi Dola Venkata Durga Lakshmi Srija | `26MSDFR033` | Menu, input & CLI validation | `main.py`, `hashguard/cli.py` |
| 2 | Ashwin | `26MSDFR045` | Core hashing & tamper scanner | `hashguard/core/hashing.py`, `hashguard/core/scanner.py` |
| 3 | P Nagaraju | `26MSDFR047` | Data structures, models & YARA/IOC rules | `hashguard/core/models.py`, `hashguard/core/rules.py` |
| 4 | Pranit Kumar | `26MSDFR052` | Custody DB, files & forensics | `hashguard/core/storage.py`, `hashguard/core/forensics.py` |
| 5 | K Bapuji Naik | `26MSDFR057` | Data analysis, charts, watcher, reports & web UI | `hashguard/core/charts.py`, `hashguard/core/monitor.py`, `hashguard/core/reporter.py`, `hashguard/web/server.py` |

---

## 1. Abstract

**hashguard** is a zero-dependency Python file integrity monitoring (FIM) and file system forensics toolkit built to detect unauthorized modifications and anti-forensic evasion on monitored directories and evidence volumes. Conventional integrity checkers verify only a single cryptographic hash, leaving investigators blind to *where* inside a large file tampering occurred, whether timestamps were forged (**timestomping**), whether binaries were disguised under benign extensions (**masquerading**), or whether the baseline database itself was altered.

`hashguard` solves these challenges by combining single-pass multi-algorithm hashing (`SHA-256`, `BLAKE2b`, `SHA-512`), 64 KiB block-level tamper localization, nanosecond **MACB** timestamp forensics, magic-byte signature validation, Shannon entropy anomaly detection, Windows NTFS Alternate Data Stream (ADS) enumeration, and a built-in **YARA-style IOC signature engine**. All baselines are sealed with `HMAC-SHA256`, and all forensic events are recorded in a `SHA-256` hash-chained SQLite audit ledger. Results can be explored via an interactive terminal menu (`main.py`), CLI subcommands (`python -m hashguard`), a zero-dependency local web console (`hashguard serve`), Matplotlib/NumPy PNG visualizations, and exported `HTML`, `CSV`, and `JSON` reports.

---

## 2. Problem Statement & Forensic Objectives

### 2.1 Problem Statement
During post-exploitation or insider tampering incidents, adversaries routinely alter configuration files, inject payloads, encrypt backups, delete audit logs, or manipulate filesystem timestamps (`mtime`, `atime`) so malicious artifacts blend into legitimate system activity. Investigators require a reproducible, tamper-evident tool that both detects filesystem alterations and preserves verifiable chain of custody.

### 2.2 Objectives
1. **Cryptographic Baseline Sealing:** Capture multi-algorithm digests and seal manifests using `HMAC-SHA256` so baseline tampering is immediately detected.
2. **Fine-Grained Tamper Localization:** Divide files into 64 KiB blocks so modified byte ranges (`chunk_index`, `offset_start`, `offset_end`) are pinpointed without re-reading files.
3. **Anti-Forensic Detection:** Identify timestomping (`mtime < birthtime`, future dates, sub-second nanosecond zeroing, rollback, frozen `mtime` on altered content) and extension masquerading.
4. **Entropy & IOC Threat Hunting:** Detect ransomware-like entropy spikes and evaluate custom/built-in `.yar` YARA-style signatures mapped to MITRE ATT&CK techniques.
5. **Chain-of-Custody & Reporting:** Maintain an immutable hash-chained SQLite ledger (`audit_ledger`), generate MACB timelines, render analytical PNG charts, and export `HTML`/`CSV`/`JSON` evidence reports.

---

## 3. System Architecture & Module Design

```text
haashguard/
├── main.py                      # Interactive terminal menu (options 0–9) with error handling
├── pyproject.toml               # Package metadata & `hashguard` console script entry point
├── hashguard/
│   ├── __init__.py              # Version & domain metadata
│   ├── __main__.py              # `python -m hashguard` launcher
│   ├── cli.py                   # Argparse subcommands (`init`, `scan`, `inspect`, `watch`, `timeline`,
│   │                            # `verify-chain`, `report`, `baselines`, `rules`, `charts`, `serve`, `demo`)
│   ├── core/
│   │   ├── models.py            # `Severity`, `FindingType`, `ForensicTimestamps`, `FileRecord`,
│   │   │                        # `TamperFinding`, `ScanSummary`
│   │   ├── hashing.py           # Single-pass streaming hashes, chunk diffs, Shannon entropy, HMAC
│   │   ├── forensics.py         # MACB timestamps, timestomp heuristics, magic bytes, Win32 NTFS ADS
│   │   ├── storage.py           # Tamper-evident SQLite `ForensicStore` & hash-chained `audit_ledger`
│   │   ├── rules.py             # Zero-dependency `.yar`/`.yara` parser & `RuleEngine`
│   │   ├── scanner.py           # `create_baseline()`, `run_integrity_scan()`, rename correlation
│   │   ├── monitor.py           # `watch_directory()` periodic watcher & JSONL alert stream
│   │   ├── reporter.py          # `build_macb_timeline()` & HTML/CSV/JSON report exporters
│   │   └── charts.py            # `generate_forensic_charts()` (3 PNG charts via NumPy & Matplotlib)
│   └── web/
│       ├── server.py            # `ThreadingHTTPServer` & REST API endpoints
│       └── static/index.html    # Dark-themed forensic investigation dashboard
└── tests/
    └── test_hashguard.py         # 8 unit and integration tests covering all subsystems
```

---

## 4. Core Forensic Methodology & Algorithms

### 4.1 Single-Pass Multi-Hashing & Chunk Localization (`hashguard/core/hashing.py`)
`stream_file_forensics(file_path, chunk_size=65536)` reads each regular file once in 64 KiB chunks:
- Updates `hashlib.sha256()`, `hashlib.blake2b()`, and `hashlib.sha512()` simultaneously.
- Computes a 16-byte `blake2b` digest per 64 KiB chunk (`chunk_hashes`), enabling `localize_modified_chunks()` to classify exact byte offset intervals as `MODIFIED`, `APPENDED`, or `TRUNCATED`.
- Accumulates a 256-bucket byte histogram in the same pass to compute **Shannon entropy** ($H = -\sum p_i \log_2 p_i$, range `0.0` to `8.0` bits/byte).

### 4.2 Tamper-Evident Storage & Chain of Custody (`hashguard/core/storage.py`)
`ForensicStore` persists data in `.hashguard/hashguard.db` (SQLite WAL mode with foreign keys enabled):
- **Tables:**
  - `baselines(baseline_id, name, root_path, created_at, file_count, exclude_patterns, manifest_hmac)`
  - `baseline_files(baseline_id, rel_path, sha256, record_json)`
  - `scans(scan_id, baseline_id, started_at, finished_at, status, summary_json)`
  - `audit_ledger(seq, timestamp, event_type, payload_json, prev_hash, entry_hash)`
- **HMAC Sealing:** `save_baseline()` builds a canonical sorted JSON manifest of `(rel_path, size, sha256, blake2b, mtime_ns, mode)` and signs it with `HMAC-SHA256` using the 256-bit key in `.hashguard/.hashguard.custody.key` (or `HASHGUARD_KEY` / `--key`).
- **Hash-Chained Audit Ledger:** Every `BASELINE_SEALED` and `INTEGRITY_SCAN_COMPLETED` event links to the previous record via `SHA-256(timestamp | event_type | payload_json | prev_hash)`, starting from genesis `prev_hash = "0" * 64`. `verify_audit_chain()` recomputes every link and flags `BASELINE_TAMPERED` (`COMPROMISED_EVIDENCE`) on any discrepancy.

### 4.3 MACB Timestamps, Timestomping & Metadata (`hashguard/core/forensics.py`)
- **MACB Extraction:** `extract_timestamps()` captures nanosecond-precision `st_mtime_ns`, `st_atime_ns`, `st_ctime_ns`, and `st_birthtime_ns` (via `os.stat(..., follow_symlinks=False)`).
- **Static & Differential Timestomp Detection:**
  - `RETROGRADE_MTIME_BEFORE_BIRTHTIME` (`mtime_ns < birthtime_ns`)
  - `FUTURE_MTIME_DETECTED` / `FUTURE_ATIME_DETECTED` (beyond 60s skew tolerance)
  - `SUBSECOND_NANOSECOND_ZEROING_ON_MTIME` (exact `.000000000` `mtime` alongside non-zero `birthtime`/`ctime` nanoseconds—typical of naive `utime()`/`SetFileTime` tampering)
  - `PRE_1980_MTIME_ANOMALY`
  - `MTIME_ROLLED_BACK`, `CONTENT_MODIFIED_WITH_FROZEN_MTIME`, and `BIRTHTIME_ALTERED` when compared against baseline.
- **Magic-Byte Masquerade Detection:** `detect_magic_type()` inspects the first 64 header bytes against 20 known signatures (`MZ` PE/DOS, `\x7fELF`, Mach-O, `%PDF-`, `PK\x03\x04` ZIP/OOXML, PNG, JPEG, GIF, SQLite 3, GZIP, RAR, 7z, Shebang) and flags `MASQUERADE_DETECTED` when binary magic appears inside text or mismatched extensions.
- **Windows NTFS Alternate Data Streams (ADS):** On `win32`, `enumerate_ntfs_ads()` invokes `kernel32.FindFirstStreamW` / `FindNextStreamW` via `ctypes` to detect hidden non-default streams (ignoring `::$DATA`).

### 4.4 YARA-Style Signature & IOC Rule Engine (`hashguard/core/rules.py`)
`RuleEngine` parses `.yar`/`.yara` syntax with zero external dependencies:
- **Supported Constructs:** Rule tags, `meta:` key-values (`severity`, `mitre`, `description`), text strings (`nocase`, `ascii`, `wide`, `fullword`), hex byte patterns (`??` wildcards, `[n-m]` jumps), PCRE-style regex (`/pattern/ism`), and a safe recursive-descent condition evaluator (`any of them`, `all of them`, `N of ($prefix*)`, `$var at <offset>`, `#var`, `filesize < 1MB`, `and`, `or`, `not`).
- **Built-in Forensic Rules (`BUILTIN_YARA_RULES`):**
  1. `ShadowCopy_Inhibition` (`CRITICAL`, `MITRE T1490`) — `vssadmin delete shadows`, `shadowcopy delete`, `wbadmin delete catalog`, `bcdedit /set`, `recoveryenabled no`
  2. `Encoded_PowerShell_Payload` (`HIGH`, `MITRE T1059.001`) — encoded PowerShell & bypass cradles
  3. `Webshell_Suspicious_Execution` (`HIGH`, `MITRE T1505.003`) — PHP/Python dynamic execution patterns
  4. `Exposed_Private_Key_Material` (`MEDIUM`, `MITRE T1552.004`) — PEM RSA/EC/OpenSSH/PKCS#8 private keys
  5. `Suspicious_ELF_Header_Bytes` (`LOW`, `MITRE T1027`) — `\x7fELF` binary header

### 4.5 Differential Scanner, Rename Correlation & Continuous Monitor
`run_integrity_scan()` in `hashguard/core/scanner.py` correlates missing baseline files against newly created files by `SHA-256` to distinguish `FILE_RENAMED` moves from `FILE_DELETED` + `FILE_CREATED`, runs `compare_records()` on common files, and scans modified/created files with `RuleEngine`. `watch_directory()` in `hashguard/core/monitor.py` polls periodically and deduplicates alerts into a JSONL stream.

---

## 5. Data Structures & Error Handling

### 5.1 Python Data Structures
- **`list`:** Ordered 64 KiB `chunk_hashes`, `findings`, `timestomp_indicators`, MACB `events` — preserves byte-offset index ordering and reverse-chronological sorting.
- **`tuple`:** Immutable `MAGIC_SIGNATURES` records and multi-value returns such as `(meta, records)` and `(chain_ok, total_entries, chain_err)`.
- **`dict`:** $O(1)$ path lookups (`baseline_map`, `live_map`), `missing_by_hash` rename index, `severity_counts`, and rule string tables.
- **`set`:** Set difference (`-`) and intersection (`&`) on `missing_paths` / `created_paths`, `expected_exts`, and `seen_fingerprints`.
- **`str`:** Cryptographic hex digests, POSIX relative paths, UTC ISO-8601 timestamps, and YARA condition expressions.

### 5.2 Exception Handling
- `FileNotFoundError` / missing paths: Caught cleanly in `main.py` (`[HANDLED ERROR]`) and `cli.py` without terminating interactive sessions.
- `PermissionError` / `OSError` during `os.walk()` or file reads: Captured per file as a `READ_ERROR` `TamperFinding` so scanning continues across accessible evidence.
- `ValueError` (missing baseline, unsupported report format, malformed YARA syntax): Reported cleanly with diagnostic context.

---

## 6. Usage Guide: Interactive Menu, CLI & Web Console

### 6.1 Interactive Menu (`python main.py`)
Options `0–9`: Seal baseline (`1`), Verify integrity scan (`2`), Deep single-file inspect (`3`), YARA/IOC hunt (`4`), MACB timeline (`5`), Generate 3 PNG charts (`6`), Export HTML/CSV/JSON report (`7`), Verify HMAC & custody ledger (`8`), Run 6-attack demo (`9`), Exit (`0`).

### 6.2 CLI Commands (`python -m hashguard <command>`)
- `init <path> [--name ...]` — Seal a cryptographic baseline
- `scan [path] [--baseline ...] [--rules ...] [--scan-all-rules]` — Run integrity verification
- `inspect <file> [--rules ...] [--json]` — Deep single-file triage
- `rules list` / `rules hunt <path>` — List rules or run baseline-free IOC hunt
- `timeline [--format table|csv|json]` — Generate MACB forensic timeline
- `verify-chain [--json]` — Verify HMAC seals and hash-chained `audit_ledger`
- `charts [--out-dir charts]` — Generate 3 Matplotlib/NumPy PNG charts
- `report [--format html|csv|json] [--out ...]` — Export forensic report
- `watch [path] [--interval 2.0] [--alert-log alerts.jsonl]` — Continuous monitoring
- `serve [--host 127.0.0.1] [--port 8420]` — Launch interactive web console
- `demo [--report-out ...] [--charts-dir ...]` — Run isolated 6-attack simulation

### 6.3 Web Forensic Console REST API (`hashguard/web/server.py`)
`GET /api/overview`, `POST /api/baselines`, `POST /api/scan`, `GET /api/timeline`, `GET /api/rules`, `POST /api/hunt`, `GET /api/inspect`, `GET /api/report`.

---

## 7. Experimental Validation & Observed Results

Running `python -m hashguard demo --charts-dir charts` seals a 5-file isolated baseline and simulates 6 tamper scenarios, completing in ~100–140 ms with status `TAMPER_DETECTED` (**11 findings: 3 CRITICAL, 5 HIGH, 3 MEDIUM**):

| Target File | Attack Simulated | Findings Triggered | Observed Evidence |
| --- | --- | --- | --- |
| `system.conf` | Content edit + `utime` rollback to 2020 | `CONTENT_MODIFIED` (`CRITICAL`), `TIMESTOMP_DETECTED` (`HIGH`) | SHA-256 `14558454cab16aed` → `2aec7105e0609d39`; `RETROGRADE_MTIME_BEFORE_BIRTHTIME` + `SUBSECOND_NANOSECOND_ZEROING_ON_MTIME` |
| `backup_logs.txt` | Random-byte encryption overwrite | `CONTENT_MODIFIED` (`CRITICAL`), `ENTROPY_ANOMALY` (`HIGH`) | Entropy jumped `3.522` → `~7.90` bits/byte (`delta ≈ +4.38`) |
| `custody_manifest.csv` | Renamed to `relocated_manifest.csv` | `FILE_RENAMED` (`MEDIUM`) | Identical SHA-256 (`7cba38ca4c7ee7bc...`) matched across paths |
| `audit_trail.log` | Evidence deletion | `FILE_DELETED` (`HIGH`) | Expected SHA-256 `03c56fb73b036dbb...` missing on disk |
| `readme_patch.txt` | PE/DOS (`MZ`) executable disguised as `.txt` | `FILE_CREATED` (`MEDIUM`), `MASQUERADE_DETECTED` (`HIGH`) | Magic `PE/DOS Executable` mismatched `.txt` |
| `cleanup_task.ps1` | Dropped malicious PowerShell + shadow delete | `FILE_CREATED` (`MEDIUM`), `RULE_MATCH` (`CRITICAL` & `HIGH`) | Matched `ShadowCopy_Inhibition` (`T1490`) & `Encoded_PowerShell_Payload` (`T1059.001`) |

### Generated Forensic Charts (`charts/`)
1. `charts/chart1_macb_timeline.png` — Scatter timeline showing baseline MACB cluster and `system.conf` timestomp rollback outlier at `2020-01-26`.
2. `charts/chart2_tamper_breakdown.png` — Horizontal bar charts of severity distribution (`3 CRITICAL`, `5 HIGH`, `3 MEDIUM`) and 8 finding categories.
3. `charts/chart3_entropy_heatmap.png` — `log10(Size)` vs. Shannon entropy plot (7.2 threshold line) + File × Forensic Signal severity heatmap.

---

## 8. Software Verification & Test Suite

Automated verification in `tests/test_hashguard.py` (`python -m unittest discover -s tests -v`) executes **8 test cases** (all passing in `5.720s`):
1. `test_single_pass_hash_entropy_and_chunk_localization` — Verifies 64 KiB/4 KiB chunk-level byte-range localization.
2. `test_magic_masquerade_detection` — Verifies PE/MZ spoofing under `.txt` vs. `.exe`.
3. `test_static_timestomping_heuristics` — Verifies retrograde `mtime < birthtime` and sub-second zeroing detection.
4. `test_full_tamper_detection_matrix` — Verifies end-to-end detection of modifications, timestomping, entropy spikes, renames, deletions, masquerading, YARA hits, HTML reports, and MACB CSV export.
5. `test_evidence_db_tampering_detected` — Directly alters SQLite rows in `baseline_files` and `audit_ledger` and confirms `COMPROMISED_EVIDENCE` (`baseline_hmac_valid=False`, `chain_valid=False`).
6. `test_continuous_watch_and_alert_log` — Verifies multi-cycle `watch_directory()` and JSONL alert output.
7. `test_cli_demo_and_web_api` — Verifies CLI `demo` and live HTTP calls to `/`, `/api/baselines`, `/api/scan`, `/api/inspect`, `/api/rules`, and `/api/hunt`.
8. `test_custom_yar_parsing_and_conditions` — Verifies custom `.yar` rules (hex wildcards, wide strings, regex, `$mz at 0`, `filesize < 1MB`), `rules list`, `rules hunt`, and PNG chart generation.

---

## 9. Limitations & Future Scope

- **Current Limitations:** `watch` mode uses periodic differential polling rather than kernel-level filesystem callbacks; the built-in YARA parser implements core rule syntax without external `yara-python` binary modules (e.g., `pe` or `elf` imports).
- **Future Enhancements:** Integrate Windows USN Journal / `ReadDirectoryChangesW` or Linux `inotify` hooks for sub-millisecond event capture, add syslog/SIEM webhook alert forwarding, and support signed remote custody anchoring.

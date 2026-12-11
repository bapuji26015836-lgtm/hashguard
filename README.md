# hashguard

**File Integrity Monitoring and Tamper Detection** · Domain: **File System Forensics**

`hashguard` is a zero-dependency Python file integrity monitoring (FIM) and digital forensics toolkit designed to detect silent content tampering, anti-forensic timestamp manipulation (timestomping), extension masquerading, ransomware/packing entropy anomalies, NTFS Alternate Data Streams (ADS), and evidence-store tampering.

---

## Core Forensic Capabilities

- **Single-Pass Multi-Hash & Block Localization**: Simultaneously computes `SHA-256`, `BLAKE2b`, `SHA-512`, and per-chunk 64 KiB Merkle hashes in one I/O pass, pinpointing the exact byte offset ranges (`chunk_index`, `offset_start`, `offset_end`) altered in modified files.
- **Tamper-Evident Evidence Custody**:
  - Baselines are sealed with an **HMAC-SHA256** manifest signature.
  - All baseline and scan operations are recorded in a **hash-chained SQLite audit ledger** (`prev_hash` → `entry_hash`) verifiable with `hashguard verify-chain`.
- **Anti-Forensic Timestomp Detection**:
  - Extracts nanosecond-precision **MACB** (`mtime`, `atime`, `ctime`, `birthtime`) timestamps.
  - Flags retrograde timestamps (`mtime < birthtime`), future timestamps, sub-second nanosecond zeroing (`utime()` truncation), rollback against baseline, and content modifications with frozen `mtime`.
- **Magic-Byte Masquerading Detection**: Identifies file signatures (PE/MZ, ELF, Mach-O, PDF, ZIP/OOXML, PNG, JPEG, GIF, SQLite3, GZIP, RAR, 7z, Shebang) and flags extension spoofing (e.g., an executable disguised as `.txt`).
- **Shannon Entropy Analysis**: Measures file entropy (0.0–8.0 bits/byte) to detect ransomware encryption or packed payload injection.
- **NTFS Alternate Data Streams (ADS) & Windows Attributes**: Enumerates hidden non-default NTFS streams (`::$DATA`) on Windows via Win32 `FindFirstStreamW` and tracks `HIDDEN`, `SYSTEM`, `READONLY`, and `ENCRYPTED` attributes.
- **YARA-Style Signature & IOC Rule Engine**: Zero-dependency `.yar`/`.yara` rule parser supporting text modifiers (`nocase`, `ascii`, `wide`, `fullword`), hex byte patterns with wildcards/jumps (`{ 4D 5A ?? [1-4] }`), regex patterns, and boolean/quantifier conditions (`any of them`, `2 of ($a*)`, `#var >= 2`, `filesize < 1MB`), preloaded with built-in ransomware/webshell/PowerShell/key-leak IOC rules.
- **Rename / Relocation Correlation**: Matches missing baseline files against new files by `SHA-256` to distinguish file moves/renames from deletion + creation.
- **Forensic Reporting & Interactive Console**: Generates MACB timelines and exports `HTML`, `CSV`, and `JSON` investigation reports, plus a built-in local web console (`hashguard serve`).

---

## Quick Start

```bash
# Clone the repository
git clone https://github.com/bapuji26015836-lgtm/hashguard.git
cd hashguard

# Option A: Launch the interactive terminal main menu
python main.py

# Option B: Run the isolated 6-attack forensic tamper simulation + PNG charts
python -m hashguard demo --charts-dir charts
```

Or run individual forensic CLI commands directly via Python 3.10+ (or install editable with `pip install -e .`):

```bash
# Run an isolated end-to-end tamper simulation
python -m hashguard demo

# Seal a cryptographic baseline for a target directory
python -m hashguard init /path/to/evidence --name prod-config

# Verify live integrity & detect tampering (runs built-in + optional custom YARA rules)
python -m hashguard scan /path/to/evidence --rules /path/to/custom_rules.yar

# List loaded YARA/IOC rules or run a standalone baseline-free IOC hunt
python -m hashguard rules list
python -m hashguard rules hunt /path/to/evidence --rules /path/to/custom_rules.yar

# Deep single-file forensic triage
python -m hashguard inspect /path/to/suspect.txt

# Verify HMAC seals & hash-chained custody ledger
python -m hashguard verify-chain

# Generate MACB forensic timeline (table / csv / json)
python -m hashguard timeline --format csv --out timeline.csv

# Export self-contained HTML forensic report
python -m hashguard report --format html --out forensic_report.html

# Continuous real-time integrity monitoring
python -m hashguard watch /path/to/evidence --interval 2.0 --alert-log alerts.jsonl

# Launch interactive local forensic web console
python -m hashguard serve --port 8420
```

## Project Structure

```text
hashguard/
├── __init__.py          # Package metadata
├── __main__.py          # `python -m hashguard` entry point
├── cli.py               # CLI commands & isolated forensic demo
├── core/
│   ├── models.py        # ForensicTimestamps, FileRecord, TamperFinding, ScanSummary
│   ├── hashing.py       # Single-pass SHA-256/BLAKE2b/SHA-512, chunk diffs, entropy, HMAC
│   ├── forensics.py     # MACB extraction, timestomp heuristics, magic bytes, NTFS ADS
│   ├── storage.py       # Tamper-evident SQLite store & hash-chained audit ledger
│   ├── rules.py         # YARA-style .yar/.yara parser & forensic IOC rule engine
│   ├── scanner.py       # Baseline sealing & differential forensic tamper scanner
│   ├── monitor.py       # Continuous real-time watcher with alert deduplication
│   └── reporter.py      # MACB timeline & HTML/CSV/JSON forensic report exporters
└── web/
    ├── server.py        # Zero-dependency ThreadingHTTPServer & REST API
    └── static/
        └── index.html   # Interactive dark-mode forensic investigation console
```

## Running Tests

```bash
python -m unittest discover -s tests -v
```

## Documentation

- [PROJECT_DOCUMENTATION.md](PROJECT_DOCUMENTATION.md) / [PROJECT_DOCUMENTATION.pdf](PROJECT_DOCUMENTATION.pdf) — Complete technical & forensic documentation
- `charts/` — Forensic PNG visualizations (`chart1_macb_timeline.png`, `chart2_tamper_breakdown.png`, `chart3_entropy_heatmap.png`)

## Team & Academic Credits (M.Sc. DFIS · Group 1)

- **Guide / Examiner:** Om Prakash Chaurasia
- **Members:**
  - Vadlamudi Dola Venkata Durga Lakshmi Srija (`26MSDFR033`) — Menu, input & CLI validation
  - Ashwin (`26MSDFR045`) — Core hashing & tamper scanner
  - P Nagaraju (`26MSDFR047`) — Data structures, models & YARA/IOC rules
  - Pranit Kumar (`26MSDFR052`) — Custody DB, files & forensics
  - K Bapuji Naik (`26MSDFR057`) — Data analysis, charts, watcher, reports & web UI


"""Tamper-evident SQLite forensic storage with HMAC-sealed baselines and hash-chained audit ledger."""

from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
import os
import secrets
import sqlite3
from pathlib import Path
from typing import Any, Iterator

from hashguard.core.forensics import utc_now_iso
from hashguard.core.hashing import compute_hmac_hex, verify_hmac_hex
from hashguard.core.models import FileRecord, ScanSummary

DEFAULT_STORE_DIR = Path(".hashguard")
DEFAULT_DB_PATH = DEFAULT_STORE_DIR / "hashguard.db"


class ForensicStore:
    """Persistent, tamper-evident SQLite repository for baselines, scans, and audit ledger."""

    def __init__(self, db_path: Path | str | None = None, custody_key: bytes | None = None) -> None:
        self.db_path = Path(db_path) if db_path else DEFAULT_DB_PATH
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._custody_key = custody_key or self._load_or_create_key()
        self._init_schema()

    def _key_path(self) -> Path:
        return self.db_path.parent / f".{self.db_path.stem}.custody.key"

    def _load_or_create_key(self) -> bytes:
        env_key = os.environ.get("HASHGUARD_KEY")
        if env_key:
            return hashlib.sha256(env_key.encode("utf-8")).digest()

        key_file = self._key_path()
        if key_file.exists():
            raw = key_file.read_text(encoding="utf-8").strip()
            return bytes.fromhex(raw)

        new_key = secrets.token_bytes(32)
        key_file.write_text(new_key.hex(), encoding="utf-8")
        try:
            os.chmod(key_file, 0o600)
        except OSError:
            pass
        return new_key

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA foreign_keys=ON")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS baselines (
                    baseline_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    root_path TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    file_count INTEGER NOT NULL,
                    exclude_patterns TEXT NOT NULL,
                    manifest_hmac TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS baseline_files (
                    baseline_id TEXT NOT NULL,
                    rel_path TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    record_json TEXT NOT NULL,
                    PRIMARY KEY (baseline_id, rel_path),
                    FOREIGN KEY (baseline_id) REFERENCES baselines(baseline_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS scans (
                    scan_id TEXT PRIMARY KEY,
                    baseline_id TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    finished_at TEXT NOT NULL,
                    status TEXT NOT NULL,
                    summary_json TEXT NOT NULL,
                    FOREIGN KEY (baseline_id) REFERENCES baselines(baseline_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS audit_ledger (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL
                );
                """
            )

    @staticmethod
    def _canonical_manifest_payload(
        baseline_id: str,
        name: str,
        root_path: str,
        created_at: str,
        records: list[FileRecord],
    ) -> bytes:
        ordered = sorted(records, key=lambda r: r.rel_path)
        manifest = {
            "baseline_id": baseline_id,
            "name": name,
            "root_path": root_path,
            "created_at": created_at,
            "files": [
                {
                    "rel_path": r.rel_path,
                    "size": r.size,
                    "sha256": r.sha256,
                    "blake2b": r.blake2b,
                    "mtime_ns": r.timestamps.mtime_ns,
                    "mode": r.mode,
                }
                for r in ordered
            ],
        }
        return json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def append_audit_event(self, event_type: str, payload: dict[str, Any]) -> str:
        """Append a cryptographically hash-chained event to the forensic audit ledger."""
        ts = utc_now_iso()
        payload_json = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        with self._connect() as conn:
            row = conn.execute(
                "SELECT entry_hash FROM audit_ledger ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            prev_hash = row["entry_hash"] if row else ("0" * 64)
            material = f"{ts}|{event_type}|{payload_json}|{prev_hash}".encode("utf-8")
            entry_hash = hashlib.sha256(material).hexdigest()
            conn.execute(
                """
                INSERT INTO audit_ledger (timestamp, event_type, payload_json, prev_hash, entry_hash)
                VALUES (?, ?, ?, ?, ?)
                """,
                (ts, event_type, payload_json, prev_hash, entry_hash),
            )
            return entry_hash

    def verify_audit_chain(self) -> tuple[bool, int, str | None]:
        """Verify the entire hash-chained audit ledger from genesis to head."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT seq, timestamp, event_type, payload_json, prev_hash, entry_hash FROM audit_ledger ORDER BY seq ASC"
            ).fetchall()

        expected_prev = "0" * 64
        for row in rows:
            if row["prev_hash"] != expected_prev:
                return False, len(rows), f"Broken prev_hash link at seq={row['seq']}"
            material = f"{row['timestamp']}|{row['event_type']}|{row['payload_json']}|{row['prev_hash']}".encode("utf-8")
            recomputed = hashlib.sha256(material).hexdigest()
            if recomputed != row["entry_hash"]:
                return False, len(rows), f"Tampered entry_hash at seq={row['seq']}"
            expected_prev = row["entry_hash"]

        return True, len(rows), None

    def save_baseline(
        self,
        baseline_id: str,
        name: str,
        root_path: str,
        records: list[FileRecord],
        exclude_patterns: list[str],
    ) -> dict[str, Any]:
        """Persist a sealed baseline snapshot and record its custody event."""
        created_at = utc_now_iso()
        payload_bytes = self._canonical_manifest_payload(
            baseline_id, name, root_path, created_at, records
        )
        manifest_hmac = compute_hmac_hex(self._custody_key, payload_bytes)

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO baselines (baseline_id, name, root_path, created_at, file_count, exclude_patterns, manifest_hmac)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    baseline_id,
                    name,
                    root_path,
                    created_at,
                    len(records),
                    json.dumps(exclude_patterns),
                    manifest_hmac,
                ),
            )
            conn.executemany(
                """
                INSERT INTO baseline_files (baseline_id, rel_path, sha256, record_json)
                VALUES (?, ?, ?, ?)
                """,
                [
                    (baseline_id, r.rel_path, r.sha256, json.dumps(r.to_dict()))
                    for r in records
                ],
            )

        self.append_audit_event(
            "BASELINE_SEALED",
            {
                "baseline_id": baseline_id,
                "name": name,
                "root_path": root_path,
                "file_count": len(records),
                "manifest_hmac": manifest_hmac,
            },
        )
        return {
            "baseline_id": baseline_id,
            "name": name,
            "root_path": root_path,
            "created_at": created_at,
            "file_count": len(records),
            "exclude_patterns": exclude_patterns,
            "manifest_hmac": manifest_hmac,
        }

    def get_baseline(self, identifier: str | None = None) -> tuple[dict[str, Any], list[FileRecord]] | None:
        """Retrieve a baseline by ID or name, or the most recent baseline if identifier is None."""
        with self._connect() as conn:
            if identifier:
                row = conn.execute(
                    "SELECT * FROM baselines WHERE baseline_id = ? OR name = ? ORDER BY created_at DESC LIMIT 1",
                    (identifier, identifier),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT * FROM baselines ORDER BY created_at DESC LIMIT 1"
                ).fetchone()

            if not row:
                return None

            file_rows = conn.execute(
                "SELECT record_json FROM baseline_files WHERE baseline_id = ? ORDER BY rel_path ASC",
                (row["baseline_id"],),
            ).fetchall()

        records = [FileRecord.from_dict(json.loads(fr["record_json"])) for fr in file_rows]
        meta = {
            "baseline_id": row["baseline_id"],
            "name": row["name"],
            "root_path": row["root_path"],
            "created_at": row["created_at"],
            "file_count": row["file_count"],
            "exclude_patterns": json.loads(row["exclude_patterns"]),
            "manifest_hmac": row["manifest_hmac"],
        }
        return meta, records

    def verify_baseline_hmac(self, meta: dict[str, Any], records: list[FileRecord]) -> bool:
        """Verify that a stored baseline has not been tampered with since sealing."""
        payload = self._canonical_manifest_payload(
            meta["baseline_id"],
            meta["name"],
            meta["root_path"],
            meta["created_at"],
            records,
        )
        return verify_hmac_hex(self._custody_key, payload, meta["manifest_hmac"])

    def list_baselines(self) -> list[dict[str, Any]]:
        """List all stored baselines."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT baseline_id, name, root_path, created_at, file_count, exclude_patterns, manifest_hmac FROM baselines ORDER BY created_at DESC"
            ).fetchall()
        return [
            {
                "baseline_id": r["baseline_id"],
                "name": r["name"],
                "root_path": r["root_path"],
                "created_at": r["created_at"],
                "file_count": r["file_count"],
                "exclude_patterns": json.loads(r["exclude_patterns"]),
                "manifest_hmac": r["manifest_hmac"],
            }
            for r in rows
        ]

    def save_scan(self, summary: ScanSummary) -> None:
        """Save scan results and append a custody audit log entry."""
        summary_dict = summary.to_dict()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO scans (scan_id, baseline_id, started_at, finished_at, status, summary_json)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    summary.scan_id,
                    summary.baseline_id,
                    summary.started_at,
                    summary.finished_at,
                    summary.status,
                    json.dumps(summary_dict),
                ),
            )
        self.append_audit_event(
            "INTEGRITY_SCAN_COMPLETED",
            {
                "scan_id": summary.scan_id,
                "baseline_id": summary.baseline_id,
                "status": summary.status,
                "finding_count": len(summary.findings),
                "severity_counts": summary.severity_counts,
            },
        )

    def list_scans(self, limit: int = 25) -> list[dict[str, Any]]:
        """Return recent scan summaries."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT summary_json FROM scans ORDER BY finished_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [json.loads(r["summary_json"]) for r in rows]

    def get_scan(self, scan_id: str | None = None) -> dict[str, Any] | None:
        """Fetch a specific scan summary or the latest scan."""
        with self._connect() as conn:
            if scan_id:
                row = conn.execute(
                    "SELECT summary_json FROM scans WHERE scan_id = ?", (scan_id,)
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT summary_json FROM scans ORDER BY finished_at DESC LIMIT 1"
                ).fetchone()
        return json.loads(row["summary_json"]) if row else None

    def get_audit_ledger(self, limit: int = 100) -> list[dict[str, Any]]:
        """Return recent entries from the hash-chained audit ledger."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT seq, timestamp, event_type, payload_json, prev_hash, entry_hash FROM audit_ledger ORDER BY seq DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [
            {
                "seq": r["seq"],
                "timestamp": r["timestamp"],
                "event_type": r["event_type"],
                "payload": json.loads(r["payload_json"]),
                "prev_hash": r["prev_hash"],
                "entry_hash": r["entry_hash"],
            }
            for r in rows
        ]

"""Core data models for hashguard file integrity monitoring and forensics."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Forensic severity classification for tamper findings."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class FindingType(str, Enum):
    """Specific tamper or forensic anomaly categories."""

    CONTENT_MODIFIED = "CONTENT_MODIFIED"
    FILE_CREATED = "FILE_CREATED"
    FILE_DELETED = "FILE_DELETED"
    FILE_RENAMED = "FILE_RENAMED"
    TIMESTOMP_DETECTED = "TIMESTOMP_DETECTED"
    MASQUERADE_DETECTED = "MASQUERADE_DETECTED"
    ENTROPY_ANOMALY = "ENTROPY_ANOMALY"
    ADS_DETECTED = "ADS_DETECTED"
    METADATA_TAMPERED = "METADATA_TAMPERED"
    RULE_MATCH = "RULE_MATCH"
    BASELINE_TAMPERED = "BASELINE_TAMPERED"
    READ_ERROR = "READ_ERROR"


@dataclass
class ForensicTimestamps:
    """MACB + nanosecond precision timestamps for forensic analysis."""

    mtime_ns: int
    atime_ns: int
    ctime_ns: int
    birthtime_ns: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ForensicTimestamps:
        return cls(
            mtime_ns=int(data["mtime_ns"]),
            atime_ns=int(data["atime_ns"]),
            ctime_ns=int(data["ctime_ns"]),
            birthtime_ns=int(data["birthtime_ns"]) if data.get("birthtime_ns") is not None else None,
        )


@dataclass
class FileRecord:
    """Complete forensic snapshot of a single file."""

    rel_path: str
    abs_path: str
    size: int
    sha256: str
    blake2b: str
    sha512: str
    chunk_hashes: list[str]
    chunk_size: int
    entropy: float
    magic_type: str | None
    magic_mismatch: bool
    mode: int
    inode: int
    nlink: int
    uid: int
    gid: int
    win_attributes: list[str]
    ads_streams: list[dict[str, Any]]
    timestamps: ForensicTimestamps
    timestomp_indicators: list[str] = field(default_factory=list)
    captured_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> FileRecord:
        return cls(
            rel_path=data["rel_path"],
            abs_path=data["abs_path"],
            size=int(data["size"]),
            sha256=data["sha256"],
            blake2b=data["blake2b"],
            sha512=data["sha512"],
            chunk_hashes=list(data.get("chunk_hashes", [])),
            chunk_size=int(data.get("chunk_size", 65536)),
            entropy=float(data.get("entropy", 0.0)),
            magic_type=data.get("magic_type"),
            magic_mismatch=bool(data.get("magic_mismatch", False)),
            mode=int(data["mode"]),
            inode=int(data["inode"]),
            nlink=int(data["nlink"]),
            uid=int(data.get("uid", 0)),
            gid=int(data.get("gid", 0)),
            win_attributes=list(data.get("win_attributes", [])),
            ads_streams=list(data.get("ads_streams", [])),
            timestamps=ForensicTimestamps.from_dict(data["timestamps"]),
            timestomp_indicators=list(data.get("timestomp_indicators", [])),
            captured_at=data.get("captured_at", ""),
        )


@dataclass
class TamperFinding:
    """A single detected tamper event or forensic anomaly."""

    finding_id: str
    finding_type: FindingType
    severity: Severity
    rel_path: str
    summary: str
    details: dict[str, Any] = field(default_factory=dict)
    detected_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "finding_type": self.finding_type.value,
            "severity": self.severity.value,
            "rel_path": self.rel_path,
            "summary": self.summary,
            "details": self.details,
            "detected_at": self.detected_at,
        }


@dataclass
class ScanSummary:
    """Summary statistics and findings of an integrity verification scan."""

    scan_id: str
    baseline_id: str
    baseline_name: str
    root_path: str
    started_at: str
    finished_at: str
    duration_ms: float
    total_baseline_files: int
    total_scanned_files: int
    verified_clean: int
    findings: list[TamperFinding] = field(default_factory=list)
    baseline_hmac_valid: bool = True
    chain_valid: bool = True

    @property
    def status(self) -> str:
        if not self.baseline_hmac_valid or not self.chain_valid:
            return "COMPROMISED_EVIDENCE"
        if any(f.severity in (Severity.CRITICAL, Severity.HIGH) for f in self.findings):
            return "TAMPER_DETECTED"
        if self.findings:
            return "ANOMALIES_DETECTED"
        return "INTEGRITY_VERIFIED"

    @property
    def severity_counts(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.value] += 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "scan_id": self.scan_id,
            "baseline_id": self.baseline_id,
            "baseline_name": self.baseline_name,
            "root_path": self.root_path,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration_ms": round(self.duration_ms, 2),
            "status": self.status,
            "total_baseline_files": self.total_baseline_files,
            "total_scanned_files": self.total_scanned_files,
            "verified_clean": self.verified_clean,
            "severity_counts": self.severity_counts,
            "baseline_hmac_valid": self.baseline_hmac_valid,
            "chain_valid": self.chain_valid,
            "findings": [f.to_dict() for f in self.findings],
        }

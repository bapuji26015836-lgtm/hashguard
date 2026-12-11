"""File system forensic analyzers: MACB timestamps, timestomping, magic bytes, ADS, and metadata."""

from __future__ import annotations

import ctypes
import os
import stat
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from hashguard.core.hashing import DEFAULT_CHUNK_SIZE, stream_file_forensics
from hashguard.core.models import FileRecord, ForensicTimestamps

# Known file magic signatures -> (canonical type, expected extensions)
MAGIC_SIGNATURES: list[tuple[bytes, int, str, set[str]]] = [
    (b"MZ", 0, "PE/DOS Executable", {".exe", ".dll", ".sys", ".scr", ".ocx", ".cpl", ".efi", ".drv"}),
    (b"\x7fELF", 0, "ELF Binary", {".elf", ".so", ".bin", ".o", ".out", ""}),
    (b"\xfe\xed\xfa\xce", 0, "Mach-O 32-bit", {".dylib", ".bundle", ""}),
    (b"\xfe\xed\xfa\xcf", 0, "Mach-O 64-bit", {".dylib", ".bundle", ""}),
    (b"\xca\xfe\xba\xbe", 0, "Mach-O Universal / Java Class", {".class", ".dylib", ""}),
    (b"%PDF-", 0, "PDF Document", {".pdf"}),
    (b"PK\x03\x04", 0, "ZIP / OOXML / JAR Archive", {".zip", ".docx", ".xlsx", ".pptx", ".jar", ".apk", ".whl", ".odt", ".epub"}),
    (b"PK\x05\x06", 0, "ZIP Empty Archive", {".zip"}),
    (b"\x89PNG\r\n\x1a\n", 0, "PNG Image", {".png"}),
    (b"\xff\xd8\xff", 0, "JPEG Image", {".jpg", ".jpeg", ".jfif"}),
    (b"GIF87a", 0, "GIF Image", {".gif"}),
    (b"GIF89a", 0, "GIF Image", {".gif"}),
    (b"SQLite format 3\x00", 0, "SQLite 3 Database", {".db", ".sqlite", ".sqlite3"}),
    (b"\x1f\x8b\x08", 0, "GZIP Archive", {".gz", ".tgz", ".svgz"}),
    (b"Rar!\x1a\x07", 0, "RAR Archive", {".rar"}),
    (b"7z\xbc\xaf\x27\x1c", 0, "7-Zip Archive", {".7z"}),
    (b"BZh", 0, "BZip2 Archive", {".bz2"}),
    (b"OggS", 0, "Ogg Media", {".ogg", ".oga", ".ogv"}),
    (b"RIFF", 0, "RIFF (WAV/AVI/WEBP)", {".wav", ".avi", ".webp"}),
    (b"#!", 0, "POSIX Shebang Script", {".sh", ".bash", ".py", ".pl", ".rb", ".zsh", ""}),
]

# Text-like extensions where binary magic headers are suspicious masquerading
TEXT_EXTENSIONS = {".txt", ".md", ".csv", ".log", ".json", ".yaml", ".yml", ".xml", ".html", ".css", ".ini", ".cfg", ".conf", ".ps1", ".bat", ".cmd", ".py", ".js"}

# Windows file attribute flags
WIN_ATTR_FLAGS = [
    (0x1, "READONLY"),
    (0x2, "HIDDEN"),
    (0x4, "SYSTEM"),
    (0x10, "DIRECTORY"),
    (0x20, "ARCHIVE"),
    (0x400, "REPARSE_POINT"),
    (0x800, "COMPRESSED"),
    (0x4000, "ENCRYPTED"),
]


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


def ns_to_iso(ns: int | None) -> str | None:
    """Convert nanosecond epoch integer to UTC ISO-8601 string."""
    if ns is None:
        return None
    try:
        dt = datetime.fromtimestamp(ns / 1_000_000_000, tz=timezone.utc)
        return dt.isoformat()
    except (OSError, OverflowError, ValueError):
        return None


def detect_magic_type(header_bytes: bytes, file_path: Path) -> tuple[str | None, bool]:
    """Identify file magic type and flag potential extension masquerading."""
    if not header_bytes:
        return None, False

    ext = file_path.suffix.lower()
    for sig, offset, label, expected_exts in MAGIC_SIGNATURES:
        end = offset + len(sig)
        if len(header_bytes) >= end and header_bytes[offset:end] == sig:
            mismatch = False
            if ext in TEXT_EXTENSIONS and ext not in expected_exts:
                mismatch = True
            elif ext and ext not in expected_exts and label in {
                "PE/DOS Executable",
                "ELF Binary",
                "Mach-O 32-bit",
                "Mach-O 64-bit",
                "PDF Document",
                "PNG Image",
                "JPEG Image",
                "GIF Image",
                "SQLite 3 Database",
            }:
                mismatch = True
            return label, mismatch

    return None, False


def decode_windows_attributes(st_result: os.stat_result) -> list[str]:
    """Decode Windows st_file_attributes if present on stat_result."""
    attrs = getattr(st_result, "st_file_attributes", 0)
    if not attrs:
        return []
    return [name for bit, name in WIN_ATTR_FLAGS if attrs & bit]


def enumerate_ntfs_ads(file_path: Path) -> list[dict[str, Any]]:
    """Enumerate non-default NTFS Alternate Data Streams on Windows using Win32 API."""
    if sys.platform != "win32":
        return []

    streams: list[dict[str, Any]] = []
    try:
        class WIN32_FIND_STREAM_DATA(ctypes.Structure):
            _fields_ = [
                ("StreamSize", ctypes.c_int64),
                ("cStreamName", ctypes.c_wchar * 296),
            ]

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        find_first = kernel32.FindFirstStreamW
        find_first.argtypes = [ctypes.c_wchar_p, ctypes.c_int, ctypes.POINTER(WIN32_FIND_STREAM_DATA), ctypes.c_uint32]
        find_first.restype = ctypes.c_void_p

        find_next = kernel32.FindNextStreamW
        find_next.argtypes = [ctypes.c_void_p, ctypes.POINTER(WIN32_FIND_STREAM_DATA)]
        find_next.restype = ctypes.c_bool

        find_close = kernel32.FindClose
        find_close.argtypes = [ctypes.c_void_p]
        find_close.restype = ctypes.c_bool

        invalid_handle = ctypes.c_void_p(-1).value
        data = WIN32_FIND_STREAM_DATA()
        handle = find_first(str(file_path), 0, ctypes.byref(data), 0)
        if handle == invalid_handle or handle is None:
            return []

        try:
            while True:
                name = data.cStreamName
                # Skip default unnamed data stream ::$DATA
                if name and name != "::$DATA":
                    streams.append({"name": name, "size": int(data.StreamSize)})
                if not find_next(handle, ctypes.byref(data)):
                    break
        finally:
            find_close(handle)
    except Exception:
        return []

    return streams


def extract_timestamps(st_result: os.stat_result) -> ForensicTimestamps:
    """Extract MACB timestamps at nanosecond precision."""
    birthtime_ns = getattr(st_result, "st_birthtime_ns", None)
    if birthtime_ns is None and sys.platform == "win32":
        # On Windows Python <3.12 st_ctime_ns was creation time; on 3.12+ st_birthtime_ns is available
        birthtime_ns = st_result.st_ctime_ns

    return ForensicTimestamps(
        mtime_ns=int(st_result.st_mtime_ns),
        atime_ns=int(st_result.st_atime_ns),
        ctime_ns=int(st_result.st_ctime_ns),
        birthtime_ns=int(birthtime_ns) if birthtime_ns is not None else None,
    )


def analyze_static_timestomping(ts: ForensicTimestamps, now_ns: int | None = None) -> list[str]:
    """Detect intrinsic timestomping artifacts on a file's MACB timestamps."""
    indicators: list[str] = []
    if now_ns is None:
        now_ns = time.time_ns()

    skew_tolerance_ns = 60 * 1_000_000_000  # 60s clock skew tolerance

    # 1. Modified before created (impossible without manual mtime manipulation)
    if ts.birthtime_ns is not None and ts.mtime_ns < ts.birthtime_ns:
        delta_s = (ts.birthtime_ns - ts.mtime_ns) / 1_000_000_000
        indicators.append(f"RETROGRADE_MTIME_BEFORE_BIRTHTIME (delta={delta_s:.3f}s)")

    # 2. Future timestamp
    if ts.mtime_ns > now_ns + skew_tolerance_ns:
        indicators.append("FUTURE_MTIME_DETECTED")
    if ts.atime_ns > now_ns + skew_tolerance_ns:
        indicators.append("FUTURE_ATIME_DETECTED")

    # 3. Sub-second zeroing / truncation (common in Python/C utime() or naive timestomp scripts)
    mtime_sub = ts.mtime_ns % 1_000_000_000
    birth_sub = (ts.birthtime_ns % 1_000_000_000) if ts.birthtime_ns is not None else 0
    ctime_sub = ts.ctime_ns % 1_000_000_000
    if mtime_sub == 0 and (birth_sub != 0 or ctime_sub != 0):
        indicators.append("SUBSECOND_NANOSECOND_ZEROING_ON_MTIME")

    # 4. Epoch zero / pre-1980 suspicious dates
    min_sane_ns = 315_532_800 * 1_000_000_000  # 1980-01-01
    if ts.mtime_ns < min_sane_ns:
        indicators.append("PRE_1980_MTIME_ANOMALY")

    return indicators


def capture_file_record(
    file_path: Path,
    root_path: Path,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> FileRecord:
    """Capture a complete forensic FileRecord for a single file on disk."""
    st = os.stat(file_path, follow_symlinks=False)
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"Not a regular file: {file_path}")

    digest = stream_file_forensics(file_path, chunk_size=chunk_size)
    magic_type, magic_mismatch = detect_magic_type(digest.header_bytes, file_path)
    timestamps = extract_timestamps(st)
    timestomp_indicators = analyze_static_timestomping(timestamps)
    win_attrs = decode_windows_attributes(st)
    ads_streams = enumerate_ntfs_ads(file_path)

    try:
        rel_path = file_path.resolve().relative_to(root_path.resolve()).as_posix()
    except ValueError:
        rel_path = file_path.name

    return FileRecord(
        rel_path=rel_path,
        abs_path=str(file_path.resolve()),
        size=digest.size,
        sha256=digest.sha256,
        blake2b=digest.blake2b,
        sha512=digest.sha512,
        chunk_hashes=digest.chunk_hashes,
        chunk_size=digest.chunk_size,
        entropy=digest.entropy,
        magic_type=magic_type,
        magic_mismatch=magic_mismatch,
        mode=int(st.st_mode),
        inode=int(st.st_ino),
        nlink=int(st.st_nlink),
        uid=int(getattr(st, "st_uid", 0)),
        gid=int(getattr(st, "st_gid", 0)),
        win_attributes=win_attrs,
        ads_streams=ads_streams,
        timestamps=timestamps,
        timestomp_indicators=timestomp_indicators,
        captured_at=utc_now_iso(),
    )

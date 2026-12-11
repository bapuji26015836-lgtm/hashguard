"""Single-pass multi-algorithm cryptographic hashing and block-level tamper localization."""

from __future__ import annotations

import hashlib
import hmac
import math
from dataclasses import dataclass
from pathlib import Path

DEFAULT_CHUNK_SIZE = 65536  # 64 KiB forensic block granularity


@dataclass
class HashDigestResult:
    """Result of streaming a file for hashes, block Merkle chunks, and Shannon entropy."""

    size: int
    sha256: str
    blake2b: str
    sha512: str
    chunk_hashes: list[str]
    chunk_size: int
    entropy: float
    header_bytes: bytes


def compute_shannon_entropy(byte_counts: list[int], total_bytes: int) -> float:
    """Compute Shannon entropy in bits per byte (0.0 - 8.0)."""
    if total_bytes == 0:
        return 0.0
    entropy = 0.0
    for count in byte_counts:
        if count > 0:
            p = count / total_bytes
            entropy -= p * math.log2(p)
    return round(entropy, 4)


def stream_file_forensics(
    file_path: Path,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    header_len: int = 64,
) -> HashDigestResult:
    """Hash a file in a single I/O pass with SHA-256, BLAKE2b, SHA-512, chunk hashes, and entropy."""
    h_sha256 = hashlib.sha256()
    h_blake2b = hashlib.blake2b()
    h_sha512 = hashlib.sha512()
    chunk_hashes: list[str] = []
    byte_counts = [0] * 256
    total_size = 0
    header_bytes = b""

    with file_path.open("rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            if total_size == 0:
                header_bytes = chunk[:header_len]
            total_size += len(chunk)
            h_sha256.update(chunk)
            h_blake2b.update(chunk)
            h_sha512.update(chunk)
            chunk_hashes.append(hashlib.blake2b(chunk, digest_size=16).hexdigest())
            for b in chunk:
                byte_counts[b] += 1

    entropy = compute_shannon_entropy(byte_counts, total_size)
    return HashDigestResult(
        size=total_size,
        sha256=h_sha256.hexdigest(),
        blake2b=h_blake2b.hexdigest(),
        sha512=h_sha512.hexdigest(),
        chunk_hashes=chunk_hashes,
        chunk_size=chunk_size,
        entropy=entropy,
        header_bytes=header_bytes,
    )


def localize_modified_chunks(
    old_chunks: list[str],
    new_chunks: list[str],
    chunk_size: int,
) -> list[dict[str, int | str]]:
    """Identify exact byte offset ranges where file content was modified, appended, or truncated."""
    diffs: list[dict[str, int | str]] = []
    max_len = max(len(old_chunks), len(new_chunks))
    for idx in range(max_len):
        offset_start = idx * chunk_size
        offset_end = offset_start + chunk_size - 1
        if idx >= len(old_chunks):
            diffs.append(
                {
                    "chunk_index": idx,
                    "offset_start": offset_start,
                    "offset_end": offset_end,
                    "change": "APPENDED",
                }
            )
        elif idx >= len(new_chunks):
            diffs.append(
                {
                    "chunk_index": idx,
                    "offset_start": offset_start,
                    "offset_end": offset_end,
                    "change": "TRUNCATED",
                }
            )
        elif old_chunks[idx] != new_chunks[idx]:
            diffs.append(
                {
                    "chunk_index": idx,
                    "offset_start": offset_start,
                    "offset_end": offset_end,
                    "change": "MODIFIED",
                }
            )
    return diffs


def compute_hmac_hex(key: bytes, payload: bytes) -> str:
    """Compute HMAC-SHA256 hex signature for evidence sealing."""
    return hmac.new(key, payload, hashlib.sha256).hexdigest()


def verify_hmac_hex(key: bytes, payload: bytes, expected_sig: str) -> bool:
    """Constant-time verification of HMAC-SHA256 signature."""
    actual = compute_hmac_hex(key, payload)
    return hmac.compare_digest(actual, expected_sig)

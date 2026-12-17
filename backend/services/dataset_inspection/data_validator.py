"""Reusable file, record, and timestamp validation utilities for Phase 02.

Strictly read-only: identifies data quality issues without modifying,
cleaning, transforming, or deleting original dataset records.
"""

from datetime import datetime
import gzip
from pathlib import Path
from typing import Any


def validate_file_metadata(file_path: Path) -> dict[str, Any]:
    """Validate file existence, readability, size, extension, and gzip header."""
    exists = file_path.exists() and file_path.is_file()
    if not exists:
        return {
            "path": str(file_path),
            "name": file_path.name,
            "exists": False,
            "readable": False,
            "size_bytes": 0,
            "size_mb": 0.0,
            "extension": file_path.suffix.lower(),
            "is_empty": True,
            "compression": "none",
            "compression_valid": None,
            "error": "File not found",
        }

    size_bytes = file_path.stat().st_size
    ext = file_path.suffix.lower()
    is_gzip = ext == ".gz"
    readable = False
    compression_valid = None
    error = None

    try:
        if is_gzip:
            with gzip.open(file_path, "rt", encoding="utf-8", errors="replace") as fh:
                first_chunk = fh.read(64)
                readable = True
                compression_valid = True
                is_empty = size_bytes == 0 or len(first_chunk) == 0
        else:
            with open(file_path, "r", encoding="utf-8", errors="replace") as fh:
                first_chunk = fh.read(64)
                readable = True
                is_empty = size_bytes == 0 or len(first_chunk) == 0
    except Exception as exc:
        readable = False
        is_empty = size_bytes == 0
        if is_gzip:
            compression_valid = False
        error = str(exc)

    return {
        "path": str(file_path),
        "name": file_path.name,
        "exists": True,
        "readable": readable,
        "size_bytes": size_bytes,
        "size_mb": round(size_bytes / (1024 * 1024), 4),
        "extension": ext,
        "is_empty": is_empty,
        "compression": "gzip" if is_gzip else "none",
        "compression_valid": compression_valid,
        "error": error,
    }


def validate_unix_timestamp(raw_value: str) -> tuple[bool, int | None]:
    """Validate an integer relative/Unix timestamp string (used in LANL)."""
    if raw_value is None:
        return False, None
    val = raw_value.strip()
    if not val:
        return False, None
    try:
        ts = int(val)
        if ts < 0:
            return False, None
        return True, ts
    except ValueError:
        return False, None


def validate_iso_timestamp(raw_value: str) -> tuple[bool, str | None]:
    """Validate an ISO-8601 timestamp string (used in SOCBED JSONL/logs)."""
    if not isinstance(raw_value, str):
        return False, None
    val = raw_value.strip()
    if not val:
        return False, None
    normalized = val.replace("Z", "+00:00")
    try:
        datetime.fromisoformat(normalized)
        return True, val
    except ValueError:
        return False, None

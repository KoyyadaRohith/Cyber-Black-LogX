"""Memory-safe streaming, atomic file writing, checkpointing, and profiling utilities."""

from contextlib import contextmanager
import gzip
import json
import os
from pathlib import Path
import shutil
import tracemalloc
from typing import Any, Iterator


def get_project_root() -> Path:
    """Resolve the Cyber Black LogX project root directory."""
    return Path(__file__).resolve().parents[3]


def check_free_disk_gb(path: Path | None = None) -> float:
    """Return free disk space in GB for the target path."""
    target = path or get_project_root()
    usage = shutil.disk_usage(target)
    return round(usage.free / (1024 ** 3), 2)


@contextmanager
def track_memory_peak(enabled: bool = True) -> Iterator[dict[str, float]]:
    """Measure peak Python heap memory (MB) using tracemalloc when enabled."""
    stats = {"peak_mb": 0.0}
    if not enabled:
        yield stats
        return
    already_tracing = tracemalloc.is_tracing()
    if not already_tracing:
        tracemalloc.start()
    try:
        yield stats
    finally:
        _, peak = tracemalloc.get_traced_memory()
        stats["peak_mb"] = round(peak / (1024 * 1024), 3)
        if not already_tracing:
            tracemalloc.stop()


def write_atomic_json(target_path: Path, payload: Any) -> None:
    """Write JSON to a temporary file and atomically rename on success."""
    target_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = target_path.with_suffix(target_path.suffix + ".tmp")
    with open(tmp_path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)
    os.replace(tmp_path, target_path)


class AtomicGzipJsonlWriter:
    """Stream JSONL records to a .tmp.gz file and atomically rename on clean close."""

    def __init__(self, target_path: Path, compresslevel: int = 6) -> None:
        self.target_path = target_path
        self.target_path.parent.mkdir(parents=True, exist_ok=True)
        self.tmp_path = target_path.with_suffix(target_path.suffix + ".tmp")
        self._fh = gzip.open(self.tmp_path, "wt", encoding="utf-8", compresslevel=compresslevel)
        self.records_written = 0
        self._closed = False

    def write(self, record: dict[str, Any]) -> None:
        self._fh.write(json.dumps(record, ensure_ascii=False) + "\n")
        self.records_written += 1

    def close(self, commit: bool = True) -> None:
        if self._closed:
            return
        self._fh.close()
        self._closed = True
        if commit:
            os.replace(self.tmp_path, self.target_path)
        elif self.tmp_path.exists():
            self.tmp_path.unlink()

    def __enter__(self) -> "AtomicGzipJsonlWriter":
        return self

    def __exit__(self, exc_type, _exc_val, _exc_tb) -> None:
        self.close(commit=(exc_type is None))


def save_checkpoint(checkpoint_path: Path, state: dict[str, Any]) -> None:
    """Persist resumable processing state atomically."""
    write_atomic_json(checkpoint_path, state)


def load_checkpoint(checkpoint_path: Path) -> dict[str, Any] | None:
    """Load an existing checkpoint if present."""
    if not checkpoint_path.exists():
        return None
    with open(checkpoint_path, "r", encoding="utf-8") as fh:
        return json.load(fh)

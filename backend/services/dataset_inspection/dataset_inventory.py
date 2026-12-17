"""Dataset inventory discovery for LANL and SOCBED raw directories."""

from pathlib import Path
from typing import Any
from services.dataset_inspection.data_validator import validate_file_metadata

LANL_EXPECTED_FILES = [
    "auth.txt.gz",
    "flows.txt.gz",
    "dns.txt.gz",
    "redteam.txt.gz",
]

SOCBED_CATEGORY_PATTERNS = {
    "windows_logs": "winlogbeat_*.jsonl",
    "syslog": "syslog_*.jsonl",
    "sigma_alerts": "sigma_*.jsonl",
    "attack_simulation": "attackconsole_*",
    "vm_console": "vmconsole_*",
}


def get_dataset_root(project_root: Path | None = None) -> Path:
    """Resolve the project dataset/ directory safely."""
    if project_root is not None:
        return project_root / "dataset"
    return Path(__file__).resolve().parents[3] / "dataset"


def _detect_format(path: Path) -> str:
    name = path.name.lower()
    if name.endswith(".txt.gz"):
        return "gzip-csv-text"
    if name.endswith(".jsonl"):
        return "jsonl"
    if name.endswith(".json"):
        return "json"
    if name.endswith(".log") or name.endswith(".stdout"):
        return "text-log"
    if name.endswith(".yml") or name.endswith(".yaml"):
        return "yaml"
    if name.endswith(".py"):
        return "python-script"
    if name.endswith(".md"):
        return "markdown"
    return path.suffix.lstrip(".").lower() or "unknown"


def collect_dataset_inventory(project_root: Path | None = None) -> dict[str, Any]:
    """Discover and validate availability of LANL and SOCBED raw datasets."""
    dataset_root = get_dataset_root(project_root)
    raw_lanl_dir = dataset_root / "raw" / "LANL"
    raw_socbed_dir = dataset_root / "raw" / "SOCBED"

    lanl_files = []
    for fname in LANL_EXPECTED_FILES:
        fpath = raw_lanl_dir / fname
        meta = validate_file_metadata(fpath)
        meta["dataset"] = "LANL"
        meta["format"] = _detect_format(fpath)
        meta["relative_path"] = f"dataset/raw/LANL/{fname}"
        lanl_files.append(meta)

    socbed_files = []
    socbed_categories = {k: 0 for k in SOCBED_CATEGORY_PATTERNS}
    socbed_other_files = 0
    if raw_socbed_dir.exists():
        for fpath in sorted(raw_socbed_dir.rglob("*")):
            if not fpath.is_file() or fpath.name == ".gitkeep":
                continue
            rel = fpath.relative_to(dataset_root.parent).as_posix()
            name = fpath.name
            category = "other"
            if name.startswith("winlogbeat_") and name.endswith(".jsonl"):
                category = "windows_logs"
                socbed_categories["windows_logs"] += 1
            elif name.startswith("syslog_") and name.endswith(".jsonl"):
                category = "syslog"
                socbed_categories["syslog"] += 1
            elif name.startswith("sigma_") and name.endswith(".jsonl"):
                category = "sigma_alerts"
                socbed_categories["sigma_alerts"] += 1
            elif name.startswith("attackconsole_"):
                category = "attack_simulation"
                socbed_categories["attack_simulation"] += 1
            elif name.startswith("vmconsole_"):
                category = "vm_console"
                socbed_categories["vm_console"] += 1
            else:
                socbed_other_files += 1

            if category != "other":
                meta = validate_file_metadata(fpath)
            else:
                size_bytes = fpath.stat().st_size
                meta = {
                    "path": str(fpath),
                    "name": fpath.name,
                    "exists": True,
                    "readable": True,
                    "size_bytes": size_bytes,
                    "size_mb": round(size_bytes / (1024 * 1024), 4),
                    "extension": fpath.suffix.lower(),
                    "is_empty": size_bytes == 0,
                    "compression": "none",
                    "compression_valid": None,
                    "error": None,
                }
            meta["dataset"] = "SOCBED"
            meta["category"] = category
            meta["format"] = _detect_format(fpath)
            meta["relative_path"] = rel
            socbed_files.append(meta)

    return {
        "dataset_root": str(dataset_root),
        "lanl": {
            "directory": str(raw_lanl_dir),
            "expected_count": len(LANL_EXPECTED_FILES),
            "available_count": sum(1 for f in lanl_files if f["exists"]),
            "total_size_mb": round(sum(f["size_mb"] for f in lanl_files), 2),
            "files": lanl_files,
        },
        "socbed": {
            "directory": str(raw_socbed_dir),
            "available_count": len(socbed_files),
            "category_counts": socbed_categories,
            "other_files_count": socbed_other_files,
            "total_size_mb": round(sum(f["size_mb"] for f in socbed_files), 2),
            "files": socbed_files,
        },
    }

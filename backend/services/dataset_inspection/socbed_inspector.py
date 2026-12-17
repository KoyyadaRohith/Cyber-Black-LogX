"""Memory-efficient line-by-line inspector for the SOCBED Example Dataset.

Inspects Winlogbeat JSONL, Syslog JSONL, Sigma alerts JSONL, Attackconsole logs,
and VMconsole logs without modifying original files or loading entire datasets
into memory.
"""

from collections import Counter
import json
from pathlib import Path
import re
import time
from typing import Any, Callable

from services.dataset_inspection.data_validator import validate_iso_timestamp
from services.dataset_inspection.dataset_inventory import get_dataset_root

ATTACK_RE = re.compile(r'attack="([^"]+)"')
EVENT_RE = re.compile(r'event="([^"]+)"')


def _update_ts_bounds(bounds: dict[str, str | None], ts: str | None) -> None:
    if ts is None:
        return
    if bounds["min"] is None or ts < bounds["min"]:
        bounds["min"] = ts
    if bounds["max"] is None or ts > bounds["max"]:
        bounds["max"] = ts


def inspect_socbed_dataset(
    project_root: Path | None = None,
    chunk_size: int = 50_000,
    max_records_per_file: int | None = None,
    progress_callback: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Stream-inspect SOCBED log and alert files by category."""
    start_time = time.perf_counter()
    socbed_dir = get_dataset_root(project_root) / "raw" / "SOCBED"

    if not socbed_dir.exists():
        return {
            "dataset": "SOCBED",
            "directory": str(socbed_dir),
            "available": False,
            "total_duration_seconds": round(time.perf_counter() - start_time, 4),
            "categories": {},
        }

    categories: dict[str, dict[str, Any]] = {
        "windows_logs": {
            "files": [],
            "records_processed": 0,
            "invalid_json": 0,
            "invalid_timestamps": 0,
            "missing_fields": Counter(),
            "top_level_keys": set(),
            "event_ids": Counter(),
            "providers": Counter(),
            "hosts": Counter(),
            "log_levels": Counter(),
            "ts_bounds": {"min": None, "max": None},
            "completed_full_scan": True,
        },
        "syslog": {
            "files": [],
            "records_processed": 0,
            "invalid_json": 0,
            "invalid_timestamps": 0,
            "missing_fields": Counter(),
            "top_level_keys": set(),
            "programs": Counter(),
            "severities": Counter(),
            "hosts": Counter(),
            "logsources": Counter(),
            "ts_bounds": {"min": None, "max": None},
            "completed_full_scan": True,
        },
        "sigma_alerts": {
            "files": [],
            "records_processed": 0,
            "invalid_json": 0,
            "invalid_timestamps": 0,
            "missing_fields": Counter(),
            "top_level_keys": set(),
            "rule_titles": Counter(),
            "rule_levels": Counter(),
            "rule_ids": Counter(),
            "ts_bounds": {"min": None, "max": None},
            "completed_full_scan": True,
        },
        "attack_simulation": {
            "files": [],
            "lines_processed": 0,
            "malformed_lines": 0,
            "events": Counter(),
            "attacks": Counter(),
            "ts_bounds": {"min": None, "max": None},
            "completed_full_scan": True,
        },
        "vm_console": {
            "files": [],
            "lines_processed": 0,
            "log_levels": Counter(),
            "sample_messages": [],
            "completed_full_scan": True,
        },
    }

    interrupted = False
    try:
        all_files = sorted(p for p in socbed_dir.rglob("*") if p.is_file() and p.name != ".gitkeep")
        for fpath in all_files:
            name = fpath.name
            if name.startswith("winlogbeat_") and name.endswith(".jsonl"):
                cat = categories["windows_logs"]
                cat["files"].append(fpath.relative_to(socbed_dir).as_posix())
                _scan_winlogbeat(fpath, cat, chunk_size, max_records_per_file, progress_callback)
            elif name.startswith("syslog_") and name.endswith(".jsonl"):
                cat = categories["syslog"]
                cat["files"].append(fpath.relative_to(socbed_dir).as_posix())
                _scan_syslog(fpath, cat, chunk_size, max_records_per_file, progress_callback)
            elif name.startswith("sigma_") and name.endswith(".jsonl"):
                cat = categories["sigma_alerts"]
                cat["files"].append(fpath.relative_to(socbed_dir).as_posix())
                _scan_sigma(fpath, cat, chunk_size, max_records_per_file, progress_callback)
            elif name.startswith("attackconsole_") and name.endswith(".log"):
                cat = categories["attack_simulation"]
                cat["files"].append(fpath.relative_to(socbed_dir).as_posix())
                _scan_attackconsole(fpath, cat, max_records_per_file)
            elif name.startswith("vmconsole_") and name.endswith(".log"):
                cat = categories["vm_console"]
                cat["files"].append(fpath.relative_to(socbed_dir).as_posix())
                _scan_vmconsole(fpath, cat, max_records_per_file)
    except KeyboardInterrupt:
        interrupted = True
        for cat in categories.values():
            cat["completed_full_scan"] = False

    # Serialize sets/Counters into JSON-friendly dicts
    serialized_categories: dict[str, Any] = {}
    for cat_name, cat_data in categories.items():
        entry: dict[str, Any] = {
            "file_count": len(cat_data["files"]),
            "files": cat_data["files"],
            "completed_full_scan": cat_data["completed_full_scan"],
        }
        for key, val in cat_data.items():
            if key in ("files", "completed_full_scan"):
                continue
            if isinstance(val, Counter):
                if key == "missing_fields":
                    entry[key] = dict(val)
                else:
                    entry[key] = {
                        "unique_count": len(val),
                        "top_10": val.most_common(10),
                    }
            elif isinstance(val, set):
                entry[key] = sorted(val)
            else:
                entry[key] = val
        serialized_categories[cat_name] = entry

    return {
        "dataset": "SOCBED",
        "directory": str(socbed_dir),
        "available": True,
        "scan_mode": "sample" if max_records_per_file is not None else "full",
        "max_records_per_file": max_records_per_file,
        "chunk_size": chunk_size,
        "interrupted": interrupted,
        "total_duration_seconds": round(time.perf_counter() - start_time, 4),
        "categories": serialized_categories,
    }


def _scan_winlogbeat(
    fpath: Path,
    cat: dict[str, Any],
    chunk_size: int,
    max_records: int | None,
    progress_callback: Callable[[str], None] | None,
) -> None:
    count = 0
    with open(fpath, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if max_records is not None and count >= max_records:
                cat["completed_full_scan"] = False
                break
            raw = line.strip()
            if not raw:
                continue
            count += 1
            cat["records_processed"] += 1
            try:
                obj = json.loads(raw)
            except json.JSONDecodeError:
                cat["invalid_json"] += 1
                continue

            cat["top_level_keys"].update(obj.keys())
            ts_ok, ts_val = validate_iso_timestamp(obj.get("@timestamp", ""))
            if not ts_ok:
                cat["invalid_timestamps"] += 1
            else:
                _update_ts_bounds(cat["ts_bounds"], ts_val)

            winlog = obj.get("winlog") or {}
            event_id = winlog.get("event_id") or (obj.get("event") or {}).get("code")
            if event_id is not None:
                cat["event_ids"][str(event_id)] += 1
            else:
                cat["missing_fields"]["event_id"] += 1

            provider = winlog.get("provider_name")
            if provider:
                cat["providers"][str(provider)] += 1
            else:
                cat["missing_fields"]["provider_name"] += 1

            host = (obj.get("host") or {}).get("name") or (obj.get("agent") or {}).get("hostname")
            if host:
                cat["hosts"][str(host)] += 1
            else:
                cat["missing_fields"]["host"] += 1

            level = (obj.get("log") or {}).get("level")
            if level:
                cat["log_levels"][str(level)] += 1
            else:
                cat["missing_fields"]["log.level"] += 1

            if progress_callback and chunk_size > 0 and cat["records_processed"] % chunk_size == 0:
                progress_callback(f"[SOCBED:windows_logs] Processed {cat['records_processed']:,} records...")


def _scan_syslog(
    fpath: Path,
    cat: dict[str, Any],
    chunk_size: int,
    max_records: int | None,
    progress_callback: Callable[[str], None] | None,
) -> None:
    count = 0
    with open(fpath, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if max_records is not None and count >= max_records:
                cat["completed_full_scan"] = False
                break
            raw = line.strip()
            if not raw:
                continue
            count += 1
            cat["records_processed"] += 1
            try:
                obj = json.loads(raw)
            except json.JSONDecodeError:
                cat["invalid_json"] += 1
                continue

            cat["top_level_keys"].update(obj.keys())
            ts_ok, ts_val = validate_iso_timestamp(obj.get("@timestamp", ""))
            if not ts_ok:
                cat["invalid_timestamps"] += 1
            else:
                _update_ts_bounds(cat["ts_bounds"], ts_val)

            for field, counter_key in [
                ("program", "programs"),
                ("severity_label", "severities"),
                ("host", "hosts"),
                ("logsource", "logsources"),
            ]:
                val = obj.get(field)
                if val is not None and str(val).strip():
                    cat[counter_key][str(val)] += 1
                else:
                    cat["missing_fields"][field] += 1

            if progress_callback and chunk_size > 0 and cat["records_processed"] % chunk_size == 0:
                progress_callback(f"[SOCBED:syslog] Processed {cat['records_processed']:,} records...")


def _scan_sigma(
    fpath: Path,
    cat: dict[str, Any],
    chunk_size: int,
    max_records: int | None,
    progress_callback: Callable[[str], None] | None,
) -> None:
    count = 0
    with open(fpath, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if max_records is not None and count >= max_records:
                cat["completed_full_scan"] = False
                break
            raw = line.strip()
            if not raw:
                continue
            count += 1
            cat["records_processed"] += 1
            try:
                obj = json.loads(raw)
            except json.JSONDecodeError:
                cat["invalid_json"] += 1
                continue

            cat["top_level_keys"].update(obj.keys())
            event_obj = obj.get("event") or {}
            ts_ok, ts_val = validate_iso_timestamp(event_obj.get("@timestamp", ""))
            if not ts_ok:
                cat["invalid_timestamps"] += 1
            else:
                _update_ts_bounds(cat["ts_bounds"], ts_val)

            rules = obj.get("rules")
            if not isinstance(rules, list) or not rules:
                cat["missing_fields"]["rules"] += 1
                continue
            for rule in rules:
                if not isinstance(rule, dict):
                    continue
                if rule.get("title"):
                    cat["rule_titles"][str(rule["title"])] += 1
                if rule.get("level"):
                    cat["rule_levels"][str(rule["level"])] += 1
                if rule.get("id"):
                    cat["rule_ids"][str(rule["id"])] += 1

            if progress_callback and chunk_size > 0 and cat["records_processed"] % chunk_size == 0:
                progress_callback(f"[SOCBED:sigma_alerts] Processed {cat['records_processed']:,} records...")


def _scan_attackconsole(fpath: Path, cat: dict[str, Any], max_records: int | None) -> None:
    count = 0
    with open(fpath, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if max_records is not None and count >= max_records:
                cat["completed_full_scan"] = False
                break
            raw = line.strip()
            if not raw:
                continue
            count += 1
            cat["lines_processed"] += 1
            first_tok = raw.split(" ", 1)[0]
            ts_ok, ts_val = validate_iso_timestamp(first_tok)
            if ts_ok:
                _update_ts_bounds(cat["ts_bounds"], ts_val)
            ev_match = EVENT_RE.search(raw)
            if ev_match:
                cat["events"][ev_match.group(1)] += 1
            atk_match = ATTACK_RE.search(raw)
            if atk_match:
                cat["attacks"][atk_match.group(1)] += 1
            if not ev_match and not atk_match:
                cat["malformed_lines"] += 1


def _scan_vmconsole(fpath: Path, cat: dict[str, Any], max_records: int | None) -> None:
    count = 0
    with open(fpath, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if max_records is not None and count >= max_records:
                cat["completed_full_scan"] = False
                break
            raw = line.strip()
            if not raw:
                continue
            count += 1
            cat["lines_processed"] += 1
            if raw.startswith("[") and "]" in raw:
                lvl = raw[1:raw.index("]")]
                cat["log_levels"][lvl] += 1
            if len(cat["sample_messages"]) < 5:
                cat["sample_messages"].append(raw[:160])

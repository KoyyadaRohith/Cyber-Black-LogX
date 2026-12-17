"""SOCBED label availability, Sigma structure, and scenario validator for Phase 02.5."""

from collections import Counter
import json
from pathlib import Path
import re
import time
from typing import Any

from services.dataset_inspection.dataset_inventory import get_dataset_root
from services.dataset_inspection.timestamp_validator import parse_socbed_to_utc

ATTACK_RE = re.compile(r'attack="([^"]+)"')
EVENT_RE = re.compile(r'event="([^"]+)"')


def validate_socbed_labels(
    project_root: Path | None = None,
    max_winlog_records_per_file: int | None = 5_000,
) -> dict[str, Any]:
    """Validate SOCBED Sigma structure, attackconsole timezone/context, and scenario linkage."""
    start = time.perf_counter()
    socbed_ds = get_dataset_root(project_root) / "raw" / "SOCBED" / "socbed-eval-acsac-2021-main" / "dataset"
    if not socbed_ds.exists():
        # Fallback to raw/SOCBED directly for synthetic test fixtures
        socbed_ds = get_dataset_root(project_root) / "raw" / "SOCBED"
    if not socbed_ds.exists():
        return {"dataset": "SOCBED", "available": False}

    # 1. Full scan of all sigma_*.jsonl (small: ~966 records total)
    sigma_stats = {
        "files_scanned": 0,
        "records_processed": 0,
        "invalid_json": 0,
        "rules_types": Counter(),
        "rule_element_types": Counter(),
        "multi_rule_events": 0,
        "rule_names": Counter(),
        "embedded_event_keys": set(),
        "has_winlog_record_id": 0,
        "tz_formats": Counter(),
        "completed_full_scan": True,
    }
    sigma_lookup_keys: set[tuple[str, str, str]] = set()  # (@timestamp_utc, hostname, record_id)

    for p in sorted(socbed_ds.rglob("sigma_*.jsonl")):
        sigma_stats["files_scanned"] += 1
        with open(p, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                raw = line.strip()
                if not raw:
                    continue
                sigma_stats["records_processed"] += 1
                try:
                    obj = json.loads(raw)
                except json.JSONDecodeError:
                    sigma_stats["invalid_json"] += 1
                    continue

                rules = obj.get("rules")
                sigma_stats["rules_types"][type(rules).__name__] += 1
                if isinstance(rules, list):
                    if len(rules) > 1:
                        sigma_stats["multi_rule_events"] += 1
                    for r in rules:
                        sigma_stats["rule_element_types"][type(r).__name__] += 1
                        if isinstance(r, str):
                            sigma_stats["rule_names"][r] += 1
                        elif isinstance(r, dict) and r.get("title"):
                            sigma_stats["rule_names"][str(r["title"])] += 1

                ev = obj.get("event") or {}
                if isinstance(ev, dict):
                    sigma_stats["embedded_event_keys"].update(ev.keys())
                    ts_raw = ev.get("@timestamp", "")
                    ts_ok, dt_utc, tz_lbl = parse_socbed_to_utc(ts_raw)
                    if ts_ok and tz_lbl:
                        sigma_stats["tz_formats"][tz_lbl] += 1
                    winlog = ev.get("winlog") or {}
                    rec_id = winlog.get("record_id")
                    host = (ev.get("agent") or {}).get("hostname") or (ev.get("host") or {}).get("name") or ""
                    if rec_id is not None:
                        sigma_stats["has_winlog_record_id"] += 1
                        if dt_utc is not None:
                            sigma_lookup_keys.add((dt_utc.isoformat(), str(host), str(rec_id)))

    # 2. Sample/bounded linkage check against winlogbeat_*.jsonl
    winlog_linkage = {
        "files_checked": 0,
        "records_checked": 0,
        "matched_sigma_events": 0,
        "tz_formats": Counter(),
        "completed_full_scan": max_winlog_records_per_file is None,
    }
    for p in sorted(socbed_ds.rglob("winlogbeat_*.jsonl")):
        winlog_linkage["files_checked"] += 1
        cnt = 0
        with open(p, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if max_winlog_records_per_file is not None and cnt >= max_winlog_records_per_file:
                    winlog_linkage["completed_full_scan"] = False
                    break
                raw = line.strip()
                if not raw:
                    continue
                cnt += 1
                winlog_linkage["records_checked"] += 1
                try:
                    obj = json.loads(raw)
                except json.JSONDecodeError:
                    continue
                ts_ok, dt_utc, tz_lbl = parse_socbed_to_utc(obj.get("@timestamp", ""))
                if ts_ok and tz_lbl:
                    winlog_linkage["tz_formats"][tz_lbl] += 1
                rec_id = (obj.get("winlog") or {}).get("record_id")
                host = (obj.get("agent") or {}).get("hostname") or (obj.get("host") or {}).get("name") or ""
                if dt_utc is not None and rec_id is not None:
                    if (dt_utc.isoformat(), str(host), str(rec_id)) in sigma_lookup_keys:
                        winlog_linkage["matched_sigma_events"] += 1

    # 3. Full scan of attackconsole_*.log & vmconsole_*.log (small text logs)
    attack_stats = {
        "files_scanned": 0,
        "lines_processed": 0,
        "tz_formats": Counter(),
        "events": Counter(),
        "attacks": Counter(),
        "completed_full_scan": True,
    }
    for p in sorted(socbed_ds.rglob("attackconsole_*.log")):
        attack_stats["files_scanned"] += 1
        with open(p, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                raw = line.strip()
                if not raw:
                    continue
                attack_stats["lines_processed"] += 1
                first_tok = raw.split(" ", 1)[0]
                ts_ok, _dt, tz_lbl = parse_socbed_to_utc(first_tok)
                if ts_ok and tz_lbl:
                    attack_stats["tz_formats"][tz_lbl] += 1
                ev_m = EVENT_RE.search(raw)
                if ev_m:
                    attack_stats["events"][ev_m.group(1)] += 1
                atk_m = ATTACK_RE.search(raw)
                if atk_m:
                    attack_stats["attacks"][atk_m.group(1)] += 1

    vm_stats = {
        "files_scanned": 0,
        "lines_processed": 0,
        "completed_full_scan": True,
    }
    for p in sorted(socbed_ds.rglob("vmconsole_*.log")):
        vm_stats["files_scanned"] += 1
        with open(p, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if line.strip():
                    vm_stats["lines_processed"] += 1

    # 4. Scenario breakdown
    scenarios = sorted(d.name for d in socbed_ds.iterdir() if d.is_dir())

    return {
        "dataset": "SOCBED",
        "available": True,
        "scenarios_found": scenarios,
        "sigma": {
            **{k: v for k, v in sigma_stats.items() if not isinstance(v, (Counter, set))},
            "rules_types": dict(sigma_stats["rules_types"]),
            "rule_element_types": dict(sigma_stats["rule_element_types"]),
            "top_rule_names": sigma_stats["rule_names"].most_common(10),
            "unique_rule_names": len(sigma_stats["rule_names"]),
            "embedded_event_keys": sorted(sigma_stats["embedded_event_keys"]),
            "tz_formats": dict(sigma_stats["tz_formats"]),
            "unique_sigma_lookup_keys": len(sigma_lookup_keys),
        },
        "winlog_linkage": {
            **{k: v for k, v in winlog_linkage.items() if not isinstance(v, Counter)},
            "tz_formats": dict(winlog_linkage["tz_formats"]),
        },
        "attackconsole": {
            **{k: v for k, v in attack_stats.items() if not isinstance(v, Counter)},
            "tz_formats": dict(attack_stats["tz_formats"]),
            "events": dict(attack_stats["events"]),
            "attacks": dict(attack_stats["attacks"]),
        },
        "vmconsole": vm_stats,
        "duration_seconds": round(time.perf_counter() - start, 4),
    }

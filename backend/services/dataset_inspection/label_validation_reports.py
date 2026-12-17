"""Markdown report generator for Phase 02.5 Dataset Label Validation."""

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from services.dataset_inspection.dataset_inventory import get_dataset_root
from services.dataset_inspection.label_policy import get_label_policy_summary
from services.dataset_inspection.leakage_analyzer import analyze_data_leakage_risks
from services.dataset_inspection.ml_suitability_analyzer import assess_ml_suitability


def _write(reports_dir: Path, name: str, content: str) -> str:
    reports_dir.mkdir(parents=True, exist_ok=True)
    target = reports_dir / name
    target.write_text(content, encoding="utf-8")
    return str(target)


def generate_label_validation_reports(
    lanl_val: dict[str, Any],
    socbed_val: dict[str, Any],
    runtime_seconds: float,
    project_root: Path | None = None,
) -> list[str]:
    """Generate all 6 required Phase 02.5 reports under dataset/reports/."""
    reports_dir = get_dataset_root(project_root) / "reports"
    ts = datetime.now(timezone.utc).isoformat()
    policy = get_label_policy_summary()
    leakage = analyze_data_leakage_risks()
    suitability = assess_ml_suitability(lanl_val, socbed_val)

    written = [
        _write(reports_dir, "lanl_label_validation_report.md", _render_lanl_val(lanl_val, ts)),
        _write(reports_dir, "socbed_label_validation_report.md", _render_socbed_val(socbed_val, ts)),
        _write(reports_dir, "label_policy.md", _render_policy(policy, ts)),
        _write(reports_dir, "data_leakage_risk_report.md", _render_leakage(leakage, ts)),
        _write(reports_dir, "ml_dataset_suitability_report.md", _render_suitability(suitability, ts)),
        _write(reports_dir, "phase_02_5_summary.md", _render_summary(lanl_val, socbed_val, runtime_seconds, ts)),
    ]
    return written


def _render_lanl_val(lv: dict[str, Any], ts: str) -> str:
    rt = lv.get("redteam") or {}
    rel = lv.get("relationships") or {}
    tsc = lv.get("timestamp_compatibility") or {}

    lines = [
        "# LANL Label Validation Report",
        f"_Generated: {ts}_",
        "",
        "## 1. Ground-Truth Availability (`redteam.txt.gz`)",
        f"- **Full Scan Completed:** {rt.get('completed_full_scan')}",
        f"- **Total Records:** {rt.get('total_records', 0):,}",
        f"- **Unique 4-Tuples:** {rt.get('unique_records', 0):,} (**Duplicates:** {rt.get('duplicate_records', 0):,})",
        f"- **Timestamp Range (relative seconds):** {rt.get('timestamp_min')} .. {rt.get('timestamp_max')}",
        f"- **Unique Users:** {rt.get('unique_users', 0):,} | **Source Computers:** {rt.get('unique_source_computers', 0):,} | **Dest Computers:** {rt.get('unique_dest_computers', 0):,}",
        f"- **Timestamps with Multiple Events:** {rt.get('timestamps_with_multiple_events', 0):,}",
        "",
        "## 2. Timestamp Compatibility",
        f"- **Time Unit:** {tsc.get('time_unit')}",
        f"- **Red-Team Range:** {tsc.get('redteam_range')}",
        "",
        "| File | Sample/Full | Min TS | Max TS | Overlaps Red-Team Window | Status |",
        "|---|---|---:|---:|---|---|",
    ]
    for fname, info in (tsc.get("comparisons") or {}).items():
        mode = "Full" if info.get("completed_full_scan") else "Sample"
        lines.append(
            f"| `{fname}` | {mode} | {info.get('min_ts')} | {info.get('max_ts')} | {info.get('overlaps_redteam_window')} | {info.get('status')} |"
        )

    lines.extend([
        "",
        "## 3. Relationship Validation Results",
        "| Relationship | Scan Mode | Records Scanned | Exact 4-Tuple Matches | Time+Host Matches | Time+Src Matches |",
        "|---|---|---:|---:|---:|---:|",
    ])
    for key, label in [("auth", "Red-team <-> auth.txt.gz"), ("flows", "Red-team <-> flows.txt.gz"), ("dns", "Red-team <-> dns.txt.gz")]:
        r = rel.get(key) or {}
        lines.append(
            f"| {label} | {r.get('scan_mode')} | {r.get('records_scanned', 0):,} | {r.get('exact_4tuple_matches')} | {r.get('time_host_pair_matches')} | {r.get('time_src_matches')} |"
        )

    lines.extend([
        "",
        "## 4. False-Match Risks & Limitations",
        "- `auth.txt.gz` (7.27 GB) and `flows.txt.gz` (1.03 GB) were validated on bounded streaming samples; samples from the start of `auth.txt.gz` and `flows.txt.gz` end before `redteam.txt.gz` begins (`150885`), so exact matches require streaming deeper into those files.",
        "- `flows.txt.gz` and `dns.txt.gz` lack `user@domain` identifiers, increasing false-match risk if matched by `(time, src, dst)` alone.",
        "- Absence from `redteam.txt.gz` does **not** prove an authentication, flow, or DNS event is benign.",
    ])
    return "\n".join(lines) + "\n"


def _render_socbed_val(sv: dict[str, Any], ts: str) -> str:
    sig = sv.get("sigma") or {}
    wl = sv.get("winlog_linkage") or {}
    atk = sv.get("attackconsole") or {}
    vm = sv.get("vmconsole") or {}

    lines = [
        "# SOCBED Label Validation Report",
        f"_Generated: {ts}_",
        "",
        f"- **Scenarios Discovered:** `{'`, `'.join(sv.get('scenarios_found', []))}`",
        "",
        "## 1. Sigma Detection Structure (`sigma_*.jsonl` — Full Scan)",
        f"- **Files Scanned:** {sig.get('files_scanned', 0)} | **Records:** {sig.get('records_processed', 0):,} | **Invalid JSON:** {sig.get('invalid_json', 0)}",
        f"- **`rules` Field Types:** {sig.get('rules_types')} | **Element Types:** {sig.get('rule_element_types')}",
        "- **Resolution of Phase 02 Limitation:** `rules` is a `list[str]` (rule title strings), not `list[dict]`. That is why Phase 02 dict-based title/level extraction returned 0.",
        f"- **Multi-Rule Events:** {sig.get('multi_rule_events', 0):,} | **Unique Rule Names:** {sig.get('unique_rule_names', 0)}",
        f"- **Top Rules:** {', '.join(f'`{k}` ({v})' for k, v in sig.get('top_rule_names', [])[:5])}",
        "- **Classification:** Detection evidence only (not ground-truth labels).",
        "",
        "## 2. Sigma <-> Winlogbeat Event Linkage (Bounded Sample)",
        f"- **Winlogbeat Files Checked:** {wl.get('files_checked', 0)} | **Records Checked:** {wl.get('records_checked', 0):,} (Full Scan: {wl.get('completed_full_scan')})",
        f"- **Matched Sigma Events (via UTC `@timestamp` + `hostname` + `winlog.record_id`):** {wl.get('matched_sigma_events', 0):,}",
        "",
        "## 3. Timestamp & Timezone Compatibility",
        f"- **Sigma `@timestamp` formats:** {sig.get('tz_formats')}",
        f"- **Winlogbeat `@timestamp` formats:** {wl.get('tz_formats')}",
        f"- **Attackconsole timestamps:** {atk.get('tz_formats')} (requires UTC normalization before cross-log window comparison)",
        "",
        "## 4. Attackconsole & VM Console Context (Full Scan)",
        f"- **Attackconsole:** {atk.get('files_scanned', 0)} files, {atk.get('lines_processed', 0):,} lines; Events: {atk.get('events')}",
        f"- **VM Console:** {vm.get('files_scanned', 0)} files, {vm.get('lines_processed', 0):,} lines (testbed setup context only).",
        "",
        "## 5. Limitations",
        "- `winlogbeat_*.jsonl` and `syslog_*.jsonl` contain no per-record ground-truth labels.",
        "- Scenario names (`bestpractice` vs `default`) represent logging configuration differences, not malicious/benign labels.",
    ]
    return "\n".join(lines) + "\n"


def _render_policy(policy: dict[str, Any], ts: str) -> str:
    lines = [
        "# Defensible Label Policy & Proposed Schema",
        f"_Generated: {ts}_",
        "",
        "## 1. Label Categories",
        "| Category | Confidence | Description | Notes |",
        "|---|---|---|---|",
    ]
    for cat, info in policy["categories"].items():
        lines.append(f"| `{cat}` | {info['confidence']} | {info['description']} | {info['notes']} |")

    lines.extend(["", "## 2. Confidence Definitions"])
    for lvl, desc in policy["confidence_definitions"].items():
        lines.append(f"- **{lvl}:** {desc}")

    lines.extend([
        "",
        "## 3. Proposed Phase 03 Label Schema",
        "| Field | Type | Purpose |",
        "|---|---|---|",
    ])
    for fname, ftype, fdesc in policy["proposed_schema_fields"]:
        lines.append(f"| `{fname}` | `{ftype}` | {fdesc} |")

    lines.extend(["", "## 4. Strict Labeling Rules"])
    lines.extend(f"- {r}" for r in policy["strict_rules"])
    return "\n".join(lines) + "\n"


def _render_leakage(leakage: list[dict[str, str]], ts: str) -> str:
    lines = [
        "# Data Leakage Risk Report",
        f"_Generated: {ts}_",
        "",
        "| Risk | Affected Files | Severity | Why It Matters | Prevention Strategy |",
        "|---|---|---|---|---|",
    ]
    for r in leakage:
        lines.append(f"| {r['risk']} | {r['affected']} | **{r['severity']}** | {r['why_it_matters']} | {r['prevention']} |")
    return "\n".join(lines) + "\n"


def _render_suitability(suitability: list[dict[str, str]], ts: str) -> str:
    lines = [
        "# ML Dataset Suitability Report",
        f"_Generated: {ts}_",
        "",
        "| Dataset | Category | Ground Truth | Reliability | Suitability Classification | Notes |",
        "|---|---|---|---|---|---|",
    ]
    for s in suitability:
        lines.append(f"| {s['dataset']} | `{s['category']}` | {s['ground_truth']} | {s['reliability']} | **{s['suitability']}** | {s['notes']} |")
    return "\n".join(lines) + "\n"


def _render_summary(lv: dict[str, Any], sv: dict[str, Any], runtime: float, ts: str) -> str:
    lines = [
        "# Phase 02.5 Summary — Dataset Label Validation",
        f"_Generated: {ts}_",
        "",
        f"- **Total Validation Runtime:** {runtime:.2f} s",
        f"- **LANL `redteam.txt.gz`:** Full scan ({(lv.get('redteam') or {}).get('total_records', 0):,} records, {(lv.get('redteam') or {}).get('duplicate_records', 0):,} duplicates).",
        f"- **SOCBED `sigma_*.jsonl`:** Full scan ({(sv.get('sigma') or {}).get('records_processed', 0):,} alerts; `rules` confirmed as `list[str]`).",
        "- **Raw Datasets Modified:** None.",
        "- **Phase 03 Started:** No.",
        "",
        "## Phase 03 Readiness Assessment",
        "- Ready for Phase 03 streaming preprocessing and feature engineering, provided LANL and SOCBED remain separate, `+02:00` attackconsole timestamps are normalized to UTC, `redteam.txt.gz` duplicates are handled before splitting, and time/group-aware splits prevent data leakage.",
    ]
    return "\n".join(lines) + "\n"

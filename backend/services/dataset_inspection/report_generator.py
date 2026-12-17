"""Markdown report generator for Phase 02 dataset inspection."""

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from services.dataset_inspection.correlation_analyzer import analyze_correlations
from services.dataset_inspection.dataset_inventory import get_dataset_root
from services.dataset_inspection.label_analyzer import analyze_label_availability


def _write_report(reports_dir: Path, filename: str, content: str) -> Path:
    reports_dir.mkdir(parents=True, exist_ok=True)
    target = reports_dir / filename
    target.write_text(content, encoding="utf-8")
    return target


def generate_all_reports(
    inventory: dict[str, Any],
    lanl_report: dict[str, Any] | None = None,
    socbed_report: dict[str, Any] | None = None,
    project_root: Path | None = None,
) -> list[str]:
    """Generate all 7 Phase 02 markdown reports under dataset/reports/."""
    reports_dir = get_dataset_root(project_root) / "reports"
    generated_at = datetime.now(timezone.utc).isoformat()
    label_analysis = analyze_label_availability(lanl_report, socbed_report)
    corr_analysis = analyze_correlations()

    written: list[str] = []
    written.append(str(_write_report(reports_dir, "dataset_inventory.md", _render_inventory(inventory, generated_at))))
    written.append(str(_write_report(reports_dir, "lanl_inspection_report.md", _render_lanl(lanl_report, generated_at))))
    written.append(str(_write_report(reports_dir, "socbed_inspection_report.md", _render_socbed(socbed_report, generated_at))))
    written.append(str(_write_report(reports_dir, "label_availability_report.md", _render_labels(label_analysis, generated_at))))
    written.append(str(_write_report(reports_dir, "correlation_analysis.md", _render_correlations(corr_analysis, generated_at))))
    written.append(str(_write_report(reports_dir, "dataset_quality_report.md", _render_quality(lanl_report, socbed_report, generated_at))))
    written.append(str(_write_report(reports_dir, "phase_02_summary.md", _render_summary(inventory, lanl_report, socbed_report, generated_at))))
    return written


def _render_inventory(inv: dict[str, Any], ts: str) -> str:
    lanl = inv["lanl"]
    socbed = inv["socbed"]
    lines = [
        "# Dataset Inventory Report",
        f"_Generated: {ts}_",
        "",
        "## 1. LANL Cybersecurity Dataset",
        f"- **Directory:** `{lanl['directory']}`",
        f"- **Available Files:** {lanl['available_count']} / {lanl['expected_count']}",
        f"- **Total Size:** {lanl['total_size_mb']} MB",
        "",
        "| File | Location | Size (MB) | Format | Available | Readable | Empty |",
        "|---|---|---:|---|---|---|---|",
    ]
    for f in lanl["files"]:
        lines.append(
            f"| `{f['name']}` | `{f['relative_path']}` | {f['size_mb']} | {f['format']} | {f['exists']} | {f['readable']} | {f['is_empty']} |"
        )

    lines.extend([
        "",
        "## 2. SOCBED Example Dataset",
        f"- **Directory:** `{socbed['directory']}`",
        f"- **Discovered Files:** {socbed['available_count']}",
        f"- **Total Size:** {socbed['total_size_mb']} MB",
        "",
        "| Category | File Count |",
        "|---|---:|",
    ])
    for cat, cnt in socbed["category_counts"].items():
        lines.append(f"| `{cat}` | {cnt} |")
    lines.append(f"| `other` (rules/scripts/docs) | {socbed['other_files_count']} |")

    lines.extend([
        "",
        "### Core SOCBED Telemetry & Alert Files",
        "| File | Category | Format | Size (MB) | Readable |",
        "|---|---|---|---:|---|",
    ])
    for f in socbed["files"]:
        if f["category"] != "other":
            lines.append(
                f"| `{f['relative_path']}` | `{f['category']}` | {f['format']} | {f['size_mb']} | {f['readable']} |"
            )
    return "\n".join(lines) + "\n"


def _render_lanl(lanl: dict[str, Any] | None, ts: str) -> str:
    lines = [
        "# LANL Dataset Inspection Report",
        f"_Generated: {ts}_",
        "",
    ]
    if not lanl:
        lines.append("LANL inspection was not executed.")
        return "\n".join(lines) + "\n"

    lines.append(f"- **Total Inspection Duration:** {lanl['total_duration_seconds']} s")
    lines.append(f"- **Chunk Size:** {lanl['chunk_size']:,} records")
    lines.append("")

    for fname, data in lanl.get("files", {}).items():
        meta = data["metadata"]
        scan_label = "Full Scan" if data["completed_full_scan"] else f"Sample Scan (limit={data['max_records_limit']:,})"
        lines.extend([
            f"## {fname}",
            f"- **Scan Type:** {scan_label}",
            f"- **Completed Full Scan:** {data['completed_full_scan']}",
            f"- **File Size:** {meta['size_mb']} MB ({meta['size_bytes']:,} bytes)",
            f"- **Columns ({data['column_count']}):** `{'`, `'.join(data['expected_columns'])}`",
            f"- **Records Processed:** {data['records_processed']:,}",
            f"- **Duration:** {data['duration_seconds']} s",
            f"- **Timestamp Range (relative seconds):** {data['timestamp_min']} .. {data['timestamp_max']}",
            f"- **Malformed Records:** {data['malformed_records']:,}",
            f"- **Invalid Timestamps:** {data['invalid_timestamps']:,}",
            f"- **Duplicates Observed in Scan:** {data['duplicate_records_observed']:,} (capped={data['duplicate_tracking_capped']})",
            "",
        ])
        if data["numeric_ranges"]:
            lines.append("### Numeric Field Ranges (Observed in Scan)")
            lines.append("| Field | Min | Max | Count |")
            lines.append("|---|---:|---:|---:|")
            for field, r in data["numeric_ranges"].items():
                lines.append(f"| `{field}` | {r['min']} | {r['max']} | {r['count']:,} |")
            lines.append("")

        if data["distributions"]:
            lines.append("### Top Distributions (Observed in Scan)")
            for field, dist in data["distributions"].items():
                top_str = ", ".join(f"`{k}` ({v:,})" for k, v in dist["top_10"][:5])
                lines.append(f"- **{field}** (unique observed: {dist['unique_observed']:,}): {top_str}")
            lines.append("")

    lines.extend([
        "## Limitations",
        "- Multi-gigabyte compressed files (`auth.txt.gz` at 7.27 GB, `flows.txt.gz` at 1.03 GB, `dns.txt.gz` at 176.53 MB) are inspected via streaming sample when `max_records` is set; sample counts must not be treated as full-dataset totals.",
        "- `redteam.txt.gz` (4,858 bytes) is scanned in full.",
    ])
    return "\n".join(lines) + "\n"


def _render_socbed(socbed: dict[str, Any] | None, ts: str) -> str:
    lines = [
        "# SOCBED Dataset Inspection Report",
        f"_Generated: {ts}_",
        "",
    ]
    if not socbed or not socbed.get("available"):
        lines.append("SOCBED dataset was not available or not inspected.")
        return "\n".join(lines) + "\n"

    lines.extend([
        f"- **Scan Mode:** {socbed['scan_mode']}",
        f"- **Total Duration:** {socbed['total_duration_seconds']} s",
        "",
    ])

    for cat_name, cat in socbed.get("categories", {}).items():
        lines.append(f"## Category: {cat_name}")
        lines.append(f"- **Files Scanned:** {cat['file_count']}")
        lines.append(f"- **Completed Full Scan:** {cat['completed_full_scan']}")
        if "records_processed" in cat:
            lines.append(f"- **Records Processed:** {cat['records_processed']:,}")
            lines.append(f"- **Invalid JSON Records:** {cat['invalid_json']:,}")
            lines.append(f"- **Invalid Timestamps:** {cat['invalid_timestamps']:,}")
        if "lines_processed" in cat:
            lines.append(f"- **Lines Processed:** {cat['lines_processed']:,}")
        if "ts_bounds" in cat:
            lines.append(f"- **Timestamp Range:** {cat['ts_bounds']['min']} .. {cat['ts_bounds']['max']}")
        if "top_level_keys" in cat:
            lines.append(f"- **Top-Level Keys:** `{'`, `'.join(cat['top_level_keys'])}`")
        for dist_key in ("event_ids", "providers", "hosts", "log_levels", "programs", "severities", "rule_titles", "rule_levels", "attacks", "events"):
            if dist_key in cat and isinstance(cat[dist_key], dict):
                top_str = ", ".join(f"`{k}` ({v:,})" for k, v in cat[dist_key]["top_10"][:5])
                lines.append(f"- **{dist_key}** (unique: {cat[dist_key]['unique_count']:,}): {top_str}")
        lines.append("")

    lines.extend([
        "## Limitations",
        "- Sigma alerts (`sigma_*.jsonl`) are rule-based detection outputs and must not be treated as ground-truth labels for all raw Windows or Linux events.",
        "- `attackconsole_*.log` provides simulation-level context rather than 1:1 row-level labels.",
    ])
    return "\n".join(lines) + "\n"


def _render_labels(la: dict[str, Any], ts: str) -> str:
    lines = [
        "# Label Availability and Limitations Report",
        f"_Generated: {ts}_",
        "",
        "## Summary Table",
        "| Dataset | Record Type | Label Availability | Evidence | Limitations |",
        "|---|---|---|---|---|",
    ]
    for row in la["summary_table"]:
        lines.append(
            f"| {row['dataset']} | `{row['record_type']}` | {row['label_availability']} | {row['evidence']} | {row['limitations']} |"
        )
    lines.extend(["", "## Explicit Labels"])
    lines.extend(f"- {item}" for item in la["explicit_labels"])
    lines.extend(["", "## Contextual Indicators"])
    lines.extend(f"- {item}" for item in la["contextual_indicators"])
    lines.extend(["", "## Detection Outputs"])
    lines.extend(f"- {item}" for item in la["detection_outputs"])
    lines.extend(["", "## Unlabeled Records"])
    lines.extend(f"- {item}" for item in la["unlabeled_records"])
    lines.extend(["", "## Recommendations for Future Supervised Learning"])
    lines.extend(f"- {item}" for item in la["recommendations_for_future_ml"])
    return "\n".join(lines) + "\n"


def _render_correlations(ca: dict[str, Any], ts: str) -> str:
    lines = [
        "# Dataset Correlation Analysis",
        f"_Generated: {ts}_",
        "",
        "## 1. LANL Correlation Opportunities",
    ]
    for item in ca["lanl_correlations"]:
        lines.extend([
            f"### {item['sources']}",
            f"- **Matching Fields:** {item['matching_fields']}",
            f"- **Timestamp Compatibility:** {item['timestamp_compatibility']}",
            f"- **Investigation Value:** {item['investigation_value']}",
            f"- **Limitations:** {item['limitations']}",
            "",
        ])
    lines.append("## 2. SOCBED Correlation Opportunities")
    for item in ca["socbed_correlations"]:
        lines.extend([
            f"### {item['sources']}",
            f"- **Matching Fields:** {item['matching_fields']}",
            f"- **Timestamp Compatibility:** {item['timestamp_compatibility']}",
            f"- **Investigation Value:** {item['investigation_value']}",
            f"- **Limitations:** {item['limitations']}",
            "",
        ])
    lines.extend([
        "## 3. Cross-Dataset Correlation (LANL vs SOCBED)",
        f"- **Merge Recommended:** {ca['cross_dataset_correlation']['merge_recommended']}",
        f"- **Assessment:** {ca['cross_dataset_correlation']['summary']}",
    ])
    return "\n".join(lines) + "\n"


def _render_quality(lanl: dict[str, Any] | None, socbed: dict[str, Any] | None, ts: str) -> str:
    lines = [
        "# Dataset Quality Report",
        f"_Generated: {ts}_",
        "",
        "## 1. LANL Data Quality Findings",
    ]
    if lanl:
        lines.append("| File | Scan Mode | Records | Malformed | Invalid TS | Duplicates Observed | Placeholder/Missing (`?` or empty) |")
        lines.append("|---|---|---:|---:|---:|---:|---|")
        for fname, d in lanl.get("files", {}).items():
            mode = "Full" if d["completed_full_scan"] else f"Sample ({d['max_records_limit']:,})"
            missing_str = ", ".join(f"{k}:{v}" for k, v in d["missing_or_unknown_counts"].items() if v > 0) or "None"
            lines.append(
                f"| `{fname}` | {mode} | {d['records_processed']:,} | {d['malformed_records']:,} | {d['invalid_timestamps']:,} | {d['duplicate_records_observed']:,} | {missing_str} |"
            )
    else:
        lines.append("LANL not inspected.")

    lines.extend(["", "## 2. SOCBED Data Quality Findings"])
    if socbed and socbed.get("available"):
        lines.append("| Category | Files | Full Scan | Records/Lines | Invalid JSON | Invalid TS | Missing Fields |")
        lines.append("|---|---:|---|---:|---:|---:|---|")
        for cname, c in socbed.get("categories", {}).items():
            rec = c.get("records_processed", c.get("lines_processed", 0))
            inv_json = c.get("invalid_json", 0)
            inv_ts = c.get("invalid_timestamps", 0)
            missing = ", ".join(f"{k}:{v}" for k, v in (c.get("missing_fields") or {}).items() if v > 0) or "None"
            lines.append(
                f"| `{cname}` | {c['file_count']} | {c['completed_full_scan']} | {rec:,} | {inv_json:,} | {inv_ts:,} | {missing} |"
            )
    else:
        lines.append("SOCBED not inspected.")
    return "\n".join(lines) + "\n"


def _render_summary(inv: dict[str, Any], lanl: dict[str, Any] | None, socbed: dict[str, Any] | None, ts: str) -> str:
    lines = [
        "# Phase 02 Summary — Dataset Integration & Inspection",
        f"_Generated: {ts}_",
        "",
        "## 1. Overall Dataset Availability",
        f"- **LANL:** {inv['lanl']['available_count']} / {inv['lanl']['expected_count']} expected files present ({inv['lanl']['total_size_mb']} MB total compressed).",
        f"- **SOCBED:** {inv['socbed']['available_count']} files discovered ({inv['socbed']['total_size_mb']} MB total).",
        "",
        "## 2. Inspection Completion & Performance",
    ]
    if lanl:
        lines.append(f"- **LANL Inspection Duration:** {lanl['total_duration_seconds']} s (streaming gzip with chunk_size={lanl['chunk_size']:,}).")
    if socbed:
        lines.append(f"- **SOCBED Inspection Duration:** {socbed['total_duration_seconds']} s (line-by-line JSONL/log streaming, mode={socbed['scan_mode']}).")

    lines.extend([
        "",
        "## 3. Memory Considerations",
        "- Designed for 16 GB RAM hardware: zero full-file DataFrame loads, zero disk decompression of `.gz` files, and bounded-cardinality `Counter` / hash tracking.",
        "",
        "## 4. Recommendations for Phase 03 (Data Preprocessing & Feature Engineering)",
        "- Design a streaming/chunked preprocessing pipeline for LANL `auth.txt.gz` and `redteam.txt.gz` correlation.",
        "- Normalize SOCBED `@timestamp` and `attackconsole` `+02:00` timestamps to UTC before any window-based analysis.",
        "- Handle `?` placeholder values in LANL `auth.txt.gz` (`auth_type`, `logon_type`, etc.) explicitly during encoding.",
        "- Keep LANL and SOCBED pipelines strictly separate.",
    ])
    return "\n".join(lines) + "\n"

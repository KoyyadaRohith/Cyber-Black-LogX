"""Timestamp and timezone compatibility validator for Phase 02.5.

Tests timestamp parsing, relative time overlap (LANL), and ISO-8601
timezone normalization to UTC (SOCBED) without modifying raw datasets.
"""

from datetime import datetime, timezone
from typing import Any


def parse_socbed_to_utc(raw_ts: str) -> tuple[bool, datetime | None, str | None]:
    """Parse an ISO-8601 timestamp string and normalize to UTC without mutating raw data.

    Returns (is_valid, utc_datetime, original_tz_info).
    """
    if not isinstance(raw_ts, str):
        return False, None, None
    val = raw_ts.strip()
    if not val:
        return False, None, None

    tz_label = "UTC (Z)" if val.endswith("Z") else None
    normalized = val.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(normalized)
        if dt.tzinfo is None:
            return False, None, "naive"
        if tz_label is None:
            tz_label = str(dt.tzinfo)
        return True, dt.astimezone(timezone.utc), tz_label
    except ValueError:
        return False, None, None


def assess_lanl_timestamp_compatibility(
    redteam_min: int | None,
    redteam_max: int | None,
    other_ranges: dict[str, tuple[int | None, int | None, bool]],
) -> dict[str, Any]:
    """Assess whether LANL relative integer timestamps overlap with redteam.txt.gz.

    `other_ranges` maps filename -> (min_ts, max_ts, completed_full_scan).
    """
    assessments: dict[str, Any] = {}
    for fname, (f_min, f_max, is_full) in other_ranges.items():
        if redteam_min is None or redteam_max is None or f_min is None or f_max is None:
            assessments[fname] = {
                "min_ts": f_min,
                "max_ts": f_max,
                "completed_full_scan": is_full,
                "overlaps_redteam_window": False,
                "status": "unverified",
            }
            continue

        overlaps = not (f_max < redteam_min or f_min > redteam_max)
        assessments[fname] = {
            "min_ts": f_min,
            "max_ts": f_max,
            "completed_full_scan": is_full,
            "overlaps_redteam_window": overlaps,
            "status": "overlapping" if overlaps else ("sample_before_redteam_start" if not is_full else "no_overlap"),
        }

    return {
        "time_unit": "relative integer seconds (anonymized epoch; calendar date unresolved)",
        "redteam_range": (redteam_min, redteam_max),
        "comparisons": assessments,
    }

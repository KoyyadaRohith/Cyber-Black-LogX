"""Causal, leakage-free feature engineering for LANL records."""

from collections import defaultdict, deque
from typing import Any


class CausalAuthHistoryTracker:
    """Maintains strictly causal (past/current) auth frequency counters per source_computer."""

    def __init__(self, window_seconds: int = 300) -> None:
        self.window_seconds = window_seconds
        self._events: dict[str, deque[tuple[int, bool]]] = defaultdict(deque)

    def extract_features(self, record: dict[str, Any]) -> dict[str, Any]:
        """Extract causal ML-safe features from a cleaned LANL auth record."""
        ts = int(record["event_time"])
        src_comp = record.get("source_computer", "")
        dst_comp = record.get("dest_computer", "")
        is_fail = record.get("success_or_failure") == "Fail"

        q = self._events[src_comp]
        cutoff = ts - self.window_seconds
        while q and q[0][0] < cutoff:
            q.popleft()
        q.append((ts, is_fail))

        total_win = len(q)
        fail_win = sum(1 for _, f in q if f)

        return {
            "event_time": ts,
            "is_auth_failure": 1 if is_fail else 0,
            "is_same_src_dst_computer": 1 if src_comp == dst_comp else 0,
            "auth_type": record.get("auth_type", "UNKNOWN"),
            "auth_type_is_unknown": 1 if record.get("auth_type_is_unknown") else 0,
            "logon_type": record.get("logon_type", "UNKNOWN"),
            "logon_type_is_unknown": 1 if record.get("logon_type_is_unknown") else 0,
            "auth_orientation": record.get("auth_orientation", "UNKNOWN"),
            "src_auth_count_window": total_win,
            "src_failed_auth_count_window": fail_win,
        }


def extract_flow_features(record: dict[str, Any]) -> dict[str, Any]:
    """Extract ML-safe features from a cleaned LANL flow record."""
    return {
        "event_time": record["event_time"],
        "duration_seconds": record["duration_seconds"],
        "packet_count": record["packet_count"],
        "byte_count": record["byte_count"],
        "bytes_per_packet": record.get("bytes_per_packet"),
        "packets_per_second": record.get("packets_per_second"),
        "bytes_per_second": record.get("bytes_per_second"),
        "source_port_category": record.get("source_port_category", "unknown"),
        "destination_port_category": record.get("destination_port_category", "unknown"),
        "protocol_category": record.get("protocol_category", "unknown"),
    }


def extract_dns_features(record: dict[str, Any]) -> dict[str, Any]:
    """Extract ML-safe features from a cleaned LANL DNS record."""
    return {
        "event_time": record["event_time"],
        "dns_query_count_window": record.get("dns_query_count_window", 1),
        "unique_resolved_hosts_window": record.get("unique_resolved_hosts_window", 1),
        "repeated_resolution_indicator": 1 if record.get("repeated_resolution_indicator") else 0,
    }

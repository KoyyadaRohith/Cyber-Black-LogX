"""Phase 09.2 Log Analysis upload, validation, multi-format parsing, and ML pipeline integration."""

from __future__ import annotations

import csv
from datetime import datetime, timezone
import gzip
import hashlib
import io
import json
import logging
import os
from pathlib import Path
import re
from typing import Any
import uuid

from database.repositories.supabase_repository import SupabaseRepository
from services.alert_service import AlertService
from services.auth_service import ConflictError
from services.log_set_service import LogSetService

logger = logging.getLogger("cyber_black_logx.log_analysis")
from services.profile_service import ProfileService
from services.storage_service import LOG_UPLOADS_BUCKET, StorageService, is_supabase_storage_enabled
from services.threat_detection import build_alert_records
from services.threat_detection.risk_assessor import infer_domain_applicability

ALLOWED_EXTENSIONS = {".log", ".csv"}
MAX_FILE_SIZE_BYTES = 100 * 1024 * 1024  # 100 MB
DISALLOWED_MIME_PREFIXES = ("image/", "audio/", "video/")
DISALLOWED_MIME_TYPES = {
    "application/pdf",
    "application/zip",
    "application/x-zip-compressed",
    "application/x-msdownload",
    "application/x-executable",
    "application/x-sh",
}

STATUS_DISPLAY_MAP = {
    "QUEUED": "Queued",
    "PENDING": "Uploaded",
    "RUNNING": "Processing",
    "COMPLETED": "Completed",
    "COMPLETED_WITH_WARNINGS": "Completed with Warnings",
    "PARTIALLY_FAILED": "Partially Failed",
    "FAILED": "Failed",
    "CANCELLED": "Cancelled",
    "UPLOADED": "Uploaded",
    "PROCESSING": "Processing",
}

IPV4_REGEX = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
ISO_TS_REGEX = re.compile(r"\b(\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\b")
SYSLOG_TS_REGEX = re.compile(r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+([^:\s]+)(?:\s+([^:\s]+?))?(?:\[\d+\])?:\s*(.*)$")
KV_TOKEN_REGEX = re.compile(r"([A-Za-z0-9_.-]+)=(\"[^\"]*\"|'[^']*'|\S+)")
ACTION_TOKEN_REGEX = re.compile(r"\b(DENY|ALLOW|DROP|BLOCK|BLOCKED|ACCEPT|ACCEPTED|REJECT|REJECTED|PERMIT|FAILED|FAIL|SUCCESS)\b", re.IGNORECASE)
PORT_REGEX = re.compile(r"\bport\s+(\d{1,5})\b", re.IGNORECASE)
USER_REGEX = re.compile(r"\b(?:for\s+(?:invalid\s+user\s+)?|user[=:\s]+)([A-Za-z0-9_.@-]+)", re.IGNORECASE)
PROTO_REGEX = re.compile(r"\b(TCP|UDP|ICMP|SSH|SSH2|HTTP|HTTPS|KERBEROS|NTLM|SMB|RDP|LDAP|DNS)\b", re.IGNORECASE)

CSV_FIELD_ALIASES: dict[str, tuple[str, ...]] = {
    "timestamp": (
        "timestamp",
        "timestamp_utc",
        "event_timestamp",
        "time_utc",
        "time",
        "event_time",
        "datetime",
        "date",
        "ts",
        "created_at",
    ),
    "source_ip": ("source_ip", "src_ip", "src", "client_ip", "ip"),
    "destination_ip": ("destination_ip", "dest_ip", "dst_ip", "dst", "target_ip"),
    "source_computer": ("source_computer", "src_host", "host", "computer", "src_computer"),
    "destination_computer": ("destination_computer", "dest_computer", "dst_host", "target_host"),
    "username": ("username", "user", "source_user_domain", "account", "actor", "user_name"),
    "event_type": (
        "event_type",
        "event_category",
        "event",
        "activity",
        "auth_type",
        "category",
        "event_name",
        "simulated_attack_pattern",
    ),
    "protocol": ("protocol", "proto"),
    "source_port": ("source_port", "src_port", "sport"),
    "destination_port": ("destination_port", "dest_port", "dst_port", "dport", "port"),
    "action": ("action", "auth_orientation", "logon_type", "method"),
    "status": (
        "status",
        "event_outcome",
        "auth_outcome",
        "event_status",
        "success_or_failure",
        "result",
        "outcome",
    ),
    "message": (
        "message",
        "detection_reason",
        "failure_reason",
        "threat_intel_note",
        "msg",
        "details",
        "description",
        "raw",
    ),
}


def sanitize_filename(filename: str) -> str:
    """Strip directory components and unsafe characters to prevent path traversal."""
    base = Path(str(filename or "")).name
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", base).strip("._")
    return cleaned or "uploaded_log.txt"


def _parse_port(value: Any) -> int | None:
    if value is None or str(value).strip() == "":
        return None
    try:
        port = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    return port if 0 <= port <= 65535 else None


def _parse_timestamp(value: Any) -> tuple[str | None, int | None]:
    """Normalize epoch or ISO/syslog timestamps into (iso_utc, epoch_seconds)."""
    if value is None:
        return None, None
    raw = str(value).strip()
    if not raw:
        return None, None

    if re.fullmatch(r"\d+(?:\.\d+)?", raw):
        epoch_val = int(float(raw))
        # Handle millisecond epochs cleanly
        if epoch_val > 10_000_000_000:
            epoch_val = epoch_val // 1000
        try:
            iso = datetime.fromtimestamp(epoch_val, tz=timezone.utc).isoformat()
        except (OverflowError, OSError, ValueError):
            iso = None
        return iso, max(epoch_val, 0)

    normalized = raw.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(normalized)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        dt_utc = dt.astimezone(timezone.utc)
        return dt_utc.isoformat(), max(int(dt_utc.timestamp()), 0)
    except ValueError:
        pass

    for fmt in ("%b %d %H:%M:%S", "%Y/%m/%d %H:%M:%S", "%d/%b/%Y:%H:%M:%S"):
        try:
            dt = datetime.strptime(raw, fmt)
            if dt.year == 1900:
                dt = dt.replace(year=datetime.now(timezone.utc).year)
            dt_utc = dt.replace(tzinfo=timezone.utc)
            return dt_utc.isoformat(), max(int(dt_utc.timestamp()), 0)
        except ValueError:
            continue

    return None, None


def _infer_source_label(filename: str, sample_text: str) -> str:
    lower_name = (filename or "").lower()
    lower_text = (sample_text or "").lower()
    if "firewall" in lower_name or "iptables" in lower_text or "ufw" in lower_text:
        return "Firewall"
    if "windows" in lower_name or "kerberos" in lower_text or "eventid" in lower_text:
        return "Windows"
    if "web" in lower_name or "access" in lower_name or "http/" in lower_text:
        return "Web Server"
    if "auth" in lower_name or "sshd" in lower_text or "ntlm" in lower_text:
        return "Linux / Auth"
    return "Authentication"


def _extract_action_and_status(
    raw_action: Any,
    raw_status: Any,
    raw_text: str,
) -> tuple[str | None, str | None]:
    """Extract action and status only when supported by explicit log evidence."""
    action = str(raw_action).strip() if raw_action is not None and str(raw_action).strip() else None
    status = str(raw_status).strip() if raw_status is not None and str(raw_status).strip() else None

    if not action:
        m = ACTION_TOKEN_REGEX.search(raw_text or "")
        if m:
            action = m.group(1).upper()

    if not status:
        probe = f"{action or ''} {raw_text or ''}".lower()
        if any(w in probe for w in ("deny", "denied", "drop", "block", "blocked", "reject", "fail", "failed", "invalid", "error")):
            status = "Fail"
        elif any(w in probe for w in ("allow", "allowed", "accept", "accepted", "permit", "success", "succeeded", "ok")):
            status = "Success"

    return action, status


def _normalize_auth_status(raw_status: str | None, raw_text: str) -> str:
    combined = f"{raw_status or ''} {raw_text or ''}".lower()
    if any(tok in combined for tok in ("fail", "denied", "reject", "invalid", "error", "blocked")):
        return "Fail"
    return "Success"


def _normalize_auth_type(raw_event_type: str | None, raw_protocol: str | None, raw_text: str) -> str:
    combined = f"{raw_event_type or ''} {raw_protocol or ''} {raw_text or ''}".lower()
    if "kerberos" in combined:
        return "Kerberos"
    if "ntlm" in combined:
        return "NTLM"
    if "negotiate" in combined:
        return "Negotiate"
    if "ssh" in combined:
        return "NTLM"
    return "Kerberos"


def _to_ml_record(parsed: dict[str, Any], default_epoch: int) -> dict[str, Any]:
    raw_text = parsed.get("raw_content", "")
    epoch = parsed.get("event_time_epoch")
    if epoch is None:
        epoch = default_epoch

    src_comp = parsed.get("source_computer") or parsed.get("source_ip") or "UNKNOWN_HOST"
    dst_comp = parsed.get("destination_computer") or parsed.get("destination_ip") or src_comp
    username = parsed.get("username") or "unknown_user@LOCAL"
    if "@" not in str(username):
        username = f"{username}@LOCAL"

    return {
        "record_id": parsed["record_id"],
        "event_time": int(epoch),
        "source_user_domain": str(username),
        "source_computer": str(src_comp),
        "dest_computer": str(dst_comp),
        "auth_type": _normalize_auth_type(
            parsed.get("event_type"),
            parsed.get("protocol"),
            raw_text,
        ),
        "logon_type": str(parsed.get("action") or "Network"),
        "auth_orientation": "LogOn",
        "success_or_failure": _normalize_auth_status(parsed.get("status"), raw_text),
    }


def format_job_status(raw_status: str | None) -> str:
    if not raw_status:
        return "Uploaded"
    return STATUS_DISPLAY_MAP.get(str(raw_status).upper(), str(raw_status))


class LogAnalysisService:
    """Handles secure log file upload, parsing, ML detection integration, and job retrieval."""

    def __init__(
        self,
        repo: SupabaseRepository | None = None,
        alert_service: AlertService | None = None,
        upload_root: Path | None = None,
        sample_dir: Path | None = None,
        threat_intel_service: Any | None = None,
        profile_service: ProfileService | None = None,
        storage_service: StorageService | None = None,
        use_supabase_storage: bool | None = None,
    ) -> None:
        self.repo = repo or SupabaseRepository()
        self.alert_service = alert_service or AlertService(repo=self.repo)
        self.threat_intel_service = threat_intel_service
        self.profile_service = profile_service or ProfileService(repo=self.repo)
        self.storage_service = storage_service or StorageService()
        self.use_supabase_storage = (
            is_supabase_storage_enabled()
            if use_supabase_storage is None
            else bool(use_supabase_storage)
        )
        project_root = Path(__file__).resolve().parents[2]
        configured_root = os.getenv("UPLOAD_ROOT", "").strip()
        default_upload_root = Path(configured_root) if configured_root else (project_root / "backend" / "uploads")
        self.upload_root = upload_root or default_upload_root
        self.sample_dir = sample_dir or (project_root / "dataset" / "processed" / "LANL" / "auth")

    def validate_upload_metadata(
        self,
        filename: str,
        file_size_bytes: int | None = None,
        mime_type: str | None = None,
    ) -> tuple[str, str]:
        if not filename or not str(filename).strip():
            raise ValueError("A log file is required.")

        clean_name = sanitize_filename(filename)
        ext = Path(clean_name).suffix.lower()
        if ext not in ALLOWED_EXTENSIONS:
            raise ValueError(
                f"Unsupported file extension '{ext or 'none'}'. Allowed formats: .log, .csv."
            )

        clean_mime = (mime_type or "").strip().lower().split(";")[0]
        if clean_mime and (
            clean_mime.startswith(DISALLOWED_MIME_PREFIXES)
            or clean_mime in DISALLOWED_MIME_TYPES
        ):
            raise ValueError(f"Unsupported file MIME type '{clean_mime}'.")

        if file_size_bytes is not None:
            if file_size_bytes <= 0:
                raise ValueError("Uploaded log file is empty.")
            if file_size_bytes > MAX_FILE_SIZE_BYTES:
                raise ValueError("Uploaded file exceeds the 100 MB maximum size limit.")
        return clean_name, ext

    def init_signed_upload(
        self,
        user_id: str,
        filename: str,
        file_size_bytes: int | None = None,
        mime_type: str | None = None,
    ) -> dict[str, Any]:
        clean_name, _ext = self.validate_upload_metadata(filename, file_size_bytes, mime_type)
        if not self.use_supabase_storage:
            return {"upload_mode": "direct_multipart", "filename": clean_name}

        stored_name = f"{uuid.uuid4().hex}_{clean_name}"
        object_path = StorageService.build_user_object_path(user_id, stored_name)
        signed = self.storage_service.create_signed_upload_url(LOG_UPLOADS_BUCKET, object_path)
        return {"upload_mode": "supabase_signed_url", "filename": clean_name, **signed}

    def validate_upload(
        self,
        filename: str,
        raw_bytes: bytes,
        mime_type: str | None = None,
    ) -> tuple[str, str]:
        if not filename or not str(filename).strip():
            raise ValueError("A log file is required.")

        clean_name = sanitize_filename(filename)
        ext = Path(clean_name).suffix.lower()
        if ext not in ALLOWED_EXTENSIONS:
            raise ValueError(
                f"Unsupported file extension '{ext or 'none'}'. Allowed formats: .log, .csv."
            )

        clean_mime = (mime_type or "").strip().lower().split(";")[0]
        if clean_mime and (
            clean_mime.startswith(DISALLOWED_MIME_PREFIXES)
            or clean_mime in DISALLOWED_MIME_TYPES
        ):
            raise ValueError(f"Unsupported MIME type '{clean_mime}'.")

        if not raw_bytes or len(raw_bytes) == 0:
            raise ValueError("Uploaded file is empty.")

        if len(raw_bytes) > MAX_FILE_SIZE_BYTES:
            raise ValueError("Uploaded file exceeds the 100 MB maximum size limit.")

        if b"\x00" in raw_bytes[:8192]:
            raise ValueError("Binary content is not allowed. Upload plain-text .log or .csv files.")

        return clean_name, ext

    def _decode_text(self, raw_bytes: bytes) -> str:
        try:
            text = raw_bytes.decode("utf-8-sig")
        except UnicodeDecodeError:
            try:
                text = raw_bytes.decode("latin-1")
            except UnicodeDecodeError as exc:
                raise ValueError("Unable to decode file as text.") from exc
        if not text.strip():
            raise ValueError("Uploaded file contains no log records.")
        return text

    def _parse_csv(self, text: str) -> list[dict[str, Any]]:
        reader = csv.DictReader(io.StringIO(text))
        if not reader.fieldnames:
            raise ValueError("CSV file is missing a header row.")

        lower_map = {
            str(col).strip().lower(): col
            for col in reader.fieldnames
            if col is not None
        }

        def pick(row: dict[str, Any], canonical: str) -> str | None:
            for alias in CSV_FIELD_ALIASES[canonical]:
                orig_col = lower_map.get(alias)
                if orig_col is not None:
                    val = row.get(orig_col)
                    if val is not None and str(val).strip() != "":
                        return str(val).strip()
            return None

        parsed_rows: list[dict[str, Any]] = []
        seen_record_ids: set[str] = set()
        for idx, row in enumerate(reader, start=1):
            raw_line = ", ".join(
                f"{k}={v}" for k, v in row.items() if k is not None and v not in (None, "")
            )
            if None in row and row[None]:
                parsed_rows.append(
                    {
                        "row_number": idx,
                        "record_id": self._unique_record_id(None, idx, seen_record_ids),
                        "raw_content": f"{raw_line} | extra={row[None]}",
                        "parse_status": "MALFORMED",
                        "parse_error": "CSV row has more columns than header.",
                    }
                )
                continue

            if not any(str(v or "").strip() for v in row.values()):
                parsed_rows.append(
                    {
                        "row_number": idx,
                        "record_id": self._unique_record_id(None, idx, seen_record_ids),
                        "raw_content": "",
                        "parse_status": "MALFORMED",
                        "parse_error": "Empty CSV row.",
                    }
                )
                continue

            ts_raw = pick(row, "timestamp")
            iso_ts, epoch_ts = _parse_timestamp(ts_raw)
            parsed_rows.append(
                {
                    "row_number": idx,
                    "record_id": self._unique_record_id(
                        row.get("record_id") or row.get("event_id"),
                        idx,
                        seen_record_ids,
                    ),
                    "event_timestamp": iso_ts,
                    "event_time_epoch": epoch_ts,
                    "source_ip": pick(row, "source_ip"),
                    "destination_ip": pick(row, "destination_ip"),
                    "source_computer": pick(row, "source_computer"),
                    "destination_computer": pick(row, "destination_computer"),
                    "username": pick(row, "username"),
                    "event_type": pick(row, "event_type"),
                    "protocol": pick(row, "protocol"),
                    "source_port": _parse_port(pick(row, "source_port")),
                    "destination_port": _parse_port(pick(row, "destination_port")),
                    "action": pick(row, "action"),
                    "status": pick(row, "status"),
                    "message": pick(row, "message") or raw_line,
                    "raw_content": raw_line,
                    "parse_status": "PARSED",
                    "parse_error": None,
                }
            )
        return parsed_rows

    @staticmethod
    def _unique_record_id(raw_id: Any, row_idx: int, seen: set[str]) -> str:
        """Return a collision-free record_id while preserving unique caller-supplied IDs."""
        base = str(raw_id).strip() if raw_id is not None and str(raw_id).strip() else f"row_{row_idx}"
        candidate = base
        if candidate in seen:
            candidate = f"{base}__row_{row_idx}"
            suffix = row_idx
            while candidate in seen:
                suffix += 1
                candidate = f"{base}__row_{suffix}"
        seen.add(candidate)
        return candidate

    def _parse_text_lines(self, text: str) -> list[dict[str, Any]]:
        parsed_rows: list[dict[str, Any]] = []
        seen_record_ids: set[str] = set()
        lines = [ln.rstrip("\r\n") for ln in text.splitlines() if ln.strip()]
        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if stripped.startswith("{"):
                try:
                    obj = json.loads(stripped)
                    if not isinstance(obj, dict):
                        raise ValueError("JSON line must be an object.")
                    iso_ts, epoch_ts = _parse_timestamp(
                        obj.get("timestamp") or obj.get("event_time") or obj.get("time")
                    )
                    parsed_rows.append(
                        {
                            "row_number": idx,
                            "record_id": self._unique_record_id(obj.get("record_id"), idx, seen_record_ids),
                            "event_timestamp": iso_ts,
                            "event_time_epoch": epoch_ts,
                            "source_ip": obj.get("source_ip") or obj.get("src_ip"),
                            "destination_ip": obj.get("destination_ip") or obj.get("dest_ip"),
                            "source_computer": obj.get("source_computer"),
                            "destination_computer": obj.get("destination_computer") or obj.get("dest_computer"),
                            "username": obj.get("username") or obj.get("source_user_domain") or obj.get("user"),
                            "event_type": obj.get("event_type") or obj.get("auth_type") or obj.get("event"),
                            "protocol": obj.get("protocol"),
                            "source_port": _parse_port(obj.get("source_port")),
                            "destination_port": _parse_port(obj.get("destination_port")),
                            "action": obj.get("action") or obj.get("logon_type"),
                            "status": obj.get("status") or obj.get("success_or_failure"),
                            "message": str(obj.get("message") or stripped),
                            "raw_content": stripped,
                            "parse_status": "PARSED",
                            "parse_error": None,
                        }
                    )
                    continue
                except Exception as exc:
                    parsed_rows.append(
                        {
                            "row_number": idx,
                            "record_id": f"row_{idx}",
                            "raw_content": stripped,
                            "parse_status": "MALFORMED",
                            "parse_error": f"Malformed JSON log line: {exc}",
                        }
                    )
                    continue

            # Key-value format (including syslog + key-value hybrid lines)
            syslog_match = SYSLOG_TS_REGEX.match(stripped)
            kv_matches = dict(
                (k.lower(), v.strip("\"'"))
                for k, v in KV_TOKEN_REGEX.findall(stripped)
            )
            if len(kv_matches) >= 2:
                ts_candidate = (
                    kv_matches.get("timestamp")
                    or kv_matches.get("ts")
                    or kv_matches.get("time")
                    or kv_matches.get("datetime")
                )
                if not ts_candidate:
                    iso_match = ISO_TS_REGEX.search(stripped)
                    ts_candidate = iso_match.group(1) if iso_match else (syslog_match.group(1) if syslog_match else None)
                iso_ts, epoch_ts = _parse_timestamp(ts_candidate)
                proto_val = kv_matches.get("proto") or kv_matches.get("protocol")
                if not proto_val:
                    proto_m = PROTO_REGEX.search(stripped)
                    proto_val = proto_m.group(1).upper() if proto_m else None
                action_val, status_val = _extract_action_and_status(
                    kv_matches.get("action"),
                    kv_matches.get("status") or kv_matches.get("result") or kv_matches.get("outcome"),
                    stripped,
                )
                parsed_rows.append(
                    {
                        "row_number": idx,
                        "record_id": f"row_{idx}",
                        "event_timestamp": iso_ts,
                        "event_time_epoch": epoch_ts,
                        "source_ip": kv_matches.get("src_ip") or kv_matches.get("source_ip") or kv_matches.get("src") or kv_matches.get("client_ip"),
                        "destination_ip": kv_matches.get("dst_ip") or kv_matches.get("destination_ip") or kv_matches.get("dst") or kv_matches.get("target_ip"),
                        "source_computer": kv_matches.get("host") or kv_matches.get("source_computer") or (syslog_match.group(2) if syslog_match else None),
                        "destination_computer": kv_matches.get("dest_computer") or kv_matches.get("dst_host"),
                        "username": kv_matches.get("user") or kv_matches.get("username"),
                        "event_type": kv_matches.get("event") or kv_matches.get("event_type") or kv_matches.get("auth_type") or kv_matches.get("reason") or (syslog_match.group(3) if syslog_match else None),
                        "protocol": str(proto_val).upper() if proto_val else None,
                        "source_port": _parse_port(kv_matches.get("spt") or kv_matches.get("src_port") or kv_matches.get("source_port") or kv_matches.get("sport")),
                        "destination_port": _parse_port(kv_matches.get("dpt") or kv_matches.get("dst_port") or kv_matches.get("destination_port") or kv_matches.get("dport")),
                        "action": action_val,
                        "status": status_val,
                        "message": kv_matches.get("msg") or kv_matches.get("message") or (syslog_match.group(4) if syslog_match else stripped),
                        "raw_content": stripped,
                        "parse_status": "PARSED",
                        "parse_error": None,
                    }
                )
                continue

            # Syslog / free-text security log line
            ips = IPV4_REGEX.findall(stripped)
            iso_match = ISO_TS_REGEX.search(stripped)
            ts_candidate = iso_match.group(1) if iso_match else (syslog_match.group(1) if syslog_match else None)
            iso_ts, epoch_ts = _parse_timestamp(ts_candidate)
            user_match = USER_REGEX.search(stripped)
            proto_match = PROTO_REGEX.search(stripped)
            port_match = PORT_REGEX.search(stripped)
            action_val, status_val = _extract_action_and_status(None, None, stripped)

            has_structured_signal = bool(
                ips
                or iso_ts
                or syslog_match
                or user_match
                or proto_match
                or action_val
                or any(kw in stripped.lower() for kw in ("login", "logon", "failed", "accepted", "denied", "error", "auth"))
            )
            if not has_structured_signal:
                parsed_rows.append(
                    {
                        "row_number": idx,
                        "record_id": f"row_{idx}",
                        "raw_content": stripped,
                        "parse_status": "MALFORMED",
                        "parse_error": "Unrecognized log structure.",
                    }
                )
                continue

            parsed_rows.append(
                {
                    "row_number": idx,
                    "record_id": f"row_{idx}",
                    "event_timestamp": iso_ts,
                    "event_time_epoch": epoch_ts,
                    "source_ip": ips[0] if len(ips) >= 1 else None,
                    "destination_ip": ips[1] if len(ips) >= 2 else None,
                    "source_computer": syslog_match.group(2) if syslog_match else None,
                    "destination_computer": None,
                    "username": user_match.group(1) if user_match else None,
                    "event_type": syslog_match.group(3) if syslog_match else "SecurityEvent",
                    "protocol": proto_match.group(1).upper() if proto_match else None,
                    "source_port": _parse_port(port_match.group(1)) if port_match else None,
                    "destination_port": None,
                    "action": action_val,
                    "status": status_val,
                    "message": syslog_match.group(4) if syslog_match else stripped,
                    "raw_content": stripped,
                    "parse_status": "PARSED",
                    "parse_error": None,
                }
            )
        return parsed_rows

    def _store_uploaded_file(
        self,
        user_id: str,
        clean_name: str,
        raw_bytes: bytes,
        mime_type: str | None = None,
    ) -> tuple[str, Path | None]:
        stored_name = f"{uuid.uuid4().hex}_{clean_name}"
        if self.use_supabase_storage:
            object_path = StorageService.build_user_object_path(user_id, stored_name)
            content_type = (mime_type or "text/plain").split(";")[0]
            self.storage_service.upload_bytes(LOG_UPLOADS_BUCKET, object_path, raw_bytes, content_type=content_type)
            return object_path, None

        user_dir = (self.upload_root / sanitize_filename(user_id)).resolve()
        root_resolved = self.upload_root.resolve()
        if root_resolved not in user_dir.parents and user_dir != root_resolved:
            raise ValueError("Invalid user storage path.")
        user_dir.mkdir(parents=True, exist_ok=True)

        target_path = (user_dir / stored_name).resolve()
        if user_dir not in target_path.parents:
            raise ValueError("Path traversal detected.")
        target_path.write_bytes(raw_bytes)
        return stored_name, target_path

    def process_from_storage(
        self,
        user_id: str,
        storage_path: str,
        filename: str,
        mime_type: str | None = None,
        email: str | None = None,
        log_set_id: str | None = None,
        log_set_name: str | None = None,
        allow_duplicate: bool = False,
    ) -> dict[str, Any]:
        verified_path = StorageService.verify_user_object_path(user_id, storage_path)
        self.validate_upload_metadata(filename, None, mime_type)
        raw_bytes = self.storage_service.download_bytes(LOG_UPLOADS_BUCKET, verified_path)
        if raw_bytes is None:
            raise LookupError("Uploaded log file not found in Supabase Storage.")
        return self.upload_and_process(
            user_id=user_id,
            filename=filename,
            raw_bytes=raw_bytes,
            mime_type=mime_type,
            email=email,
            existing_stored_ref=verified_path,
            log_set_id=log_set_id,
            log_set_name=log_set_name,
            allow_duplicate=allow_duplicate,
        )

    def upload_and_process(
        self,
        user_id: str,
        filename: str,
        raw_bytes: bytes,
        mime_type: str | None = None,
        email: str | None = None,
        existing_stored_ref: str | None = None,
        log_set_id: str | None = None,
        log_set_name: str | None = None,
        allow_duplicate: bool = False,
    ) -> dict[str, Any]:
        clean_name, ext = self.validate_upload(filename, raw_bytes, mime_type)
        file_sha256 = hashlib.sha256(raw_bytes).hexdigest()

        if not allow_duplicate:
            try:
                existing_jobs = self.repo.list_for_user(
                    "log_analysis_jobs",
                    user_id,
                    filters={"file_sha256": file_sha256},
                    limit=5,
                    offset=0,
                )
            except Exception as exc:
                err_str = str(exc)
                if "file_sha256" in err_str or "42703" in err_str or "PGRST204" in err_str:
                    existing_jobs = []
                else:
                    raise
            active_dup = next(
                (j for j in existing_jobs if str(j.get("analysis_status") or "").upper() not in ("FAILED", "CANCELLED")),
                None,
            )
            if active_dup is not None:
                raise ConflictError(
                    f"Duplicate log file detected: '{clean_name}' matches existing analysis job '{active_dup.get('id')}'. "
                    "Pass allow_duplicate=true to intentionally re-analyze."
                )

        text = self._decode_text(raw_bytes)
        source_label = _infer_source_label(clean_name, text[:2048])

        parsed_rows = (
            self._parse_csv(text)
            if ext == ".csv"
            else self._parse_text_lines(text)
        )
        valid_rows = [r for r in parsed_rows if r["parse_status"] == "PARSED"]
        failed_rows = [r for r in parsed_rows if r["parse_status"] != "PARSED"]

        if not valid_rows:
            raise ValueError("No valid log records could be parsed from the uploaded file.")

        if existing_stored_ref:
            stored_name = existing_stored_ref
        else:
            stored_name, _target_path = self._store_uploaded_file(user_id, clean_name, raw_bytes, mime_type=mime_type)

        # Ensure the user's profile row exists before inserting into log_analysis_jobs (FK -> profiles.id).
        self.profile_service.get_or_create_profile(user_id=user_id, email=email)

        log_set_svc = LogSetService(repo=self.repo, profile_service=self.profile_service)
        effective_log_set_id: str | None = None
        if log_set_id:
            existing_set = log_set_svc.get_log_set(log_set_id, user_id)
            if not existing_set:
                raise LookupError("Log Set not found.")
            effective_log_set_id = existing_set["id"]
        else:
            try:
                created_set = log_set_svc.create_log_set(
                    user_id=user_id,
                    name=(log_set_name or clean_name),
                    source_summary=source_label,
                    status="PROCESSING",
                    email=email,
                )
                effective_log_set_id = created_set.get("id")
            except Exception:
                # Backward-compatible fallback if migration 012 is not yet applied
                effective_log_set_id = None

        started_at = datetime.now(timezone.utc).isoformat()
        job_payload: dict[str, Any] = {
            "user_id": user_id,
            "dataset_source": "CUSTOM_AUTH",
            "dataset_name": clean_name,
            "analysis_status": "RUNNING",
            "records_processed": 0,
            "records_flagged": 0,
            "started_at": started_at,
            "stored_filename": stored_name,
            "file_extension": ext,
            "file_size_bytes": len(raw_bytes),
            "mime_type": (mime_type or "text/plain").split(";")[0],
            "source_label": source_label,
            "file_sha256": file_sha256,
            "total_records": 0,
            "failed_records": 0,
        }
        if effective_log_set_id:
            job_payload["log_set_id"] = effective_log_set_id
        try:
            job = self.repo.insert_one("log_analysis_jobs", job_payload)
        except Exception as exc:
            err_str = str(exc)
            if "file_sha256" in err_str or "42703" in err_str or "PGRST204" in err_str:
                job_payload.pop("file_sha256", None)
                job = self.repo.insert_one("log_analysis_jobs", job_payload)
            else:
                raise

        try:

            default_epoch = int(datetime.now(timezone.utc).timestamp())
            ml_records = [_to_ml_record(r, default_epoch + idx) for idx, r in enumerate(valid_rows)]

            detector, assessor, recommender = self.alert_service._engines()
            domain_app = infer_domain_applicability(source_label)
            detections = detector.detect(ml_records)
            assessments = assessor.assess_batch(detections, domain_applicability=domain_app)
            alerts = build_alert_records(detections, assessments, include_low=True)
            recs = recommender.recommend_batch(alerts) if alerts else []

            det_by_record = {d["record_id"]: d for d in detections}
            risk_by_record = {a["record_id"]: a["risk_level"] for a in alerts}
            assess_by_record = {r["record_id"]: r for r in assessments}
            flagged_count = sum(1 for a in alerts if a["risk_level"] != "LOW")

            alert_payloads = [
                {
                    "external_alert_id": alert["alert_id"],
                    "user_id": user_id,
                    "analysis_job_id": job["id"],
                    **({"log_set_id": effective_log_set_id} if effective_log_set_id else {}),
                    "record_id": alert["record_id"],
                    "event_timestamp": alert["event_timestamp"],
                    "source_computer": alert.get("source_computer"),
                    "destination_computer": alert.get("dest_computer"),
                    "source_user_domain": alert.get("source_user_domain"),
                    "detection_status": det["detection_status"],
                    "detection_categories": alert["all_detected_patterns"],
                    "risk_level": alert["risk_level"],
                    "composite_risk_score": assess_by_record[alert["record_id"]]["composite_risk_score"],
                    "risk_methodology_version": assess_by_record[alert["record_id"]]["risk_methodology_version"],
                    "domain_applicability": domain_app,
                    "evidence_strength": alert["evidence_strength"],
                    "random_forest_suspicion_score": alert["suspicion_score"],
                    "isolation_forest_anomaly_score": alert["anomaly_score"],
                    "frequency_baseline_score": risk["model_results"]["frequency_baseline_score"],
                    "model_disagreement": risk["model_results"]["model_disagreement"],
                    "evidence": alert["supporting_evidence"],
                    "model_name": alert["model_name"],
                    "model_version": alert["model_version"],
                    "analyst_status": "PENDING_REVIEW",
                }
                for det, risk, alert in zip(detections, assessments, alerts)
            ]
            try:
                inserted_alerts = self.repo.insert_many("detection_alerts", alert_payloads)
            except Exception as exc:
                err_str = str(exc)
                if (
                    "42703" in err_str
                    or "PGRST204" in err_str
                    or "composite_risk_score" in err_str
                    or "risk_methodology_version" in err_str
                    or "domain_applicability" in err_str
                ):
                    for ap in alert_payloads:
                        ap.pop("composite_risk_score", None)
                        ap.pop("risk_methodology_version", None)
                        ap.pop("domain_applicability", None)
                    inserted_alerts = self.repo.insert_many("detection_alerts", alert_payloads)
                else:
                    raise
            alert_id_by_external = {
                row["external_alert_id"]: row["id"]
                for row in inserted_alerts
                if row.get("external_alert_id") and row.get("id")
            }

            rec_payloads = [
                {
                    "external_recommendation_id": rec["recommendation_id"],
                    "alert_id": alert_id_by_external.get(alert["alert_id"])
                    or inserted_alerts[idx]["id"],
                    "user_id": user_id,
                    **({"log_set_id": effective_log_set_id} if effective_log_set_id else {}),
                    "risk_level": rec["risk_level"],
                    "recommendation_priority": rec["recommendation_priority"],
                    "recommendation_title": rec["recommendation_title"],
                    "reason": rec["reason"],
                    "matched_rule_ids": rec["matched_rule_ids"],
                    "supporting_evidence": rec["supporting_evidence"],
                    "investigation_steps": rec["investigation_steps"],
                    "recommended_actions": rec["recommended_actions"],
                    "prevention_guidance": rec["prevention_guidance"],
                    "limitations": rec["limitations"],
                    "analyst_status": rec["analyst_status"],
                }
                for idx, (alert, rec) in enumerate(zip(alerts, recs))
            ]
            self.repo.insert_many("security_recommendations", rec_payloads)

            parsed_payloads = []
            for row in parsed_rows:
                det_row = det_by_record.get(row["record_id"])
                parsed_payloads.append(
                    {
                        "user_id": user_id,
                        "analysis_job_id": job["id"],
                        **({"log_set_id": effective_log_set_id} if effective_log_set_id else {}),
                        "row_number": row["row_number"],
                        "record_id": row["record_id"],
                        "event_timestamp": row.get("event_timestamp"),
                        "event_time_epoch": row.get("event_time_epoch"),
                        "source_ip": row.get("source_ip"),
                        "destination_ip": row.get("destination_ip"),
                        "source_computer": row.get("source_computer"),
                        "destination_computer": row.get("destination_computer"),
                        "username": row.get("username"),
                        "event_type": row.get("event_type"),
                        "protocol": row.get("protocol"),
                        "source_port": row.get("source_port"),
                        "destination_port": row.get("destination_port"),
                        "action": row.get("action"),
                        "status": row.get("status"),
                        "message": row.get("message"),
                        "raw_content": row.get("raw_content", ""),
                        "parse_status": row["parse_status"],
                        "parse_error": row.get("parse_error"),
                        "detection_status": det_row["detection_status"] if det_row else "SKIPPED",
                        "risk_level": risk_by_record.get(row["record_id"]),
                    }
                )
            self.repo.insert_many("parsed_log_records", parsed_payloads)

            processing_warnings: list[str] = []
            if failed_rows:
                processing_warnings.append(
                    f"{len(failed_rows)} of {len(parsed_rows)} log record(s) failed parsing and were preserved with parse_status='FAILED'."
                )

            ti_summary: dict[str, Any] = {"total_unique_ips": 0, "enriched_count": 0, "results": []}
            suspicious_rows = [
                row
                for row in valid_rows
                if (det_by_record.get(row["record_id"]) or {}).get("detection_status") == "SUSPICIOUS"
            ]
            if suspicious_rows:
                try:
                    ti_svc = self.threat_intel_service
                    if ti_svc is None:
                        from services.threat_intelligence import ThreatIntelligenceService
                        ti_svc = ThreatIntelligenceService(repo=self.repo)
                    # Extract & deduplicate unique indicators locally; external lookups are analyst-initiated on demand
                    if hasattr(ti_svc, "extract_log_set_indicators"):
                        ti_summary = ti_svc.extract_log_set_indicators(
                            user_id=user_id,
                            log_set_id=effective_log_set_id,
                            suspicious_rows=suspicious_rows,
                        )
                    else:
                        ti_summary = ti_svc.enrich_suspicious_ips_for_job(
                            user_id=user_id,
                            analysis_job_id=job["id"],
                            suspicious_rows=suspicious_rows,
                            log_set_id=effective_log_set_id,
                        )
                    quota_deferred = sum(
                        1 for r in (ti_summary.get("results") or []) if r.get("lookup_status") == "SKIPPED_QUOTA"
                    )
                    ti_failed = sum(
                        1 for r in (ti_summary.get("results") or []) if r.get("lookup_status") in ("FAILED", "UNAVAILABLE")
                    )
                    if quota_deferred > 0:
                        processing_warnings.append(
                            f"{quota_deferred} public IP indicator(s) were deferred due to Threat Intelligence quota limits."
                        )
                    if ti_failed > 0:
                        processing_warnings.append(
                            f"{ti_failed} public IP Threat Intelligence lookup(s) failed or were unavailable."
                        )
                except Exception as ti_exc:
                    logger.exception("ti_auto_enrichment_failed job_id=%s", job["id"])
                    ti_summary = {
                        "total_unique_ips": 0,
                        "enriched_count": 0,
                        "results": [],
                        "status": "UNAVAILABLE",
                        "error": str(ti_exc),
                    }
                    processing_warnings.append(
                        "Optional Threat Intelligence enrichment failed; core ML detection completed."
                    )

            final_status = "COMPLETED_WITH_WARNINGS" if processing_warnings else "COMPLETED"
            completed_at = datetime.now(timezone.utc).isoformat()
            update_payload: dict[str, Any] = {
                "analysis_status": final_status,
                "records_processed": len(valid_rows),
                "records_flagged": flagged_count,
                "total_records": len(parsed_rows),
                "failed_records": len(failed_rows),
                "processing_warnings": processing_warnings,
                "processing_stage": "Completed with warnings" if processing_warnings else "Completed",
                "completed_at": completed_at,
            }
            updated_job = None
            for _attempt in range(3):
                try:
                    updated_job = self.repo.update_for_user(
                        "log_analysis_jobs",
                        job["id"],
                        user_id,
                        update_payload,
                    ) or job
                    break
                except Exception as exc:
                    err_str = str(exc)
                    handled = False
                    if (
                        "PGRST204" in err_str
                        or "42703" in err_str
                        or "processing_stage" in err_str
                        or "processing_warnings" in err_str
                    ):
                        update_payload.pop("processing_warnings", None)
                        update_payload.pop("processing_stage", None)
                        handled = True
                    if (
                        "23514" in err_str
                        or "log_analysis_jobs_analysis_status_check" in err_str
                        or "check constraint" in err_str.lower()
                    ) and update_payload.get("analysis_status") in (
                        "COMPLETED_WITH_WARNINGS",
                        "PARTIALLY_FAILED",
                    ):
                        update_payload["analysis_status"] = "COMPLETED"
                        handled = True
                    if not handled:
                        raise
            if updated_job is None:
                updated_job = job
            if processing_warnings and "processing_warnings" not in updated_job:
                updated_job = dict(updated_job)
                updated_job["processing_warnings"] = processing_warnings

            log_set_obj = None
            if effective_log_set_id:
                try:
                    log_set_obj = log_set_svc.refresh_log_set_summary(effective_log_set_id, user_id)
                except Exception:
                    log_set_obj = None

            return {
                "job": self._serialize_job(updated_job),
                "log_set_id": effective_log_set_id,
                "log_set": log_set_obj,
                "summary": {
                    "total_records": len(parsed_rows),
                    "parsed_records": len(valid_rows),
                    "failed_records": len(failed_rows),
                    "flagged_records": flagged_count,
                    "warnings": processing_warnings,
                },
                "threat_intelligence": ti_summary,
            }
        except Exception as exc:
            try:
                self.repo.update_for_user(
                    "log_analysis_jobs",
                    job["id"],
                    user_id,
                    {
                        "analysis_status": "FAILED",
                        "error_message": str(exc)[:500],
                        "completed_at": datetime.now(timezone.utc).isoformat(),
                    },
                )
            except Exception:
                pass
            raise

    def _serialize_job(self, job: dict[str, Any]) -> dict[str, Any]:
        serialized = dict(job)
        serialized["status_label"] = format_job_status(job.get("analysis_status"))
        serialized["source_label"] = job.get("source_label") or job.get("dataset_source") or "Authentication"
        return serialized

    def delete_job(self, job_id: str, user_id: str) -> bool:
        """Delete a log analysis job, its stored file, all derived findings across modules, and empty parent Log Set."""
        job = self.repo.get_by_id_for_user("log_analysis_jobs", job_id, user_id)
        if job is None:
            return False

        stored = job.get("stored_filename")
        if stored:
            if "/" in str(stored):
                try:
                    verified = StorageService.verify_user_object_path(user_id, str(stored))
                    self.storage_service.delete_object(LOG_UPLOADS_BUCKET, verified)
                except Exception:
                    pass
            else:
                user_dir = (self.upload_root / sanitize_filename(user_id)).resolve()
                target = (user_dir / stored).resolve()
                try:
                    if user_dir in target.parents and target.is_file():
                        target.unlink(missing_ok=True)
                except OSError:
                    pass

        # Prefer atomic PostgreSQL RPC when running against Supabase
        if hasattr(self.repo, "call_rpc"):
            try:
                rpc_res = self.repo.call_rpc(
                    "delete_analysis_job_atomic",
                    {"p_job_id": str(job_id), "p_user_id": str(user_id)},
                )
                if isinstance(rpc_res, dict) and rpc_res.get("deleted"):
                    rem_jobs = int(rpc_res.get("remaining_jobs") or 0)
                    ls_id = rpc_res.get("log_set_id")
                    if ls_id and rem_jobs > 0:
                        try:
                            LogSetService(repo=self.repo, profile_service=self.profile_service).refresh_log_set_summary(
                                str(ls_id), user_id
                            )
                        except Exception:
                            pass
                    return True
            except Exception:
                # Fall back to ordered Python cascade if migration 013 RPC is not yet applied
                pass

        # Cascade-delete derived records across all modules using batched IN deletes
        job_alerts = self.repo.list_for_user(
            "detection_alerts",
            user_id,
            filters={"analysis_job_id": job_id},
            limit=5000,
            offset=0,
        )
        alert_ids = [str(a["id"]) for a in job_alerts if a.get("id")]
        if alert_ids:
            alert_id_set = set(alert_ids)
            try:
                user_incidents = self.repo.list_for_user(
                    "incidents",
                    user_id,
                    limit=2000,
                    offset=0,
                )
                inc_ids = [
                    str(inc["id"])
                    for inc in user_incidents
                    if inc.get("id") and str(inc.get("alert_id") or "") in alert_id_set
                ]
            except Exception:
                inc_ids = []

            if inc_ids:
                for child_table in ("incident_investigation_notes", "incident_activity_history"):
                    try:
                        if hasattr(self.repo, "bulk_delete_for_user"):
                            self.repo.bulk_delete_for_user(child_table, inc_ids, user_id, id_col="incident_id")
                        else:
                            for inc_id in inc_ids:
                                self.repo.delete_for_user(child_table, inc_id, user_id, id_col="incident_id")
                    except Exception:
                        pass

            for alert_child in ("analyst_feedback", "incidents", "security_recommendations"):
                try:
                    if hasattr(self.repo, "bulk_delete_for_user"):
                        self.repo.bulk_delete_for_user(alert_child, alert_ids, user_id, id_col="alert_id")
                    else:
                        for aid in alert_ids:
                            self.repo.delete_for_user(alert_child, aid, user_id, id_col="alert_id")
                except Exception:
                    pass

        for table in ("detection_alerts", "threat_intelligence_lookups", "parsed_log_records"):
            try:
                self.repo.delete_for_user(table, job_id, user_id, id_col="analysis_job_id")
            except Exception:
                pass

        deleted = self.repo.delete_for_user("log_analysis_jobs", job_id, user_id)
        log_set_id = job.get("log_set_id")
        if deleted and log_set_id:
            try:
                remaining_jobs = self.repo.list_for_user(
                    "log_analysis_jobs",
                    user_id,
                    filters={"log_set_id": str(log_set_id)},
                    limit=1,
                    offset=0,
                )
                ls_svc = LogSetService(repo=self.repo, profile_service=self.profile_service)
                if not remaining_jobs:
                    for ls_table in (
                        "security_reports",
                        "security_recommendations",
                        "threat_intelligence_lookups",
                    ):
                        try:
                            self.repo.delete_for_user(ls_table, str(log_set_id), user_id, id_col="log_set_id")
                        except Exception:
                            pass
                    self.repo.delete_for_user("log_sets", str(log_set_id), user_id)
                else:
                    ls_svc.refresh_log_set_summary(str(log_set_id), user_id)
            except Exception:
                pass
        return bool(deleted)

    def list_jobs(
        self,
        user_id: str,
        search: str = "",
        status: str = "",
        sort: str = "newest",
        limit: int = 10,
        offset: int = 0,
        log_set_id: str | None = None,
    ) -> dict[str, Any]:
        filters = {"log_set_id": log_set_id} if log_set_id else None
        all_jobs = self.repo.list_for_user(
            "log_analysis_jobs",
            user_id,
            filters=filters,
            order_by="created_at",
            desc=(sort != "oldest"),
            limit=500,
            offset=0,
        )
        q = (search or "").strip().lower()
        status_norm = (status or "").strip().upper()

        filtered = []
        for job in all_jobs:
            if q and q not in str(job.get("dataset_name", "")).lower():
                continue
            if status_norm and status_norm != "ALL":
                job_status = str(job.get("analysis_status", "")).upper()
                display_status = format_job_status(job_status).upper()
                if status_norm not in (job_status, display_status):
                    continue
            filtered.append(self._serialize_job(job))

        total = len(filtered)
        page_items = filtered[offset : offset + limit]
        return {
            "jobs": page_items,
            "total": total,
            "limit": limit,
            "offset": offset,
        }

    def get_job_details(
        self,
        job_id: str,
        user_id: str,
        search: str = "",
        parse_status: str = "",
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any] | None:
        job = self.repo.get_by_id_for_user("log_analysis_jobs", job_id, user_id)
        if job is None:
            return None

        q = (search or "").strip().lower()
        ps = (parse_status or "").strip().upper()
        if not q and (not ps or ps == "ALL"):
            page_items = self.repo.list_for_user(
                "parsed_log_records",
                user_id,
                filters={"analysis_job_id": job_id},
                order_by="row_number",
                desc=False,
                limit=limit,
                offset=offset,
            )
            total_records = int(job.get("total_records") or 0)
            if total_records < offset + len(page_items):
                total_records = offset + len(page_items)
            return {
                "job": self._serialize_job(job),
                "records": page_items,
                "total": total_records,
                "limit": limit,
                "offset": offset,
            }

        records = self.repo.list_for_user(
            "parsed_log_records",
            user_id,
            filters={"analysis_job_id": job_id},
            order_by="row_number",
            desc=False,
            limit=5000,
            offset=0,
        )

        filtered = []
        for rec in records:
            if ps and ps != "ALL" and str(rec.get("parse_status", "")).upper() != ps:
                continue
            if q:
                haystack = " ".join(
                    str(rec.get(k) or "")
                    for k in (
                        "record_id",
                        "source_ip",
                        "destination_ip",
                        "source_computer",
                        "username",
                        "event_type",
                        "status",
                        "message",
                        "raw_content",
                    )
                ).lower()
                if q not in haystack:
                    continue
            filtered.append(rec)

        return {
            "job": self._serialize_job(job),
            "records": filtered[offset : offset + limit],
            "total_matching": len(filtered),
            "limit": limit,
            "offset": offset,
        }

    def get_downloadable_content(self, job_id: str, user_id: str) -> tuple[bytes | Path, str] | None:
        job = self.repo.get_by_id_for_user("log_analysis_jobs", job_id, user_id)
        if job is None or not job.get("stored_filename"):
            return None
        stored = str(job["stored_filename"])
        orig_name = str(job.get("dataset_name") or "logs.txt")
        if "/" in stored:
            verified = StorageService.verify_user_object_path(user_id, stored)
            raw = self.storage_service.download_bytes(LOG_UPLOADS_BUCKET, verified)
            if raw is None:
                return None
            return raw, orig_name
        user_dir = (self.upload_root / sanitize_filename(user_id)).resolve()
        target = (user_dir / stored).resolve()
        if user_dir not in target.parents or not target.exists():
            return None
        return target, orig_name

    def get_downloadable_file(self, job_id: str, user_id: str) -> tuple[Path, str] | None:
        found = self.get_downloadable_content(job_id, user_id)
        if found is None or isinstance(found[0], bytes):
            return None
        return found[0], found[1]

    def build_sample_csv(self, max_rows: int = 50) -> dict[str, Any]:
        """Return the built-in synthetic security sample CSV for the Log Analysis Sample Logs option."""
        from backend.services.sample_log_data import (
            SAMPLE_SECURITY_LOGS_CSV,
            SAMPLE_SECURITY_LOGS_FILENAME,
        )

        lines = [line for line in SAMPLE_SECURITY_LOGS_CSV.strip().splitlines() if line.strip()]
        if len(lines) <= 1:
            raise LookupError("Sample security log dataset is empty.")
        header, data_lines = lines[0], lines[1:]
        selected = data_lines[:max_rows] if max_rows and max_rows > 0 else data_lines
        csv_content = "\n".join([header, *selected]) + "\n"
        return {
            "filename": SAMPLE_SECURITY_LOGS_FILENAME,
            "content_type": "text/csv",
            "record_count": len(selected),
            "csv_content": csv_content,
        }

"""Phase 09.9 Settings service reusing public.profiles.preferences JSONB."""

from __future__ import annotations

from copy import deepcopy
from typing import Any
from zoneinfo import available_timezones

from database.repositories.supabase_repository import SupabaseRepository
from services.profile_service import ProfileService

SUPPORTED_LANGUAGES = ("en",)
SUPPORTED_DATE_FORMATS = ("DD/MM/YYYY", "MM/DD/YYYY", "YYYY-MM-DD")
SUPPORTED_TIME_FORMATS = ("12h", "24h")
SUPPORTED_LANDING_PAGES = (
    "/dashboard",
    "/log-analysis",
    "/threat-detection",
    "/risk-assessment",
    "/recommendations",
    "/incidents",
    "/reports",
    "/profile",
)
SUPPORTED_THEMES = ("light", "dark", "system")
SUPPORTED_DENSITIES = ("comfortable", "compact")
SUPPORTED_PAGE_SIZES = (5, 10, 20, 25, 50)
SUPPORTED_SORT_ORDERS = ("desc", "asc")
SUPPORTED_REPORT_FORMATS = ("PDF", "CSV")
SUPPORTED_REPORT_RANGES = ("24h", "7d", "30d")

_ALL_TIMEZONES = available_timezones() | {"UTC"}

DEFAULT_SETTINGS: dict[str, dict[str, Any]] = {
    "general": {
        "language": "en",
        "timezone": "UTC",
        "date_format": "DD/MM/YYYY",
        "time_format": "24h",
        "default_landing_page": "/dashboard",
    },
    "appearance": {
        "theme": "light",
        "density": "comfortable",
        "reduced_motion": False,
        "sidebar_collapsed": False,
    },
    "notifications": {
        "email_notifications": True,
        "in_app_enabled": True,
        "security_alerts": True,
        "critical_severity": True,
        "high_severity": True,
        "incident_updates": True,
        "recommendation_updates": True,
        "report_notifications": True,
        "account_activity": True,
    },
    "application": {
        "table_page_size": 10,
        "default_sort_order": "desc",
        "default_report_format": "PDF",
        "default_report_range": "7d",
    },
}


def _merge_with_defaults(raw_prefs: dict[str, Any] | None) -> dict[str, dict[str, Any]]:
    merged = deepcopy(DEFAULT_SETTINGS)
    if not isinstance(raw_prefs, dict):
        return merged

    for section in ("general", "appearance", "notifications", "application"):
        sec_data = raw_prefs.get(section)
        if isinstance(sec_data, dict):
            for k, v in sec_data.items():
                if k in merged[section]:
                    merged[section][k] = v

    # Sync Phase 09.8 top-level keys if present and section key wasn't explicitly set
    if "dashboard_density" in raw_prefs and not isinstance(raw_prefs.get("appearance"), dict):
        if raw_prefs["dashboard_density"] in SUPPORTED_DENSITIES:
            merged["appearance"]["density"] = raw_prefs["dashboard_density"]
    return merged


class SettingsService:
    """Manages user-scoped application settings inside profiles.preferences."""

    def __init__(
        self,
        repo: SupabaseRepository | None = None,
        profile_service: ProfileService | None = None,
    ) -> None:
        self.repo = repo or SupabaseRepository()
        self.profile_service = profile_service or ProfileService(repo=self.repo)

    def _read_raw_prefs(self, user_id: str, email: str | None = None) -> dict[str, Any]:
        profile = self.profile_service.get_or_create_profile(user_id=user_id, email=email)
        raw = profile.get("preferences")
        return dict(raw) if isinstance(raw, dict) else {}

    def _save_section(
        self,
        user_id: str,
        section: str,
        new_section_values: dict[str, Any],
        extra_top_level: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        raw = self._read_raw_prefs(user_id)
        merged = _merge_with_defaults(raw)
        merged[section].update(new_section_values)

        updated_prefs = dict(raw)
        for sec_name in ("general", "appearance", "notifications", "application"):
            updated_prefs[sec_name] = merged[sec_name]
        if extra_top_level:
            updated_prefs.update(extra_top_level)

        res = self.repo.update_for_user(
            "profiles",
            user_id,
            user_id,
            {"preferences": updated_prefs},
            id_col="id",
            user_col="id",
        )
        if res is None:
            raise LookupError("Profile not found for current user.")
        return {"settings": merged}

    def get_settings(self, user_id: str, email: str | None = None) -> dict[str, Any]:
        raw = self._read_raw_prefs(user_id, email=email)
        return {"settings": _merge_with_defaults(raw)}

    def update_general_settings(self, user_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, dict) or not payload:
            raise ValueError("General settings payload must be a non-empty JSON object.")

        unknown = set(payload.keys()) - set(DEFAULT_SETTINGS["general"].keys())
        if unknown:
            raise ValueError(f"Unsupported general settings fields: {sorted(unknown)}")

        updates: dict[str, Any] = {}
        if "language" in payload:
            lang = str(payload["language"] or "").strip().lower()
            if lang not in SUPPORTED_LANGUAGES:
                raise ValueError(f"Unsupported language '{lang}'. Supported: {SUPPORTED_LANGUAGES}.")
            updates["language"] = lang

        if "timezone" in payload:
            tz = str(payload["timezone"] or "").strip()
            if tz not in _ALL_TIMEZONES:
                raise ValueError(f"Invalid IANA timezone '{tz}'.")
            updates["timezone"] = tz

        if "date_format" in payload:
            df = str(payload["date_format"] or "").strip()
            if df not in SUPPORTED_DATE_FORMATS:
                raise ValueError(f"date_format must be one of {SUPPORTED_DATE_FORMATS}.")
            updates["date_format"] = df

        if "time_format" in payload:
            tf = str(payload["time_format"] or "").strip()
            if tf not in SUPPORTED_TIME_FORMATS:
                raise ValueError(f"time_format must be one of {SUPPORTED_TIME_FORMATS}.")
            updates["time_format"] = tf

        if "default_landing_page" in payload:
            lp = str(payload["default_landing_page"] or "").strip()
            if lp not in SUPPORTED_LANDING_PAGES:
                raise ValueError(f"default_landing_page must be one of {SUPPORTED_LANDING_PAGES}.")
            updates["default_landing_page"] = lp

        return self._save_section(user_id, "general", updates)

    def update_appearance_settings(self, user_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, dict) or not payload:
            raise ValueError("Appearance settings payload must be a non-empty JSON object.")

        unknown = set(payload.keys()) - set(DEFAULT_SETTINGS["appearance"].keys())
        if unknown:
            raise ValueError(f"Unsupported appearance settings fields: {sorted(unknown)}")

        updates: dict[str, Any] = {}
        extra: dict[str, Any] = {}
        if "theme" in payload:
            theme = str(payload["theme"] or "").strip().lower()
            if theme not in SUPPORTED_THEMES:
                raise ValueError(f"Unsupported theme '{theme}'. Supported: {SUPPORTED_THEMES}.")
            updates["theme"] = theme

        if "density" in payload:
            density = str(payload["density"] or "").strip().lower()
            if density not in SUPPORTED_DENSITIES:
                raise ValueError(f"density must be one of {SUPPORTED_DENSITIES}.")
            updates["density"] = density
            extra["dashboard_density"] = density

        for bool_key in ("reduced_motion", "sidebar_collapsed"):
            if bool_key in payload:
                if not isinstance(payload[bool_key], bool):
                    raise ValueError(f"'{bool_key}' must be a boolean.")
                updates[bool_key] = payload[bool_key]

        return self._save_section(user_id, "appearance", updates, extra_top_level=extra)

    def update_notification_settings(self, user_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, dict) or not payload:
            raise ValueError("Notification settings payload must be a non-empty JSON object.")

        unknown = set(payload.keys()) - set(DEFAULT_SETTINGS["notifications"].keys())
        if unknown:
            raise ValueError(f"Unsupported notification settings fields: {sorted(unknown)}")

        updates: dict[str, Any] = {}
        for k, v in payload.items():
            if not isinstance(v, bool):
                raise ValueError(f"'{k}' must be a boolean.")
            updates[k] = v

        return self._save_section(user_id, "notifications", updates)

    def update_application_preferences(self, user_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, dict) or not payload:
            raise ValueError("Application preferences payload must be a non-empty JSON object.")

        unknown = set(payload.keys()) - set(DEFAULT_SETTINGS["application"].keys())
        if unknown:
            raise ValueError(f"Unsupported application preference fields: {sorted(unknown)}")

        updates: dict[str, Any] = {}
        if "table_page_size" in payload:
            val = payload["table_page_size"]
            if not isinstance(val, int) or isinstance(val, bool) or val not in SUPPORTED_PAGE_SIZES:
                raise ValueError(f"table_page_size must be one of {SUPPORTED_PAGE_SIZES}.")
            updates["table_page_size"] = val

        if "default_sort_order" in payload:
            so = str(payload["default_sort_order"] or "").strip().lower()
            if so not in SUPPORTED_SORT_ORDERS:
                raise ValueError(f"default_sort_order must be one of {SUPPORTED_SORT_ORDERS}.")
            updates["default_sort_order"] = so

        if "default_report_format" in payload:
            rf = str(payload["default_report_format"] or "").strip().upper()
            if rf not in SUPPORTED_REPORT_FORMATS:
                raise ValueError(f"default_report_format must be one of {SUPPORTED_REPORT_FORMATS}.")
            updates["default_report_format"] = rf

        if "default_report_range" in payload:
            rr = str(payload["default_report_range"] or "").strip().lower()
            if rr not in SUPPORTED_REPORT_RANGES:
                raise ValueError(f"default_report_range must be one of {SUPPORTED_REPORT_RANGES}.")
            updates["default_report_range"] = rr

        return self._save_section(user_id, "application", updates)

    def reset_settings(self, user_id: str, section: str | None = None) -> dict[str, Any]:
        raw = self._read_raw_prefs(user_id)
        merged = _merge_with_defaults(raw)

        if section is not None:
            sec_norm = str(section).strip().lower()
            if sec_norm not in DEFAULT_SETTINGS:
                raise ValueError(f"Unsupported settings section '{section}'.")
            merged[sec_norm] = deepcopy(DEFAULT_SETTINGS[sec_norm])
        else:
            merged = deepcopy(DEFAULT_SETTINGS)

        updated_prefs = dict(raw)
        for sec_name in ("general", "appearance", "notifications", "application"):
            updated_prefs[sec_name] = merged[sec_name]
        updated_prefs["dashboard_density"] = merged["appearance"]["density"]

        res = self.repo.update_for_user(
            "profiles",
            user_id,
            user_id,
            {"preferences": updated_prefs},
            id_col="id",
            user_col="id",
        )
        if res is None:
            raise LookupError("Profile not found for current user.")
        return {"settings": merged}

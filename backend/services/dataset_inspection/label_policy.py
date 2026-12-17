"""Defensible label policy and proposed Phase 03 label schema for Cyber Black LogX."""

from typing import Any

LABEL_CATEGORIES = {
    "CONFIRMED_REDTEAM_EVENT": {
        "description": "A record directly present in LANL redteam.txt.gz.",
        "confidence": "High",
        "notes": "Direct ground-truth indicator of red-team compromise activity.",
    },
    "CORRELATED_ATTACK_CANDIDATE": {
        "description": "A record with a documented, technically defensible match to a red-team event or Sigma/attackconsole evidence.",
        "confidence": "Medium",
        "notes": "Must not be automatically treated as confirmed malicious activity without verification.",
    },
    "UNLABELED": {
        "description": "A record for which the dataset provides no reliable ground-truth label.",
        "confidence": "None",
        "notes": "Default state for auth.txt.gz, flows.txt.gz, dns.txt.gz, winlogbeat_*.jsonl, and syslog_*.jsonl.",
    },
    "UNKNOWN_INSUFFICIENT_EVIDENCE": {
        "description": "A record with missing identifiers, `?` placeholders, or incompatible timestamps preventing classification.",
        "confidence": "None",
        "notes": "Preserved explicitly rather than coerced to benign.",
    },
    "CONFIRMED_BENIGN": {
        "description": "A record proven benign by explicit dataset ground truth.",
        "confidence": "High",
        "notes": "Neither LANL nor SOCBED raw JSONL logs currently provide confirmed per-row benign ground truth.",
    },
}

CONFIDENCE_DEFINITIONS = {
    "High": "Direct and well-supported evidence (e.g., direct presence in redteam.txt.gz).",
    "Medium": "Strong contextual or exact tuple association, but not direct confirmation.",
    "Low": "Weak or ambiguous association (e.g., timestamp-window overlap only).",
    "None": "No sufficient evidence to support classification.",
}

PROPOSED_LABEL_SCHEMA_FIELDS = [
    ("dataset_source", "string", "LANL or SOCBED (never merged)"),
    ("source_file", "string", "Original file relative path"),
    ("record_type", "string", "auth | flow | dns | redteam | winlogbeat | syslog | sigma | attackconsole | vmconsole"),
    ("original_record_id", "string | null", "Only populated if an explicit ID exists (e.g., winlog.record_id); null otherwise"),
    ("event_timestamp", "string | int", "Original timestamp (or UTC-normalized copy with original preserved)"),
    ("label", "string", "One of the 5 defensible label categories (never default to CONFIRMED_BENIGN)"),
    ("label_source", "string | null", "e.g., redteam.txt.gz, sigma_01.jsonl, or null if unlabeled"),
    ("evidence_type", "string", "ground_truth | detection_output | contextual_indicator | none"),
    ("evidence_reference", "string | null", "Matching tuple, rule name, or attackconsole event reference"),
    ("correlation_status", "string", "direct | exact_tuple_match | window_candidate | unlinked"),
    ("confidence_level", "string", "High | Medium | Low | None"),
    ("validation_status", "string", "validated | partial_scan | unverified"),
    ("limitations", "string", "Explicit documentation of caveats (e.g., no benign ground truth)"),
]


def get_label_policy_summary() -> dict[str, Any]:
    """Return the structured label policy and proposed schema."""
    return {
        "categories": LABEL_CATEGORIES,
        "confidence_definitions": CONFIDENCE_DEFINITIONS,
        "proposed_schema_fields": PROPOSED_LABEL_SCHEMA_FIELDS,
        "strict_rules": [
            "Never label all records absent from redteam.txt.gz as CONFIRMED_BENIGN.",
            "Never treat Sigma alerts as confirmed ground-truth labels for all raw logs.",
            "Never assign malicious labels solely by timestamp proximity.",
            "Never merge LANL and SOCBED into a single labeled dataset.",
        ],
    }

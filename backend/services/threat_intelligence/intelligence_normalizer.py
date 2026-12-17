"""Transparent, explainable combined assessment for VirusTotal + AbuseIPDB."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class AssessmentThresholds:
    vt_high_malicious: int = 3
    vt_suspicious_malicious: int = 1
    vt_low_suspicious: int = 1
    abuse_high_confidence: int = 75
    abuse_suspicious_confidence: int = 25
    abuse_suspicious_reports: int = 5
    abuse_low_confidence: int = 1
    abuse_low_reports: int = 1


DEFAULT_THRESHOLDS = AssessmentThresholds()


def _is_provider_available(result: dict[str, Any] | None) -> bool:
    if not isinstance(result, dict):
        return False
    return result.get("status") in ("COMPLETED", "NOT_FOUND")


def build_combined_assessment(
    virustotal: dict[str, Any],
    abuseipdb: dict[str, Any],
    thresholds: AssessmentThresholds = DEFAULT_THRESHOLDS,
) -> tuple[str, dict[str, Any]]:
    """Combine VirusTotal and AbuseIPDB findings without averaging scores."""
    vt_ok = _is_provider_available(virustotal)
    ab_ok = _is_provider_available(abuseipdb)

    evidence: list[str] = []
    limitations: list[str] = []

    vt_mal = virustotal.get("malicious") if vt_ok else None
    vt_susp = virustotal.get("suspicious") if vt_ok else None
    ab_conf = abuseipdb.get("abuse_confidence_score") if ab_ok else None
    ab_reports = abuseipdb.get("total_reports") if ab_ok else None

    if vt_ok:
        if virustotal.get("status") == "NOT_FOUND":
            evidence.append("VirusTotal: IP address has no prior record in VirusTotal.")
        else:
            evidence.append(
                f"VirusTotal: {vt_mal if vt_mal is not None else 'N/A'} malicious, "
                f"{vt_susp if vt_susp is not None else 'N/A'} suspicious detections"
                + (f" (ASN {virustotal['asn']})" if virustotal.get("asn") else "")
                + "."
            )
    else:
        limitations.append(
            f"VirusTotal unavailable: {virustotal.get('error') or virustotal.get('status') or 'No response'}."
        )

    if ab_ok:
        if abuseipdb.get("status") == "NOT_FOUND":
            evidence.append("AbuseIPDB: No abuse record found.")
        else:
            evidence.append(
                f"AbuseIPDB: Confidence score {ab_conf if ab_conf is not None else 'N/A'}% "
                f"across {ab_reports if ab_reports is not None else 'N/A'} report(s)"
                + (f" (ISP: {abuseipdb['isp']})" if abuseipdb.get("isp") else "")
                + "."
            )
    else:
        limitations.append(
            f"AbuseIPDB unavailable: {abuseipdb.get('error') or abuseipdb.get('status') or 'No response'}."
        )

    if not vt_ok and not ab_ok:
        limitations.append(
            "Both external Threat Intelligence providers were unavailable; no reputation conclusion can be drawn."
        )
        return "FAILED", {
            "verdict": "INSUFFICIENT DATA",
            "evidence": evidence,
            "limitations": limitations,
        }

    vt_mal_n = int(vt_mal) if isinstance(vt_mal, (int, float)) else 0
    vt_susp_n = int(vt_susp) if isinstance(vt_susp, (int, float)) else 0
    ab_conf_n = int(ab_conf) if isinstance(ab_conf, (int, float)) else 0
    ab_rep_n = int(ab_reports) if isinstance(ab_reports, (int, float)) else 0

    lookup_status = "COMPLETED" if (vt_ok and ab_ok) else "PARTIAL"

    if (
        vt_mal_n >= thresholds.vt_high_malicious
        or ab_conf_n >= thresholds.abuse_high_confidence
        or (vt_mal_n >= thresholds.vt_suspicious_malicious and ab_conf_n >= thresholds.abuse_suspicious_confidence)
    ):
        verdict = "HIGHLY SUSPICIOUS"
    elif (
        vt_mal_n >= thresholds.vt_suspicious_malicious
        or vt_susp_n >= 2
        or ab_conf_n >= thresholds.abuse_suspicious_confidence
        or ab_rep_n >= thresholds.abuse_suspicious_reports
    ):
        verdict = "SUSPICIOUS"
    elif (
        vt_susp_n >= thresholds.vt_low_suspicious
        or ab_conf_n >= thresholds.abuse_low_confidence
        or ab_rep_n >= thresholds.abuse_low_reports
    ):
        verdict = "LOW RISK INDICATORS"
    elif vt_ok and ab_ok:
        verdict = "NO KNOWN MALICIOUS INDICATORS"
        limitations.append(
            "Absence of known malicious indicators in VirusTotal and AbuseIPDB does not guarantee the IP is benign."
        )
    else:
        verdict = "PARTIAL INTELLIGENCE"
        limitations.append(
            "Only one Threat Intelligence provider responded; absence of findings in one provider is not conclusive."
        )

    limitations.append(
        "External Threat Intelligence is separate from ML behavioral anomaly scores and does not replace analyst verification."
    )

    return lookup_status, {
        "verdict": verdict,
        "evidence": evidence,
        "limitations": limitations,
    }

# Feature Leakage Analysis — Cyber Black LogX (Phase 03.1)

## 1. Classification of Blocked Keys in `ml/preprocessing/features/leakage_checker.py`

| Blocked Key(s) | Classification | Rationale | Permitted Target / Context |
|---|---|---|---|
| `sigma_rules`, `rules`, `rule_count` | **Direct target leakage** | Represents Sigma detection output; circular if predicting Sigma/detection outcomes. | Never permitted as input features when predicting detection status; allowed only as separate detection evidence. |
| `label`, `label_source`, `label_confidence`, `evidence_type`, `correlation_method`, `correlation_reference` | **Direct target leakage** | Encodes target label or provenance metadata. | Target/provenance metadata only; never an input feature. |
| `scenario`, `attack`, `attackconsole_event`, `vmconsole_message` | **Contextual information / Simulation leakage** | Simulation-control metadata unavailable at real SOC inference time. | Validation and evaluation grouping only; never an input feature. |
| `source_computer`, `dest_computer`, `hostname`, `source_user_domain`, `dest_user_domain` | **Identifier memorization risk** (and **Potentially legitimate predictive feature** for behavioral aggregation) | Raw IDs allow Decision Trees/Random Forests to memorize `C17693` (701/749 redteam events) or `CLIENT1.breach.local`. | Not permitted as raw categorical features in generalizable classifiers; permitted **only** as grouping keys for causal frequency/relationship features (`is_same_src_dst_computer`, `src_auth_count_window`, `src_failed_auth_count_window`, `dns_query_count_window`). |

## 2. Permitted Features by Proposed Target (Phase 04)
- **LANL Auth Anomaly / Red-Team Detection:** `is_auth_failure`, `is_same_src_dst_computer`, `auth_type`, `auth_type_is_unknown`, `logon_type`, `logon_type_is_unknown`, `auth_orientation`, `src_auth_count_window`, `src_failed_auth_count_window`.
- **LANL Flow / DNS Unsupervised Anomaly Detection:** `duration_seconds`, `packet_count`, `byte_count`, `bytes_per_packet`, `packets_per_second`, `bytes_per_second`, `source_port_category`, `destination_port_category`, `protocol_category`, `dns_query_count_window`, `unique_resolved_hosts_window`, `repeated_resolution_indicator`.
- **SOCBED Unsupervised / Pipeline Testing:** `event_id`, `provider_name`, `log_level`, `has_user`, `has_process`, `process_name`, `has_network_src`, `has_network_dst`, `network_protocol` (Windows); `program`, `has_pid`, `facility`, `severity`, `severity_label`, `message_length` (Syslog).

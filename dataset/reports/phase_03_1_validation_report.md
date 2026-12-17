# Phase 03.1 Final Validation Report — Cyber Black LogX

## 1. Full-File LANL Flows & DNS Preprocessing Completed
- **`flows.txt.gz` (1.03 GB):** Full scan completed (`completed_full_scan=True`), **129,977,412** records processed in **769.56 s** (`0` malformed, `0` invalid numeric, `84,217,053` zero-duration flows safely guarded, `0` zero-packet flows, timestamp range `1 .. 3,126,928`, `100,000` cleaned records written atomically to `flows_cleaned_sample.jsonl.gz`).
- **`dns.txt.gz` (176.53 MB):** Full scan completed (`completed_full_scan=True`), **40,821,591** records processed in **65.23 s** (`0` malformed, `0` invalid timestamps, timestamp range `2 .. 5,011,199`, `100,000` cleaned records written atomically to `dns_cleaned_sample.jsonl.gz`).
- **`auth.txt.gz` (7.27 GB):** Previously completed full scan (`1,051,430,459` rows in `1,329.17 s`).

## 2. Authentication Correlation Validation
- **Matches File (`auth_redteam_matches.jsonl.gz`):** **706** total rows (`702` `CONFIRMED_REDTEAM_EVENT`, `4` `CORRELATED_ATTACK_CANDIDATE`).
- **Multi-Matched Red-Team Event:** `2552687,U9263@DOM1,C17693,C828` matched **2** authentication rows (explaining `702` matches across `701` unique red-team events).
- **4 Contextual Candidates:** `ANONYMOUS LOGON@C754` from `C22409` -> `C754` at timestamps `830548, 830578, 830822, 1170581` (`time_src_dst_host_match`, `Medium` confidence) — kept strictly separate from `CONFIRMED_REDTEAM_EVENT`.
- **14 Unmatched Unique Red-Team Events:** Verified present in `redteam_dedup_reference.jsonl.gz` without an exact 4-tuple match in `auth.txt.gz` (e.g., `1081727,U1289@DOM1,C17693,C17640`). No artificial matches were invented.

## 3. Feature Leakage, Label Integrity & Reproducibility
- Verified `validate_no_leakage()` passes on extracted features from real processed LANL and SOCBED outputs.
- Verified UTC conversion (`+02:00` -> `+00:00`) in `attackconsole_context.jsonl.gz` while preserving `timestamp_raw`.
- Ran `pytest -v`: **19 passed in 0.83 s** across Phase 01, 02, 02.5, and 03 tests.
- Confirmed raw datasets in `dataset/raw/` remain untouched and Phase 04 has **not** started.

# Phase 03.3 Final Data Readiness Report — Cyber Black LogX

## 1. Final Dataset Readiness & Record Counts

| Dataset & Stream | Input Records | Persisted Output File(s) | Persisted Records | Output Size | Readiness Status |
|---|---:|---|---:|---:|---|
| LANL `redteam.txt.gz` | 749 | `redteam_dedup_reference.jsonl.gz` | **715** (unique) | 0.02 MB | **FULL OUTPUT COMPLETE** |
| LANL `auth.txt.gz` | 1,051,430,459 | `auth_cleaned_sample.jsonl.gz` + `auth_redteam_matches.jsonl.gz` | **100,000** + **706** | 1.17 MB + 0.02 MB | **SAMPLE + FULL CORRELATION** (full 1.05B processed auth not persisted) |
| LANL `flows.txt.gz` | 129,977,412 | `flows_cleaned_full.jsonl.gz` (+ `flows_cleaned_sample.jsonl.gz`) | **129,977,412** (+ 100,000) | Verified (see report) | **FULL OUTPUT COMPLETE** |
| LANL `dns.txt.gz` | 40,821,591 | `dns_cleaned_full.jsonl.gz` (+ `dns_cleaned_sample.jsonl.gz`) | **40,821,591** (+ 100,000) | 563.61 MB (+ 1.07 MB) | **FULL OUTPUT COMPLETE** |
| SOCBED `winlogbeat_*.jsonl` | 422,649 | `winlog_cleaned.jsonl.gz` | **422,649** | 6.78 MB | **FULL OUTPUT COMPLETE** |
| SOCBED `syslog_*.jsonl` | 812,336 | `syslog_cleaned.jsonl.gz` | **812,336** | 16.76 MB | **FULL OUTPUT COMPLETE** |
| SOCBED `sigma_*.jsonl` | 966 | `sigma_evidence.jsonl.gz` | **966** | 0.02 MB | **FULL EVIDENCE COMPLETE** |
| SOCBED `attackconsole_*.log` | 1,280 | `attackconsole_context.jsonl.gz` | **1,280** | 0.03 MB | **FULL CONTEXT COMPLETE** |
| SOCBED `vmconsole_*.log` | 440 | `vmconsole_context.jsonl.gz` | **440** | 0.00 MB | **FULL CONTEXT COMPLETE** |

## 2. Flows Processing Performance (`flows_cleaned_full.jsonl.gz`)
- Optimized `ml/preprocessing/lanl/flows_preprocessor.py` using `ProcessPoolExecutor` (6 workers), pre-serialized constant provenance JSON suffix, and fast `compresslevel=1` concatenated gzip blocks with atomic `.tmp` finalization.
- **Total Records Processed & Written:** **129,977,412** (`0` malformed, `0` invalid numeric).
- **Duration:** **602.11 s** (~10.0 minutes; **~215,871 rows/s** average — ~6.5x faster than single-threaded `json.dumps`).
- Existing `flows_cleaned_sample.jsonl.gz` (`100,000` rows, `1.99 MB`) was preserved untouched.

## 3. Authentication Sample Assessment & Phase 04 Strategy
- **Existing `auth_cleaned_sample.jsonl.gz`:** Contains the first `100,000` rows (`time = 1 .. 964`), **0** red-team matches (since `redteam.txt.gz` spans `150885 .. 2557047`), and `UNLABELED` = `100,000`. It has rich categorical variation (8 `auth_type`, 8 `logon_type`, 5 `auth_orientation`, `Success`/`Fail`), making it suitable for **exploratory schema/feature development**, but **unsuitable** for supervised or temporal evaluation.
- **Recommended Phase 04 Data Strategy:**
  1. **Preserve all positive & candidate events:** Load all `702` `CONFIRMED_REDTEAM_EVENT` and `4` `CORRELATED_ATTACK_CANDIDATE` records from `auth_redteam_matches.jsonl.gz` (keeping candidates separate during evaluation).
  2. **Time-stratified unlabeled sampling:** Stream `auth.txt.gz` once to draw a reproducible, fixed-seed, time-stratified sample of `UNLABELED` records across the full `1 .. 5,011,199` timeline (e.g., equal-width time buckets) for temporal train/test evaluation.
  3. **Never label `UNLABELED` as `CONFIRMED_BENIGN`:** Report metrics under positive-vs-unlabeled / anomaly detection semantics.
  4. **Use `flows_cleaned_full.jsonl.gz` (129.98M) and `dns_cleaned_full.jsonl.gz` (40.82M)** for unsupervised network/DNS anomaly detection and contextual enrichment, and **SOCBED** (`winlog_cleaned.jsonl.gz`, `syslog_cleaned.jsonl.gz`) for run-grouped unsupervised / pipeline testing.

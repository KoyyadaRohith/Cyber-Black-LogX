# Phase 03.4 Authentication Sampling & Readiness Report — Cyber Black LogX

## 1. Input Dataset & Scan Scope
- **Source File:** `dataset/raw/LANL/auth.txt.gz` (7.27 GB compressed)
- **Full-File Records Scanned:** **1,051,430,459** (`completed_full_scan=True`)
- **Correlation Source:** `dataset/processed/LANL/correlation/auth_redteam_matches.jsonl.gz` (706 rows: 702 `CONFIRMED_REDTEAM_EVENT`, 4 `CORRELATED_ATTACK_CANDIDATE`)
- **Observed Timeline:** `1 .. 5,011,199` relative seconds

## 2. Sampling Methodology & Configuration
- **Method:** Deterministic time-stratified reservoir sampling (Algorithm L, `O(k log(N/k))` skipping) over streaming binary gzip input.
- **Seed & Parameters:** `seed=42`, `num_intervals=50` (`interval_width_seconds=100,224`), `per_interval_quota=4,000`.
- **Interval Distribution:** Every one of the **50** time intervals selected exactly **4,000** `UNLABELED` records (`min=4,000`, `max=4,000`), totaling **200,000** `UNLABELED` records across the full `1 .. 5,011,199` timeline.
- **Protected Matches Excluded from Unlabeled Pool:** All **706** matched rows (`702` confirmed + `4` candidates) were excluded from the unlabeled reservoirs.

## 3. Final Output Files, Record Counts & Label Distribution

| Output File (`dataset/processed/LANL/auth/`) | Size | Record Count | Label Distribution |
|---|---:|---:|---|
| `auth_ml_sample.jsonl.gz` | 4.53 MB | **200,702** | `CONFIRMED_REDTEAM_EVENT`: 702; `UNLABELED`: 200,000 |
| `auth_confirmed_positives.jsonl.gz` | 0.02 MB | **702** | `CONFIRMED_REDTEAM_EVENT`: 702 |
| `auth_correlated_candidates.jsonl.gz` | 0.00 MB | **4** | `CORRELATED_ATTACK_CANDIDATE`: 4 (kept separate) |
| `auth_sampling_manifest.json` | 0.01 MB | — | Complete seed, interval, and RSS manifest |

- **Duplicate Validation:** `0` duplicates in `auth_ml_sample.jsonl.gz` (`duplicates_skipped_in_reservoirs=0`).
- **Existing Files Preserved:** `auth_cleaned_sample.jsonl.gz` (`100,000` rows, `1.17 MB`), `auth_preprocessing_stats.json`, and `correlation/auth_redteam_matches.jsonl.gz` were preserved untouched.

## 4. Feature Eligibility, Leakage Prevention & Chronological Split
- **Feature Eligibility:** Documented in [auth_feature_eligibility.md](file:///c:/Users/koyya/OneDrive/ドキュメント/3rd%20Year%20ARR%20UNI/2nd%20Term%20ARR%20UNI/Machine%20Learning/Projectz/Cyber%20Black%20LogX/docs/dataset/auth_feature_eligibility.md). Raw `source_computer`, `dest_computer`, `source_user_domain`, `dest_user_domain` are excluded from raw model inputs to prevent host/user memorization, and permitted only for causal window aggregation (`src_auth_count_window`, `src_failed_auth_count_window`, `is_same_src_dst_computer`).
- **Chronological Split Plan:** Documented in [auth_data_split_strategy.md](file:///c:/Users/koyya/OneDrive/ドキュメント/3rd%20Year%20ARR%20UNI/2nd%20Term%20ARR%20UNI/Machine%20Learning/Projectz/Cyber%20Black%20LogX/docs/dataset/auth_data_split_strategy.md). Uses chronological temporal splits (`<= 1,500,000` train, `1,500,001 .. 2,000,000` val, `> 2,000,000` test), keeps `CORRELATED_ATTACK_CANDIDATE` outside evaluation, and evaluates under Positive-Unlabeled / PR-AUC / Recall@K semantics rather than claiming `UNLABELED` = `CONFIRMED_BENIGN`.

## 5. Runtime, Memory & Automated Validation
- **Runtime:** **1,102.01 s** (~18.37 minutes) for full 1,051,430,459-row streaming pass.
- **Actual Process Memory (Win32 `PeakWorkingSetSize` RSS):** **334.77 MB** (well within 16 GB RAM).
- **Automated Tests (`pytest -v`):** **20 passed in 1.39 s** (including `test_auth_sampling_reproducibility_and_integrity` verifying identical outputs on re-run with `seed=42`, full interval coverage, zero duplicates, no `CONFIRMED_BENIGN`, and `validate_no_leakage`).

## 6. Known Limitations & Phase 04 Readiness
- **Known Limitations:** `UNLABELED` rows have no confirmed benign ground truth; only 702 confirmed positive auth events exist (concentrated in `150,885 .. 2,557,047`); 14 of 715 unique red-team events had no exact auth match.
- **Phase 04 Readiness:** **READY** — `auth_ml_sample.jsonl.gz` (4.53 MB, 200,702 rows), `flows_cleaned_full.jsonl.gz`, `dns_cleaned_full.jsonl.gz`, and SOCBED cleaned outputs are all verified and ready for Phase 04 modeling.

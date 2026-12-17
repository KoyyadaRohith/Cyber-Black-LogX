# LANL Label Validation Report
_Generated: 2026-11-25T14:57:48.021917+00:00_

## 1. Ground-Truth Availability (`redteam.txt.gz`)
- **Full Scan Completed:** True
- **Total Records:** 749
- **Unique 4-Tuples:** 715 (**Duplicates:** 34)
- **Timestamp Range (relative seconds):** 150885 .. 2557047
- **Unique Users:** 104 | **Source Computers:** 4 | **Dest Computers:** 301
- **Timestamps with Multiple Events:** 11

## 2. Timestamp Compatibility
- **Time Unit:** relative integer seconds (anonymized epoch; calendar date unresolved)
- **Red-Team Range:** (150885, 2557047)

| File | Sample/Full | Min TS | Max TS | Overlaps Red-Team Window | Status |
|---|---|---:|---:|---|---|
| `auth.txt.gz` | Sample | 1 | 2011 | False | sample_before_redteam_start |
| `flows.txt.gz` | Sample | 1 | 7064 | False | sample_before_redteam_start |
| `dns.txt.gz` | Sample | 2 | 305644 | True | overlapping |

## 3. Relationship Validation Results
| Relationship | Scan Mode | Records Scanned | Exact 4-Tuple Matches | Time+Host Matches | Time+Src Matches |
|---|---|---:|---:|---:|---:|
| Red-team <-> auth.txt.gz | sample | 200,000 | 0 | 0 | None |
| Red-team <-> flows.txt.gz | sample | 200,000 | None | 0 | None |
| Red-team <-> dns.txt.gz | sample | 200,000 | None | 0 | 0 |

## 4. False-Match Risks & Limitations
- `auth.txt.gz` (7.27 GB) and `flows.txt.gz` (1.03 GB) were validated on bounded streaming samples; samples from the start of `auth.txt.gz` and `flows.txt.gz` end before `redteam.txt.gz` begins (`150885`), so exact matches require streaming deeper into those files.
- `flows.txt.gz` and `dns.txt.gz` lack `user@domain` identifiers, increasing false-match risk if matched by `(time, src, dst)` alone.
- Absence from `redteam.txt.gz` does **not** prove an authentication, flow, or DNS event is benign.

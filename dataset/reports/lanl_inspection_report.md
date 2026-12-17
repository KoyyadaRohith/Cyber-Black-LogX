# LANL Dataset Inspection Report
_Generated: 2026-11-25T14:41:43.946597+00:00_

- **Total Inspection Duration:** 3.2126 s
- **Chunk Size:** 50,000 records

## auth.txt.gz
- **Scan Type:** Sample Scan (limit=100,000)
- **Completed Full Scan:** False
- **File Size:** 7273.2021 MB (7,626,505,167 bytes)
- **Columns (9):** `time`, `source_user_domain`, `dest_user_domain`, `source_computer`, `dest_computer`, `auth_type`, `logon_type`, `auth_orientation`, `success_or_failure`
- **Records Processed:** 100,000
- **Duration:** 1.2218 s
- **Timestamp Range (relative seconds):** 1 .. 964
- **Malformed Records:** 0
- **Invalid Timestamps:** 0
- **Duplicates Observed in Scan:** 0 (capped=False)

### Top Distributions (Observed in Scan)
- **auth_type** (unique observed: 8): `?` (57,489), `Kerberos` (35,540), `NTLM` (4,065), `Negotiate` (2,827), `MICROSOFT_AUTHENTICATION_PACKAGE_V1_0` (67)
- **logon_type** (unique observed: 8): `Network` (81,515), `?` (15,108), `Service` (2,241), `Interactive` (529), `Batch` (491)
- **auth_orientation** (unique observed: 5): `LogOn` (42,513), `LogOff` (42,381), `TGS` (9,657), `TGT` (4,439), `AuthMap` (1,010)
- **success_or_failure** (unique observed: 2): `Success` (99,257), `Fail` (743)
- **source_computer** (unique observed: 3,971): `C586` (6,310), `C457` (4,308), `C529` (4,067), `C612` (3,883), `C625` (3,543)
- **dest_computer** (unique observed: 2,401): `C586` (13,192), `C457` (9,433), `C529` (7,650), `C612` (7,358), `C625` (6,997)
- **source_user_domain** (unique observed: 4,923): `U22@DOM1` (2,674), `U66@DOM1` (1,941), `C599$@DOM1` (1,828), `ANONYMOUS LOGON@C586` (1,750), `C1114$@DOM1` (1,413)

## flows.txt.gz
- **Scan Type:** Sample Scan (limit=100,000)
- **Completed Full Scan:** False
- **File Size:** 1033.2862 MB (1,083,479,100 bytes)
- **Columns (9):** `time`, `duration`, `source_computer`, `source_port`, `dest_computer`, `dest_port`, `protocol`, `packet_count`, `byte_count`
- **Records Processed:** 100,000
- **Duration:** 1.2884 s
- **Timestamp Range (relative seconds):** 1 .. 3528
- **Malformed Records:** 0
- **Invalid Timestamps:** 0
- **Duplicates Observed in Scan:** 0 (capped=False)

### Numeric Field Ranges (Observed in Scan)
| Field | Min | Max | Count |
|---|---:|---:|---:|
| `duration` | 0 | 72 | 100,000 |
| `packet_count` | 1 | 157353 | 100,000 |
| `byte_count` | 46 | 236015712 | 100,000 |

### Top Distributions (Observed in Scan)
- **protocol** (unique observed: 3): `6` (82,221), `17` (11,731), `1` (6,048)
- **source_computer** (unique observed: 1,871): `C16712` (8,259), `C1685` (5,058), `C1707` (3,785), `C467` (3,475), `C5721` (3,074)
- **dest_computer** (unique observed: 3,339): `C5721` (5,154), `C1685` (4,953), `C5720` (4,055), `C1707` (3,732), `C467` (3,255)
- **dest_port** (unique observed: 18,807): `445` (13,290), `80` (5,828), `N1` (5,747), `389` (5,026), `22` (3,618)

## dns.txt.gz
- **Scan Type:** Sample Scan (limit=100,000)
- **Completed Full Scan:** False
- **File Size:** 176.5298 MB (185,104,948 bytes)
- **Columns (3):** `time`, `source_computer`, `computer_resolved`
- **Records Processed:** 100,000
- **Duration:** 0.6783 s
- **Timestamp Range (relative seconds):** 2 .. 150127
- **Malformed Records:** 0
- **Invalid Timestamps:** 0
- **Duplicates Observed in Scan:** 0 (capped=False)

### Top Distributions (Observed in Scan)
- **source_computer** (unique observed: 2,121): `C3380` (5,513), `C1823` (3,211), `C2492` (3,095), `C5948` (1,345), `C5778` (1,132)
- **computer_resolved** (unique observed: 933): `C706` (15,683), `C1685` (12,700), `C1707` (11,704), `C5030` (10,845), `C22841` (5,053)

## redteam.txt.gz
- **Scan Type:** Full Scan
- **Completed Full Scan:** True
- **File Size:** 0.0046 MB (4,858 bytes)
- **Columns (4):** `time`, `user_domain`, `source_computer`, `dest_computer`
- **Records Processed:** 749
- **Duration:** 0.008 s
- **Timestamp Range (relative seconds):** 150885 .. 2557047
- **Malformed Records:** 0
- **Invalid Timestamps:** 0
- **Duplicates Observed in Scan:** 34 (capped=False)

### Top Distributions (Observed in Scan)
- **user_domain** (unique observed: 104): `U66@DOM1` (118), `U3005@DOM1` (36), `U737@DOM1` (32), `U1653@DOM1` (31), `U293@DOM1` (31)
- **source_computer** (unique observed: 4): `C17693` (701), `C22409` (26), `C19932` (19), `C18025` (3)
- **dest_computer** (unique observed: 301): `C2388` (27), `C754` (26), `C2519` (21), `C395` (15), `C1015` (15)

## Limitations
- Multi-gigabyte compressed files (`auth.txt.gz` at 7.27 GB, `flows.txt.gz` at 1.03 GB, `dns.txt.gz` at 176.53 MB) are inspected via streaming sample when `max_records` is set; sample counts must not be treated as full-dataset totals.
- `redteam.txt.gz` (4,858 bytes) is scanned in full.

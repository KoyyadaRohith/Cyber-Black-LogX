# Cyber Black LogX – Dataset Directory

This directory stores raw, processed, and training-ready cybersecurity datasets used by **Cyber Black LogX**.

> **Phase 01 Status:** Directory structure only. No datasets are downloaded, generated, or processed in Phase 01. Raw and large processed datasets are excluded from Git via `.gitignore`.

## Directory Layout

- `raw/LANL/` — Primary dataset: Los Alamos National Laboratory (LANL) Comprehensive, Multi-Source Cyber-Security Events.
  - Expected files:
    - `auth.txt.gz`
    - `flows.txt.gz`
    - `dns.txt.gz`
    - `redteam.txt.gz`
- `raw/SOCBED/` — Supplementary dataset: SOCBED (SOC Testbed) logs and attack simulations.
  - Expected categories:
    - Windows Event logs
    - Linux/syslog records
    - Sigma alerts
    - Attack simulation records
- `processed/LANL/` — Cleaned and feature-engineered LANL datasets (future phase).
- `processed/SOCBED/` — Cleaned and feature-engineered SOCBED datasets (future phase).
- `training/` — Unified or split train/validation/test datasets ready for Decision Tree and Random Forest training (future phase).
- `reports/` — Dataset profiling and exploratory data analysis outputs (future phase).

See [docs/dataset/dataset_placement.md](../docs/dataset/dataset_placement.md) for detailed placement instructions.

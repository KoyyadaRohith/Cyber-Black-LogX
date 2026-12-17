"""Automated tests for Phase 03.4 deterministic LANL authentication sampling."""

import gzip
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from ml.preprocessing.features.lanl_features import CausalAuthHistoryTracker  # noqa: E402
from ml.preprocessing.features.leakage_checker import validate_no_leakage  # noqa: E402
from ml.preprocessing.lanl.auth_preprocessor import preprocess_lanl_auth  # noqa: E402
from ml.preprocessing.lanl.auth_sampler import run_auth_sampling  # noqa: E402
from ml.preprocessing.lanl.redteam_dedup import build_redteam_reference  # noqa: E402


def _setup_synthetic_auth(tmp_path: Path):
    raw_lanl = tmp_path / "raw" / "LANL"
    proc_lanl = tmp_path / "processed" / "LANL"
    raw_lanl.mkdir(parents=True)

    with gzip.open(raw_lanl / "redteam.txt.gz", "wt", encoding="utf-8") as fh:
        fh.write("150,U1@DOM1,C1,C2\n350,U2@DOM1,C1,C3\n")

    rows = [
        "150,U1@DOM1,U1@DOM1,C1,C2,Kerberos,Network,LogOn,Success",
        "350,U2@DOM1,U2@DOM1,C1,C3,NTLM,Network,LogOn,Success",
        "350,ANONYMOUS LOGON@C3,ANONYMOUS LOGON@C3,C1,C3,NTLM,Network,LogOn,Fail",
    ]
    for t in range(1, 501):
        rows.append(f"{t},U{t%10}@DOM1,U{t%10}@DOM1,C{t%5},C{(t+1)%5},Kerberos,Network,LogOn,Success")
    # Add an exact duplicate unlabeled row to verify dedup
    rows.append("1,U1@DOM1,U1@DOM1,C1,C2,Kerberos,Network,LogOn,Success")

    with gzip.open(raw_lanl / "auth.txt.gz", "wt", encoding="utf-8") as fh:
        fh.write("\n".join(rows) + "\n")

    rt_ref = build_redteam_reference(raw_lanl, proc_lanl / "correlation")
    preprocess_lanl_auth(raw_lanl, proc_lanl, rt_ref, chunk_size=100)
    return raw_lanl / "auth.txt.gz", proc_lanl / "correlation" / "auth_redteam_matches.jsonl.gz", proc_lanl / "auth"


def test_auth_sampling_reproducibility_and_integrity(tmp_path: Path):
    auth_raw, matches_p, auth_out = _setup_synthetic_auth(tmp_path)

    m1 = run_auth_sampling(
        auth_raw, matches_p, auth_out,
        seed=42, num_intervals=5, per_interval_quota=10,
        timeline_min=1, timeline_max=500,
    )
    with gzip.open(auth_out / "auth_ml_sample.jsonl.gz", "rt", encoding="utf-8") as f:
        run1_lines = f.readlines()

    # Re-run with same seed -> identical output
    m2 = run_auth_sampling(
        auth_raw, matches_p, auth_out,
        seed=42, num_intervals=5, per_interval_quota=10,
        timeline_min=1, timeline_max=500,
    )
    with gzip.open(auth_out / "auth_ml_sample.jsonl.gz", "rt", encoding="utf-8") as f:
        run2_lines = f.readlines()

    assert run1_lines == run2_lines
    assert m1["counts"]["confirmed_positives"] == 2
    assert m1["counts"]["correlated_candidates_separate"] == 1
    assert m1["counts"]["unlabeled_sampled"] == 50
    assert m1["counts"]["auth_ml_sample_total"] == 52

    # Verify all 5 intervals populated and no CONFIRMED_BENIGN or candidates inside auth_ml_sample
    assert all(iv["unlabeled_selected"] == 10 for iv in m2["intervals"])
    tracker = CausalAuthHistoryTracker()
    seen_records = set()
    for raw_line in run2_lines:
        rec = json.loads(raw_line)
        assert rec["label"] in ("CONFIRMED_REDTEAM_EVENT", "UNLABELED")
        assert rec["label"] != "CONFIRMED_BENIGN"
        assert rec["label"] != "CORRELATED_ATTACK_CANDIDATE"
        sig = (rec["event_time"], rec["source_user_domain"], rec["source_computer"], rec["dest_computer"], rec["auth_orientation"], rec["success_or_failure"])
        assert sig not in seen_records
        seen_records.add(sig)
        ok, violations = validate_no_leakage(tracker.extract_features(rec))
        assert ok, f"Leakage: {violations}"

    # Verify separate candidate file
    with gzip.open(auth_out / "auth_correlated_candidates.jsonl.gz", "rt", encoding="utf-8") as f:
        cands = [json.loads(l) for l in f]
    assert len(cands) == 1
    assert cands[0]["label"] == "CORRELATED_ATTACK_CANDIDATE"

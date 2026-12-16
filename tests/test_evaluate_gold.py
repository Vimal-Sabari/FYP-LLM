import csv
import math
from pathlib import Path

from scripts.evaluate_gold import audit_invariants, compute_qwk, evaluate_summary_against_gold, main


def test_compute_qwk_and_gold_evaluation(tmp_path, capsys):
    assert math.isclose(compute_qwk([0, 1, 2, 3, 4], [0, 1, 2, 3, 4]), 1.0)
    assert math.isclose(compute_qwk([0, 4], [4, 0]), -1.0)

    summary_csv = tmp_path / "summary.csv"
    with summary_csv.open("w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow([
            "CSV_Row", "Signature", "Defense", "D3FEND_ID", "D3FEND_Lookup_Status",
            "Assessment_Source", "Initial_Severity", "Residual_Severity", "Status",
            "Uncertainty", "Remaining_Attack_Capability", "Reasoning",
            "D3FEND_Tactic", "Defense_Effect_Type", "Mitigation_Level",
            "Evidence_Uncertainty", "LLM_Uncertainty", "Uncertainty_Factors",
        ])
        # Row 2: exact match
        w.writerow(["2", "s1", "d1", "D3-EAL", "FOUND", "D3FEND_ONTOLOGY", "2", "0", "ASSESSED", "False", "none", "ok", "Isolate", "preventive", "complete", "False", "False", "[]"])
        # Row 3: off by 1, effect match
        w.writerow(["3", "s2", "d2", "D3-FE", "FOUND", "D3FEND_ONTOLOGY", "3", "2", "ASSESSED", "False", "some", "ok", "Harden", "restrictive", "partial", "False", "False", "[]"])
        # Row 4: violation 1 (Detect & RS=0) + violation 2 (detective & RS < Initial)
        w.writerow(["4", "s3", "d3", "D3-LAM", "FOUND", "D3FEND_ONTOLOGY", "2", "0", "ASSESSED", "False", "none", "bad", "Detect", "detective", "complete", "False", "False", "[]"])
        # Row 5: violation 3 (NOT_FOUND & Uncertainty=False)
        w.writerow(["5", "s4", "d4", "", "NOT_FOUND", "DEFENSE_NAME_FALLBACK", "2", "2", "ASSESSED", "False", "full", "ok", "Restore", "recovery", "none", "False", "False", "[]"])
        # Row 6: skipped row
        w.writerow(["6", "missing", "d1", "D3-EAL", "FOUND", "D3FEND_ONTOLOGY", "2", "MISSING_SIGNATURE", "MISSING_SIGNATURE", "False", "", "", "", "", "", "False", "False", ""])

    gold_csv = tmp_path / "gold.csv"
    with gold_csv.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["CSV_Row", "Gold_Residual_Severity", "Gold_Defense_Effect_Type"])
        w.writerow(["2", "0", "preventive"])
        w.writerow(["3", "1", "restrictive"])
        w.writerow(["4", "2", "detective"])
        w.writerow(["6", "1", "preventive"])

    report = evaluate_summary_against_gold(gold_csv, summary_csv)
    assert report["gold_rows"] == 4
    assert report["evaluated_rows"] == 3
    assert report["skipped_non_numeric_rows"] == 1
    assert report["exact_matches"] == 1
    assert math.isclose(report["exact_match_accuracy"], 1.0 / 3.0)
    assert math.isclose(report["full_dataset_exact_match_accuracy"], 1.0 / 4.0)
    assert math.isclose(report["mae"], (0 + 1 + 2) / 3.0)
    assert report["baseline_exact_matches"] == 1
    assert math.isclose(report["baseline_exact_match_accuracy"], 1.0 / 3.0)
    assert math.isclose(report["baseline_mae"], (2 + 2 + 0) / 3.0)
    assert report["effect_type_evaluated"] == 3
    assert report["effect_type_correct"] == 3
    assert math.isclose(report["effect_type_accuracy"], 1.0)

    audit = report["invariant_audit"]
    assert audit["assessed_rows_audited"] == 4
    assert audit["detect_tactic_zero_rs"] == 1
    assert audit["detective_or_unrelated_reduced_rs"] == 1
    assert audit["not_found_without_uncertainty"] == 1

    rc = main(["--gold", str(gold_csv), "--summary", str(summary_csv)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "GOLD EVALUATION & INVARIANT AUDIT" in out
    assert "Exact-Match Accuracy (full gold)" in out
    assert "Initial-Severity Baseline" in out
    assert "Quadratic Weighted Kappa (0..4)" in out

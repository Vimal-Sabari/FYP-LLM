"""Offline evaluation harness comparing predicted summary CSV against gold labels."""

from __future__ import annotations

import argparse
import csv
import json
import math
from pathlib import Path
import sys
from typing import Any


def _parse_int(value: Any) -> int | None:
    text = str(value or "").strip()
    if not text:
        return None
    try:
        return int(text)
    except ValueError:
        return None


def compute_qwk(
    gold_labels: list[int],
    pred_labels: list[int],
    min_rating: int = 0,
    max_rating: int = 4,
) -> float:
    """Compute Quadratic Weighted Kappa across integer ratings in [min_rating, max_rating]."""
    if len(gold_labels) != len(pred_labels):
        raise ValueError("gold_labels and pred_labels must have equal length")
    if not gold_labels:
        return math.nan

    low = min_rating
    high = max_rating
    if low > high:
        raise ValueError("min_rating must not exceed max_rating")
    if any(label < low or label > high for label in gold_labels + pred_labels):
        raise ValueError(
            f"gold and predicted labels must be within [{low}, {high}]"
        )
    num_ratings = high - low + 1
    if num_ratings <= 1:
        return 1.0

    observed = [[0.0] * num_ratings for _ in range(num_ratings)]
    hist_gold = [0.0] * num_ratings
    hist_pred = [0.0] * num_ratings

    for g, p in zip(gold_labels, pred_labels):
        gi = g - low
        pi = p - low
        observed[gi][pi] += 1.0
        hist_gold[gi] += 1.0
        hist_pred[pi] += 1.0

    n = float(len(gold_labels))
    denom_scale = float((num_ratings - 1) ** 2)
    numerator = 0.0
    denominator = 0.0

    for i in range(num_ratings):
        for j in range(num_ratings):
            weight = ((i - j) ** 2) / denom_scale
            expected = (hist_gold[i] * hist_pred[j]) / n
            numerator += weight * observed[i][j]
            denominator += weight * expected

    if denominator == 0.0:
        return 1.0 if numerator == 0.0 else 0.0
    return 1.0 - (numerator / denominator)


def audit_invariants(summary_rows: list[dict[str, str]]) -> dict[str, int]:
    """Audit all assessed summary rows for calibration and provenance invariant violations."""
    assessed_rows = [
        row
        for row in summary_rows
        if (row.get("Status") or "").strip().upper() == "ASSESSED"
        or _parse_int(row.get("Residual_Severity")) is not None
    ]

    detect_zero = 0
    detective_unrelated_reduced = 0
    not_found_no_uncertainty = 0

    for row in assessed_rows:
        tactic = (row.get("D3FEND_Tactic") or "").strip()
        effect = (row.get("Defense_Effect_Type") or "").strip().lower()
        lookup_status = (row.get("D3FEND_Lookup_Status") or "").strip().upper()
        uncertainty = (row.get("Uncertainty") or "").strip().lower()
        init_sev = _parse_int(row.get("Initial_Severity"))
        res_sev = _parse_int(row.get("Residual_Severity"))

        if tactic == "Detect" and res_sev == 0:
            detect_zero += 1
        if effect in {"detective", "unrelated"} and init_sev is not None and res_sev is not None and res_sev < init_sev:
            detective_unrelated_reduced += 1
        if lookup_status == "NOT_FOUND" and uncertainty == "false":
            not_found_no_uncertainty += 1

    return {
        "assessed_rows_audited": len(assessed_rows),
        "detect_tactic_zero_rs": detect_zero,
        "detective_or_unrelated_reduced_rs": detective_unrelated_reduced,
        "not_found_without_uncertainty": not_found_no_uncertainty,
    }


def evaluate_summary_against_gold(
    gold_path: str | Path,
    summary_path: str | Path,
) -> dict[str, Any]:
    """Compare predicted summary CSV against a human-labeled gold CSV."""
    with Path(gold_path).open(encoding="utf-8-sig", newline="") as gf:
        gold_rows = list(csv.DictReader(gf))
    with Path(summary_path).open(encoding="utf-8-sig", newline="") as sf:
        summary_rows = list(csv.DictReader(sf))

    summary_by_row: dict[str, dict[str, str]] = {
        (row.get("CSV_Row") or "").strip(): row
        for row in summary_rows
        if (row.get("CSV_Row") or "").strip()
    }

    gold_rs: list[int] = []
    pred_rs: list[int] = []
    baseline_rs: list[int] = []
    baseline_gold_rs: list[int] = []
    skipped_unmatched = 0
    skipped_non_numeric = 0
    effect_total = 0
    effect_correct = 0

    for gold in gold_rows:
        csv_row = (gold.get("CSV_Row") or "").strip()
        pred = summary_by_row.get(csv_row)
        if pred is None:
            skipped_unmatched += 1
            continue

        g_val = _parse_int(gold.get("Gold_Residual_Severity"))
        p_val = _parse_int(pred.get("Residual_Severity"))
        if g_val is None or p_val is None:
            skipped_non_numeric += 1
            continue

        gold_rs.append(g_val)
        pred_rs.append(p_val)

        initial_val = _parse_int(pred.get("Initial_Severity"))
        if initial_val is not None:
            baseline_gold_rs.append(g_val)
            baseline_rs.append(initial_val)

        gold_effect = (gold.get("Gold_Defense_Effect_Type") or "").strip().lower()
        pred_effect = (pred.get("Defense_Effect_Type") or "").strip().lower()
        if gold_effect:
            effect_total += 1
            if gold_effect == pred_effect:
                effect_correct += 1

    total_eval = len(gold_rs)
    exact_matches = sum(1 for g, p in zip(gold_rs, pred_rs) if g == p)
    exact_accuracy = (exact_matches / total_eval) if total_eval else math.nan
    mae = (sum(abs(g - p) for g, p in zip(gold_rs, pred_rs)) / total_eval) if total_eval else math.nan
    qwk = compute_qwk(gold_rs, pred_rs, min_rating=0, max_rating=4) if total_eval else math.nan
    effect_accuracy = (effect_correct / effect_total) if effect_total else None

    baseline_exact = sum(g == p for g, p in zip(baseline_gold_rs, baseline_rs))
    baseline_total = len(baseline_rs)
    baseline_exact_accuracy = (baseline_exact / baseline_total) if baseline_total else math.nan
    baseline_mae = (
        sum(abs(g - p) for g, p in zip(baseline_gold_rs, baseline_rs)) / baseline_total
        if baseline_total else math.nan
    )
    baseline_qwk = (
        compute_qwk(baseline_gold_rs, baseline_rs, min_rating=0, max_rating=4)
        if baseline_total else math.nan
    )

    return {
        "gold_rows": len(gold_rows),
        "evaluated_rows": total_eval,
        "skipped_unmatched_rows": skipped_unmatched,
        "skipped_non_numeric_rows": skipped_non_numeric,
        "exact_matches": exact_matches,
        "exact_match_accuracy": exact_accuracy,
        "full_dataset_exact_match_accuracy": exact_matches / len(gold_rows) if gold_rows else math.nan,
        "mae": mae,
        "qwk": qwk,
        "baseline_exact_matches": baseline_exact,
        "baseline_exact_match_accuracy": baseline_exact_accuracy,
        "baseline_mae": baseline_mae,
        "baseline_qwk": baseline_qwk,
        "effect_type_evaluated": effect_total,
        "effect_type_correct": effect_correct,
        "effect_type_accuracy": effect_accuracy,
        "invariant_audit": audit_invariants(summary_rows),
    }


def _format_metric(value: float | None, as_percent: bool = False) -> str:
    if value is None or (isinstance(value, float) and math.isnan(value)):
        return "N/A"
    if as_percent:
        return f"{value * 100:.2f}%"
    return f"{value:.4f}"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Evaluate residual_severity_summary.csv against a human-labeled gold CSV."
    )
    parser.add_argument("--gold", type=Path, required=True, help="Path to human-labeled gold CSV.")
    parser.add_argument(
        "--summary",
        type=Path,
        default=Path("output/residual_severity_summary.csv"),
        help="Path to predicted summary CSV (default: output/residual_severity_summary.csv).",
    )
    parser.add_argument("--json", action="store_true", help="Print metrics as JSON.")
    args = parser.parse_args(argv)

    if not args.gold.is_file():
        print(f"Gold CSV not found: {args.gold}", file=sys.stderr)
        return 1
    if not args.summary.is_file():
        print(f"Summary CSV not found: {args.summary}", file=sys.stderr)
        return 1

    report = evaluate_summary_against_gold(args.gold, args.summary)
    if args.json:
        print(json.dumps(report, indent=2))
        return 0

    audit = report["invariant_audit"]
    sep = "=" * 56
    print(sep)
    print("  GOLD EVALUATION & INVARIANT AUDIT")
    print(sep)
    print(f"  Gold rows                           : {report['gold_rows']}")
    print(f"  Evaluated matched rows              : {report['evaluated_rows']}")
    print(f"  Skipped (unmatched / non-numeric)   : {report['skipped_unmatched_rows']} / {report['skipped_non_numeric_rows']}")
    print(
        f"  Exact-Match Accuracy                : {_format_metric(report['exact_match_accuracy'], as_percent=True)} "
        f"({report['exact_matches']}/{report['evaluated_rows']})"
    )
    print(f"  Exact-Match Accuracy (full gold)    : {_format_metric(report['full_dataset_exact_match_accuracy'], as_percent=True)}")
    print(f"  Mean Absolute Error (MAE)           : {_format_metric(report['mae'])}")
    print(f"  Quadratic Weighted Kappa (0..4)     : {_format_metric(report['qwk'])}")
    print(
        f"  Initial-Severity Baseline            : {_format_metric(report['baseline_exact_match_accuracy'], as_percent=True)} "
        f"exact, MAE {_format_metric(report['baseline_mae'])}, QWK {_format_metric(report['baseline_qwk'])}"
    )
    if report["effect_type_accuracy"] is not None:
        print(
            f"  Defense_Effect_Type Accuracy        : {_format_metric(report['effect_type_accuracy'], as_percent=True)} "
            f"({report['effect_type_correct']}/{report['effect_type_evaluated']})"
        )
    else:
        print("  Defense_Effect_Type Accuracy        : N/A (no Gold_Defense_Effect_Type labels)")
    print(sep)
    print("  INVARIANT VIOLATION AUDIT (All Assessed Rows)")
    print(f"  Assessed rows audited               : {audit['assessed_rows_audited']}")
    print(f"  D3FEND_Tactic=='Detect' & RS==0     : {audit['detect_tactic_zero_rs']}")
    print(f"  detective/unrelated & RS < Initial  : {audit['detective_or_unrelated_reduced_rs']}")
    print(f"  NOT_FOUND & Uncertainty==False      : {audit['not_found_without_uncertainty']}")
    print(sep)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

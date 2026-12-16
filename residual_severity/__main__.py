"""Command-line entry point for ontology-guided severity estimation."""

import argparse
import csv as _csv
import json
import os
import sys
from collections import Counter as _Counter
from pathlib import Path

from .llm import DEFAULT_MIST_BASE_URL, DEFAULT_MIST_MODEL, MistJsonClient
from .ontology import D3FEND_ONTOLOGY_URL
from .pipeline import run_pipeline

_SKIPPED_STATUSES = {"SKIPPED", "AMBIGUOUS_IN_D3FEND", "MISSING_SIGNATURE"}


def main(argv: list[str] | None = None) -> int:
    project_root = Path(__file__).resolve().parent.parent
    default_metadata = project_root / "cuckoo_signatures.json"
    parser = argparse.ArgumentParser(
        description="Estimate residual severity with local MiST-8B and D3FEND ontology facts."
    )
    parser.add_argument("--csv", type=Path, default=project_root / "DATA.csv")
    parser.add_argument(
        "--cuckoo-metadata",
        type=Path,
        default=default_metadata,
        help="Path to cuckoo_signatures.json metadata file (default: cuckoo_signatures.json)",
    )
    parser.add_argument(
        "--signature-overrides",
        type=Path,
        default=project_root / "cuckoo_signature_overrides.json",
        help="JSON file providing curated metadata for signatures missing from cuckoo_signatures.json.",
    )
    parser.add_argument("--d3fend", default=D3FEND_ONTOLOGY_URL, help="D3FEND OWL/TTL URL or local file")
    parser.add_argument("--output", type=Path, default=project_root / "output" / "residual_severity.ttl")
    parser.add_argument("--resume", action="store_true", help="Continue from an existing Turtle output graph")
    parser.add_argument(
        "--endpoint",
        default=os.getenv("MIST_BASE_URL", DEFAULT_MIST_BASE_URL),
        help=f"Local MiST-8B HTTP base URL (default: {DEFAULT_MIST_BASE_URL})",
    )
    parser.add_argument(
        "--model",
        default=os.getenv("MIST_MODEL", DEFAULT_MIST_MODEL),
        help=f"Local MiST-8B model name (default: {DEFAULT_MIST_MODEL})",
    )
    parser.add_argument(
        "--model-path",
        default=os.getenv("MIST_MODEL_PATH"),
        help="Optional local MiST-8B model path or identifier",
    )
    arguments = parser.parse_args(argv)

    try:
        client = MistJsonClient(
            base_url=str(arguments.endpoint).strip(),
            model=str(arguments.model).strip(),
            model_path=str(arguments.model_path).strip() if arguments.model_path else None,
        )
        report = run_pipeline(
            csv_path=arguments.csv,
            cuckoo_metadata_path=arguments.cuckoo_metadata,
            output_path=arguments.output,
            client=client,
            d3fend_source=arguments.d3fend,
            resume=arguments.resume,
            signature_overrides_path=arguments.signature_overrides,
        )
        summary_csv = arguments.output.with_name(arguments.output.stem + "_summary.csv")
        from export_summary import export_summary_csv

        export_summary_csv(arguments.output, summary_csv)

        if summary_csv.is_file():
            all_rows = list(_csv.DictReader(summary_csv.open(encoding="utf-8-sig")))
            skipped = [
                r for r in all_rows if r.get("Residual_Severity", "").upper() in _SKIPPED_STATUSES
            ]
            evaluated = [
                r for r in all_rows if r.get("Residual_Severity", "").upper() not in _SKIPPED_STATUSES
            ]
            pred_dist = _Counter(r["Residual_Severity"] for r in evaluated)
            effect_dist = _Counter((r.get("Defense_Effect_Type") or "unknown") for r in evaluated)
            ev_uncertain_count = sum(1 for r in all_rows if r.get("Evidence_Uncertainty") == "True")
            llm_uncertain_count = sum(1 for r in all_rows if r.get("LLM_Uncertainty") == "True")
            final_uncertain_count = sum(1 for r in all_rows if r.get("Uncertainty") == "True")
            sep = "=" * 54
            print(f"\n{sep}")
            print("  PIPELINE SUMMARY")
            print(sep)
            print(f"  Total rows in CSV         : {len(all_rows)}")
            print(f"  Skipped / unmapped rows   : {len(skipped)}")
            print(f"  Evaluated                 : {len(evaluated)}")
            print(f"  Prediction distribution   : { {k: v for k, v in sorted(pred_dist.items())} }")
            print(f"  Defense_Effect_Type       : { {k: v for k, v in sorted(effect_dist.items())} }")
            print(f"  Evidence_Uncertainty=True : {ev_uncertain_count}")
            print(f"  LLM_Uncertainty=True      : {llm_uncertain_count}")
            print(f"  Final_Uncertainty=True    : {final_uncertain_count}")
            print(sep)
            print("  NOTE: Accuracy must be computed over the")
            print(f"  {len(evaluated)} evaluated rows only.")
            print("  Unresolved rows are unresolvable, NOT mismatches.")
            print(f"{sep}\n")

    except Exception as error:
        print(f"Residual severity pipeline failed: {error}", file=sys.stderr)
        return 1

    print(json.dumps(report, indent=2))
    return 0 if report["complete"] else 2


if __name__ == "__main__":
    raise SystemExit(main())

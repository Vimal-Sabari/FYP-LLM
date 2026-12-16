"""Export residual severity assessments from Turtle graph to summary CSV."""

import csv
import sys
import time
from pathlib import Path
from rdflib import Graph, RDF, RDFS
from rdflib.namespace import OWL
from residual_severity.ontology import RS


def _write_summary(destination: Path, graph: Graph, assessments: list) -> None:
    with destination.open("w", newline="", encoding="utf-8-sig") as f:
        writer = csv.writer(f)
        writer.writerow([
            "CSV_Row",
            "Signature",
            "Defense",
            "D3FEND_ID",
            "D3FEND_Lookup_Status",
            "Assessment_Source",
            "Initial_Severity",
            "Residual_Severity",
            "Status",
            "Uncertainty",
            "Remaining_Attack_Capability",
            "Reasoning",
            "D3FEND_Tactic",
            "Defense_Effect_Type",
            "Mitigation_Level",
            "Evidence_Uncertainty",
            "LLM_Uncertainty",
            "Uncertainty_Factors",
        ])
        for assessment in assessments:
            source_row = str(graph.value(assessment, RS.sourceRow) or "")
            sig = graph.value(assessment, RS.assessesSignature)
            sig_name = str(graph.value(sig, RS.name) or "")
            defense = graph.value(assessment, RS.assessesDefense)
            defense_name = str(graph.value(defense, RDFS.label) or "")
            d3fend_id = str(graph.value(defense, RS.d3fendId) or "")
            lookup_status = str(
                graph.value(assessment, RS.d3fendLookupStatus)
                or graph.value(defense, RS.d3fendLookupStatus)
                or ("FOUND" if graph.value(defense, OWL.sameAs) else "NOT_FOUND")
            )
            assessment_source = str(
                graph.value(assessment, RS.assessmentSource)
                or ("D3FEND_ONTOLOGY" if lookup_status == "FOUND" else "DEFENSE_NAME_FALLBACK")
            )
            init_res = graph.value(assessment, RS.assessmentHasInitialSeverity)
            init_val = str(graph.value(init_res, RS.severityValue) or "")
            res_obj = graph.value(assessment, RS.hasResidualSeverity)
            status = str(graph.value(assessment, RS.assessmentStatus) or ("ASSESSED" if res_obj else "SKIPPED"))
            res_val = str(graph.value(res_obj, RS.severityValue)) if res_obj else status
            uncertainty_val = str(graph.value(assessment, RS.uncertainty) or "false").lower() == "true"
            rem_cap = str(graph.value(assessment, RS.remainingAttackCapability) or "")
            reason = str(graph.value(assessment, RS.reasoning) or "")
            d3fend_tactic = str(graph.value(defense, RS.d3fendTactic) or "")
            defense_effect_type = str(graph.value(assessment, RS.defenseEffectType) or "")
            mitigation_level = str(graph.value(assessment, RS.mitigationLevel) or "")
            evidence_uncertainty_val = str(graph.value(assessment, RS.evidenceUncertainty) or "false").lower() == "true"
            llm_uncertainty_val = str(graph.value(assessment, RS.llmUncertainty) or "false").lower() == "true"
            uncertainty_factors = str(graph.value(assessment, RS.uncertaintyFactors) or "")
            writer.writerow([
                source_row,
                sig_name,
                defense_name,
                d3fend_id,
                lookup_status,
                assessment_source,
                init_val,
                res_val,
                status,
                uncertainty_val,
                rem_cap,
                reason,
                d3fend_tactic,
                defense_effect_type,
                mitigation_level,
                evidence_uncertainty_val,
                llm_uncertainty_val,
                uncertainty_factors,
            ])


def export_summary_csv(
    ttl_path: str | Path = "output/residual_severity.ttl",
    csv_destination: str | Path = "output/residual_severity_summary.csv",
) -> Path:
    ttl_path = Path(ttl_path)
    if not ttl_path.is_file():
        raise FileNotFoundError(f"Turtle file not found: {ttl_path}")

    graph = Graph().parse(str(ttl_path), format="turtle")
    assessments = sorted(
        graph.subjects(RDF.type, RS.MitigationAssessment),
        key=lambda a: int(graph.value(a, RS.sourceRow) or 0),
    )

    destination = Path(csv_destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    for attempt in range(5):
        try:
            _write_summary(destination, graph, assessments)
            print(f"Exported {len(assessments)} assessments to {destination}")
            return destination
        except PermissionError:
            if attempt < 4:
                time.sleep(1.0)
            else:
                fallback_destination = destination.with_name(f"{destination.stem}_latest.csv")
                try:
                    _write_summary(fallback_destination, graph, assessments)
                    print(
                        f"WARNING: Could not write to {destination} because it is currently open/locked. "
                        f"Saved summary to {fallback_destination} instead."
                    )
                    return fallback_destination
                except Exception:
                    raise PermissionError(
                        f"Cannot write to {destination} (file is open or locked in another program like Excel/VS Code). "
                        "Please close the file and rerun."
                    )


if __name__ == "__main__":
    ttl = sys.argv[1] if len(sys.argv) > 1 else "output/residual_severity.ttl"
    out = sys.argv[2] if len(sys.argv) > 2 else "output/residual_severity_summary.csv"
    export_summary_csv(ttl, out)

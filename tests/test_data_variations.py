import csv
import json
import pytest
from rdflib import Graph, Literal, RDF, RDFS
from rdflib.namespace import OWL

from residual_severity.ontology import D3FEND, RS
from residual_severity.pipeline import run_pipeline


def _build_mock_d3fend():
    d3fend = Graph()
    # Defense 1: System Call Filtering
    d3fend.add((D3FEND.SystemCallFiltering, D3FEND["d3fend-id"], Literal("D3-SCF")))
    d3fend.add((D3FEND.SystemCallFiltering, RDFS.label, Literal("System Call Filtering")))
    d3fend.add((D3FEND.SystemCallFiltering, D3FEND.filters, D3FEND.SystemCall))
    d3fend.add((D3FEND.filters, RDF.type, OWL.ObjectProperty))
    d3fend.add((D3FEND.filters, RDFS.label, Literal("filters")))
    d3fend.add((D3FEND.SystemCall, RDFS.label, Literal("System Call")))
    d3fend.add((D3FEND.SystemCall, RDFS.subClassOf, D3FEND.DigitalArtifact))

    # Defense 2: File Encryption
    d3fend.add((D3FEND.FileEncryption, D3FEND["d3fend-id"], Literal("D3-FE")))
    d3fend.add((D3FEND.FileEncryption, RDFS.label, Literal("File Encryption")))
    d3fend.add((D3FEND.FileEncryption, D3FEND.encrypts, D3FEND.File))
    d3fend.add((D3FEND.encrypts, RDF.type, OWL.ObjectProperty))
    d3fend.add((D3FEND.encrypts, RDFS.label, Literal("encrypts")))
    d3fend.add((D3FEND.File, RDFS.label, Literal("File")))
    d3fend.add((D3FEND.File, RDFS.subClassOf, D3FEND.DigitalArtifact))

    d3fend.add((D3FEND.DigitalArtifact, RDF.type, OWL.Class))
    return d3fend


class MockMistClient:
    def __init__(self):
        self.calls = 0

    def complete_json(self, system_prompt, payload, response_schema):
        self.calls += 1
        if "Infer attack-side" in system_prompt:
            allowed = payload.get("allowed_artifacts", [])
            return {"attack_artifacts": [allowed[0]] if allowed else ["System Call"]}

        initial_sev = payload.get("initial_severity", 1)
        res_sev = max(0, initial_sev - 1)
        return {
            "attack_behavior": "Malicious behavioral execution.",
            "defense_effect_type": "preventive" if res_sev == 0 else "restrictive",
            "coverage_reasoning": f"Initial severity {initial_sev} mitigated to {res_sev} based on defense.",
            "remaining_attack_capability": "Evaluated with ontology context.",
            "mitigation_level": "complete" if res_sev == 0 else "partial",
            "residual_severity": res_sev,
            "uncertainty_factors": [],
            "uncertainty": False,
        }


def test_different_data_csv_with_multiple_variations(tmp_path):
    csv_path = tmp_path / "variations.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["Signature_Name", "Tactics", "Technique", "Defenses", "Initial_Severity"])
        writer.writerow(["sig_alpha", "Execution", "Command and Scripting Interpreter (T1059.003)", "System Call Filtering", "3"])
        writer.writerow(["sig_alpha", "Execution", "Command and Scripting Interpreter (T1059.003)", "File Encryption", "2"])
        writer.writerow(["sig_beta", "Collection", "Automated Collection (T1119)", "File Encryption", "1"])
        writer.writerow(["sig_missing_from_json", "Execution", "T1000", "System Call Filtering", "2"])
        writer.writerow(["sig_alpha", "Execution", "T1059.003", "NonExistent Defense X", "2"])

    meta_path = tmp_path / "cuckoo_signatures.json"
    meta_path.write_text(
        json.dumps(
            [
                {
                    "name": "sig_alpha",
                    "description": "Alpha malware execution",
                    "severity": 3,
                    "categories": ["execution"],
                    "monitored_apis": ["NtAllocateVirtualMemory"],
                    "trigger_type": "on_call",
                    "detection_logic_summary": "Calls API",
                    "indicators": ["call"],
                    "source_file": "alpha.py",
                },
                {
                    "name": "sig_beta",
                    "description": "Beta collection",
                    "severity": 1,
                    "categories": ["collection"],
                    "monitored_apis": ["FindFiles"],
                    "trigger_type": "on_call",
                    "detection_logic_summary": "Searches files",
                    "indicators": ["file"],
                    "source_file": "beta.py",
                },
            ]
        ),
        encoding="utf-8",
    )

    d3fend = _build_mock_d3fend()
    client = MockMistClient()
    output_path = tmp_path / "output_graph.ttl"

    report = run_pipeline(
        csv_path=csv_path,
        cuckoo_metadata_path=meta_path,
        output_path=output_path,
        client=client,
        d3fend_source=d3fend,
        resume=False,
    )

    assert report["csv_rows"] == 5
    assert report["unique_signatures"] == 3
    assert report["source_signatures_found"] == 2
    assert report["missing_signatures"] == ["sig_missing_from_json"]
    assert "System Call Filtering" in report["d3fend_mapped_defenses"]
    assert "File Encryption" in report["d3fend_mapped_defenses"]
    assert "NonExistent Defense X" in report["d3fend_unresolved_defenses"]
    assert report["assessed_pairs"] == 4
    # 1 pair skipped (sig_missing_from_json)
    assert len(report["skipped_assessments"]) == 1
    assert report["skipped_assessments"][0]["status"] == "MISSING_SIGNATURE"
    assert report["complete"] is False

    graph = Graph().parse(str(output_path), format="turtle")
    assessments = list(graph.subjects(RDF.type, RS.MitigationAssessment))
    assert len(assessments) == 5

    assessed_with_rs = [a for a in assessments if graph.value(a, RS.hasResidualSeverity) is not None]
    assert len(assessed_with_rs) == 4

    row3_assessment = RS["assessment/4"]
    sev_res = graph.value(row3_assessment, RS.hasResidualSeverity)
    assert int(graph.value(sev_res, RS.severityValue)) == 0


def test_resume_preserves_previous_assessments(tmp_path):
    csv_path = tmp_path / "simple.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["Signature_Name", "Tactics", "Technique", "Defenses", "Initial_Severity"])
        writer.writerow(["sample", "Execution", "Exec Technique (T1000)", "System Call Filtering", "2"])

    meta_path = tmp_path / "cuckoo_signatures.json"
    meta_path.write_text(
        json.dumps([{"name": "sample", "description": "test", "monitored_apis": ["NtTest"]}]),
        encoding="utf-8",
    )

    d3fend = _build_mock_d3fend()
    client = MockMistClient()
    output_path = tmp_path / "resumable.ttl"

    first_run = run_pipeline(
        csv_path=csv_path,
        cuckoo_metadata_path=meta_path,
        output_path=output_path,
        client=client,
        d3fend_source=d3fend,
    )
    assert first_run["complete"] is True
    assert client.calls == 1

    resumed_run = run_pipeline(
        csv_path=csv_path,
        cuckoo_metadata_path=meta_path,
        output_path=output_path,
        client=client,
        d3fend_source=d3fend,
        resume=True,
    )
    assert resumed_run["complete"] is True
    assert client.calls == 1

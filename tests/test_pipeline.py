import csv
import json

import pytest
from rdflib import Graph, Literal, RDF, RDFS
from rdflib.namespace import OWL

from residual_severity.ontology import D3FEND, RS
from residual_severity.pipeline import run_pipeline


def test_pipeline_builds_and_resumes_without_repeating_llm_calls(tmp_path):
    csv_path = tmp_path / "pairings.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as output:
        writer = csv.writer(output)
        writer.writerow(["Signature_Name", "Tactics", "Technique", "Defenses", "Initial_Severity"])
        writer.writerow(["sample", "Execution", "Technique A (T0001)", "System Call Filtering", "2"])

    meta_path = tmp_path / "cuckoo_signatures.json"
    meta_path.write_text(
        json.dumps(
            [
                {
                    "name": "sample",
                    "description": "Uses system calls",
                    "severity": 2,
                    "monitored_apis": ["NtAllocateVirtualMemory"],
                    "trigger_type": "on_call",
                    "indicators": {"protection": "PAGE_EXECUTE_READWRITE"},
                    "source_file": "sample.py",
                }
            ]
        ),
        encoding="utf-8",
    )

    d3fend = Graph()
    d3fend.add((D3FEND.SystemCallFiltering, D3FEND["d3fend-id"], Literal("D3-SCF")))
    d3fend.add((D3FEND.SystemCallFiltering, RDFS.label, Literal("System Call Filtering")))
    d3fend.add((D3FEND.SystemCallFiltering, D3FEND.filters, D3FEND.ProcessMemory))
    d3fend.add((D3FEND.filters, RDF.type, OWL.ObjectProperty))
    d3fend.add((D3FEND.filters, RDFS.label, Literal("filters")))
    d3fend.add((D3FEND.ProcessMemory, RDFS.label, Literal("Process Memory")))
    d3fend.add((D3FEND.ProcessMemory, RDFS.subClassOf, D3FEND.DigitalArtifact))
    d3fend.add((D3FEND.DigitalArtifact, RDF.type, OWL.Class))

    class FakeClient:
        def __init__(self):
            self.calls = 0

        def complete_json(self, system_prompt, payload, response_schema):
            self.calls += 1
            if "Infer attack-side" in system_prompt:
                assert payload["name"] == "sample"
                assert payload["monitored_apis"] == ["NtAllocateVirtualMemory"]
                return {"attack_artifacts": ["Process Memory"]}
            assert payload["initial_severity"] == 2
            return {
                "attack_artifacts": ["Process Memory"],
                "defense_artifacts": ["Process Memory"],
                "shared_artifacts": ["Process Memory"],
                "remaining_attack_capability": "Partial mitigation only.",
                "residual_severity": 1,
                "reasoning": "Overlap exists on Process Memory; preventive control reduces risk.",
            }

    client = FakeClient()
    output_path = tmp_path / "graph.ttl"
    first_run = run_pipeline(
        csv_path=csv_path,
        cuckoo_metadata_path=meta_path,
        output_path=output_path,
        client=client,
        d3fend_source=d3fend,
    )
    assert first_run["complete"] is True
    assert first_run["assessed_pairs"] == 1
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
    assert resumed_run["assessed_pairs"] == 1
    assert client.calls == 1

    graph = Graph().parse(str(output_path), format="turtle")
    assessment = next(graph.subjects(RDF.type, RS.MitigationAssessment))
    assert graph.value(assessment, RS.hasResidualSeverity) is not None

    csv_path.write_text(
        "Signature_Name,Tactics,Technique,Defenses,Initial_Severity\n"
        "sample,Execution,Technique A (T0001),System Call Filtering,3\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="CSV content changed"):
        run_pipeline(
            csv_path=csv_path,
            cuckoo_metadata_path=meta_path,
            output_path=output_path,
            client=client,
            d3fend_source=d3fend,
            resume=True,
        )

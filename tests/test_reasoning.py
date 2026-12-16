import csv

import pytest
from rdflib import Graph, Literal, RDF, RDFS
from rdflib.namespace import OWL

from residual_severity.ontology import D3FEND, RS, build_initial_graph, build_assessment_context, ingest_d3fend
from residual_severity.reasoning import estimate_residual_severity, validate_reasoning_result


def _assessment_graph(tmp_path):
    csv_path = tmp_path / "pairings.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as output:
        writer = csv.writer(output)
        writer.writerow(["Signature_Name", "Tactics", "Technique", "Defenses", "Initial_Severity"])
        writer.writerow(["sample", "Execution", "Technique A (T0001)", "System Call Filtering", "2"])
    graph = build_initial_graph(csv_path)
    d3fend = Graph()
    d3fend.add((D3FEND.SystemCallFiltering, D3FEND["d3fend-id"], Literal("D3-SCF")))
    d3fend.add((D3FEND.SystemCallFiltering, RDFS.label, Literal("System Call Filtering")))
    d3fend.add((D3FEND.SystemCallFiltering, D3FEND.filters, D3FEND.SystemCall))
    d3fend.add((D3FEND.filters, RDF.type, OWL.ObjectProperty))
    d3fend.add((D3FEND.filters, RDFS.label, Literal("filters")))
    d3fend.add((D3FEND.SystemCall, RDFS.label, Literal("System Call")))
    d3fend.add((D3FEND.SystemCall, RDFS.subClassOf, D3FEND.DigitalArtifact))
    d3fend.add((D3FEND.DigitalArtifact, RDF.type, OWL.Class))
    ingest_d3fend(graph, d3fend)
    graph.add((RS["signature/sample"], RS.targetsArtifact, RS["artifact/System%20Call"]))
    assessment = next(graph.subjects(RDF.type, RS.MitigationAssessment))
    return graph, assessment


def test_builds_ontology_context_and_persists_valid_rs(tmp_path):
    graph, assessment = _assessment_graph(tmp_path)

    class FakeClient:
        def complete_json(self, system_prompt, payload, response_schema):
            assert "ontology_paths" in payload
            assert payload["shared_artifacts"] == ["System Call"]
            assert response_schema["properties"]["residual_severity"]["type"] == "INTEGER"
            assert response_schema["properties"]["residual_severity"]["enum"] == [0, 1, 2]
            return {
                "attack_artifacts": ["System Call"],
                "defense_artifacts": ["System Call"],
                "shared_artifacts": ["System Call"],
                "remaining_attack_capability": "Some capability remains.",
                "residual_severity": 1,
                "reasoning": "The graph shows overlap but does not establish deployment.",
            }

    result = estimate_residual_severity(graph, assessment, FakeClient())
    context = build_assessment_context(graph, assessment)
    residual = next(graph.objects(assessment, RS.hasResidualSeverity))

    assert context["initial_severity"] == 2
    assert result["residual_severity"] == 1
    assert int(graph.value(residual, RS.severityValue)) == 1
    assert (assessment, RS.reasoning, None) in graph


@pytest.mark.parametrize("value", [True, 2.0, -1, 3])
def test_rejects_invalid_residual_severity(tmp_path, value):
    graph, assessment = _assessment_graph(tmp_path)
    context = build_assessment_context(graph, assessment)
    result = {
        "attack_artifacts": ["System Call"],
        "defense_artifacts": ["System Call"],
        "shared_artifacts": ["System Call"],
        "remaining_attack_capability": "Unknown.",
        "residual_severity": value,
        "reasoning": "Evidence is insufficient.",
    }

    with pytest.raises(ValueError, match="residual_severity"):
        validate_reasoning_result(result, context)


def test_retries_once_on_out_of_range_residual_severity(tmp_path):
    graph, assessment = _assessment_graph(tmp_path)

    class RetryingClient:
        def __init__(self):
            self.calls = 0

        def complete_json(self, system_prompt, payload, response_schema):
            self.calls += 1
            if self.calls == 1:
                return {
                    "attack_artifacts": ["System Call"],
                    "defense_artifacts": ["System Call"],
                    "shared_artifacts": ["System Call"],
                    "remaining_attack_capability": "Some capability remains.",
                    "residual_severity": 99,
                    "reasoning": "Out of range first attempt.",
                }
            assert "validation_feedback" in payload
            return {
                "attack_artifacts": ["System Call"],
                "defense_artifacts": ["System Call"],
                "shared_artifacts": ["System Call"],
                "remaining_attack_capability": "Some capability remains.",
                "residual_severity": 1,
                "reasoning": "Corrected within [0, 2].",
            }

    client = RetryingClient()
    result = estimate_residual_severity(graph, assessment, client)
    assert client.calls == 2
    assert result["residual_severity"] == 1
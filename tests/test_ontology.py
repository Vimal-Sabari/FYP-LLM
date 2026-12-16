import csv

from rdflib import RDF, XSD

from residual_severity.ontology import RS, build_initial_graph, save_graph


def test_builds_graph_from_current_pairing_csv(tmp_path):
    csv_path = tmp_path / "pairings.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as output:
        writer = csv.DictWriter(
            output,
            fieldnames=["Signature_Name", "Tactics", "Technique", "Defenses", "Initial_Severity"],
        )
        writer.writeheader()
        writer.writerow(
            {
                "Signature_Name": "allocates_rwx",
                "Tactics": "Defense Evasion, Privilege Escalation",
                "Technique": "Scheduled Task (T1053.005) Scheduled Task At (T1053.002)",
                "Defenses": "System Call Filtering",
                "Initial_Severity": "2",
            }
        )

    graph = build_initial_graph(csv_path)
    signature = RS["signature/allocates_rwx"]
    defense = RS["defensive-technique/System%20Call%20Filtering"]
    severity = RS["severity/2"]

    assert (signature, RDF.type, RS.MalwareSignature) in graph
    assert (signature, RS.hasDefense, defense) in graph
    assert (signature, RS.hasInitialSeverity, severity) in graph
    assert (severity, RS.severityValue, None) in graph
    assert str(graph.value(severity, RS.severityValue).datatype) == str(XSD.integer)
    assessment = RS["assessment/2"]
    assert (assessment, RDF.type, RS.MitigationAssessment) in graph
    assert (assessment, RS.assessesSignature, signature) in graph
    assert (assessment, RS.assessesDefense, defense) in graph
    assert (assessment, RS.assessmentHasInitialSeverity, severity) in graph
    assert len(list(graph.objects(assessment, RS.assessesTactic))) == 2
    assert len(list(graph.objects(assessment, RS.assessesOffensiveTechnique))) == 2

    output_path = save_graph(graph, tmp_path / "out" / "base.ttl")
    assert output_path.exists()
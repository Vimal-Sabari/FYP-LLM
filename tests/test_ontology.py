import csv

from rdflib import RDF, RDFS, XSD
from rdflib.namespace import OWL

from residual_severity.ontology import (
    CLASS_NAMES,
    DATATYPE_PROPERTY_NAMES,
    D3FEND_TACTIC_LABELS,
    OBJECT_PROPERTY_NAMES,
    RS,
    build_initial_graph,
    classify_predicate_polarity,
    create_schema,
    save_graph,
)


def test_classify_predicate_polarity_and_tactic_labels():
    assert D3FEND_TACTIC_LABELS == {
        "Model",
        "Harden",
        "Detect",
        "Isolate",
        "Deceive",
        "Evict",
        "Restore",
    }
    assert classify_predicate_polarity("blocks") == "PREVENTIVE"
    assert classify_predicate_polarity("Filters") == "PREVENTIVE"
    assert classify_predicate_polarity("encrypts") == "RESTRICTIVE"
    assert classify_predicate_polarity("analyzes") == "DETECTIVE"
    assert classify_predicate_polarity("backs-up") == "RECOVERY"
    assert classify_predicate_polarity("backs_up") == "RECOVERY"
    assert classify_predicate_polarity("may-monitor") == "OTHER"
    assert classify_predicate_polarity("monitors_closely") == "DETECTIVE"
    assert classify_predicate_polarity("unknown_rel") == "OTHER"


def test_create_schema_includes_existing_and_extended_owl_properties():
    graph = create_schema()

    assert len(CLASS_NAMES) == 8
    assert len(OBJECT_PROPERTY_NAMES) == 17
    assert len(DATATYPE_PROPERTY_NAMES) == 34

    for name in CLASS_NAMES:
        assert (RS[name], RDF.type, OWL.Class) in graph
        assert str(graph.value(RS[name], RDFS.label)) == name

    for name in (
        "targetsArtifact",
        "directTargetsArtifact",
        "techniqueTargetsArtifact",
    ):
        assert (RS[name], RDF.type, OWL.ObjectProperty) in graph
        assert str(graph.value(RS[name], RDFS.label)) == name

    for name in (
        "d3fendTactic",
        "predicatePolarity",
        "attackActionTags",
        "attackBehavior",
        "defenseEffectType",
        "mitigationLevel",
        "evidenceUncertainty",
        "llmUncertainty",
        "uncertaintyFactors",
        "signatureOverridesSha256",
    ):
        assert (RS[name], RDF.type, OWL.DatatypeProperty) in graph
        assert str(graph.value(RS[name], RDFS.label)) == name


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
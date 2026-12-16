import pytest
from rdflib import Graph, Literal, Namespace, RDF, RDFS
from rdflib.namespace import OWL

from residual_severity.ontology import D3FEND, RS, build_initial_graph, ingest_d3fend


def test_imports_exact_d3fend_mapping_without_reasoner(tmp_path):
    csv_path = tmp_path / "pairings.csv"
    csv_path.write_text(
        "Signature_Name,Tactics,Technique,Defenses,Initial_Severity\n"
        "sample,Execution,Test Technique (T0001),System Call Filtering,2\n",
        encoding="utf-8",
    )
    d3fend = Graph()
    d3fend.add((D3FEND.SystemCallFiltering, D3FEND["d3fend-id"], Literal("D3-SCF")))
    d3fend.add((D3FEND.SystemCallFiltering, RDFS.label, Literal("System Call Filtering")))
    d3fend.add((D3FEND.SystemCallFiltering, RDF.type, OWL.Class))
    d3fend.add((D3FEND.SystemCallFiltering, D3FEND.filters, D3FEND.SystemCall))
    d3fend.add((D3FEND.filters, RDF.type, OWL.ObjectProperty))
    d3fend.add((D3FEND.filters, RDFS.label, Literal("filters")))
    d3fend.add((D3FEND.SystemCall, RDFS.label, Literal("System Call")))
    d3fend.add((D3FEND.SystemCall, RDF.type, OWL.Class))
    d3fend.add((D3FEND.SystemCall, RDFS.subClassOf, D3FEND.DigitalArtifact))
    d3fend.add((D3FEND.DigitalArtifact, RDF.type, OWL.Class))

    graph = build_initial_graph(csv_path)
    ontology_path = tmp_path / "d3fend.owl"
    d3fend.serialize(destination=str(ontology_path), format="xml")
    report = ingest_d3fend(graph, ontology_path)

    local_defense = RS["defensive-technique/System%20Call%20Filtering"]
    local_artifact = RS["artifact/System%20Call"]
    assert report["mapped"] == ["System Call Filtering"]
    assert report["unresolved"] == []
    assert (local_defense, OWL.sameAs, D3FEND.SystemCallFiltering) in graph
    assert (local_defense, RS.protectsArtifact, local_artifact) in graph
    assert (local_defense, D3FEND.filters, D3FEND.SystemCall) in graph
    assert (local_artifact, RDF.type, RS.DigitalArtifact) in graph
    assert (local_artifact, OWL.sameAs, D3FEND.SystemCall) in graph


def test_skips_d3fend_synonym_without_exact_label(tmp_path):
    csv_path = tmp_path / "pairings.csv"
    csv_path.write_text(
        "Signature_Name,Tactics,Technique,Defenses,Initial_Severity\n"
        "sample,Execution,Test Technique (T0001),System Call Filtering,2\n",
        encoding="utf-8",
    )
    d3fend = Graph()
    d3fend.add((D3FEND.SystemCallControl, D3FEND["d3fend-id"], Literal("D3-SCF")))
    d3fend.add((D3FEND.SystemCallControl, RDFS.label, Literal("System Call Control")))
    d3fend.add((D3FEND.SystemCallControl, D3FEND.synonym, Literal("System Call Filtering")))

    report = ingest_d3fend(build_initial_graph(csv_path), d3fend)

    assert report["mapped"] == []
    assert report["unresolved"] == ["System Call Filtering"]


def test_remote_d3fend_download_is_cached(monkeypatch, tmp_path):
    from residual_severity import ontology

    ontology_bytes = b'''<?xml version="1.0"?>
    <rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"
      xmlns:owl="http://www.w3.org/2002/07/owl#">
      <owl:Ontology rdf:about="http://example.test/ontology" />
    </rdf:RDF>'''
    requests = []

    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self):
            return ontology_bytes

    def fake_urlopen(url, timeout):
        requests.append((url, timeout))
        return Response()

    monkeypatch.setattr(ontology, "urlopen", fake_urlopen)
    monkeypatch.setenv("D3FEND_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setenv("D3FEND_DOWNLOAD_TIMEOUT", "12")

    first = ontology._load_d3fend_graph("https://example.test/d3fend.owl")
    second = ontology._load_d3fend_graph("https://example.test/d3fend.owl")

    assert len(first) == len(second) == 1
    assert requests == [("https://example.test/d3fend.owl", 12.0)]


def test_remote_d3fend_timeout_has_actionable_message(monkeypatch, tmp_path):
    from residual_severity import ontology

    def timed_out(url, timeout):
        raise TimeoutError("network timed out")

    monkeypatch.setattr(ontology, "urlopen", timed_out)
    monkeypatch.setenv("D3FEND_CACHE_DIR", str(tmp_path / "cache"))

    with pytest.raises(RuntimeError, match="provide a local ontology with --d3fend"):
        ontology._load_d3fend_graph("https://example.test/d3fend.owl")


def test_extract_d3fend_tactic_handles_restrictions_ancestors_and_cycles(tmp_path):
    from rdflib import BNode
    from residual_severity.ontology import _extract_d3fend_tactic

    d3fend = Graph()
    d3fend.add((D3FEND.Isolate, RDFS.label, Literal("Isolate")))
    d3fend.add((D3FEND.Harden, RDFS.label, Literal("Harden")))
    d3fend.add((D3FEND.Detect, RDFS.label, Literal("Detect")))
    d3fend.add((D3FEND.Restore, RDFS.label, Literal("Restore")))

    # Case 1: Ancestor with owl:Restriction (enables -> someValuesFrom Isolate)
    d3fend.add((D3FEND.ExecutionIsolation, RDFS.label, Literal("Execution Isolation")))
    r1 = BNode()
    d3fend.add((r1, RDF.type, OWL.Restriction))
    d3fend.add((r1, OWL.onProperty, D3FEND.enables))
    d3fend.add((r1, OWL.someValuesFrom, D3FEND.Isolate))
    d3fend.add((D3FEND.ExecutionIsolation, RDFS.subClassOf, r1))

    d3fend.add((D3FEND.ExecutableAllowlisting, D3FEND["d3fend-id"], Literal("D3-EAL")))
    d3fend.add((D3FEND.ExecutableAllowlisting, RDFS.label, Literal("Executable Allowlisting")))
    d3fend.add((D3FEND.ExecutableAllowlisting, RDFS.subClassOf, D3FEND.ExecutionIsolation))

    # Case 2: Direct ancestor in D3FEND_TACTIC_LABELS + cycle guard
    d3fend.add((D3FEND.CustomRestore, D3FEND["d3fend-id"], Literal("D3-CR")))
    d3fend.add((D3FEND.CustomRestore, RDFS.label, Literal("Custom Restore")))
    d3fend.add((D3FEND.CustomRestore, RDFS.subClassOf, D3FEND.Restore))
    d3fend.add((D3FEND.Restore, RDFS.subClassOf, D3FEND.CustomRestore))

    # Case 3: Restriction using allValuesFrom / hasValue
    d3fend.add((D3FEND.DirectDetect, D3FEND["d3fend-id"], Literal("D3-DD")))
    d3fend.add((D3FEND.DirectDetect, RDFS.label, Literal("Direct Detect")))
    r2 = BNode()
    d3fend.add((r2, RDF.type, OWL.Restriction))
    d3fend.add((r2, OWL.onProperty, D3FEND.enables))
    d3fend.add((r2, OWL.hasValue, D3FEND.Detect))
    d3fend.add((D3FEND.DirectDetect, RDFS.subClassOf, r2))

    # Case 4: Unlinked -> UNKNOWN
    d3fend.add((D3FEND.NoTactic, D3FEND["d3fend-id"], Literal("D3-NT")))
    d3fend.add((D3FEND.NoTactic, RDFS.label, Literal("No Tactic")))

    assert _extract_d3fend_tactic(d3fend, D3FEND.ExecutableAllowlisting) == "Isolate"
    assert _extract_d3fend_tactic(d3fend, D3FEND.CustomRestore) == "Restore"
    assert _extract_d3fend_tactic(d3fend, D3FEND.DirectDetect) == "Detect"
    assert _extract_d3fend_tactic(d3fend, D3FEND.NoTactic) == "UNKNOWN"

    # Verify ingest_d3fend persists RS.d3fendTactic on FOUND defenses
    csv_path = tmp_path / "pairings.csv"
    csv_path.write_text(
        "Signature_Name,Tactics,Technique,Defenses,Initial_Severity\n"
        "sample,Execution,Test (T0001),Executable Allowlisting,1\n"
        "sample,Execution,Test (T0001),Missing Defense,1\n",
        encoding="utf-8",
    )
    graph = build_initial_graph(csv_path)
    ingest_d3fend(graph, d3fend)
    assert str(graph.value(RS["defensive-technique/Executable%20Allowlisting"], RS.d3fendTactic)) == "Isolate"
    assert graph.value(RS["defensive-technique/Missing%20Defense"], RS.d3fendTactic) is None


def test_ingest_d3fend_extracts_restrictions_parent_relations_and_polarity(tmp_path):
    from rdflib import BNode

    d3fend = Graph()
    d3fend.add((D3FEND.DigitalArtifact, RDF.type, OWL.Class))
    for cls_uri, lbl in (
        (D3FEND.Password, "Password"),
        (D3FEND.Credential, "Credential"),
        (D3FEND.Authentication, "Authentication"),
        (D3FEND.UnrelatedRootArtifact, "Unrelated Root Artifact"),
    ):
        d3fend.add((cls_uri, RDF.type, OWL.Class))
        d3fend.add((cls_uri, RDFS.label, Literal(lbl)))
        d3fend.add((cls_uri, RDFS.subClassOf, D3FEND.DigitalArtifact))

    for prop_uri, lbl in (
        (D3FEND.strengthens, "strengthens"),
        (D3FEND.hardens, "hardens"),
        (D3FEND.verifies, "verifies"),
        (D3FEND.monitors, "monitors"),
    ):
        d3fend.add((prop_uri, RDF.type, OWL.ObjectProperty))
        d3fend.add((prop_uri, RDFS.label, Literal(lbl)))

    # Generic root & tactic classes whose links must NOT be inherited
    d3fend.add((D3FEND.DefensiveTechnique, RDFS.label, Literal("Defensive Technique")))
    d3fend.add((D3FEND.DefensiveTechnique, D3FEND.monitors, D3FEND.UnrelatedRootArtifact))
    d3fend.add((D3FEND.Harden, RDFS.label, Literal("Harden")))
    d3fend.add((D3FEND.Harden, D3FEND.monitors, D3FEND.UnrelatedRootArtifact))

    # Specific parent defensive technique with owl:Restriction (allValuesFrom)
    d3fend.add((D3FEND.CredentialHardening, RDFS.label, Literal("Credential Hardening")))
    d3fend.add((D3FEND.CredentialHardening, RDFS.subClassOf, D3FEND.DefensiveTechnique))
    d3fend.add((D3FEND.CredentialHardening, RDFS.subClassOf, D3FEND.Harden))
    r_parent = BNode()
    d3fend.add((r_parent, RDF.type, OWL.Restriction))
    d3fend.add((r_parent, OWL.onProperty, D3FEND.hardens))
    d3fend.add((r_parent, OWL.allValuesFrom, D3FEND.Credential))
    d3fend.add((D3FEND.CredentialHardening, RDFS.subClassOf, r_parent))

    # Child defense with direct + duplicate restriction + unique restriction (someValuesFrom)
    d3fend.add((D3FEND.StrongPasswordPolicy, D3FEND["d3fend-id"], Literal("D3-SPP")))
    d3fend.add((D3FEND.StrongPasswordPolicy, RDFS.label, Literal("Strong Password Policy")))
    d3fend.add((D3FEND.StrongPasswordPolicy, RDFS.subClassOf, D3FEND.CredentialHardening))
    d3fend.add((D3FEND.StrongPasswordPolicy, D3FEND.strengthens, D3FEND.Password))

    r_dup = BNode()
    d3fend.add((r_dup, RDF.type, OWL.Restriction))
    d3fend.add((r_dup, OWL.onProperty, D3FEND.strengthens))
    d3fend.add((r_dup, OWL.someValuesFrom, D3FEND.Password))
    d3fend.add((D3FEND.StrongPasswordPolicy, RDFS.subClassOf, r_dup))

    r_auth = BNode()
    d3fend.add((r_auth, RDF.type, OWL.Restriction))
    d3fend.add((r_auth, OWL.onProperty, D3FEND.verifies))
    d3fend.add((r_auth, OWL.someValuesFrom, D3FEND.Authentication))
    d3fend.add((D3FEND.StrongPasswordPolicy, RDFS.subClassOf, r_auth))

    csv_path = tmp_path / "pairings.csv"
    csv_path.write_text(
        "Signature_Name,Tactics,Technique,Defenses,Initial_Severity\n"
        "sample,Credential Access,Brute Force (T1110),Strong Password Policy,2\n",
        encoding="utf-8",
    )
    graph = build_initial_graph(csv_path)
    ingest_d3fend(graph, d3fend)

    local_def = RS["defensive-technique/Strong%20Password%20Policy"]
    rels = list(graph.objects(local_def, RS.hasRelationship))
    extracted = {
        (
            str(graph.value(rel, RS.name)),
            str(graph.value(rel, RS.predicatePolarity)),
            str(graph.value(graph.value(rel, RS.relationshipAppliesToArtifact), RDFS.label)),
        )
        for rel in rels
    }
    assert len(rels) == 3
    assert extracted == {
        ("strengthens", "RESTRICTIVE", "Password"),
        ("verifies", "RESTRICTIVE", "Authentication"),
        ("hardens", "RESTRICTIVE", "Credential"),
    }
    assert str(graph.value(local_def, RS.d3fendTactic)) == "Harden"


def test_cached_d3fend_tactics_and_data_csv_coverage():
    from pathlib import Path
    from residual_severity.ontology import _extract_d3fend_tactic

    project_root = Path(__file__).resolve().parent.parent
    cached_owl = project_root / "output" / "cache" / "8d397dad3701-d3fend.owl"
    if not cached_owl.is_file():
        pytest.skip("Cached D3FEND 1.6.0 OWL file not present")

    d3_graph = Graph().parse(cached_owl.resolve().as_uri(), format="xml")
    assert _extract_d3fend_tactic(d3_graph, D3FEND.ExecutableAllowlisting) == "Isolate"
    assert _extract_d3fend_tactic(d3_graph, D3FEND.DomainAccountMonitoring) == "Detect"
    assert _extract_d3fend_tactic(d3_graph, D3FEND.LocalFilePermissions) == "Isolate"
    assert _extract_d3fend_tactic(d3_graph, D3FEND.FileEncryption) == "Harden"
    assert _extract_d3fend_tactic(d3_graph, D3FEND.SystemConfigurationPermissions) == "Harden"

    data_csv = project_root / "DATA.csv"
    graph = build_initial_graph(data_csv)
    report = ingest_d3fend(graph, d3_graph)
    assert len(report["mapped"]) == 20
    for defense in graph.subjects(RDF.type, RS.DefensiveTechnique):
        if str(graph.value(defense, RS.d3fendLookupStatus)) == "FOUND":
            tactic = str(graph.value(defense, RS.d3fendTactic) or "")
            assert tactic and tactic != "UNKNOWN"
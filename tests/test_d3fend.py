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
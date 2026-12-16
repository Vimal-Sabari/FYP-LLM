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
                "attack_behavior": "Uses memory allocation system calls.",
                "defense_effect_type": "restrictive",
                "coverage_reasoning": "Overlap exists on Process Memory; preventive control reduces risk.",
                "remaining_attack_capability": "Partial mitigation only.",
                "mitigation_level": "partial",
                "residual_severity": 1,
                "uncertainty_factors": [],
                "uncertainty": False,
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


def test_pipeline_signature_overrides_sha256_and_resume_guard(tmp_path):
    csv_path = tmp_path / "pairings.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as output:
        writer = csv.writer(output)
        writer.writerow(["Signature_Name", "Tactics", "Technique", "Defenses", "Initial_Severity"])
        writer.writerow(["dumped_buffer", "Defense Evasion", "File Deletion (T1070.004)", "System Call Filtering", "2"])

    meta_path = tmp_path / "cuckoo_signatures.json"
    meta_path.write_text(json.dumps([]), encoding="utf-8")

    overrides_path = tmp_path / "overrides.json"
    overrides_path.write_text(
        json.dumps(
            [
                {
                    "name": "dumped_buffer",
                    "description": "Curated override for dumped_buffer",
                    "severity": 2,
                    "monitored_apis": ["CreateFileW"],
                    "detection_logic_summary": "Writes memory buffer to disk",
                    "indicators": ["dump"],
                }
            ]
        ),
        encoding="utf-8",
    )

    d3fend = Graph()
    d3fend.add((D3FEND.SystemCallFiltering, D3FEND["d3fend-id"], Literal("D3-SCF")))
    d3fend.add((D3FEND.SystemCallFiltering, RDFS.label, Literal("System Call Filtering")))
    d3fend.add((D3FEND.SystemCallFiltering, D3FEND.filters, D3FEND.SystemCall))
    d3fend.add((D3FEND.filters, RDF.type, OWL.ObjectProperty))
    d3fend.add((D3FEND.filters, RDFS.label, Literal("filters")))
    d3fend.add((D3FEND.SystemCall, RDFS.label, Literal("System Call")))
    d3fend.add((D3FEND.SystemCall, RDFS.subClassOf, D3FEND.DigitalArtifact))
    d3fend.add((D3FEND.DigitalArtifact, RDF.type, OWL.Class))

    class FakeClient:
        def complete_json(self, system_prompt, payload, response_schema):
            return {
                "attack_behavior": "Dumps memory buffer to disk.",
                "defense_effect_type": "restrictive",
                "coverage_reasoning": "Evaluated with curated override.",
                "remaining_attack_capability": "Partial mitigation.",
                "mitigation_level": "partial",
                "residual_severity": 1,
                "uncertainty_factors": ["Loaded from --signature-overrides."],
                "uncertainty": True,
            }

    out_no_ovr = tmp_path / "no_ovr.ttl"
    r0 = run_pipeline(
        csv_path=csv_path,
        cuckoo_metadata_path=meta_path,
        output_path=out_no_ovr,
        client=FakeClient(),
        d3fend_source=d3fend,
    )
    assert r0["missing_signatures"] == ["dumped_buffer"]
    g0 = Graph().parse(str(out_no_ovr), format="turtle")
    assert str(g0.value(RS.Ontology, RS.signatureOverridesSha256)) == "NONE"

    out_with_ovr = tmp_path / "with_ovr.ttl"
    r1 = run_pipeline(
        csv_path=csv_path,
        cuckoo_metadata_path=meta_path,
        output_path=out_with_ovr,
        client=FakeClient(),
        d3fend_source=d3fend,
        signature_overrides_path=overrides_path,
    )
    assert r1["complete"] is True
    assert r1["missing_signatures"] == []
    assert r1["assessed_pairs"] == 1

    g1 = Graph().parse(str(out_with_ovr), format="turtle")
    assert str(g1.value(RS.Ontology, RS.signatureOverridesSha256)) not in ("", "NONE")

    # Resuming with same overrides succeeds
    r2 = run_pipeline(
        csv_path=csv_path,
        cuckoo_metadata_path=meta_path,
        output_path=out_with_ovr,
        client=FakeClient(),
        d3fend_source=d3fend,
        resume=True,
        signature_overrides_path=overrides_path,
    )
    assert r2["complete"] is True

    # Modifying overrides breaks resume guard
    overrides_path.write_text(json.dumps([]), encoding="utf-8")
    with pytest.raises(ValueError, match="Signature overrides changed"):
        run_pipeline(
            csv_path=csv_path,
            cuckoo_metadata_path=meta_path,
            output_path=out_with_ovr,
            client=FakeClient(),
            d3fend_source=d3fend,
            resume=True,
            signature_overrides_path=overrides_path,
        )


def test_cli_main_prints_extended_pipeline_summary(tmp_path, monkeypatch, capsys):
    from residual_severity import __main__ as cli_main

    csv_path = tmp_path / "data.csv"
    csv_path.write_text(
        "Signature_Name,Tactics,Technique,Defenses,Initial_Severity\n"
        "sig1,Execution,Exec (T0001),System Call Filtering,2\n",
        encoding="utf-8",
    )
    meta_path = tmp_path / "cuckoo.json"
    meta_path.write_text(
        json.dumps(
            [
                {
                    "name": "sig1",
                    "description": "Calls NtAllocateVirtualMemory",
                    "severity": 2,
                    "monitored_apis": ["NtAllocateVirtualMemory"],
                    "detection_logic_summary": "Flags memory call",
                    "indicators": ["mem"],
                    "source_file": "sig1.py",
                }
            ]
        ),
        encoding="utf-8",
    )
    d3fend = Graph()
    d3fend.add((D3FEND.DigitalArtifact, RDF.type, OWL.Class))
    d3fend.add((D3FEND.SystemCall, RDF.type, OWL.Class))
    d3fend.add((D3FEND.SystemCall, RDFS.label, Literal("System Call")))
    d3fend.add((D3FEND.SystemCall, RDFS.subClassOf, D3FEND.DigitalArtifact))
    d3fend.add((D3FEND.SystemCallFiltering, D3FEND["d3fend-id"], Literal("D3-SCF")))
    d3fend.add((D3FEND.SystemCallFiltering, RDFS.label, Literal("System Call Filtering")))
    d3fend.add((D3FEND.SystemCallFiltering, D3FEND.filters, D3FEND.SystemCall))
    d3fend.add((D3FEND.filters, RDF.type, OWL.ObjectProperty))
    d3fend.add((D3FEND.filters, RDFS.label, Literal("filters")))
    d3fend_ttl = tmp_path / "d3fend.ttl"
    d3fend.serialize(destination=str(d3fend_ttl), format="turtle")

    class FakeMist:
        def __init__(self, **kwargs):
            self.model = kwargs.get("model", "mist-8b")
            self.base_url = kwargs.get("base_url", "http://localhost:11434")

        def complete_json(self, system_prompt, payload, response_schema):
            return {
                "attack_behavior": "Allocates memory.",
                "defense_effect_type": "restrictive",
                "coverage_reasoning": "Filtering restricts memory calls.",
                "remaining_attack_capability": "Partial restriction only.",
                "mitigation_level": "partial",
                "residual_severity": 1,
                "uncertainty_factors": [],
                "uncertainty": False,
            }

    monkeypatch.setattr(cli_main, "MistJsonClient", FakeMist)
    out_ttl = tmp_path / "out.ttl"
    rc = cli_main.main(
        [
            "--csv",
            str(csv_path),
            "--cuckoo-metadata",
            str(meta_path),
            "--d3fend",
            str(d3fend_ttl),
            "--output",
            str(out_ttl),
        ]
    )
    assert rc == 0
    stdout = capsys.readouterr().out
    assert "Defense_Effect_Type       : {'restrictive': 1}" in stdout
    assert "Evidence_Uncertainty=True : 0" in stdout
    assert "LLM_Uncertainty=True      : 0" in stdout
    assert "Final_Uncertainty=True    : 0" in stdout

import csv
import json

import pytest
from rdflib import Graph, Literal, RDF, RDFS
from rdflib.namespace import OWL

from export_summary import export_summary_csv
from residual_severity.ontology import D3FEND
from residual_severity.pipeline import run_pipeline
from residual_severity.signatures import load_cuckoo_signatures_from_json


def _write_d3fend_ttl(path):
    g = Graph()
    g.bind("d3f", D3FEND)
    g.add((D3FEND.DigitalArtifact, RDF.type, OWL.Class))
    g.add((D3FEND.Process, RDF.type, OWL.Class))
    g.add((D3FEND.Process, RDFS.subClassOf, D3FEND.DigitalArtifact))
    g.add((D3FEND.Process, RDFS.label, Literal("Process")))

    g.add((D3FEND.ExecutableAllowlisting, D3FEND["d3fend-id"], Literal("D3-EA")))
    g.add((D3FEND.ExecutableAllowlisting, RDFS.label, Literal("Executable Allowlisting")))
    g.add((D3FEND.ExecutableAllowlisting, D3FEND.definition, Literal("Allows only approved executables.")))
    g.add((D3FEND.ExecutableAllowlisting, D3FEND.restricts, D3FEND.Process))

    g.add((D3FEND.ExecutableDenylisting, D3FEND["d3fend-id"], Literal("D3-ED")))
    g.add((D3FEND.ExecutableDenylisting, RDFS.label, Literal("Executable Denylisting")))
    g.add((D3FEND.ExecutableDenylisting, D3FEND.definition, Literal("Blocks known malicious executables.")))
    g.add((D3FEND.ExecutableDenylisting, D3FEND.blocks, D3FEND.Process))

    g.add((D3FEND.ProcessSegmentExecutionPrevention, D3FEND["d3fend-id"], Literal("D3-PSEP")))
    g.add((D3FEND.ProcessSegmentExecutionPrevention, RDFS.label, Literal("Process Segment Execution Prevention")))
    g.add((D3FEND.ProcessSegmentExecutionPrevention, D3FEND.restricts, D3FEND.Process))

    g.add((D3FEND.restricts, RDF.type, OWL.ObjectProperty))
    g.add((D3FEND.restricts, RDFS.label, Literal("restricts")))
    g.add((D3FEND.blocks, RDF.type, OWL.ObjectProperty))
    g.add((D3FEND.blocks, RDFS.label, Literal("blocks")))
    g.serialize(destination=str(path), format="turtle")


def test_multiple_defenses_for_one_signature_and_not_found_in_d3fend(tmp_path):
    csv_path = tmp_path / "DATA.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["Signature_Name", "Tactics", "Technique", "Defenses", "Initial_Severity"])
        writer.writerow(["console_output", "Execution", "Windows Command Shell (T1059.003)", "Executable Allowlisting", "1"])
        writer.writerow(["console_output", "Execution", "Windows Command Shell (T1059.003)", "Executable Denylisting", "1"])
        writer.writerow(["console_output", "Execution", "Windows Command Shell (T1059.003)", "Process Segment Execution Prevention", "1"])
        writer.writerow(["console_output", "Execution", "Windows Command Shell (T1059.003)", "System Policy Restrictions", "1"])

    meta_path = tmp_path / "cuckoo_signatures.json"
    meta_path.write_text(
        json.dumps(
            [
                {
                    "name": "console_output",
                    "description": "Detects console output",
                    "severity": 1,
                    "categories": ["execution"],
                    "ttp": ["T1059.003"],
                    "monitored_apis": ["WriteConsoleW"],
                    "trigger_type": "on_call",
                    "detection_logic_summary": "Flags console API calls",
                    "indicators": ["conhost.exe"],
                    "source_file": "windows/console_output.py",
                }
            ]
        ),
        encoding="utf-8",
    )

    d3fend_ttl = tmp_path / "d3fend.ttl"
    _write_d3fend_ttl(d3fend_ttl)

    class FakeMistClient:
        model = "mist-8b"
        base_url = "http://localhost:11434"

        def __init__(self):
            self.artifact_calls = 0
            self.reasoning_payloads = []

        def complete_json(self, system_prompt, payload, response_schema):
            if "attack_artifacts" in response_schema.get("properties", {}) and len(response_schema["properties"]) == 1:
                self.artifact_calls += 1
                assert payload["monitored_apis"] == ["WriteConsoleW"]
                assert payload["trigger_type"] == "on_call"
                return {"attack_artifacts": ["Process"]}
            self.reasoning_payloads.append(payload)
            is_allowlist = payload["defense_name"] == "Executable Allowlisting"
            return {
                "attack_behavior": "Writes console output via WriteConsoleW.",
                "defense_effect_type": "preventive" if is_allowlist else "unrelated",
                "coverage_reasoning": f"Evaluated {payload['defense_name']} on native Cuckoo scale.",
                "remaining_attack_capability": "None." if is_allowlist else "Partial mitigation only.",
                "mitigation_level": "complete" if is_allowlist else "none",
                "residual_severity": 0 if is_allowlist else 1,
                "uncertainty_factors": [],
                "uncertainty": False,
            }

    client = FakeMistClient()
    output_ttl = tmp_path / "out.ttl"
    report = run_pipeline(
        csv_path=csv_path,
        cuckoo_metadata_path=meta_path,
        output_path=output_ttl,
        client=client,
        d3fend_source=d3fend_ttl,
    )

    assert report["complete"] is True
    assert report["llm_model"] == "mist-8b"
    assert report["assessed_pairs"] == 4
    assert len(client.reasoning_payloads) == 4
    assert all(p["initial_severity"] == 1 for p in client.reasoning_payloads)
    assert all(p["cuckoo_metadata"]["indicators"] == ["conhost.exe"] for p in client.reasoning_payloads)
    assert len(report["skipped_assessments"]) == 0

    # The 4th defense was NOT in D3FEND, so check fallback flags
    fallback_payload = client.reasoning_payloads[3]
    assert fallback_payload["d3fend_lookup_status"] == "NOT_FOUND"
    assert fallback_payload["assessment_source"] == "DEFENSE_NAME_FALLBACK"

    summary_csv = tmp_path / "summary.csv"
    export_summary_csv(output_ttl, summary_csv)
    rows = list(csv.DictReader(summary_csv.open(encoding="utf-8-sig")))
    assert len(rows) == 4
    assert rows[0]["Defense"] == "Executable Allowlisting"
    assert rows[0]["D3FEND_ID"] == "D3-EA"
    assert rows[0]["D3FEND_Lookup_Status"] == "FOUND"
    assert rows[0]["Assessment_Source"] == "D3FEND_ONTOLOGY"
    assert rows[0]["Residual_Severity"] == "0"
    assert rows[3]["Defense"] == "System Policy Restrictions"
    assert rows[3]["D3FEND_Lookup_Status"] == "NOT_FOUND"
    assert rows[3]["Assessment_Source"] == "DEFENSE_NAME_FALLBACK"
    assert rows[3]["Residual_Severity"] == "1"
    assert rows[3]["Status"] == "ASSESSED"

    # Resume with different model must fail
    client.model = "mist-8b-v2"
    with pytest.raises(ValueError, match="model changed"):
        run_pipeline(
            csv_path=csv_path,
            cuckoo_metadata_path=meta_path,
            output_path=output_ttl,
            client=client,
            d3fend_source=d3fend_ttl,
            resume=True,
        )

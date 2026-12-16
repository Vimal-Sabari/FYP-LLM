import csv
import json
import pytest
from rdflib import Graph, Literal, RDF, RDFS
from rdflib.namespace import OWL

from export_summary import export_summary_csv
from residual_severity.ontology import D3FEND, RS
from residual_severity.pipeline import run_pipeline


def _build_test_ontology():
    g = Graph()
    g.add((D3FEND.DigitalArtifact, RDF.type, OWL.Class))
    g.add((D3FEND.File, RDF.type, OWL.Class))
    g.add((D3FEND.File, RDFS.subClassOf, D3FEND.DigitalArtifact))
    g.add((D3FEND.File, RDFS.label, Literal("File")))

    # D3FEND-resolved defense: File Encryption
    g.add((D3FEND.FileEncryption, D3FEND["d3fend-id"], Literal("D3-FE")))
    g.add((D3FEND.FileEncryption, RDFS.label, Literal("File Encryption")))
    g.add((D3FEND.FileEncryption, D3FEND.encrypts, D3FEND.File))
    g.add((D3FEND.encrypts, RDF.type, OWL.ObjectProperty))
    g.add((D3FEND.encrypts, RDFS.label, Literal("encrypts")))
    return g


def test_d3fend_fallback_defense_evaluated_with_proper_status_and_uncertainty(tmp_path):
    csv_path = tmp_path / "test_fallback.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["Signature_Name", "Tactics", "Technique", "Defenses", "Initial_Severity"])
        # Row 1: Mapped in D3FEND
        writer.writerow(["file_mod", "Defense Evasion", "File Deletion (T1070.004)", "File Encryption", "2"])
        # Row 2: NOT in D3FEND (e.g. Data Backup)
        writer.writerow(["file_mod", "Defense Evasion", "File Deletion (T1070.004)", "Data Backup", "2"])
        # Row 3: NOT in D3FEND with ambiguous purpose
        writer.writerow(["file_mod", "Defense Evasion", "File Deletion (T1070.004)", "Custom Unknown Control X", "2"])

    meta_path = tmp_path / "cuckoo_signatures.json"
    meta_path.write_text(
        json.dumps(
            [
                {
                    "name": "file_mod",
                    "description": "Modifies or deletes critical files",
                    "severity": 2,
                    "monitored_apis": ["DeleteFileW"],
                    "detection_logic_summary": "Triggers when DeleteFileW deletes critical files.",
                    "indicators": ["DeleteFileW"],
                    "source_file": "file_mod.py",
                }
            ]
        ),
        encoding="utf-8",
    )

    d3fend = _build_test_ontology()

    class MockClient:
        model = "mist-8b"
        base_url = "http://localhost:11434"

        def __init__(self):
            self.prompts = []
            self.contexts = []

        def complete_json(self, system_prompt, payload, response_schema):
            if "attack_artifacts" in response_schema.get("properties", {}) and len(response_schema["properties"]) == 1:
                return {"attack_artifacts": ["File"]}

            self.prompts.append(system_prompt)
            self.contexts.append(payload)

            defense_name = payload["defense_name"]
            if defense_name == "File Encryption":
                assert payload["d3fend_lookup_status"] == "FOUND"
                assert payload["assessment_source"] == "D3FEND_ONTOLOGY"
                return {
                    "attack_behavior": "Modifies or deletes critical files.",
                    "defense_effect_type": "restrictive",
                    "coverage_reasoning": "D3FEND-grounded mitigation on File artifact.",
                    "remaining_attack_capability": "File encryption partially protects data confidentiality.",
                    "mitigation_level": "partial",
                    "residual_severity": 1,
                    "uncertainty_factors": [],
                    "uncertainty": False,
                }
            elif defense_name == "Data Backup":
                assert payload["d3fend_lookup_status"] == "NOT_FOUND"
                assert payload["assessment_source"] == "DEFENSE_NAME_FALLBACK"
                return {
                    "attack_behavior": "Modifies or deletes critical files.",
                    "defense_effect_type": "recovery",
                    "coverage_reasoning": "Data Backup allows restoration after file deletion, reducing impact by 1.",
                    "remaining_attack_capability": "Attacker can delete original files, though backups allow recovery.",
                    "mitigation_level": "partial",
                    "residual_severity": 1,
                    "uncertainty_factors": [],
                    "uncertainty": False,
                }
            else:  # Custom Unknown Control X
                assert payload["d3fend_lookup_status"] == "NOT_FOUND"
                assert payload["assessment_source"] == "DEFENSE_NAME_FALLBACK"
                return {
                    "attack_behavior": "Modifies or deletes critical files.",
                    "defense_effect_type": "uncertain",
                    "coverage_reasoning": "Mechanism of Custom Unknown Control X is ambiguous and insufficient to verify.",
                    "remaining_attack_capability": "Full file deletion capability remains unmitigated.",
                    "mitigation_level": "none",
                    "residual_severity": 2,
                    "uncertainty_factors": ["Defense absent from D3FEND and mechanism unknown."],
                    "uncertainty": True,
                }

    client = MockClient()
    output_ttl = tmp_path / "output.ttl"
    report = run_pipeline(
        csv_path=csv_path,
        cuckoo_metadata_path=meta_path,
        output_path=output_ttl,
        client=client,
        d3fend_source=d3fend,
    )

    assert report["complete"] is True
    assert report["assessed_pairs"] == 3
    assert len(report["skipped_assessments"]) == 0

    summary_csv = tmp_path / "summary.csv"
    export_summary_csv(output_ttl, summary_csv)
    with summary_csv.open(encoding="utf-8-sig") as handle:
        reader = csv.DictReader(handle)
        assert reader.fieldnames == [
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
        ]
        rows = list(reader)
    assert len(rows) == 3

    # Row 1: FOUND in D3FEND
    assert rows[0]["Defense"] == "File Encryption"
    assert rows[0]["D3FEND_ID"] == "D3-FE"
    assert rows[0]["D3FEND_Lookup_Status"] == "FOUND"
    assert rows[0]["Assessment_Source"] == "D3FEND_ONTOLOGY"
    assert rows[0]["Residual_Severity"] == "1"
    assert rows[0]["Uncertainty"] == "False"
    assert rows[0]["Defense_Effect_Type"] == "restrictive"
    assert rows[0]["Mitigation_Level"] == "partial"
    assert rows[0]["Evidence_Uncertainty"] == "False"
    assert rows[0]["LLM_Uncertainty"] == "False"
    assert json.loads(rows[0]["Uncertainty_Factors"]) == []

    # Row 2: NOT_FOUND in D3FEND, assessed via DEFENSE_NAME_FALLBACK; deterministic uncertainty floor sets Uncertainty=True
    assert rows[1]["Defense"] == "Data Backup"
    assert rows[1]["D3FEND_ID"] == ""
    assert rows[1]["D3FEND_Lookup_Status"] == "NOT_FOUND"
    assert rows[1]["Assessment_Source"] == "DEFENSE_NAME_FALLBACK"
    assert rows[1]["Residual_Severity"] == "1"
    assert rows[1]["Uncertainty"] == "True"
    assert rows[1]["D3FEND_Tactic"] == ""
    assert rows[1]["Defense_Effect_Type"] == "recovery"
    assert rows[1]["Mitigation_Level"] == "partial"
    assert rows[1]["Evidence_Uncertainty"] == "True"
    assert rows[1]["LLM_Uncertainty"] == "False"
    assert "not mapped in MITRE D3FEND 1.6.0" in rows[1]["Uncertainty_Factors"]

    # Row 3: NOT_FOUND in D3FEND, ambiguous mechanism flagged with Uncertainty == True
    assert rows[2]["Defense"] == "Custom Unknown Control X"
    assert rows[2]["D3FEND_Lookup_Status"] == "NOT_FOUND"
    assert rows[2]["Assessment_Source"] == "DEFENSE_NAME_FALLBACK"
    assert rows[2]["Residual_Severity"] == "2"
    assert rows[2]["Uncertainty"] == "True"
    assert rows[2]["Defense_Effect_Type"] == "uncertain"
    assert rows[2]["Mitigation_Level"] == "none"
    assert rows[2]["Evidence_Uncertainty"] == "True"
    assert rows[2]["LLM_Uncertainty"] == "True"


def test_defense_fallback_metadata_profiles_and_provenance():
    from residual_severity.ontology import DEFENSE_FALLBACK_METADATA, D3FEND_TACTIC_LABELS

    expected_keys = {
        "data backup",
        "mandatory access control",
        "registry access control",
        "system policy restrictions",
    }
    assert set(DEFENSE_FALLBACK_METADATA.keys()) == expected_keys
    for key, profile in DEFENSE_FALLBACK_METADATA.items():
        assert key == key.lower()
        assert profile["expected_tactic"] in D3FEND_TACTIC_LABELS
        assert profile["expected_polarity"] in {"PREVENTIVE", "RESTRICTIVE", "DETECTIVE", "RECOVERY", "OTHER"}
        assert isinstance(profile["target_artifacts"], list) and profile["target_artifacts"]
        assert isinstance(profile["scope_note"], str) and profile["scope_note"].strip()


def test_export_summary_owl_same_as_fallback_without_lookup_status(tmp_path):
    from residual_severity.ontology import build_initial_graph

    csv_path = tmp_path / "legacy.csv"
    csv_path.write_text(
        "Signature_Name,Tactics,Technique,Defenses,Initial_Severity\n"
        "sig1,Execution,Exec (T1000),File Encryption,2\n",
        encoding="utf-8",
    )
    g = build_initial_graph(csv_path)
    defense = RS["defensive-technique/File%20Encryption"]
    g.add((defense, OWL.sameAs, D3FEND.FileEncryption))
    ttl_path = tmp_path / "legacy.ttl"
    g.serialize(destination=str(ttl_path), format="turtle")

    out_csv = tmp_path / "legacy_summary.csv"
    export_summary_csv(ttl_path, out_csv)
    rows = list(csv.DictReader(out_csv.open(encoding="utf-8-sig")))
    assert rows[0]["D3FEND_Lookup_Status"] == "FOUND"
    assert rows[0]["Assessment_Source"] == "D3FEND_ONTOLOGY"

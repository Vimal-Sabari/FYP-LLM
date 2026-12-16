import json
import pytest

from residual_severity.signatures import (
    SignatureInfo,
    load_cuckoo_signatures_from_json,
)


def test_load_signatures_from_json_extracts_all_fields(tmp_path):
    json_path = tmp_path / "cuckoo_signatures.json"
    data = [
        {
            "name": "console_output",
            "description": "Writes console output",
            "severity": 1,
            "categories": ["execution", "command"],
            "ttp": ["T1059.003"],
            "monitored_apis": ["WriteConsoleA", "WriteConsoleW"],
            "trigger_type": "api_condition",
            "detection_logic_summary": "Triggers on console write APIs.",
            "indicators": {"calls": ["WriteConsoleA"]},
            "source_file": "windows/console_output.py",
        }
    ]
    json_path.write_text(json.dumps(data), encoding="utf-8")

    sigs, ambiguous = load_cuckoo_signatures_from_json(json_path)
    assert len(sigs) == 1
    assert not ambiguous
    info = sigs["console_output"]
    assert info.name == "console_output"
    assert info.description == "Writes console output"
    assert info.severity == 1
    assert info.categories == ("execution", "command")
    assert info.ttp == ("T1059.003",)
    assert info.monitored_apis == ("WriteConsoleA", "WriteConsoleW")
    assert info.trigger_type == "api_condition"
    assert info.detection_logic_summary == "Triggers on console write APIs."
    assert info.indicators == {"calls": ["WriteConsoleA"]}
    assert info.source_file == "windows/console_output.py"
    assert info.metadata_quality == "verified_from_source"
    assert info.evidence_limitation is None
    assert info.is_ambiguous is False

    prompt_dict = info.to_prompt_dict()
    assert prompt_dict["name"] == "console_output"
    assert prompt_dict["monitored_apis"] == ["WriteConsoleA", "WriteConsoleW"]
    assert "is_ambiguous" not in prompt_dict


def test_missing_and_generic_metadata_flags_evidence_limitations(tmp_path):
    json_path = tmp_path / "cuckoo_signatures.json"
    data = [
        {
            "name": "sparse_sig",
            "description": "",
            "severity": 2,
            "source_file": "sparse.py",
        }
    ]
    json_path.write_text(json.dumps(data), encoding="utf-8")

    sigs, ambiguous = load_cuckoo_signatures_from_json(json_path)
    info = sigs["sparse_sig"]
    assert info.metadata_quality == "partially_interpreted"
    assert "Description missing" in info.evidence_limitation
    assert "Monitored API filters not specified" in info.evidence_limitation
    assert "Detection logic summary not provided" in info.evidence_limitation


def test_duplicate_signature_handling_and_disambiguation(tmp_path):
    json_path = tmp_path / "cuckoo_signatures.json"
    data = [
        {
            "name": "trojan_jorik",
            "description": "Variant RAT",
            "source_file": "rat_jorik.py",
        },
        {
            "name": "trojan_jorik",
            "description": "Variant Trojan",
            "source_file": "trojan_jorik.py",
        },
    ]
    json_path.write_text(json.dumps(data), encoding="utf-8")

    # Without disambiguation map -> marked ambiguous
    sigs, ambiguous = load_cuckoo_signatures_from_json(json_path)
    assert "trojan_jorik" in ambiguous
    assert sigs["trojan_jorik"].is_ambiguous is True
    assert sigs["trojan_jorik"].metadata_quality == "needs_manual_review"
    assert len(sigs["trojan_jorik"].candidate_records) == 2

    # With disambiguation map -> resolved unambiguously
    disambiguation = {"trojan_jorik": "trojan_jorik.py"}
    sigs2, ambiguous2 = load_cuckoo_signatures_from_json(
        json_path, disambiguation_map=disambiguation
    )
    assert not ambiguous2
    assert sigs2["trojan_jorik"].is_ambiguous is False
    assert sigs2["trojan_jorik"].description == "Variant Trojan"
    assert sigs2["trojan_jorik"].source_file == "trojan_jorik.py"


def test_required_names_filtering_and_missing_handling(tmp_path):
    json_path = tmp_path / "cuckoo_signatures.json"
    data = [{"name": "available_sig", "description": "test"}]
    json_path.write_text(json.dumps(data), encoding="utf-8")

    sigs, _ = load_cuckoo_signatures_from_json(
        json_path, required_names={"available_sig", "missing_sig"}, allow_missing=True
    )
    assert "available_sig" in sigs
    assert "missing_sig" not in sigs

    with pytest.raises(ValueError, match="No Cuckoo signature metadata found for: missing_sig"):
        load_cuckoo_signatures_from_json(
            json_path, required_names={"available_sig", "missing_sig"}, allow_missing=False
        )


def test_load_signatures_from_json_with_curated_overrides(tmp_path):
    primary_path = tmp_path / "cuckoo_signatures.json"
    primary_path.write_text(
        json.dumps(
            [
                {
                    "name": "existing_sig",
                    "description": "Primary description",
                    "severity": 2,
                    "monitored_apis": ["CreateFileW"],
                    "detection_logic_summary": "Primary logic",
                    "indicators": ["foo"],
                    "source_file": "existing.py",
                }
            ]
        ),
        encoding="utf-8",
    )
    overrides_path = tmp_path / "overrides.json"
    overrides_path.write_text(
        json.dumps(
            [
                {
                    "name": "existing_sig",
                    "description": "Should not overwrite primary",
                    "severity": 1,
                },
                {
                    "name": "dumped_buffer",
                    "description": "Dumps memory buffer to disk",
                    "severity": 2,
                    "monitored_apis": ["WriteFile"],
                    "detection_logic_summary": "Writes buffer",
                    "indicators": ["buffer"],
                },
                {
                    "name": "custom_verified_override",
                    "description": "Explicitly tagged override",
                    "severity": 1,
                    "metadata_quality": "curated_verified",
                },
            ]
        ),
        encoding="utf-8",
    )

    sigs, _ = load_cuckoo_signatures_from_json(
        primary_path,
        overrides_path=overrides_path,
    )
    assert sigs["existing_sig"].description == "Primary description"
    assert sigs["existing_sig"].metadata_quality == "verified_from_source"

    overridden = sigs["dumped_buffer"]
    assert overridden.description == "Dumps memory buffer to disk"
    assert overridden.metadata_quality == "curated_override"
    assert "Loaded from --signature-overrides rather than primary cuckoo_signatures.json" in overridden.evidence_limitation

    explicit = sigs["custom_verified_override"]
    assert explicit.metadata_quality == "curated_verified"

    # Non-existent overrides path is safely ignored
    sigs_missing_override, _ = load_cuckoo_signatures_from_json(
        primary_path,
        overrides_path=tmp_path / "nonexistent.json",
    )
    assert list(sigs_missing_override.keys()) == ["existing_sig"]

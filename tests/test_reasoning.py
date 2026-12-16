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
            assert response_schema["properties"]["residual_severity"]["type"] == "integer"
            assert response_schema["properties"]["residual_severity"]["enum"] == [0, 1, 2]
            return {
                "attack_behavior": "Signature monitors system call usage.",
                "defense_effect_type": "restrictive",
                "coverage_reasoning": "The graph shows overlap but does not establish deployment.",
                "remaining_attack_capability": "Some capability remains.",
                "mitigation_level": "partial",
                "residual_severity": 1,
                "uncertainty_factors": [],
                "uncertainty": False,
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
        "attack_behavior": "Signature monitors system calls.",
        "defense_effect_type": "restrictive",
        "coverage_reasoning": "Evidence is insufficient.",
        "remaining_attack_capability": "Unknown.",
        "mitigation_level": "partial",
        "residual_severity": value,
        "uncertainty_factors": [],
        "uncertainty": False,
    }

    with pytest.raises(ValueError, match="residual_severity"):
        validate_reasoning_result(result, int(context["initial_severity"]), context)


def test_retries_once_on_out_of_range_residual_severity(tmp_path):
    graph, assessment = _assessment_graph(tmp_path)

    class RetryingClient:
        def __init__(self):
            self.calls = 0

        def complete_json(self, system_prompt, payload, response_schema):
            self.calls += 1
            if self.calls == 1:
                return {
                    "attack_behavior": "Signature monitors system calls.",
                    "defense_effect_type": "restrictive",
                    "coverage_reasoning": "Out of range first attempt.",
                    "remaining_attack_capability": "Some capability remains.",
                    "mitigation_level": "partial",
                    "residual_severity": 99,
                    "uncertainty_factors": [],
                    "uncertainty": False,
                }
            assert "validation_feedback" in payload
            return {
                "attack_behavior": "Signature monitors system calls.",
                "defense_effect_type": "restrictive",
                "coverage_reasoning": "Corrected within [0, 2].",
                "remaining_attack_capability": "Some capability remains.",
                "mitigation_level": "partial",
                "residual_severity": 1,
                "uncertainty_factors": [],
                "uncertainty": False,
            }

    client = RetryingClient()
    result = estimate_residual_severity(graph, assessment, client)
    assert client.calls == 2
    assert result["residual_severity"] == 1


def test_build_assessment_context_provenance_polarities_uncertainty_and_pruned_paths(tmp_path):
    import json
    from rdflib import BNode
    from residual_severity.ontology import add_attack_artifacts, add_signature_metadata

    csv_path = tmp_path / "pairings.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as output:
        writer = csv.writer(output)
        writer.writerow(["Signature_Name", "Tactics", "Technique", "Defenses", "Initial_Severity"])
        writer.writerow(["sig_combo", "Execution", "Exec (T0001)", "Local File Permissions", "2"])
        writer.writerow(["sig_empty", "Execution", "Exec (T0001)", "Data Backup", "2"])

    d3fend = Graph()
    d3fend.add((D3FEND.DigitalArtifact, RDF.type, OWL.Class))
    d3fend.add((D3FEND.File, RDF.type, OWL.Class))
    d3fend.add((D3FEND.File, RDFS.label, Literal("File")))
    d3fend.add((D3FEND.File, RDFS.subClassOf, D3FEND.DigitalArtifact))

    d3fend.add((D3FEND.ExecutableFile, RDF.type, OWL.Class))
    d3fend.add((D3FEND.ExecutableFile, RDFS.label, Literal("Executable File")))
    d3fend.add((D3FEND.ExecutableFile, RDFS.subClassOf, D3FEND.File))

    d3fend.add((D3FEND.Isolate, RDFS.label, Literal("Isolate")))
    d3fend.add((D3FEND.LocalFilePermissions, D3FEND["d3fend-id"], Literal("D3-LFP")))
    d3fend.add((D3FEND.LocalFilePermissions, RDFS.label, Literal("Local File Permissions")))
    d3fend.add((D3FEND.LocalFilePermissions, D3FEND.enables, D3FEND.Isolate))
    d3fend.add((D3FEND.LocalFilePermissions, D3FEND.restricts, D3FEND.File))
    d3fend.add((D3FEND.restricts, RDF.type, OWL.ObjectProperty))
    d3fend.add((D3FEND.restricts, RDFS.label, Literal("restricts")))

    graph = build_initial_graph(csv_path)
    ingest_d3fend(graph, d3fend)

    # Row 2: sig_combo with overlapping Tier 1 ("File") + Tier 2 ("Executable File", "File")
    add_signature_metadata(
        graph,
        "sig_combo",
        "Drops exe",
        "sig_combo.py",
        "sha_combo",
        json_metadata={
            "name": "sig_combo",
            "metadata_quality": "partially_interpreted",
            "evidence_limitation": "Monitored API filters not specified in metadata.",
        },
    )
    add_attack_artifacts(
        graph,
        "sig_combo",
        ["Executable File", "File"],
        tier_label="TIER1_D3FEND_PLUS_TIER2_RULES",
        artifact_source="MITRE_D3FEND_AND_WIN32_RULES",
        tier1_artifacts=["File"],
        tier2_artifacts=["Executable File", "File"],
        action_tags=["EXEC_DROP", "FILE_WRITE"],
    )

    # Row 3: sig_empty with TIER3_EMPTY and NOT_FOUND defense "Data Backup"
    add_signature_metadata(
        graph,
        "sig_empty",
        "Verified metadata",
        "sig_empty.py",
        "sha_empty",
        json_metadata={"name": "sig_empty", "metadata_quality": "verified_from_source"},
    )
    graph.set((RS["signature/sig_empty"], RS.artifactResolutionTier, Literal("TIER3_EMPTY")))

    ctx1 = build_assessment_context(graph, RS["assessment/2"])
    assert ctx1["direct_attack_artifacts"] == ["Executable File", "File"]
    assert ctx1["technique_context_artifacts"] == ["File"]
    assert ctx1["direct_shared_artifacts"] == ["Executable File", "File"]
    # "File" is already in direct_shared_artifacts, so excluded from technique_shared_artifacts
    assert ctx1["technique_shared_artifacts"] == []
    assert ctx1["shared_artifacts"] == ["Executable File", "File"]
    assert ctx1["attack_action_tags"] == ["EXEC_DROP", "FILE_WRITE"]
    assert ctx1["defense_d3fend_tactic"] == "Isolate"
    assert ctx1["defense_predicate_polarities"] == ["RESTRICTIVE"]
    assert ctx1["defense_relationships"] == [
        {"relationship": "restricts", "polarity": "RESTRICTIVE", "artifact": "File"}
    ]
    assert ctx1["fallback_control_profile"] is None
    assert ctx1["evidence_uncertainty_reasons"] == [
        "Cuckoo signature metadata quality is 'partially_interpreted' with limitations: Monitored API filters not specified in metadata."
    ]
    assert "Do NOT mark uncertainty=true solely because host-specific deployment configuration is absent" in ctx1["deployment_context"]
    assert ctx1["ontology_paths"] == [
        {"subject": "Local File Permissions", "predicate": "tactic", "object": "Isolate"},
        {"subject": "Local File Permissions", "predicate": "restricts [RESTRICTIVE]", "object": "File"},
        {"subject": "Executable File", "predicate": "subClassOf", "object": "File"},
    ]

    ctx2 = build_assessment_context(graph, RS["assessment/3"])
    assert ctx2["d3fend_lookup_status"] == "NOT_FOUND"
    assert ctx2["defense_d3fend_tactic"] == "Restore"
    assert ctx2["defense_predicate_polarities"] == ["RECOVERY"]
    assert ctx2["fallback_control_profile"]["expected_tactic"] == "Restore"
    assert ctx2["evidence_uncertainty_reasons"] == [
        "Defense is not mapped in MITRE D3FEND 1.6.0 (evaluated via defense-name fallback).",
        "No concrete attack artifacts could be resolved across Tiers 1-3.",
    ]
    assert "use the supplied fallback_control_profile" in ctx2["deployment_context"]
    assert ctx2["ontology_paths"] == [
        {"subject": "Data Backup", "predicate": "tactic", "object": "Restore"}
    ]


def test_build_assessment_context_caps_ontology_paths_at_25(tmp_path):
    from residual_severity.ontology import add_attack_artifacts

    csv_path = tmp_path / "pairings.csv"
    csv_path.write_text(
        "Signature_Name,Tactics,Technique,Defenses,Initial_Severity\n"
        "sample,Execution,Test (T0001),Mega Control,2\n",
        encoding="utf-8",
    )
    d3fend = Graph()
    d3fend.add((D3FEND.DigitalArtifact, RDF.type, OWL.Class))
    d3fend.add((D3FEND.monitors, RDF.type, OWL.ObjectProperty))
    d3fend.add((D3FEND.monitors, RDFS.label, Literal("monitors")))
    d3fend.add((D3FEND.MegaControl, D3FEND["d3fend-id"], Literal("D3-MC")))
    d3fend.add((D3FEND.MegaControl, RDFS.label, Literal("Mega Control")))
    for i in range(30):
        art = D3FEND[f"Art{i}"]
        d3fend.add((art, RDF.type, OWL.Class))
        d3fend.add((art, RDFS.label, Literal(f"Artifact {i:02d}")))
        d3fend.add((art, RDFS.subClassOf, D3FEND.DigitalArtifact))
        d3fend.add((D3FEND.MegaControl, D3FEND.monitors, art))

    graph = build_initial_graph(csv_path)
    ingest_d3fend(graph, d3fend)
    add_attack_artifacts(graph, "sample", ["Artifact 00"])
    ctx = build_assessment_context(graph, RS["assessment/2"])
    assert len(ctx["ontology_paths"]) == 25


def test_bounded_reasoning_schema_causal_order_and_constraints():
    from residual_severity.reasoning import _bounded_reasoning_schema

    schema = _bounded_reasoning_schema(3)
    assert schema["type"] == "object"
    assert schema["additionalProperties"] is False
    assert schema["required"] == [
        "attack_behavior",
        "defense_effect_type",
        "coverage_reasoning",
        "remaining_attack_capability",
        "mitigation_level",
        "residual_severity",
        "uncertainty_factors",
        "uncertainty",
    ]
    props = schema["properties"]
    assert set(props.keys()) == set(schema["required"])
    assert props["residual_severity"] == {"type": "integer", "enum": [0, 1, 2, 3]}
    assert props["defense_effect_type"]["enum"] == [
        "preventive",
        "restrictive",
        "detective",
        "recovery",
        "unrelated",
        "uncertain",
    ]
    assert props["mitigation_level"]["enum"] == ["none", "partial", "substantial", "complete"]
    prop_keys = list(props.keys())
    assert prop_keys.index("coverage_reasoning") < prop_keys.index("residual_severity")
    assert prop_keys.index("uncertainty_factors") < prop_keys.index("uncertainty")


def _valid_result(**overrides):
    base = {
        "attack_behavior": "Signature detects malicious write.",
        "defense_effect_type": "preventive",
        "coverage_reasoning": "Defense blocks execution of dropped binaries.",
        "remaining_attack_capability": "Core capability eliminated.",
        "mitigation_level": "complete",
        "residual_severity": 0,
        "uncertainty_factors": [],
        "uncertainty": False,
    }
    base.update(overrides)
    return base


def test_validate_reasoning_result_structural_checks():
    # Missing key
    missing = _valid_result()
    del missing["coverage_reasoning"]
    with pytest.raises(ValueError, match="missing required fields"):
        validate_reasoning_result(missing, 2)

    # Extra key
    extra = _valid_result(extra_field="unexpected")
    with pytest.raises(ValueError, match="unexpected extra fields"):
        validate_reasoning_result(extra, 2)

    # Empty string
    with pytest.raises(ValueError, match="attack_behavior must be a non-empty string"):
        validate_reasoning_result(_valid_result(attack_behavior="   "), 2)

    # Invalid enum values
    with pytest.raises(ValueError, match="defense_effect_type"):
        validate_reasoning_result(_valid_result(defense_effect_type="magic"), 2)
    with pytest.raises(ValueError, match="mitigation_level"):
        validate_reasoning_result(_valid_result(mitigation_level="total"), 2)

    # Invalid uncertainty_factors and uncertainty
    with pytest.raises(ValueError, match="uncertainty_factors"):
        validate_reasoning_result(_valid_result(uncertainty_factors=[""]), 2)
    with pytest.raises(ValueError, match="uncertainty must be a boolean"):
        validate_reasoning_result(_valid_result(uncertainty="false"), 2)


def test_validate_reasoning_result_semantic_invariants():
    # Rule A: unrelated / detective cannot reduce severity
    for eff in ("detective", "unrelated"):
        with pytest.raises(ValueError, match="detective' or 'unrelated"):
            validate_reasoning_result(
                _valid_result(defense_effect_type=eff, mitigation_level="partial", residual_severity=1),
                initial_severity=2,
            )

    # Rule B: Ontology-grounded pure-Detect guard blocks rs=0 even if LLM claims preventive
    detect_ctx = {"defense_d3fend_tactic": "Detect", "defense_predicate_polarities": ["DETECTIVE"]}
    with pytest.raises(ValueError, match="purely observational D3FEND Detect"):
        validate_reasoning_result(
            _valid_result(defense_effect_type="preventive", mitigation_level="complete", residual_severity=0),
            initial_severity=2,
            context=detect_ctx,
        )

    # Rule C: mitigation_level vs residual_severity alignment
    with pytest.raises(ValueError, match="mitigation_level is 'none'"):
        validate_reasoning_result(
            _valid_result(defense_effect_type="restrictive", mitigation_level="none", residual_severity=1),
            initial_severity=2,
        )
    with pytest.raises(ValueError, match="residual_severity=0 requires mitigation_level='complete'"):
        validate_reasoning_result(
            _valid_result(defense_effect_type="preventive", mitigation_level="substantial", residual_severity=0),
            initial_severity=2,
        )
    with pytest.raises(ValueError, match="mitigation_level='complete' conflicts with residual_severity > 1"):
        validate_reasoning_result(
            _valid_result(defense_effect_type="preventive", mitigation_level="complete", residual_severity=2),
            initial_severity=3,
        )

    # Rule D: restrictive + partial cannot set rs=0 when initial_severity > 0 (Rule C already catches != complete,
    # also confirm restrictive partial is blocked at rs=0)
    with pytest.raises(ValueError):
        validate_reasoning_result(
            _valid_result(defense_effect_type="restrictive", mitigation_level="partial", residual_severity=0),
            initial_severity=2,
        )

    # Rule E: recovery can reduce by at most 1 level
    with pytest.raises(ValueError, match="recovery' defense"):
        validate_reasoning_result(
            _valid_result(defense_effect_type="recovery", mitigation_level="complete", residual_severity=0),
            initial_severity=2,
        )
    # Valid recovery reduction by 1
    ok_rec = validate_reasoning_result(
        _valid_result(defense_effect_type="recovery", mitigation_level="partial", residual_severity=2),
        initial_severity=3,
    )
    assert ok_rec["residual_severity"] == 2

    # Rule F: uncertainty self-consistency
    with pytest.raises(ValueError, match="uncertainty must be true if and only if"):
        validate_reasoning_result(
            _valid_result(uncertainty_factors=["Missing API metadata"], uncertainty=False),
            initial_severity=2,
        )
    with pytest.raises(ValueError, match="uncertainty must be true if and only if"):
        validate_reasoning_result(
            _valid_result(uncertainty_factors=[], uncertainty=True),
            initial_severity=2,
        )


def test_retries_twice_and_applies_deterministic_uncertainty_floor(tmp_path):
    import json
    from residual_severity.ontology import add_signature_metadata

    graph, assessment = _assessment_graph(tmp_path)
    add_signature_metadata(
        graph,
        "sample",
        "Uses system calls",
        "sample.py",
        "sha1",
        json_metadata={
            "name": "sample",
            "metadata_quality": "partially_interpreted",
            "evidence_limitation": "Detection logic summary not provided.",
        },
    )

    class TwoRetryClient:
        def __init__(self):
            self.calls = 0

        def complete_json(self, system_prompt, payload, response_schema):
            self.calls += 1
            if self.calls == 1:
                return _valid_result(
                    defense_effect_type="detective",
                    mitigation_level="partial",
                    residual_severity=1,
                )
            if self.calls == 2:
                assert "detective" in payload["validation_feedback"]
                return _valid_result(
                    defense_effect_type="restrictive",
                    mitigation_level="partial",
                    residual_severity=0,
                )
            assert "cannot set residual_severity to 0" in payload["validation_feedback"]
            return _valid_result(
                defense_effect_type="restrictive",
                mitigation_level="partial",
                residual_severity=1,
                uncertainty_factors=["detection logic summary not provided"],
                uncertainty=True,
            )

    client = TwoRetryClient()
    result = estimate_residual_severity(graph, assessment, client)
    assert client.calls == 3
    assert result["residual_severity"] == 1
    assert result["evidence_uncertainty"] is True
    assert result["llm_uncertainty"] is True
    assert result["uncertainty"] is True

    # Check RDF persistence and deduplication of factors
    assert str(graph.value(assessment, RS.attackBehavior)) == "Signature detects malicious write."
    assert str(graph.value(assessment, RS.defenseEffectType)) == "restrictive"
    assert str(graph.value(assessment, RS.mitigationLevel)) == "partial"
    assert str(graph.value(assessment, RS.evidenceUncertainty)).lower() == "true"
    assert str(graph.value(assessment, RS.llmUncertainty)).lower() == "true"
    assert str(graph.value(assessment, RS.uncertainty)).lower() == "true"
    factors = json.loads(str(graph.value(assessment, RS.uncertaintyFactors)))
    assert len(factors) == 2


def test_rule_f_retry_receives_targeted_uncertainty_feedback(tmp_path):
    graph, assessment = _assessment_graph(tmp_path)

    class RuleFRetryClient:
        def __init__(self):
            self.calls = 0

        def complete_json(self, system_prompt, payload, response_schema):
            self.calls += 1
            if self.calls == 1:
                return _valid_result(
                    uncertainty_factors=["Missing API filter."],
                    uncertainty=False,
                )
            feedback = payload["validation_feedback"]
            assert "uncertainty=False" in feedback
            assert "uncertainty_factors=['Missing API filter.']" in feedback
            assert "residual_severity MUST be" not in feedback
            return _valid_result(
                uncertainty_factors=["Missing API filter."],
                uncertainty=True,
            )

    client = RuleFRetryClient()
    result = estimate_residual_severity(graph, assessment, client)
    assert client.calls == 2
    assert result["uncertainty"] is True
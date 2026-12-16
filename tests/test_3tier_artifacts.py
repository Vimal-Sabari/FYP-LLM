import csv
import json

from rdflib import BNode, Graph, Literal, RDF, RDFS
from rdflib.namespace import OWL

from residual_severity.ontology import D3FEND, RS
from residual_severity.pipeline import run_pipeline


def _build_3tier_test_d3fend():
    g = Graph()
    g.bind("d3f", D3FEND)

    # Abstract root classes that must NOT cause false closure overlap
    g.add((D3FEND.DigitalArtifact, RDF.type, OWL.Class))
    g.add((D3FEND.DigitalArtifact, RDFS.label, Literal("Digital Artifact")))
    g.add((D3FEND.DigitalInformationBearer, RDF.type, OWL.Class))
    g.add((D3FEND.DigitalInformationBearer, RDFS.label, Literal("Digital Information Bearer")))
    g.add((D3FEND.DigitalInformationBearer, RDFS.subClassOf, D3FEND.DigitalArtifact))

    # Multi-hop artifact hierarchy: CustomBinaryPayload -> ExecutableFile -> File -> DigitalInformationBearer
    g.add((D3FEND.File, RDF.type, OWL.Class))
    g.add((D3FEND.File, RDFS.label, Literal("File")))
    g.add((D3FEND.File, RDFS.subClassOf, D3FEND.DigitalInformationBearer))

    g.add((D3FEND.ExecutableFile, RDF.type, OWL.Class))
    g.add((D3FEND.ExecutableFile, RDFS.label, Literal("Executable File")))
    g.add((D3FEND.ExecutableFile, RDFS.subClassOf, D3FEND.File))

    # Uncommon subclass not in hardcoded _ARTIFACT_SUBTYPES to verify pure rdfs:subClassOf closure
    g.add((D3FEND.CustomBinaryPayload, RDF.type, OWL.Class))
    g.add((D3FEND.CustomBinaryPayload, RDFS.label, Literal("Custom Binary Payload")))
    g.add((D3FEND.CustomBinaryPayload, RDFS.subClassOf, D3FEND.ExecutableFile))

    g.add((D3FEND.DNSLookup, RDF.type, OWL.Class))
    g.add((D3FEND.DNSLookup, RDFS.label, Literal("DNS Lookup")))
    g.add((D3FEND.DNSLookup, RDFS.subClassOf, D3FEND.DigitalInformationBearer))

    # Unrelated artifact far from dataset defenses (to test pruned vocabulary exclusion)
    g.add((D3FEND.UnrelatedAudioStream, RDF.type, OWL.Class))
    g.add((D3FEND.UnrelatedAudioStream, RDFS.label, Literal("Unrelated Audio Stream")))
    g.add((D3FEND.UnrelatedAudioStream, RDFS.subClassOf, D3FEND.DigitalInformationBearer))

    # Defenses
    g.add((D3FEND.filters, RDF.type, OWL.ObjectProperty))
    g.add((D3FEND.filters, RDFS.label, Literal("filters")))
    g.add((D3FEND.blocks, RDF.type, OWL.ObjectProperty))
    g.add((D3FEND.blocks, RDFS.label, Literal("blocks")))
    g.add((D3FEND.modifies, RDF.type, OWL.ObjectProperty))
    g.add((D3FEND.modifies, RDFS.label, Literal("modifies")))

    g.add((D3FEND.LocalFilePermissions, D3FEND["d3fend-id"], Literal("D3-LFP")))
    g.add((D3FEND.LocalFilePermissions, RDFS.label, Literal("Local File Permissions")))
    g.add((D3FEND.LocalFilePermissions, D3FEND.filters, D3FEND.File))

    g.add((D3FEND.ExecutableAllowlisting, D3FEND["d3fend-id"], Literal("D3-EAL")))
    g.add((D3FEND.ExecutableAllowlisting, RDFS.label, Literal("Executable Allowlisting")))
    g.add((D3FEND.ExecutableAllowlisting, D3FEND.blocks, D3FEND.ExecutableFile))

    # ATT&CK technique parent + child sub-technique via OWL.Restriction + rdfs:subClassOf
    g.add((D3FEND.ParentExec, RDF.type, OWL.Class))
    g.add((D3FEND.ParentExec, RDFS.label, Literal("Parent Exec")))
    bnode = BNode()
    g.add((bnode, RDF.type, OWL.Restriction))
    g.add((bnode, OWL.onProperty, D3FEND.modifies))
    g.add((bnode, OWL.someValuesFrom, D3FEND.CustomBinaryPayload))
    g.add((D3FEND.ParentExec, RDFS.subClassOf, bnode))

    g.add((D3FEND.SubExec, RDF.type, OWL.Class))
    g.add((D3FEND.SubExec, D3FEND["attack-id"], Literal("T9001.001")))
    g.add((D3FEND.SubExec, RDFS.label, Literal("Sub Exec")))
    g.add((D3FEND.SubExec, RDFS.subClassOf, D3FEND.ParentExec))

    # Unrelated DNS ATT&CK node
    g.add((D3FEND.DnsTech, RDF.type, OWL.Class))
    g.add((D3FEND.DnsTech, D3FEND["attack-id"], Literal("T9002")))
    g.add((D3FEND.DnsTech, RDFS.label, Literal("DNS Tech")))
    g.add((D3FEND.DnsTech, D3FEND.modifies, D3FEND.DNSLookup))

    return g


def test_3tier_resolution_and_subclass_closure(tmp_path):
    csv_path = tmp_path / "data.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["Signature_Name", "Tactics", "Technique", "Defenses", "Initial_Severity"])
        # Tier 1: T9001.001 -> parent owl:Restriction -> Custom Binary Payload -> File (shared with LFP!)
        w.writerow(["sig_t1", "Execution", "Sub Exec (T9001.001)", "Local File Permissions", "2"])
        # Tier 1 negative closure check: T9002 -> DNS Lookup must NOT match File via DigitalInformationBearer
        w.writerow(["sig_dns", "Discovery", "DNS Tech (T9002)", "Local File Permissions", "2"])
        # Tier 2: T1129 (not in D3FEND) + file_indicator + .exe -> Executable File, File
        w.writerow(["sig_t2_exe", "Execution", "Shared Modules (T1129)", "Executable Allowlisting", "2"])
        # Tier 3: Novel signature across 2 defenses -> LLM Tier 3 called ONCE with pruned vocab!
        w.writerow(["sig_t3_novel", "Impact", "Novel Technique (T9999)", "Local File Permissions", "3"])
        w.writerow(["sig_t3_novel", "Impact", "Novel Technique (T9999)", "Executable Allowlisting", "3"])

    meta_path = tmp_path / "cuckoo.json"
    meta_path.write_text(
        json.dumps(
            [
                {"name": "sig_t1", "description": "Tier 1 parent restriction", "severity": 2},
                {"name": "sig_dns", "description": "DNS activity", "severity": 2},
                {
                    "name": "sig_t2_exe",
                    "description": "Drops payload.exe to disk",
                    "severity": 2,
                    "trigger_type": "file_indicator",
                    "indicators": [".exe"],
                },
                {"name": "sig_t3_novel", "description": "Unknown novel behavior", "severity": 3},
            ]
        ),
        encoding="utf-8",
    )

    class CountingClient:
        model = "mist-8b"
        base_url = "http://localhost:11434"

        def __init__(self):
            self.tier3_calls = []
            self.reasoning_payloads = []

        def complete_json(self, system_prompt, payload, response_schema):
            if "Infer attack-side" in system_prompt:
                self.tier3_calls.append(payload)
                # Pruned vocabulary must exclude unrelated artifact not linked to dataset defenses
                assert "Unrelated Audio Stream" not in payload["allowed_artifacts"]
                assert "File" in payload["allowed_artifacts"]
                return {"attack_artifacts": ["Executable File"]}
            self.reasoning_payloads.append(payload)
            return {
                "attack_behavior": "Attack targets files or binaries.",
                "defense_effect_type": "restrictive",
                "coverage_reasoning": "Evaluated with 3-tier artifacts.",
                "remaining_attack_capability": "Partial mitigation.",
                "mitigation_level": "partial",
                "residual_severity": 1,
                "uncertainty_factors": [],
                "uncertainty": False,
            }

    client = CountingClient()
    d3_graph = _build_3tier_test_d3fend()
    out_ttl = tmp_path / "out.ttl"

    report = run_pipeline(
        csv_path=csv_path,
        cuckoo_metadata_path=meta_path,
        output_path=out_ttl,
        client=client,
        d3fend_source=d3_graph,
    )

    assert report["complete"] is True
    assert report["assessed_pairs"] == 5
    # Only sig_t3_novel needed Tier 3, and ONLY 1 call across both defenses!
    assert report["tier3_llm_calls"] == 1
    assert len(client.tier3_calls) == 1
    assert report["artifact_resolution_tiers"] == {
        "tier1_d3fend": 2,
        "tier1_and_tier2": 0,
        "tier2_rules": 1,
        "tier3_llm": 1,
        "cached": 0,
    }

    by_sig_def = {(p["signature_name"], p["defense_name"]): p for p in client.reasoning_payloads}

    # Verify Tier 1 + multi-hop rdfs:subClassOf closure (Custom Binary Payload -> Executable File -> File)
    t1_payload = by_sig_def[("sig_t1", "Local File Permissions")]
    assert t1_payload["attack_artifacts"] == ["Custom Binary Payload"]
    assert t1_payload["shared_artifacts"] == ["Custom Binary Payload"]
    assert t1_payload["attack_artifact_tier"] == "TIER1_D3FEND_ATTACK_ONTOLOGY"

    # Verify generic ancestor 'Digital Information Bearer' did NOT trigger false overlap
    dns_payload = by_sig_def[("sig_dns", "Local File Permissions")]
    assert dns_payload["attack_artifacts"] == ["DNS Lookup"]
    assert dns_payload["shared_artifacts"] == []

    # Verify Tier 2 deterministic rule on T1129 file_indicator + .exe
    t2_payload = by_sig_def[("sig_t2_exe", "Executable Allowlisting")]
    assert t2_payload["attack_artifacts"] == ["Executable File", "File"]
    assert "Executable File" in t2_payload["shared_artifacts"]
    assert t2_payload["attack_artifact_tier"] == "TIER2_WIN32_API_TRIGGER_RULES"

    # Verify Tier 3 cached across both defenses for sig_t3_novel
    for def_name in ("Local File Permissions", "Executable Allowlisting"):
        t3_p = by_sig_def[("sig_t3_novel", def_name)]
        assert t3_p["attack_artifacts"] == ["Executable File"]
        assert t3_p["shared_artifacts"] == ["Executable File"]
        assert t3_p["attack_artifact_tier"] == "TIER3_LLM_FALLBACK"

    # Resume must make 0 additional Tier 3 or reasoning calls
    resumed = run_pipeline(
        csv_path=csv_path,
        cuckoo_metadata_path=meta_path,
        output_path=out_ttl,
        client=client,
        d3fend_source=d3_graph,
        resume=True,
    )
    assert resumed["tier3_llm_calls"] == 0
    assert len(client.tier3_calls) == 1
    assert len(client.reasoning_payloads) == 5


def test_infer_tier2_action_tags_api_and_trigger_rules():
    from residual_severity.ontology import infer_tier2_action_tags

    assert infer_tier2_action_tags(None) == []

    # Memory allocation with RWX indicator
    rwx_tags = infer_tier2_action_tags(
        {
            "name": "allocates_rwx",
            "monitored_apis": ["NtAllocateVirtualMemory", "VirtualProtectEx"],
            "indicators": {"protection": ["PAGE_EXECUTE_READWRITE"]},
        }
    )
    assert rwx_tags == ["MEM_ALLOC_PROTECT", "MEM_RWX"]

    # Memory allocation without RWX
    non_rwx_tags = infer_tier2_action_tags(
        {
            "name": "mem_alloc",
            "monitored_apis": ["VirtualAlloc"],
            "description": "Allocates memory",
        }
    )
    assert non_rwx_tags == ["MEM_ALLOC_PROTECT"]

    # Remote injection + file/registry/process/network/misc APIs
    api_tags = infer_tier2_action_tags(
        {
            "monitored_apis": [
                "WriteProcessMemory",
                "CreateFileW",
                "DeleteFileW",
                "ReadFile",
                "RegSetValueExW",
                "RegDeleteKeyW",
                "RegOpenKeyExW",
                "CreateProcessW",
                "InternetConnectA",
                "SetWindowsHookExW",
                "LookupPrivilegeValueW",
                "GetDiskFreeSpaceExW",
                "NtDelayExecution",
                "WriteConsoleW",
            ]
        }
    )
    assert api_tags == sorted(
        [
            "PROC_INJECT",
            "MEM_WRITE_REMOTE",
            "FILE_WRITE",
            "FILE_DELETE",
            "FILE_READ",
            "REG_WRITE",
            "REG_DELETE",
            "REG_READ",
            "PROC_CREATE",
            "NET_OUTBOUND",
            "HOOK_INSTALL",
            "PRIV_CHECK_OR_ESCALATE",
            "SYSTEM_RECON",
            "EVASION_DELAY",
            "CONSOLE_OUTPUT",
        ]
    )

    # Trigger-type rules
    assert infer_tier2_action_tags(
        {"trigger_type": "file_indicator", "indicators": ["evil.lnk"]}
    ) == ["FILE_WRITE", "SHORTCUT_CREATE"]
    assert infer_tier2_action_tags(
        {"trigger_type": "file_indicator", "indicators": ["drop.exe"]}
    ) == ["EXEC_DROP", "FILE_WRITE"]
    assert infer_tier2_action_tags(
        {"trigger_type": "file_indicator", "description": "Creates office document"}
    ) == ["DOC_DROP", "FILE_WRITE"]
    assert infer_tier2_action_tags({"trigger_type": "registry_indicator"}) == ["REG_MODIFY"]
    assert infer_tier2_action_tags({"trigger_type": "process_monitoring"}) == ["PROC_ACTIVITY"]


def test_validate_tier2_labels_warns_and_matches_cached_d3fend(caplog):
    import logging
    from pathlib import Path
    from residual_severity.ontology import D3FEND, _artifact_classes, _preferred_label, _validate_tier2_labels

    with caplog.at_level(logging.WARNING):
        mismatches = _validate_tier2_labels({D3FEND.File: "File"})
    assert "Executable File" in mismatches
    assert "File" not in mismatches
    assert any("Executable File" in rec.message for rec in caplog.records)

    cached_owl = Path(__file__).resolve().parent.parent / "output" / "cache" / "8d397dad3701-d3fend.owl"
    if not cached_owl.is_file():
        import pytest
        pytest.skip("Cached D3FEND 1.6.0 OWL file not present")
    d3_graph = Graph().parse(cached_owl.resolve().as_uri(), format="xml")
    artifact_names = {
        cls_uri: lbl
        for cls_uri in _artifact_classes(d3_graph)
        if (lbl := _preferred_label(d3_graph, cls_uri))
    }
    caplog.clear()
    with caplog.at_level(logging.WARNING):
        cached_mismatches = _validate_tier2_labels(artifact_names)
    assert cached_mismatches == []
    assert caplog.records == []


def test_persists_tier1_and_tier2_artifacts_and_action_tags_separately(tmp_path):
    csv_path = tmp_path / "split.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["Signature_Name", "Tactics", "Technique", "Defenses", "Initial_Severity"])
        # Tier 1 + Tier 2 combined
        w.writerow(["sig_both", "Execution", "Sub Exec (T9001.001)", "Local File Permissions", "2"])
        # Tier 2 only
        w.writerow(["sig_t2", "Execution", "Shared Modules (T1129)", "Executable Allowlisting", "2"])
        # Tier 3 fallback
        w.writerow(["sig_t3", "Impact", "Novel Technique (T9999)", "Local File Permissions", "2"])

    meta_path = tmp_path / "cuckoo.json"
    meta_path.write_text(
        json.dumps(
            [
                {
                    "name": "sig_both",
                    "description": "Writes file and uses T9001.001",
                    "severity": 2,
                    "monitored_apis": ["CreateFileW"],
                },
                {
                    "name": "sig_t2",
                    "description": "Drops payload.exe",
                    "severity": 2,
                    "trigger_type": "file_indicator",
                    "indicators": [".exe"],
                },
                {
                    "name": "sig_t3",
                    "description": "Novel behavior",
                    "severity": 2,
                },
            ]
        ),
        encoding="utf-8",
    )

    class StubClient:
        model = "mist-8b"
        base_url = "http://localhost:11434"

        def complete_json(self, system_prompt, payload, response_schema):
            if "Infer attack-side" in system_prompt:
                return {"attack_artifacts": ["Executable File"]}
            return {
                "attack_behavior": "Attack targets files or binaries.",
                "defense_effect_type": "restrictive",
                "coverage_reasoning": "Evaluated.",
                "remaining_attack_capability": "Partial mitigation.",
                "mitigation_level": "partial",
                "residual_severity": 1,
                "uncertainty_factors": [],
                "uncertainty": False,
            }

    out_ttl = tmp_path / "split.ttl"
    run_pipeline(
        csv_path=csv_path,
        cuckoo_metadata_path=meta_path,
        output_path=out_ttl,
        client=StubClient(),
        d3fend_source=_build_3tier_test_d3fend(),
    )

    g = Graph().parse(str(out_ttl), format="turtle")

    def _labels(sig_name, pred):
        sig = RS[f"signature/{sig_name}"]
        return sorted(str(g.value(obj, RDFS.label)) for obj in g.objects(sig, pred))

    # Tier 1 + Tier 2 combined: separate predicates, union in targetsArtifact, tags stored
    assert _labels("sig_both", RS.techniqueTargetsArtifact) == ["Custom Binary Payload"]
    assert _labels("sig_both", RS.directTargetsArtifact) == ["File"]
    assert _labels("sig_both", RS.targetsArtifact) == ["Custom Binary Payload", "File"]
    assert json.loads(str(g.value(RS["signature/sig_both"], RS.attackActionTags))) == ["FILE_WRITE"]

    # Tier 2 only
    assert _labels("sig_t2", RS.techniqueTargetsArtifact) == []
    assert _labels("sig_t2", RS.directTargetsArtifact) == ["Executable File", "File"]
    assert _labels("sig_t2", RS.targetsArtifact) == ["Executable File", "File"]
    assert json.loads(str(g.value(RS["signature/sig_t2"], RS.attackActionTags))) == ["EXEC_DROP", "FILE_WRITE"]

    # Tier 3 fallback stored on directTargetsArtifact + targetsArtifact
    assert _labels("sig_t3", RS.techniqueTargetsArtifact) == []
    assert _labels("sig_t3", RS.directTargetsArtifact) == ["Executable File"]
    assert _labels("sig_t3", RS.targetsArtifact) == ["Executable File"]
    assert json.loads(str(g.value(RS["signature/sig_t3"], RS.attackActionTags))) == []


def test_context_splits_direct_vs_technique_shared_and_prunes_unconnected_paths(tmp_path):
    from residual_severity.ontology import (
        add_attack_artifacts,
        add_signature_metadata,
        build_assessment_context,
        build_initial_graph,
        ingest_d3fend,
        infer_tier2_action_tags,
    )

    assert infer_tier2_action_tags({"monitored_apis": ["ReadFile"]}) == ["FILE_READ"]
    assert infer_tier2_action_tags({"monitored_apis": ["WriteFile"]}) == ["FILE_WRITE"]
    assert infer_tier2_action_tags({"monitored_apis": ["DeleteFileW"]}) == ["FILE_DELETE"]
    assert infer_tier2_action_tags(
        {"name": "alloc_rwx", "monitored_apis": ["VirtualAlloc"]}
    ) == ["MEM_ALLOC_PROTECT", "MEM_RWX"]

    csv_path = tmp_path / "pairings.csv"
    csv_path.write_text(
        "Signature_Name,Tactics,Technique,Defenses,Initial_Severity\n"
        "sig_split,Execution,Sub Exec (T9001.001),Executable Allowlisting,2\n",
        encoding="utf-8",
    )
    d3_graph = _build_3tier_test_d3fend()
    d3_graph.add((D3FEND.Directory, RDF.type, OWL.Class))
    d3_graph.add((D3FEND.Directory, RDFS.label, Literal("Directory")))
    d3_graph.add((D3FEND.Directory, RDFS.subClassOf, D3FEND.File))
    d3_graph.add((D3FEND.ExecutableAllowlisting, D3FEND.blocks, D3FEND.Directory))

    graph = build_initial_graph(csv_path)
    ingest_d3fend(graph, d3_graph)
    add_signature_metadata(
        graph,
        "sig_split",
        "Reads files and uses T9001.001",
        "sig_split.py",
        "sha_split",
        json_metadata={"name": "sig_split", "metadata_quality": "verified_from_source"},
    )
    add_attack_artifacts(
        graph,
        "sig_split",
        ["Custom Binary Payload", "Directory", "DNS Lookup"],
        tier_label="TIER1_D3FEND_PLUS_TIER2_RULES",
        artifact_source="MITRE_D3FEND_AND_WIN32_RULES",
        tier1_artifacts=["Custom Binary Payload", "DNS Lookup"],
        tier2_artifacts=["Directory"],
        action_tags=["FILE_READ"],
    )

    ctx = build_assessment_context(graph, RS["assessment/2"])
    assert ctx["direct_shared_artifacts"] == ["Directory"]
    assert ctx["technique_shared_artifacts"] == ["Custom Binary Payload"]
    assert ctx["shared_artifacts"] == ["Custom Binary Payload", "Directory"]
    # Unconnected DNS Lookup and raw targetsArtifact/protectsArtifact triples are pruned from ontology_paths
    predicates = {p["predicate"] for p in ctx["ontology_paths"]}
    assert "targetsArtifact" not in predicates
    assert "protectsArtifact" not in predicates
    objects = {p["object"] for p in ctx["ontology_paths"]}
    assert "DNS Lookup" not in objects
    assert {"subject": "Custom Binary Payload", "predicate": "subClassOf", "object": "Executable File"} in ctx["ontology_paths"]

"""Resumable orchestration for the ontology-guided RS workflow."""

import csv
import hashlib
import json
from pathlib import Path
from typing import Any
from urllib.parse import quote

from rdflib import Graph, Literal, RDF, RDFS
from rdflib.namespace import OWL

from .llm import JsonCompletionClient
from .ontology import (
    D3FEND_ONTOLOGY_URL,
    RS,
    add_attack_artifacts,
    add_signature_metadata,
    build_initial_graph,
    ingest_d3fend,
    resolve_deterministic_attack_artifacts,
    save_graph,
)
from .reasoning import estimate_residual_severity, infer_attack_artifacts_tier3
from .signatures import load_cuckoo_signatures_from_json

PIPELINE_CACHE_VERSION = "mist-8b-3tier-v8"
PROMPT_VERSION = "mist-8b-prompts-v8"
EXPECTED_CSV_COLUMNS = (
    "Signature_Name",
    "Tactics",
    "Technique",
    "Defenses",
    "Initial_Severity",
)


def run_pipeline(
    csv_path: str | Path,
    cuckoo_metadata_path: str | Path,
    output_path: str | Path,
    client: JsonCompletionClient,
    d3fend_source: str | Path | Graph = D3FEND_ONTOLOGY_URL,
    resume: bool = False,
    disambiguation_map: dict[str, str] | None = None,
    signature_overrides_path: str | Path | None = None,
) -> dict[str, Any]:
    """Build graph, infer artifacts, estimate pairwise RS, and checkpoint progress."""
    csv_path = Path(csv_path)
    output_path = Path(output_path)
    cuckoo_metadata_path = Path(cuckoo_metadata_path)
    override_file = Path(signature_overrides_path) if signature_overrides_path is not None else None
    csv_hash = hashlib.sha256(csv_path.read_bytes()).hexdigest()
    metadata_hash = hashlib.sha256(cuckoo_metadata_path.read_bytes()).hexdigest()
    overrides_sha256 = (
        hashlib.sha256(override_file.read_bytes()).hexdigest()
        if override_file is not None and override_file.is_file()
        else "NONE"
    )
    with csv_path.open(encoding="utf-8-sig", newline="") as source:
        reader = csv.DictReader(source)
        if tuple(reader.fieldnames or ()) != EXPECTED_CSV_COLUMNS:
            raise ValueError(f"CSV columns must be exactly: {', '.join(EXPECTED_CSV_COLUMNS)}")
        rows = [
            row for row in reader
            if any((row.get(col) or "").strip() for col in EXPECTED_CSV_COLUMNS)
        ]
    if not rows:
        raise ValueError(f"No attack-defense rows found in {csv_path}")
    required_signatures = {row["Signature_Name"].strip() for row in rows}

    if resume and output_path.is_file():
        graph = Graph().parse(str(output_path), format="turtle")
        if (RS.Ontology, RDF.type, OWL.Ontology) not in graph:
            raise ValueError(f"Resume graph {output_path} is not a residual-severity graph")
        if graph.value(RS.Ontology, RS.sourceCsvSha256) != Literal(csv_hash):
            raise ValueError("CSV content changed since this graph was created; rerun without --resume")
        if graph.value(RS.Ontology, RS.pipelineCacheVersion) != Literal(PIPELINE_CACHE_VERSION):
            raise ValueError("Pipeline cache version changed; rerun without --resume")
        if graph.value(RS.Ontology, RS.promptVersion) != Literal(PROMPT_VERSION):
            raise ValueError("Prompt version changed; rerun without --resume")
        if graph.value(RS.Ontology, RS.cuckooMetadataSha256) != Literal(metadata_hash):
            raise ValueError("Cuckoo metadata JSON changed since this graph was created; rerun without --resume")
        if graph.value(RS.Ontology, RS.signatureOverridesSha256) != Literal(overrides_sha256):
            raise ValueError("Signature overrides changed since this graph was created; rerun without --resume")
    else:
        graph = build_initial_graph(csv_path)
        graph.set((RS.Ontology, RS.sourceCsvSha256, Literal(csv_hash)))
        graph.set((RS.Ontology, RS.pipelineCacheVersion, Literal(PIPELINE_CACHE_VERSION)))
        graph.set((RS.Ontology, RS.promptVersion, Literal(PROMPT_VERSION)))
        graph.set((RS.Ontology, RS.cuckooMetadataSha256, Literal(metadata_hash)))
        graph.set((RS.Ontology, RS.signatureOverridesSha256, Literal(overrides_sha256)))

    model_name = str(getattr(client, "model_path", None) or getattr(client, "model", "test-client"))
    previous_model = graph.value(RS.Ontology, RS.llmModel)
    if resume and previous_model is not None and str(previous_model) != model_name:
        raise ValueError("Local MiST-8B model changed since this graph was created; rerun without --resume")
    graph.set((RS.Ontology, RS.llmModel, Literal(model_name)))
    endpoint = str(getattr(client, "base_url", "") or "")
    if endpoint:
        previous_endpoint = graph.value(RS.Ontology, RS.llmEndpoint)
        if resume and previous_endpoint is not None and str(previous_endpoint) != endpoint:
            raise ValueError("Local MiST-8B endpoint changed since this graph was created; rerun without --resume")
        graph.set((RS.Ontology, RS.llmEndpoint, Literal(endpoint)))

    d3fend_report = ingest_d3fend(graph, d3fend_source)
    d3fend_versions = {str(version) for version in graph.objects(RS.Ontology, RS.d3fendVersion)}
    if resume and len(d3fend_versions) > 1:
        raise ValueError("D3FEND ontology version changed; rerun without --resume")

    signature_infos, ambiguous_cuckoo_metadata = load_cuckoo_signatures_from_json(
        json_path=cuckoo_metadata_path,
        required_names=required_signatures,
        allow_missing=True,
        disambiguation_map=disambiguation_map,
        overrides_path=override_file,
    )
    missing_signatures = sorted(required_signatures.difference(signature_infos), key=str.casefold)
    save_graph(graph, output_path)

    tier_counts = {
        "tier1_d3fend": 0,
        "tier1_and_tier2": 0,
        "tier2_rules": 0,
        "tier3_llm": 0,
        "cached": 0,
    }
    tier3_llm_calls = 0
    for signature_name, signature_info in signature_infos.items():
        prompt_dict = signature_info.to_prompt_dict()
        evidence_fingerprint = hashlib.sha256(
            json.dumps(prompt_dict, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        signature_uri = RS[f"signature/{quote(signature_name.strip(), safe='')}"]
        previous_fingerprint = graph.value(signature_uri, RS.signatureEvidenceSha256)
        if resume and previous_fingerprint is not None and str(previous_fingerprint) != evidence_fingerprint:
            raise ValueError(
                f"Cuckoo metadata changed for {signature_name}; rerun without --resume to avoid stale inference"
            )
        add_signature_metadata(
            graph,
            signature_name,
            signature_info.description,
            signature_info.source_file or "",
            evidence_fingerprint,
            json_metadata=prompt_dict,
            metadata_ambiguous=signature_info.is_ambiguous,
        )
        # Skip if already resolved (e.g. during --resume)
        existing_status = str(graph.value(signature_uri, RS.inferenceStatus) or "")
        if resume and (next(graph.objects(signature_uri, RS.targetsArtifact), None) is not None or existing_status == "TIER3_EMPTY"):
            tier_counts["cached"] += 1
            continue

        resolution = resolve_deterministic_attack_artifacts(
            graph,
            signature_name,
            signature_metadata=prompt_dict,
            attack_artifact_index=d3fend_report.get("attack_artifact_index"),
        )
        if resolution.all_artifacts:
            add_attack_artifacts(
                graph,
                signature_name,
                resolution.all_artifacts,
                tier_label=resolution.resolution_tier,
                artifact_source=resolution.artifact_source,
                tier1_artifacts=resolution.tier1_artifacts,
                tier2_artifacts=resolution.tier2_artifacts,
                action_tags=resolution.action_tags,
            )
            if resolution.resolution_tier == "TIER1_D3FEND_ATTACK_ONTOLOGY":
                tier_counts["tier1_d3fend"] += 1
            elif resolution.resolution_tier == "TIER1_D3FEND_PLUS_TIER2_RULES":
                tier_counts["tier1_and_tier2"] += 1
            else:
                tier_counts["tier2_rules"] += 1
        else:
            # Tier 3: Optional per-signature LLM fallback with pruned candidate vocabulary
            pruned_vocab = d3fend_report.get("pruned_artifact_vocabulary") or d3fend_report.get("artifact_vocabulary", [])
            tier3_llm_calls += 1
            tier3_artifacts = infer_attack_artifacts_tier3(prompt_dict, pruned_vocab, client)
            if tier3_artifacts:
                add_attack_artifacts(
                    graph,
                    signature_name,
                    tier3_artifacts,
                    tier_label="TIER3_LLM_FALLBACK",
                    artifact_source="MIST_8B_PRUNED_VOCAB",
                    tier1_artifacts=[],
                    tier2_artifacts=tier3_artifacts,
                    action_tags=resolution.action_tags,
                )
            else:
                graph.set((signature_uri, RS.inferenceStatus, Literal("TIER3_EMPTY")))
                graph.set((signature_uri, RS.artifactResolutionTier, Literal("TIER3_EMPTY")))
                graph.set((signature_uri, RS.attackActionTags, Literal(json.dumps(resolution.action_tags))))
            tier_counts["tier3_llm"] += 1
    save_graph(graph, output_path)

    assessments = sorted(
        graph.subjects(RDF.type, RS.MitigationAssessment),
        key=lambda item: int(graph.value(item, RS.sourceRow)),
    )
    skipped_assessments: list[dict[str, str]] = []
    assessed_pairs = 0
    for assessment in assessments:
        signature = graph.value(assessment, RS.assessesSignature)
        signature_name = str(graph.value(signature, RS.name) or "")
        defense = graph.value(assessment, RS.assessesDefense)
        defense_name = str(graph.value(defense, RDFS.label) or "")
        source_row = str(graph.value(assessment, RS.sourceRow) or "")
        if signature_name in missing_signatures:
            graph.set((assessment, RS.assessmentStatus, Literal("MISSING_SIGNATURE")))
            skipped_assessments.append(
                {
                    "row": source_row,
                    "signature": signature_name,
                    "defense": defense_name,
                    "status": "MISSING_SIGNATURE",
                    "reason": "Cuckoo signature source not found",
                }
            )
            continue
        d3fend_terms = list(graph.objects(defense, OWL.sameAs))
        if len(d3fend_terms) > 1:
            graph.set((assessment, RS.assessmentStatus, Literal("AMBIGUOUS_IN_D3FEND")))
            skipped_assessments.append(
                {
                    "row": source_row,
                    "signature": signature_name,
                    "defense": defense_name,
                    "status": "AMBIGUOUS_IN_D3FEND",
                    "reason": f"Ambiguous D3FEND mapping: {defense_name}",
                }
            )
            continue
        if next(graph.objects(assessment, RS.hasResidualSeverity), None) is not None:
            assessed_pairs += 1
            continue
        estimate_residual_severity(graph, assessment, client)
        save_graph(graph, output_path)
        assessed_pairs += 1

    if skipped_assessments:
        save_graph(graph, output_path)
    skipped_assessments.sort(key=lambda item: int(item["row"]))
    complete = not missing_signatures and not d3fend_report["ambiguous"] and not skipped_assessments
    return {
        "complete": complete,
        "llm_model": model_name,
        "csv_rows": len(rows),
        "unique_signatures": len(required_signatures),
        "source_signatures_found": len(signature_infos),
        "missing_signatures": missing_signatures,
        "ambiguous_cuckoo_metadata": ambiguous_cuckoo_metadata,
        "signatures_with_api_filters": sum(bool(info.monitored_apis) for info in signature_infos.values()),
        "d3fend_mapped_defenses": d3fend_report["mapped"],
        "d3fend_unresolved_defenses": d3fend_report["unresolved"],
        "d3fend_ambiguous_defenses": d3fend_report["ambiguous"],
        "artifact_vocabulary_size": len(d3fend_report["artifact_vocabulary"]),
        "pruned_artifact_vocabulary_size": len(d3fend_report.get("pruned_artifact_vocabulary", [])),
        "artifact_resolution_tiers": tier_counts,
        "tier3_llm_calls": tier3_llm_calls,
        "assessed_pairs": assessed_pairs,
        "skipped_assessments": skipped_assessments,
        "output_path": str(output_path),
    }
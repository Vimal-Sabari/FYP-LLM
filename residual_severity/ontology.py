"""RDF vocabulary and Phase 1 graph construction."""

from collections import deque
import csv
from dataclasses import dataclass
import hashlib
import json
import logging
import os
import re
import tempfile
import time
from pathlib import Path
from typing import Any
from urllib.parse import quote
from urllib.parse import urlsplit
from urllib.error import HTTPError, URLError
from urllib.request import urlopen

from rdflib import Graph, Literal, Namespace, RDF, RDFS, URIRef, XSD
from rdflib.namespace import SKOS
from rdflib.namespace import OWL

RS = Namespace("https://example.org/residual-severity#")
D3FEND = Namespace("http://d3fend.mitre.org/ontologies/d3fend.owl#")
D3FEND_ONTOLOGY_URL = "https://d3fend.mitre.org/ontologies/d3fend/1.6.0/d3fend.owl"
D3FEND_ONTOLOGY_URI = URIRef("http://d3fend.mitre.org/ontologies/d3fend.owl")

CLASS_NAMES = (
    "MalwareSignature",
    "OffensiveTactic",
    "OffensiveTechnique",
    "DefensiveTechnique",
    "DefensiveRelationship",
    "DigitalArtifact",
    "SeverityLevel",
    "MitigationAssessment",
)

OBJECT_PROPERTY_NAMES = (
    "targetsArtifact",
    "directTargetsArtifact",
    "techniqueTargetsArtifact",
    "protectsArtifact",
    "usesTechnique",
    "implementsDefense",
    "hasInitialSeverity",
    "hasResidualSeverity",
    "hasRelationship",
    "hasTactic",
    "hasDefense",
    "relationshipAppliesToArtifact",
    "assessesSignature",
    "assessesDefense",
    "assessesTactic",
    "assessesOffensiveTechnique",
    "assessmentHasInitialSeverity",
)

DATATYPE_PROPERTY_NAMES = (
    "name",
    "severityValue",
    "sourceRow",
    "inferenceStatus",
    "reasoning",
    "remainingAttackCapability",
    "signatureDescription",
    "signatureSource",
    "signatureEvidenceSha256",
    "signatureJsonMetadata",
    "signatureMetadataAmbiguous",
    "sourceCsvSha256",
    "cuckooMetadataSha256",
    "signatureOverridesSha256",
    "pipelineCacheVersion",
    "promptVersion",
    "llmModel",
    "llmEndpoint",
    "d3fendId",
    "d3fendTactic",
    "predicatePolarity",
    "attackActionTags",
    "attackBehavior",
    "defenseEffectType",
    "mitigationLevel",
    "assessmentStatus",
    "d3fendLookupStatus",
    "assessmentSource",
    "artifactResolutionTier",
    "artifactSource",
    "uncertainty",
    "evidenceUncertainty",
    "llmUncertainty",
    "uncertaintyFactors",
)


def _entity(kind: str, name: str) -> URIRef:
    return RS[f"{kind}/{quote(name.strip(), safe='')}"]


def _split_techniques(value: str) -> list[str]:
    mentions = re.findall(r"([^()]+?)\s*\((T\d{4}(?:\.\d{3})?)\)", value)
    if not mentions:
        return [value.strip()]
    return [f"{name.strip(' ,;')} ({identifier})" for name, identifier in mentions]


def create_schema() -> Graph:
    """Create the local vocabulary without applying inference rules."""
    graph = Graph()
    graph.bind("rs", RS)
    graph.bind("owl", OWL)
    graph.add((RS.Ontology, RDF.type, OWL.Ontology))
    graph.add((RS.Ontology, RDFS.label, Literal("Residual Severity Ontology")))

    for name in CLASS_NAMES:
        class_uri = RS[name]
        graph.add((class_uri, RDF.type, OWL.Class))
        graph.add((class_uri, RDFS.label, Literal(name)))

    for name in OBJECT_PROPERTY_NAMES:
        property_uri = RS[name]
        graph.add((property_uri, RDF.type, OWL.ObjectProperty))
        graph.add((property_uri, RDFS.label, Literal(name)))

    for name in DATATYPE_PROPERTY_NAMES:
        property_uri = RS[name]
        graph.add((property_uri, RDF.type, OWL.DatatypeProperty))
        graph.add((property_uri, RDFS.label, Literal(name)))
    return graph


def build_initial_graph(csv_path: str | Path) -> Graph:
    """Build the Phase 1 graph from the project's attack-defense pairings."""
    graph = create_schema()
    with Path(csv_path).open(encoding="utf-8-sig", newline="") as source:
        reader = csv.DictReader(source)
        required = {
            "Signature_Name",
            "Tactics",
            "Technique",
            "Defenses",
            "Initial_Severity",
        }
        missing = required.difference(reader.fieldnames or ())
        if missing:
            raise ValueError(f"CSV is missing required columns: {', '.join(sorted(missing))}")

        for row_number, row in enumerate(reader, start=2):
            signature_name = (row.get("Signature_Name") or "").strip()
            raw_tactics = (row.get("Tactics") or "").strip()
            raw_technique = (row.get("Technique") or "").strip()
            defense_name = (row.get("Defenses") or "").strip()
            raw_severity = (row.get("Initial_Severity") or "").strip()

            if not any((signature_name, raw_tactics, raw_technique, defense_name, raw_severity)):
                continue

            tactic_names = [name.strip() for name in raw_tactics.split(",") if name.strip()]
            technique_names = _split_techniques(raw_technique)
            try:
                initial_severity = int(raw_severity)
            except (TypeError, ValueError) as error:
                raise ValueError(f"Invalid Initial_Severity on CSV row {row_number}") from error
            if initial_severity < 0:
                raise ValueError(f"Initial_Severity must be non-negative on CSV row {row_number}")
            if not all((signature_name, defense_name)) or not tactic_names or not technique_names:
                raise ValueError(f"Required value is empty on CSV row {row_number}")

            signature = _entity("signature", signature_name)
            tactics = [(_entity("tactic", name), name) for name in tactic_names]
            techniques = [(_entity("offensive-technique", name), name) for name in technique_names]
            defense = _entity("defensive-technique", defense_name)
            severity = _entity("severity", str(initial_severity))

            graph.add((signature, RDF.type, RS.MalwareSignature))
            graph.add((signature, RS.name, Literal(signature_name)))
            graph.add((signature, RS.hasDefense, defense))
            graph.add((signature, RS.hasInitialSeverity, severity))

            for tactic, tactic_name in tactics:
                graph.add((signature, RS.hasTactic, tactic))
                graph.add((tactic, RDF.type, RS.OffensiveTactic))
                graph.add((tactic, RDFS.label, Literal(tactic_name)))
            for technique, technique_name in techniques:
                graph.add((signature, RS.usesTechnique, technique))
                graph.add((technique, RDF.type, RS.OffensiveTechnique))
                graph.add((technique, RDFS.label, Literal(technique_name)))
            graph.add((defense, RDF.type, RS.DefensiveTechnique))
            graph.add((defense, RDFS.label, Literal(defense_name)))
            graph.add((severity, RDF.type, RS.SeverityLevel))
            graph.add((severity, RS.severityValue, Literal(initial_severity, datatype=XSD.integer)))
            graph.add((signature, RS.sourceRow, Literal(row_number, datatype=XSD.integer)))

            assessment = _entity("assessment", str(row_number))
            graph.add((assessment, RDF.type, RS.MitigationAssessment))
            graph.add((assessment, RS.assessesSignature, signature))
            graph.add((assessment, RS.assessesDefense, defense))
            for tactic, _ in tactics:
                graph.add((assessment, RS.assessesTactic, tactic))
            for technique, _ in techniques:
                graph.add((assessment, RS.assessesOffensiveTechnique, technique))
            graph.add((assessment, RS.assessmentHasInitialSeverity, severity))
            graph.add((assessment, RS.sourceRow, Literal(row_number, datatype=XSD.integer)))
            graph.add((assessment, RS.implementsDefense, defense))

    return graph


def save_graph(graph: Graph, destination: str | Path) -> Path:
    """Persist a graph as Turtle atomically and return its destination."""
    path = Path(destination)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=path.parent, delete=False, suffix=".ttl.tmp"
        ) as temporary_file:
            temporary_path = temporary_file.name
        graph.serialize(destination=temporary_path, format="turtle")
        for attempt in range(5):
            try:
                os.replace(temporary_path, path)
                break
            except PermissionError:
                if attempt < 4:
                    time.sleep(0.2 * (attempt + 1))
                else:
                    raise
    finally:
        if temporary_path and os.path.exists(temporary_path):
            try:
                os.unlink(temporary_path)
            except OSError:
                pass
    return path


def add_attack_artifacts(
    graph: Graph,
    signature_name: str,
    artifacts: list[str],
    tier_label: str = "attack-artifacts-complete",
    artifact_source: str = "D3FEND_ONTOLOGY",
    *,
    tier1_artifacts: list[str] | None = None,
    tier2_artifacts: list[str] | None = None,
    action_tags: list[str] | None = None,
) -> None:
    """Add resolved attack-side artifacts as explicit, traceable graph assertions."""
    signature = _entity("signature", signature_name)
    if (signature, RDF.type, RS.MalwareSignature) not in graph:
        raise ValueError(f"Signature {signature_name!r} is not present in the graph")

    d3_label_index: dict[str, URIRef] = {}
    for cls_uri in _artifact_classes(graph):
        lbl = _preferred_label(graph, cls_uri)
        if lbl:
            d3_label_index.setdefault(lbl.casefold(), cls_uri)

    def _ensure_artifact_node(artifact_name: str) -> URIRef:
        normalized_name = artifact_name.strip()
        if not normalized_name:
            raise ValueError("Artifact names must not be empty")
        artifact = _entity("artifact", normalized_name)
        graph.add((artifact, RDF.type, RS.DigitalArtifact))
        graph.add((artifact, RDFS.label, Literal(normalized_name)))
        d3_uri = d3_label_index.get(normalized_name.casefold())
        if d3_uri is not None:
            graph.add((artifact, OWL.sameAs, d3_uri))
        return artifact

    if tier1_artifacts is not None or tier2_artifacts is not None:
        for artifact_name in tier1_artifacts or ():
            artifact = _ensure_artifact_node(artifact_name)
            graph.add((signature, RS.techniqueTargetsArtifact, artifact))
            graph.add((signature, RS.targetsArtifact, artifact))
        for artifact_name in tier2_artifacts or ():
            artifact = _ensure_artifact_node(artifact_name)
            graph.add((signature, RS.directTargetsArtifact, artifact))
            graph.add((signature, RS.targetsArtifact, artifact))
        for artifact_name in artifacts:
            artifact = _ensure_artifact_node(artifact_name)
            graph.add((signature, RS.targetsArtifact, artifact))
    else:
        for artifact_name in artifacts:
            artifact = _ensure_artifact_node(artifact_name)
            graph.add((signature, RS.targetsArtifact, artifact))
            if tier_label == "TIER3_LLM_FALLBACK":
                graph.add((signature, RS.directTargetsArtifact, artifact))

    graph.set((signature, RS.inferenceStatus, Literal(tier_label)))
    graph.set((signature, RS.artifactResolutionTier, Literal(tier_label)))
    graph.set((signature, RS.artifactSource, Literal(artifact_source)))
    if action_tags is not None:
        graph.set((signature, RS.attackActionTags, Literal(json.dumps(action_tags))))


def add_signature_metadata(
    graph: Graph,
    signature_name: str,
    description: str,
    source_file: str,
    evidence_sha256: str,
    json_metadata: dict[str, object] | None = None,
    metadata_ambiguous: bool = False,
) -> None:
    signature = _entity("signature", signature_name)
    if (signature, RDF.type, RS.MalwareSignature) not in graph:
        raise ValueError(f"Signature {signature_name!r} is not present in the graph")
    if description.strip():
        graph.set((signature, RS.signatureDescription, Literal(description.strip())))
    graph.set((signature, RS.signatureSource, Literal(source_file)))
    graph.set((signature, RS.signatureEvidenceSha256, Literal(evidence_sha256)))
    if json_metadata is not None:
        graph.set(
            (
                signature,
                RS.signatureJsonMetadata,
                Literal(json.dumps(json_metadata, sort_keys=True, ensure_ascii=True)),
            )
        )
    if metadata_ambiguous:
        graph.set((signature, RS.signatureMetadataAmbiguous, Literal(True, datatype=XSD.boolean)))


def _labels(graph: Graph, resource: URIRef) -> set[str]:
    label_predicates = (RDFS.label, SKOS.prefLabel, SKOS.altLabel, D3FEND.synonym, D3FEND.altLabel)
    return {
        str(value).strip()
        for predicate in label_predicates
        for value in graph.objects(resource, predicate)
        if str(value).strip()
    }


def _preferred_label(graph: Graph, resource: URIRef) -> str | None:
    for predicate in (RDFS.label, SKOS.prefLabel, D3FEND.synonym, SKOS.altLabel, D3FEND.altLabel):
        label = next(iter(graph.objects(resource, predicate)), None)
        if label is not None and str(label).strip():
            return str(label).strip()
    return None


def _artifact_classes(d3fend_graph: Graph) -> set[URIRef]:
    """Collect named classes linked to DigitalArtifact or DefensiveAction by asserted subclass edges."""
    parents: dict[URIRef, set[URIRef]] = {}
    for child, parent in d3fend_graph.subject_objects(RDFS.subClassOf):
        if isinstance(child, URIRef) and isinstance(parent, URIRef):
            parents.setdefault(child, set()).add(parent)

    artifact_classes = {D3FEND.DigitalArtifact, D3FEND.DefensiveAction}
    changed = True
    while changed:
        changed = False
        for child, parent_nodes in parents.items():
            if child not in artifact_classes and parent_nodes.intersection(artifact_classes):
                artifact_classes.add(child)
                changed = True
    return artifact_classes


def _rdf_format_for_path(path_or_url: str) -> str:
    suffix = Path(urlsplit(path_or_url).path if path_or_url.startswith(("http://", "https://")) else path_or_url).suffix.casefold()
    if suffix in {".ttl", ".turtle"}:
        return "turtle"
    if suffix == ".nt":
        return "nt"
    if suffix in {".jsonld", ".json"}:
        return "json-ld"
    return "xml"


def _load_d3fend_graph(source: str | Path | Graph) -> Graph:
    if isinstance(source, Graph):
        return source
    graph = Graph()
    source_text = str(source)
    rdf_format = _rdf_format_for_path(source_text)
    if source_text.startswith(("http://", "https://")):
        cache_dir = Path(os.getenv("D3FEND_CACHE_DIR", "output/cache"))
        source_name = Path(urlsplit(source_text).path).name or "d3fend.owl"
        url_digest = hashlib.sha256(source_text.encode("utf-8")).hexdigest()[:12]
        cache_path = cache_dir / f"{url_digest}-{source_name}"
        if cache_path.is_file():
            return graph.parse(cache_path.resolve().as_uri(), format=rdf_format)
        try:
            with urlopen(source_text, timeout=float(os.getenv("D3FEND_DOWNLOAD_TIMEOUT", "30"))) as response:
                ontology_bytes = response.read()
        except (HTTPError, URLError, TimeoutError, OSError, ValueError) as error:
            raise RuntimeError(
                f"Could not download D3FEND from {source_text}. Check network access or provide "
                "a local ontology with --d3fend."
            ) from error
        if not ontology_bytes:
            raise RuntimeError(f"D3FEND download from {source_text} was empty")
        graph.parse(data=ontology_bytes, publicID=source_text, format=rdf_format)
        cache_dir.mkdir(parents=True, exist_ok=True)
        temporary_path: str | None = None
        try:
            with tempfile.NamedTemporaryFile(mode="wb", dir=cache_dir, delete=False) as temporary_file:
                temporary_file.write(ontology_bytes)
                temporary_path = temporary_file.name
            os.replace(temporary_path, cache_path)
        finally:
            if temporary_path and os.path.exists(temporary_path):
                os.unlink(temporary_path)
        return graph
    graph.parse(Path(source_text).resolve().as_uri(), format=rdf_format)
    return graph


_GENERIC_ANCESTOR_LABELS = {
    "d3fend core",
    "artifact",
    "digital artifact",
    "digital event",
    "digital information",
    "digital information bearer",
    "resource",
    "database",
    "record",
    "database record",
    "configuration database record",
    "configuration resource",
    "user action",
    "defensive action",
    "cyber action",
    "action",
    "event",
    "software",
    "os api function",
    "os api system function",
    "thing",
}


def _build_d3fend_attack_index(
    d3fend_graph: Graph,
    artifact_names: dict[URIRef, str],
) -> dict[str, list[str]]:
    """Extract official ATT&CK technique -> DigitalArtifact mappings from D3FEND OWL."""
    stop_labels = {"Offensive Technique", "ATTACK Enterprise Technique", "Thing"}

    def _collect_direct(node: URIRef) -> set[str]:
        found: set[str] = set()
        for pred, obj in d3fend_graph.predicate_objects(node):
            if pred == RDFS.subClassOf:
                if not isinstance(obj, URIRef):
                    some_val = d3fend_graph.value(obj, OWL.someValuesFrom)
                    if isinstance(some_val, URIRef) and some_val in artifact_names:
                        found.add(artifact_names[some_val])
                continue
            if pred != RDF.type and obj in artifact_names and (pred, RDF.type, OWL.ObjectProperty) in d3fend_graph:
                found.add(artifact_names[obj])
        return found

    attack_index: dict[str, list[str]] = {}
    for term, raw_tid in d3fend_graph.subject_objects(D3FEND["attack-id"]):
        if not isinstance(term, URIRef):
            continue
        tid = str(raw_tid).strip().upper()
        if not tid:
            continue
        arts = _collect_direct(term)
        if not arts:
            for parent in d3fend_graph.objects(term, RDFS.subClassOf):
                if not isinstance(parent, URIRef):
                    continue
                parent_label = str(d3fend_graph.value(parent, RDFS.label) or "").strip()
                if parent_label and parent_label not in stop_labels and not parent_label.endswith(" Technique"):
                    arts.update(_collect_direct(parent))
        if arts:
            attack_index[tid] = sorted(arts, key=str.casefold)
    return attack_index


def _build_pruned_artifact_vocabulary(
    d3fend_graph: Graph,
    artifact_classes: set[URIRef],
    artifact_names: dict[URIRef, str],
    protected_uris: set[URIRef],
) -> list[str]:
    """Prune D3FEND artifacts to dataset-defense targets + 1-hop subclasses + core types."""
    relevant: set[str] = {artifact_names[u] for u in protected_uris if u in artifact_names}
    if protected_uris:
        children: dict[URIRef, set[URIRef]] = {}
        for child, parent in d3fend_graph.subject_objects(RDFS.subClassOf):
            if isinstance(child, URIRef) and isinstance(parent, URIRef) and child in artifact_classes:
                children.setdefault(parent, set()).add(child)
        for uri in protected_uris:
            for child in children.get(uri, ()):
                if child in artifact_names:
                    relevant.add(artifact_names[child])
            for parent in d3fend_graph.objects(uri, RDFS.subClassOf):
                lbl = artifact_names.get(parent)
                if lbl and lbl.casefold() not in _GENERIC_ANCESTOR_LABELS:
                    relevant.add(lbl)
    # Include core concrete artifact labels when present in ontology (or fallback if none)
    core_labels = (
        "File",
        "Executable File",
        "Document File",
        "Directory",
        "Process",
        "Create Process",
        "Process Segment",
        "System Call",
        "Windows Registry Key",
        "Network Traffic",
        "User Account",
        "Credential",
        "Password",
        "Hardware Driver",
    )
    available_cf = {lbl.casefold(): lbl for lbl in artifact_names.values()}
    for core in core_labels:
        if core.casefold() in available_cf:
            relevant.add(available_cf[core.casefold()])
    if not relevant:
        relevant.update(artifact_names.values())
    return sorted(relevant, key=str.casefold)


PREDICATE_POLARITY_MAP: dict[str, str] = {
    # PREVENTIVE
    "blocks": "PREVENTIVE",
    "denies": "PREVENTIVE",
    "filters": "PREVENTIVE",
    "terminates": "PREVENTIVE",
    "evicts": "PREVENTIVE",
    "prevents": "PREVENTIVE",
    "quarantines": "PREVENTIVE",
    "disables": "PREVENTIVE",
    # RESTRICTIVE
    "restricts": "RESTRICTIVE",
    "hardens": "RESTRICTIVE",
    "encrypts": "RESTRICTIVE",
    "isolates": "RESTRICTIVE",
    "verifies": "RESTRICTIVE",
    "authenticates": "RESTRICTIVE",
    "authorizes": "RESTRICTIVE",
    "limits": "RESTRICTIVE",
    "strengthens": "RESTRICTIVE",
    "controls": "RESTRICTIVE",
    "validates": "RESTRICTIVE",
    "obfuscates": "RESTRICTIVE",
    # DETECTIVE
    "monitors": "DETECTIVE",
    "analyzes": "DETECTIVE",
    "evaluates": "DETECTIVE",
    "observes": "DETECTIVE",
    "records": "DETECTIVE",
    "detects": "DETECTIVE",
    "inspects": "DETECTIVE",
    "audits": "DETECTIVE",
    "identifies": "DETECTIVE",
    "tracks": "DETECTIVE",
    "measures": "DETECTIVE",
    # RECOVERY
    "restores": "RECOVERY",
    "backs up": "RECOVERY",
    "backs-up": "RECOVERY",
    "recovers": "RECOVERY",
    "rebuilds": "RECOVERY",
}

D3FEND_TACTIC_LABELS: frozenset[str] = frozenset({
    "Model", "Harden", "Detect", "Isolate", "Deceive", "Evict", "Restore"
})

DEFENSE_FALLBACK_METADATA: dict[str, dict[str, object]] = {
    "data backup": {
        "expected_tactic": "Restore",
        "expected_polarity": "RECOVERY",
        "target_artifacts": ["File", "Document File", "System Configuration Database"],
        "scope_note": (
            "Recovery control that restores files or system state after modification or "
            "encryption; does not prevent malware execution, credential theft, or exfiltration. "
            "Offline/immutable configuration is unverified."
        ),
    },
    "mandatory access control": {
        "expected_tactic": "Isolate",
        "expected_polarity": "RESTRICTIVE",
        "target_artifacts": ["File", "Process", "Executable File", "Windows Registry Key"],
        "scope_note": (
            "OS-enforced security labeling policy restricting process access to files, memory, "
            "and system objects beyond discretionary user permissions; scope depends on policy rules."
        ),
    },
    "registry access control": {
        "expected_tactic": "Harden",
        "expected_polarity": "RESTRICTIVE",
        "target_artifacts": ["Windows Registry Key", "Windows Registry Value"],
        "scope_note": (
            "Restricts read/write/delete permissions on Windows Registry keys and values, "
            "constraining registry-based persistence and configuration tampering."
        ),
    },
    "system policy restrictions": {
        "expected_tactic": "Harden",
        "expected_polarity": "RESTRICTIVE",
        "target_artifacts": ["Executable File", "Process", "Windows Registry Key", "System Call"],
        "scope_note": (
            "OS administrative policies (e.g., Group Policy, AppLocker/SRP, UAC/script policies) "
            "restricting execution or system modifications; exact enforced rules are unverified."
        ),
    },
}


def classify_predicate_polarity(predicate_label: str) -> str:
    """Classify a D3FEND object-property label into a deterministic polarity bucket."""
    norm = predicate_label.strip().lower().replace("_", " ").replace("-", " ")
    if norm in PREDICATE_POLARITY_MAP:
        return PREDICATE_POLARITY_MAP[norm]
    for key, polarity in PREDICATE_POLARITY_MAP.items():
        if norm.startswith(key):
            return polarity
    return "OTHER"


def _extract_d3fend_tactic(d3fend_graph: Graph, defense_uri: URIRef) -> str:
    """Resolve the top-level D3FEND tactic for a defense via ancestor and enables traversal."""
    found_tactics: set[str] = set()
    visited: set[URIRef] = set()
    queue: deque[URIRef] = deque([defense_uri])

    def _record_tactic_if_valid(target: object) -> None:
        if isinstance(target, URIRef):
            label = _preferred_label(d3fend_graph, target)
            if label and label in D3FEND_TACTIC_LABELS:
                found_tactics.add(label)

    while queue:
        current = queue.popleft()
        if current in visited:
            continue
        visited.add(current)

        _record_tactic_if_valid(current)

        for target in d3fend_graph.objects(current, D3FEND.enables):
            _record_tactic_if_valid(target)

        for parent in d3fend_graph.objects(current, RDFS.subClassOf):
            if isinstance(parent, URIRef):
                if parent not in visited:
                    queue.append(parent)
            else:
                if d3fend_graph.value(parent, OWL.onProperty) == D3FEND.enables:
                    for restriction_pred in (OWL.someValuesFrom, OWL.allValuesFrom, OWL.hasValue):
                        for target in d3fend_graph.objects(parent, restriction_pred):
                            _record_tactic_if_valid(target)

    if not found_tactics:
        return "UNKNOWN"
    return sorted(found_tactics)[0]


_DEFENSE_STOP_LABELS: frozenset[str] = (
    frozenset(
        {
            "Defensive Technique",
            "Cyber Technique",
            "Technique",
            "Plan",
            "D3FEND Core",
            "Thing",
        }
    )
    | D3FEND_TACTIC_LABELS
)


def _predicate_label(d3fend_graph: Graph, predicate: URIRef) -> str:
    label = next(iter(d3fend_graph.objects(predicate, RDFS.label)), None)
    return str(label or predicate).rsplit("#", 1)[-1].strip()


def _extract_defense_relationships(
    d3fend_graph: Graph,
    term: URIRef,
    artifact_names: dict[URIRef, str],
) -> list[tuple[URIRef, str, URIRef]]:
    """Collect (predicate_uri, predicate_label, artifact_uri) via direct, restriction, and parent links."""
    seen_pairs: set[tuple[str, URIRef]] = set()
    extracted: list[tuple[URIRef, str, URIRef]] = []
    visited: set[URIRef] = set()
    queue: deque[URIRef] = deque([term])

    def _record(predicate: URIRef, artifact_class: URIRef) -> None:
        if artifact_class not in artifact_names:
            return
        relation_name = _predicate_label(d3fend_graph, predicate)
        key = (relation_name, artifact_class)
        if key not in seen_pairs:
            seen_pairs.add(key)
            extracted.append((predicate, relation_name, artifact_class))

    while queue:
        node = queue.popleft()
        if node in visited:
            continue
        visited.add(node)

        for predicate, artifact_class in d3fend_graph.predicate_objects(node):
            if predicate in (RDF.type, RDFS.subClassOf) or artifact_class not in artifact_names:
                continue
            if not isinstance(predicate, URIRef) or not isinstance(artifact_class, URIRef):
                continue
            if (predicate, RDF.type, OWL.ObjectProperty) not in d3fend_graph:
                continue
            _record(predicate, artifact_class)

        for parent in d3fend_graph.objects(node, RDFS.subClassOf):
            if isinstance(parent, URIRef):
                if parent in visited or parent == OWL.Thing:
                    continue
                parent_label = _preferred_label(d3fend_graph, parent)
                if parent_label and parent_label in _DEFENSE_STOP_LABELS:
                    continue
                queue.append(parent)
            elif (parent, RDF.type, OWL.Restriction) in d3fend_graph:
                on_prop = d3fend_graph.value(parent, OWL.onProperty)
                if not isinstance(on_prop, URIRef) or on_prop in (RDF.type, RDFS.subClassOf):
                    continue
                for restriction_pred in (OWL.someValuesFrom, OWL.allValuesFrom):
                    for target in d3fend_graph.objects(parent, restriction_pred):
                        if isinstance(target, URIRef) and target in artifact_names:
                            _record(on_prop, target)

    return extracted


def ingest_d3fend(graph: Graph, source: str | Path | Graph = D3FEND_ONTOLOGY_URL) -> dict[str, Any]:
    """Merge D3FEND RDF and map exact defense labels and ATT&CK techniques to artifacts.

    Artifact membership follows only the ontology's asserted ``rdfs:subClassOf``
    hierarchy, ``owl:Restriction`` axioms, and technique-to-artifact object-property
    triples; no external OWL reasoner is invoked.
    """
    d3fend_graph = _load_d3fend_graph(source)
    graph += d3fend_graph
    version = next(d3fend_graph.objects(D3FEND_ONTOLOGY_URI, OWL.versionInfo), None)
    if version is not None:
        graph.add((RS.Ontology, RS.d3fendVersion, Literal(str(version))))

    artifact_classes = _artifact_classes(d3fend_graph)
    artifact_names: dict[URIRef, str] = {}
    for artifact_class in artifact_classes:
        label = _preferred_label(d3fend_graph, artifact_class)
        if label:
            artifact_names[artifact_class] = label
    _validate_tier2_labels(artifact_names)

    defense_index: dict[str, set[URIRef]] = {}
    for term, identifier in d3fend_graph.subject_objects(D3FEND["d3fend-id"]):
        if not isinstance(term, URIRef) or not str(identifier).startswith("D3-"):
            continue
        label = d3fend_graph.value(term, RDFS.label)
        if label is not None:
            defense_index.setdefault(str(label).strip(), set()).add(term)

    unresolved: list[str] = []
    ambiguous: list[str] = []
    mapped: list[str] = []
    protected_uris: set[URIRef] = set()
    local_defenses = list(graph.subjects(RDF.type, RS.DefensiveTechnique))
    for defense in local_defenses:
        defense_name = str(graph.value(defense, RDFS.label) or "").strip()
        if not defense_name:
            continue
        matches = defense_index.get(defense_name, set())
        if not matches:
            graph.set((defense, RS.d3fendLookupStatus, Literal("NOT_FOUND")))
            unresolved.append(defense_name)
            continue
        if len(matches) > 1:
            ambiguous.append(defense_name)
            continue

        term = next(iter(matches))
        graph.add((defense, OWL.sameAs, term))
        graph.set((defense, RS.d3fendLookupStatus, Literal("FOUND")))
        tactic = _extract_d3fend_tactic(d3fend_graph, term)
        graph.set((defense, RS.d3fendTactic, Literal(tactic)))
        d3fend_id = next(iter(d3fend_graph.objects(term, D3FEND["d3fend-id"])), None)
        if d3fend_id is not None:
            graph.set((defense, RS.d3fendId, Literal(str(d3fend_id))))
        for predicate, relation_name, artifact_class in _extract_defense_relationships(
            d3fend_graph, term, artifact_names
        ):
            protected_uris.add(artifact_class)
            artifact_name = artifact_names[artifact_class]
            artifact = _entity("artifact", artifact_name)
            graph.add((artifact, RDF.type, RS.DigitalArtifact))
            graph.add((artifact, RDFS.label, Literal(artifact_name)))
            graph.add((artifact, OWL.sameAs, artifact_class))
            graph.add((defense, RS.protectsArtifact, artifact))

            relation = _entity("relationship", f"{defense_name}:{relation_name}:{artifact_name}")
            graph.add((relation, RDF.type, RS.DefensiveRelationship))
            graph.add((relation, RS.name, Literal(relation_name)))
            graph.add((relation, RS.predicatePolarity, Literal(classify_predicate_polarity(relation_name))))
            graph.add((defense, RS.hasRelationship, relation))
            graph.add((relation, RS.relationshipAppliesToArtifact, artifact))
            graph.add((defense, predicate, artifact_class))
        mapped.append(defense_name)

    attack_artifact_index = _build_d3fend_attack_index(d3fend_graph, artifact_names)
    pruned_vocab = _build_pruned_artifact_vocabulary(
        d3fend_graph, artifact_classes, artifact_names, protected_uris
    )

    return {
        "mapped": sorted(set(mapped), key=str.casefold),
        "unresolved": sorted(set(unresolved), key=str.casefold),
        "ambiguous": sorted(set(ambiguous), key=str.casefold),
        "artifact_vocabulary": sorted(set(artifact_names.values()), key=str.casefold),
        "pruned_artifact_vocabulary": pruned_vocab,
        "attack_artifact_index": attack_artifact_index,
    }


def _single_object(graph: Graph, subject: URIRef, predicate: URIRef, description: str) -> URIRef:
    values = list(graph.objects(subject, predicate))
    if len(values) != 1 or not isinstance(values[0], URIRef):
        raise ValueError(f"Assessment must have exactly one {description}")
    return values[0]


def _object_labels(graph: Graph, subject: URIRef, predicate: URIRef) -> list[str]:
    return sorted({_resource_label(graph, value) for value in graph.objects(subject, predicate)}, key=str.casefold)


def _resource_label(graph: Graph, resource: URIRef) -> str:
    return str(graph.value(resource, RDFS.label) or graph.value(resource, RS.name) or resource).strip()


_ARTIFACT_SUBTYPES = {
    "executable file": "file",
    "executable script": "executable file",
    "shortcut file": "file",
    "windows shortcut file": "file",
    "shared library file": "file",
    "document file": "file",
    "directory": "file",
    "open file": "file",
    "create file": "file",
    "operating system file": "file",
    "process segment": "process",
    "create process": "process",
    "process tree": "process",
    "system call": "process",
    "local user account": "user account",
    "domain user account": "user account",
    "inbound network traffic": "network traffic",
    "outbound network traffic": "network traffic",
    "windows registry key": "system configuration database",
    "windows registry value": "system configuration database",
    "system configuration database record": "system configuration database",
    "system configuration file": "system configuration database",
    "password": "credential",
    "access token": "credential",
    "authentication token": "credential",
    # NOTE: 'authorization' is a D3FEND DefensiveAction, NOT a subtype of the
    # 'Resource Access' digital artifact. Do NOT map it here; doing so causes
    # behavioral-analytic defenses (analyzes Authorization) to falsely appear
    # to overlap with file-deletion / ransomware attacks targeting Resource Access.
    "hardware driver": "hardware device",
}

# Tier 2 deterministic Win32 API family -> canonical D3FEND DigitalArtifact labels.
# Grounded in Win32 API subsystem namespaces and mapped strictly to D3FEND classes.
_WIN32_API_ARTIFACT_RULES: tuple[tuple[tuple[str, ...], tuple[str, ...]], ...] = (
    (
        (
            "ntallocatevirtualmemory",
            "ntprotectvirtualmemory",
            "ntwritevirtualmemory",
            "virtualalloc",
            "virtualprotect",
            "writeprocessmemory",
            "createremotethread",
        ),
        ("Process Segment", "Allocate Memory"),
    ),
    (
        (
            "createfile",
            "ntcreatefile",
            "writefile",
            "ntwritefile",
            "movefile",
            "deletefile",
            "ntdeletefile",
            "openfile",
            "readfile",
            "copyfile",
            "findfile",
        ),
        ("File",),
    ),
    (
        (
            "regsetvalue",
            "regcreatekey",
            "regopenkey",
            "regqueryvalue",
            "regdelete",
            "ntsetvaluekey",
            "ntcreatekey",
            "ntopenkey",
        ),
        ("Windows Registry Key", "Windows Registry Value"),
    ),
    (
        ("createprocess", "ntcreateprocess", "shellexecute", "winexec"),
        ("Create Process", "Executable File"),
    ),
    (
        (
            "writeconsole",
            "setwindowshook",
            "ntdelayexecution",
            "lookupprivilegevalue",
            "getdiskfreespace",
            "globalmemorystatus",
            "getphysicallyinstalledsystemmemory",
            "deviceiocontrol",
        ),
        ("System Call", "Process"),
    ),
    (
        ("internetopen", "internetconnect", "httpsendrequest", "wsastartup", "wsasocket", "getaddrinfo"),
        ("Outbound Network Traffic", "Network Traffic"),
    ),
)


_WIN32_API_ACTION_TAG_RULES: tuple[tuple[tuple[str, ...], tuple[str, ...]], ...] = (
    (
        ("ntallocatevirtualmemory", "virtualalloc", "ntprotectvirtualmemory", "virtualprotect"),
        ("MEM_ALLOC_PROTECT",),
    ),
    (
        ("ntwritevirtualmemory", "writeprocessmemory", "createremotethread"),
        ("PROC_INJECT", "MEM_WRITE_REMOTE"),
    ),
    (
        ("createfile", "ntcreatefile", "writefile", "ntwritefile", "copyfile", "movefile"),
        ("FILE_WRITE",),
    ),
    (
        ("deletefile", "ntdeletefile"),
        ("FILE_DELETE",),
    ),
    (
        ("openfile", "readfile", "findfile"),
        ("FILE_READ",),
    ),
    (
        ("regsetvalue", "regcreatekey", "ntsetvaluekey", "ntcreatekey"),
        ("REG_WRITE",),
    ),
    (
        ("regdelete",),
        ("REG_DELETE",),
    ),
    (
        ("regopenkey", "regqueryvalue", "ntopenkey"),
        ("REG_READ",),
    ),
    (
        ("createprocess", "ntcreateprocess", "shellexecute", "winexec"),
        ("PROC_CREATE",),
    ),
    (
        ("internetopen", "internetconnect", "httpsendrequest", "wsastartup", "wsasocket", "getaddrinfo"),
        ("NET_OUTBOUND",),
    ),
    (
        ("setwindowshook",),
        ("HOOK_INSTALL",),
    ),
    (
        ("lookupprivilegevalue",),
        ("PRIV_CHECK_OR_ESCALATE",),
    ),
    (
        ("getdiskfreespace", "globalmemorystatus", "getphysicallyinstalledsystemmemory", "deviceiocontrol"),
        ("SYSTEM_RECON",),
    ),
    (
        ("ntdelayexecution",),
        ("EVASION_DELAY",),
    ),
    (
        ("writeconsole",),
        ("CONSOLE_OUTPUT",),
    ),
)


_LOGGER = logging.getLogger(__name__)

_TIER2_TRIGGER_STATIC_LABELS: tuple[str, ...] = (
    "System Call",
    "Shortcut File",
    "File",
    "Executable File",
    "Document File",
    "Windows Registry Key",
    "Process",
    "Create Process",
)


def _validate_tier2_labels(artifact_names: dict[URIRef, str]) -> list[str]:
    """Check all static Tier 2 artifact labels against D3FEND artifact_names and warn on mismatches."""
    valid_labels = set(artifact_names.values())
    static_labels = {
        label
        for _, labels in _WIN32_API_ARTIFACT_RULES
        for label in labels
    } | set(_TIER2_TRIGGER_STATIC_LABELS)
    unmatched = sorted((lbl for lbl in static_labels if lbl not in valid_labels), key=str.casefold)
    for label in unmatched:
        _LOGGER.warning("Tier 2 static artifact label %r not found in D3FEND artifact_names", label)
    return unmatched


def _signature_text_blob(signature_metadata: dict[str, Any]) -> str:
    return " ".join(
        [
            str(signature_metadata.get("name") or ""),
            str(signature_metadata.get("description") or ""),
            str(signature_metadata.get("detection_logic_summary") or ""),
            " ".join(str(c) for c in (signature_metadata.get("categories") or ())),
            json.dumps(signature_metadata.get("indicators") or ""),
        ]
    ).casefold()


def infer_tier2_action_tags(signature_metadata: dict[str, Any] | None) -> list[str]:
    """Deterministically infer fine-grained behavioral action tags from Cuckoo metadata."""
    if not signature_metadata:
        return []
    tags: set[str] = set()
    text_blob = _signature_text_blob(signature_metadata)

    monitored_apis = signature_metadata.get("monitored_apis") or ()
    if isinstance(monitored_apis, str):
        monitored_apis = [monitored_apis]
    for raw_api in monitored_apis:
        api = str(raw_api).strip().casefold()
        if not api:
            continue
        for prefixes, mapped_tags in _WIN32_API_ACTION_TAG_RULES:
            if any(api.startswith(prefix) or prefix in api for prefix in prefixes):
                tags.update(mapped_tags)
                if "MEM_ALLOC_PROTECT" in mapped_tags and (
                    "rwx" in text_blob or "page_execute_readwrite" in text_blob
                ):
                    tags.add("MEM_RWX")

    trigger_type = str(signature_metadata.get("trigger_type") or "").strip().casefold()
    if trigger_type == "file_indicator":
        if ".lnk" in text_blob or "shortcut" in text_blob:
            tags.update(("SHORTCUT_CREATE", "FILE_WRITE"))
        elif ".exe" in text_blob or "executable" in text_blob or "script" in text_blob or "appdata" in text_blob:
            tags.update(("EXEC_DROP", "FILE_WRITE"))
        elif ".doc" in text_blob or "office" in text_blob or "document" in text_blob:
            tags.update(("DOC_DROP", "FILE_WRITE"))
    elif trigger_type == "registry_indicator":
        tags.add("REG_MODIFY")
    elif trigger_type == "process_monitoring":
        tags.add("PROC_ACTIVITY")

    return sorted(tags)


def infer_tier2_api_trigger_artifacts(signature_metadata: dict[str, Any] | None) -> list[str]:
    """Deterministically infer D3FEND DigitalArtifacts from Cuckoo monitored APIs and trigger_type."""
    if not signature_metadata:
        return []
    artifacts: set[str] = set()

    monitored_apis = signature_metadata.get("monitored_apis") or ()
    if isinstance(monitored_apis, str):
        monitored_apis = [monitored_apis]
    for raw_api in monitored_apis:
        api = str(raw_api).strip().casefold()
        if not api:
            continue
        matched = False
        for prefixes, mapped_labels in _WIN32_API_ARTIFACT_RULES:
            if any(api.startswith(prefix) or prefix in api for prefix in prefixes):
                artifacts.update(mapped_labels)
                matched = True
        if not matched and (api.startswith("nt") or api.startswith("zw")):
            artifacts.add("System Call")

    trigger_type = str(signature_metadata.get("trigger_type") or "").strip().casefold()
    text_blob = _signature_text_blob(signature_metadata)

    if trigger_type == "file_indicator":
        if ".lnk" in text_blob or "shortcut" in text_blob:
            artifacts.update(("Shortcut File", "File"))
        elif ".exe" in text_blob or "executable" in text_blob or "script" in text_blob or "appdata" in text_blob:
            artifacts.update(("Executable File", "File"))
        elif ".doc" in text_blob or "office" in text_blob or "document" in text_blob:
            artifacts.update(("Document File", "File"))
        else:
            artifacts.add("File")
    elif trigger_type == "registry_indicator":
        artifacts.add("Windows Registry Key")
    elif trigger_type == "process_monitoring":
        artifacts.update(("Process", "Create Process"))

    return sorted(artifacts, key=str.casefold)


@dataclass(frozen=True)
class DeterministicArtifactResolution:
    """Structured Tier 1 (D3FEND ATT&CK) + Tier 2 (Win32 API/trigger) artifact resolution."""

    tier1_artifacts: list[str]
    tier2_artifacts: list[str]
    all_artifacts: list[str]
    action_tags: list[str]
    resolution_tier: str
    artifact_source: str


def resolve_deterministic_attack_artifacts(
    graph: Graph,
    signature_name: str,
    signature_metadata: dict[str, Any] | None = None,
    attack_artifact_index: dict[str, list[str]] | None = None,
) -> DeterministicArtifactResolution:
    """Resolve Tier 1 (D3FEND ATT&CK OWL) + Tier 2 (Win32 API / trigger_type) artifacts and action tags."""
    signature = _entity("signature", signature_name)
    technique_ids: set[str] = set()
    for tech in graph.objects(signature, RS.usesTechnique):
        label = _resource_label(graph, tech)
        technique_ids.update(tid.upper() for tid in re.findall(r"T\d{4}(?:\.\d{3})?", label))
    if signature_metadata:
        raw_ttp = signature_metadata.get("ttp")
        ttp_text = json.dumps(raw_ttp) if raw_ttp is not None else ""
        technique_ids.update(tid.upper() for tid in re.findall(r"T\d{4}(?:\.\d{3})?", ttp_text))

    if attack_artifact_index is None:
        artifact_names = {
            cls_uri: lbl
            for cls_uri in _artifact_classes(graph)
            if (lbl := _preferred_label(graph, cls_uri))
        }
        attack_artifact_index = _build_d3fend_attack_index(graph, artifact_names)

    tier1_set: set[str] = set()
    for tid in technique_ids:
        tier1_set.update(attack_artifact_index.get(tid, ()))

    tier1_artifacts = sorted(tier1_set, key=str.casefold)
    tier2_artifacts = infer_tier2_api_trigger_artifacts(signature_metadata)
    all_artifacts = sorted(set(tier1_artifacts) | set(tier2_artifacts), key=str.casefold)
    action_tags = infer_tier2_action_tags(signature_metadata)

    if tier1_artifacts and tier2_artifacts:
        resolution_tier = "TIER1_D3FEND_PLUS_TIER2_RULES"
        artifact_source = "MITRE_D3FEND_AND_WIN32_RULES"
    elif tier1_artifacts:
        resolution_tier = "TIER1_D3FEND_ATTACK_ONTOLOGY"
        artifact_source = "MITRE_D3FEND_ATTACK_ONTOLOGY"
    elif tier2_artifacts:
        resolution_tier = "TIER2_WIN32_API_TRIGGER_RULES"
        artifact_source = "WIN32_API_TRIGGER_RULES"
    else:
        resolution_tier = "NONE"
        artifact_source = "NONE"

    return DeterministicArtifactResolution(
        tier1_artifacts=tier1_artifacts,
        tier2_artifacts=tier2_artifacts,
        all_artifacts=all_artifacts,
        action_tags=action_tags,
        resolution_tier=resolution_tier,
        artifact_source=artifact_source,
    )


def _build_artifact_closure_map(graph: Graph, artifact_labels: set[str]) -> dict[str, set[str]]:
    """Compute non-generic rdfs:subClassOf ancestor closures for the given artifact labels."""
    if not artifact_labels:
        return {}
    label_to_uris: dict[str, set[URIRef]] = {}
    for raw_label in artifact_labels:
        cleaned = raw_label.strip()
        if not cleaned:
            continue
        cf = cleaned.casefold()
        uris: set[URIRef] = set()
        # Fast indexed lookups instead of scanning all 900+ D3FEND artifact classes per row
        local_art = _entity("artifact", cleaned)
        for target in graph.objects(local_art, OWL.sameAs):
            if isinstance(target, URIRef):
                uris.add(target)
        for subj in graph.subjects(RDFS.label, Literal(cleaned)):
            if isinstance(subj, URIRef):
                uris.add(subj)
        label_to_uris[cf] = uris

    closures: dict[str, set[str]] = {}
    for raw_label in artifact_labels:
        cf = raw_label.strip().casefold()
        if not cf:
            continue
        ancestors: set[str] = {cf}
        if cf in _ARTIFACT_SUBTYPES:
            ancestors.add(_ARTIFACT_SUBTYPES[cf])
        visited: set[URIRef] = set()
        stack = list(label_to_uris.get(cf, ()))
        while stack:
            cur = stack.pop()
            if cur in visited:
                continue
            visited.add(cur)
            lbl = _preferred_label(graph, cur)
            if lbl:
                cur_lbl = lbl.casefold()
                if cur_lbl not in _GENERIC_ANCESTOR_LABELS:
                    ancestors.add(cur_lbl)
                    if cur_lbl in _ARTIFACT_SUBTYPES:
                        ancestors.add(_ARTIFACT_SUBTYPES[cur_lbl])
            for parent in graph.objects(cur, RDFS.subClassOf):
                if isinstance(parent, URIRef):
                    stack.append(parent)
        closures[cf] = ancestors
    return closures


def _are_artifacts_related(
    attack_artifact: str,
    defense_artifact: str,
    closures: dict[str, set[str]] | None = None,
) -> bool:
    """Return True if attack artifact and defense artifact share direct or taxonomic overlap."""
    atk = attack_artifact.strip().casefold()
    dfn = defense_artifact.strip().casefold()
    if not atk or not dfn:
        return False
    if atk == dfn:
        return True
    if _ARTIFACT_SUBTYPES.get(atk) == dfn or _ARTIFACT_SUBTYPES.get(dfn) == atk:
        return True
    if closures:
        atk_anc = closures.get(atk, {atk})
        dfn_anc = closures.get(dfn, {dfn})
        # True ontological subsumption: attack artifact is a subclass of defense artifact
        # (e.g. Executable File ⊑ File) or defense artifact is a subclass of broad attack
        # artifact (e.g. Executable File ⊑ File). Sibling subclasses (Document File vs
        # Executable File sharing File) do NOT automatically match.
        if dfn in atk_anc or atk in dfn_anc:
            return True
    if (atk in dfn or dfn in atk) and not (
        ("document" in atk and "executable" in dfn)
        or ("document" in dfn and "executable" in atk)
        or ("directory" in atk and "executable" in dfn)
        or ("directory" in dfn and "executable" in atk)
    ):
        return True
    return False


def build_assessment_context(graph: Graph, assessment: URIRef) -> dict[str, object]:
    """Build auditable, asserted graph facts for one CSV attack-defense pairing."""
    if (assessment, RDF.type, RS.MitigationAssessment) not in graph:
        raise ValueError(f"Unknown mitigation assessment: {assessment}")

    signature = _single_object(graph, assessment, RS.assessesSignature, "signature")
    defense = _single_object(graph, assessment, RS.assessesDefense, "defense")
    tactics = _object_labels(graph, assessment, RS.assessesTactic)
    techniques = _object_labels(graph, assessment, RS.assessesOffensiveTechnique)
    if not tactics or not techniques:
        raise ValueError("Assessment must have at least one tactic and offensive technique")
    severity_resource = _single_object(graph, assessment, RS.assessmentHasInitialSeverity, "initial severity")
    initial_severity = graph.value(severity_resource, RS.severityValue)
    if initial_severity is None:
        raise ValueError("Assessment initial severity has no integer value")
    initial_severity_value = int(initial_severity)

    attack_artifacts = sorted(
        {_resource_label(graph, item) for item in graph.objects(signature, RS.targetsArtifact)},
        key=str.casefold,
    )
    raw_direct_artifacts = sorted(
        {_resource_label(graph, item) for item in graph.objects(signature, RS.directTargetsArtifact)},
        key=str.casefold,
    )
    technique_context_artifacts = sorted(
        {_resource_label(graph, item) for item in graph.objects(signature, RS.techniqueTargetsArtifact)},
        key=str.casefold,
    )
    if not raw_direct_artifacts and not technique_context_artifacts:
        direct_attack_artifacts = list(attack_artifacts)
    else:
        direct_attack_artifacts = raw_direct_artifacts

    defense_artifacts = sorted(
        {_resource_label(graph, item) for item in graph.objects(defense, RS.protectsArtifact)},
        key=str.casefold,
    )
    closures = _build_artifact_closure_map(
        graph,
        set(attack_artifacts)
        | set(direct_attack_artifacts)
        | set(technique_context_artifacts)
        | set(defense_artifacts),
    )
    direct_shared_artifacts = sorted(
        {
            name
            for name in direct_attack_artifacts
            if any(_are_artifacts_related(name, def_name, closures=closures) for def_name in defense_artifacts)
        },
        key=str.casefold,
    )
    direct_shared_cf = {name.casefold() for name in direct_shared_artifacts}
    technique_shared_artifacts = sorted(
        {
            name
            for name in technique_context_artifacts
            if name.casefold() not in direct_shared_cf
            and any(_are_artifacts_related(name, def_name, closures=closures) for def_name in defense_artifacts)
        },
        key=str.casefold,
    )
    shared_artifacts = sorted(
        set(direct_shared_artifacts) | set(technique_shared_artifacts),
        key=str.casefold,
    )

    raw_action_tags = graph.value(signature, RS.attackActionTags)
    attack_action_tags: list[str] = json.loads(str(raw_action_tags)) if raw_action_tags else []

    defense_name = _resource_label(graph, defense)
    d3fend_term = graph.value(defense, OWL.sameAs)
    d3fend_lookup_status = str(graph.value(defense, RS.d3fendLookupStatus) or ("FOUND" if d3fend_term else "NOT_FOUND"))
    assessment_source = "D3FEND_ONTOLOGY" if d3fend_lookup_status == "FOUND" else "DEFENSE_NAME_FALLBACK"
    definition = str(graph.value(d3fend_term, D3FEND.definition) or "") if d3fend_term else ""
    d3fend_id = str(
        graph.value(defense, RS.d3fendId)
        or (graph.value(d3fend_term, D3FEND["d3fend-id"]) if d3fend_term else "")
        or ""
    )
    fallback_control_profile = (
        DEFENSE_FALLBACK_METADATA.get(defense_name.casefold())
        if d3fend_lookup_status == "NOT_FOUND"
        else None
    )
    stored_tactic = str(graph.value(defense, RS.d3fendTactic) or "").strip()
    if stored_tactic:
        defense_d3fend_tactic = stored_tactic
    elif fallback_control_profile is not None:
        defense_d3fend_tactic = str(fallback_control_profile["expected_tactic"])
    else:
        defense_d3fend_tactic = "UNKNOWN"

    defense_relationships: list[dict[str, str]] = []
    for relation in graph.objects(defense, RS.hasRelationship):
        relationship_name = str(graph.value(relation, RS.name) or "").strip()
        polarity = str(
            graph.value(relation, RS.predicatePolarity)
            or classify_predicate_polarity(relationship_name)
        ).strip()
        for artifact in graph.objects(relation, RS.relationshipAppliesToArtifact):
            defense_relationships.append(
                {
                    "relationship": relationship_name,
                    "polarity": polarity,
                    "artifact": _resource_label(graph, artifact),
                }
            )
    defense_relationships.sort(key=lambda item: (item["artifact"].casefold(), item["relationship"].casefold()))

    if defense_relationships:
        defense_predicate_polarities = sorted(
            {rel["polarity"] for rel in defense_relationships if rel.get("polarity")}
        )
    elif fallback_control_profile is not None:
        defense_predicate_polarities = [str(fallback_control_profile["expected_polarity"])]
    else:
        defense_predicate_polarities = []

    ontology_paths: list[dict[str, str]] = []
    seen_paths: set[tuple[str, str, str]] = set()

    def _add_path(subj: str, pred: str, obj: str) -> None:
        key = (subj, pred, obj)
        if key not in seen_paths and len(ontology_paths) < 25:
            seen_paths.add(key)
            ontology_paths.append({"subject": subj, "predicate": pred, "object": obj})

    if defense_d3fend_tactic and defense_d3fend_tactic != "UNKNOWN":
        _add_path(defense_name, "tactic", defense_d3fend_tactic)

    for relation in defense_relationships:
        _add_path(
            defense_name,
            f"{relation['relationship']} [{relation['polarity']}]",
            relation["artifact"],
        )

    for atk_name in attack_artifacts:
        atk_cf = atk_name.casefold()
        atk_anc = closures.get(atk_cf, {atk_cf})
        for def_name in defense_artifacts:
            def_cf = def_name.casefold()
            if atk_cf == def_cf:
                continue
            if not _are_artifacts_related(atk_name, def_name, closures=closures):
                continue
            def_anc = closures.get(def_cf, {def_cf})
            if def_cf in atk_anc or _ARTIFACT_SUBTYPES.get(atk_cf) == def_cf:
                _add_path(atk_name, "subClassOf", def_name)
            elif atk_cf in def_anc or _ARTIFACT_SUBTYPES.get(def_cf) == atk_cf:
                _add_path(def_name, "subClassOf", atk_name)

    raw_json_meta = graph.value(signature, RS.signatureJsonMetadata)
    cuckoo_metadata = json.loads(str(raw_json_meta)) if raw_json_meta else None
    attack_artifact_tier = str(graph.value(signature, RS.artifactResolutionTier) or "")

    evidence_uncertainty_reasons: list[str] = []
    if d3fend_lookup_status != "FOUND":
        evidence_uncertainty_reasons.append(
            "Defense is not mapped in MITRE D3FEND 1.6.0 (evaluated via defense-name fallback)."
        )
    if cuckoo_metadata and cuckoo_metadata.get("metadata_quality") != "verified_from_source":
        metadata_quality = cuckoo_metadata.get("metadata_quality")
        raw_limitation = cuckoo_metadata.get("evidence_limitation")
        evidence_limitation = str(raw_limitation).strip().rstrip(".") if raw_limitation else "none specified"
        evidence_uncertainty_reasons.append(
            f"Cuckoo signature metadata quality is '{metadata_quality}' with limitations: {evidence_limitation}."
        )
    if attack_artifact_tier == "TIER3_EMPTY":
        evidence_uncertainty_reasons.append(
            "No concrete attack artifacts could be resolved across Tiers 1-3."
        )

    deployment_notes = (
        "Baseline evaluation assumption: assume the candidate defense is operationally deployed "
        "and functioning within its standard documented scope. Do NOT mark uncertainty=true solely "
        "because host-specific deployment configuration is absent from the input. Do NOT assume "
        "capabilities outside the defense's documented scope."
    )
    if d3fend_lookup_status != "FOUND":
        deployment_notes += (
            " This defense was NOT_FOUND in MITRE D3FEND 1.6.0; use the supplied fallback_control_profile "
            "(if present) and standard cybersecurity domain knowledge without inventing undocumented capabilities."
        )

    context: dict[str, object] = {
        "assessment_id": str(assessment),
        "signature_name": _resource_label(graph, signature),
        "signature_description": str(graph.value(signature, RS.signatureDescription) or ""),
        "attack_artifacts": attack_artifacts,
        "direct_attack_artifacts": direct_attack_artifacts,
        "technique_context_artifacts": technique_context_artifacts,
        "attack_action_tags": attack_action_tags,
        "attack_artifact_tier": attack_artifact_tier,
        "attack_artifact_source": str(graph.value(signature, RS.artifactSource) or ""),
        "techniques": techniques,
        "tactics": tactics,
        "initial_severity": initial_severity_value,
        "severity_scale": "Native Cuckoo signature severity scale (0 <= residual_severity <= initial_severity; not MAGIC 1-35)",
        "severity_rubric": {
            "0": "Eliminated / effectively mitigated: no meaningful remaining attack capability under assessment assumptions.",
            "1": "Low: minor, informational, or heavily constrained residual attack capability.",
            "2": "Medium: notable malicious, evasive, or suspicious capability remains.",
            "3": "High: severe malicious impact or direct compromise capability remains.",
            "4+": "Critical: extreme/systemic malicious capability remains.",
        },
        "defense_name": defense_name,
        "defense_d3fend_id": d3fend_id,
        "defense_d3fend_tactic": defense_d3fend_tactic,
        "d3fend_lookup_status": d3fend_lookup_status,
        "assessment_source": assessment_source,
        "defense_artifacts": defense_artifacts,
        "defense_relationships": defense_relationships,
        "defense_predicate_polarities": defense_predicate_polarities,
        "fallback_control_profile": fallback_control_profile,
        "defense_definition": definition,
        "shared_artifacts": shared_artifacts,
        "direct_shared_artifacts": direct_shared_artifacts,
        "technique_shared_artifacts": technique_shared_artifacts,
        "evidence_uncertainty_reasons": evidence_uncertainty_reasons,
        "deployment_context": deployment_notes,
        "ontology_paths": ontology_paths,
    }
    if cuckoo_metadata is not None:
        context["cuckoo_metadata"] = cuckoo_metadata
    return context
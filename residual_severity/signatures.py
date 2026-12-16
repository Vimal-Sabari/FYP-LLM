"""Cuckoo signature metadata extraction and validation from cuckoo_signatures.json."""

from __future__ import annotations

import json
import logging
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

_LOGGER = logging.getLogger(__name__)


@dataclass(frozen=True)
class SignatureInfo:
    name: str
    description: str
    severity: int | None
    categories: tuple[str, ...]
    ttp: tuple[str, ...] | str | dict[str, Any] | None
    monitored_apis: tuple[str, ...]
    trigger_type: str | None
    detection_logic_summary: str | None
    indicators: dict[str, Any] | tuple[str, ...] | None
    source_file: str | None
    metadata_quality: str = "verified_from_source"
    evidence_limitation: str | None = None
    is_ambiguous: bool = False
    candidate_records: tuple[dict[str, Any], ...] = ()

    def to_prompt_dict(self) -> dict[str, Any]:
        """Return the signature metadata dictionary sent to the artifact inference model."""
        payload: dict[str, Any] = {
            "name": self.name,
            "description": self.description,
            "severity": self.severity,
            "categories": list(self.categories),
            "ttp": self.ttp if not isinstance(self.ttp, tuple) else list(self.ttp),
            "monitored_apis": list(self.monitored_apis),
            "trigger_type": self.trigger_type,
            "detection_logic_summary": self.detection_logic_summary,
            "indicators": (
                list(self.indicators)
                if isinstance(self.indicators, tuple)
                else self.indicators
            ),
            "source_file": self.source_file,
            "metadata_quality": self.metadata_quality,
        }
        if self.evidence_limitation:
            payload["evidence_limitation"] = self.evidence_limitation
        if self.is_ambiguous:
            payload["is_ambiguous"] = True
            payload["candidate_records"] = [dict(c) for c in self.candidate_records]
        return payload


def _normalize_list_field(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        cleaned = value.strip()
        if not cleaned:
            return []
        if (cleaned.startswith('"') and cleaned.endswith('"')) or (
            cleaned.startswith("'") and cleaned.endswith("'")
        ):
            cleaned = cleaned[1:-1].strip()
        return [part.strip(' "\'') for part in cleaned.split(",") if part.strip(' "\'')]
    if isinstance(value, (list, tuple, set)):
        items: list[str] = []
        for entry in value:
            items.extend(_normalize_list_field(entry))
        return items
    return [str(value).strip()] if str(value).strip() else []


def _normalize_severity(value: Any) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip():
        try:
            return int(value.strip())
        except ValueError:
            return None
    return None


def _normalize_metadata_record(record: dict[str, Any], fallback_name: str | None = None) -> dict[str, Any]:
    name = str(record.get("name") or fallback_name or "").strip()
    if not name:
        raise ValueError("Cuckoo signature metadata record is missing 'name'")

    normalized: dict[str, Any] = {"name": name}
    description = (
        record.get("description")
        if record.get("description") is not None
        else record.get("desc")
    )
    normalized["description"] = str(description).strip() if description is not None else ""

    severity = _normalize_severity(
        record.get("severity") if record.get("severity") is not None else record.get("sev")
    )
    normalized["severity"] = severity

    categories = _normalize_list_field(
        record.get("categories") if record.get("categories") is not None else record.get("cat")
    )
    normalized["categories"] = categories

    ttp = record.get("ttp") if record.get("ttp") is not None else record.get("ttps")
    if isinstance(ttp, dict):
        normalized["ttp"] = ttp
    elif isinstance(ttp, (list, tuple, set)):
        normalized["ttp"] = _normalize_list_field(ttp)
    elif isinstance(ttp, str) and ttp.strip():
        parts = _normalize_list_field(ttp)
        normalized["ttp"] = parts if len(parts) > 1 else ttp.strip()
    else:
        normalized["ttp"] = []

    monitored_apis = _normalize_list_field(
        record.get("monitored_apis")
        if record.get("monitored_apis") is not None
        else (
            record.get("filter_apinames")
            if record.get("filter_apinames") is not None
            else record.get("apis")
        )
    )
    normalized["monitored_apis"] = monitored_apis

    trigger_type = record.get("trigger_type")
    normalized["trigger_type"] = str(trigger_type).strip() if trigger_type else None

    detection_logic = (
        record.get("detection_logic_summary")
        if record.get("detection_logic_summary") is not None
        else (
            record.get("detection_logic")
            if record.get("detection_logic") is not None
            else record.get("logic_summary")
        )
    )
    normalized["detection_logic_summary"] = (
        str(detection_logic).strip() if detection_logic else None
    )

    indicators = record.get("indicators")
    if isinstance(indicators, dict):
        normalized["indicators"] = indicators
    elif isinstance(indicators, (list, tuple, set)):
        normalized["indicators"] = _normalize_list_field(indicators)
    elif isinstance(indicators, str) and indicators.strip():
        normalized["indicators"] = _normalize_list_field(indicators)
    else:
        normalized["indicators"] = None

    source_file = (
        record.get("source_file")
        if record.get("source_file") is not None
        else record.get("file")
    )
    normalized["source_file"] = str(source_file).strip() if source_file else None

    if record.get("metadata_quality"):
        normalized["metadata_quality"] = str(record["metadata_quality"]).strip()

    return normalized


def _parse_signature_index(path: Path) -> dict[str, list[dict[str, Any]]]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    records: list[tuple[str | None, dict[str, Any]]] = []
    if isinstance(raw, list):
        for item in raw:
            if isinstance(item, dict):
                records.append((None, item))
    elif isinstance(raw, dict):
        if isinstance(raw.get("signatures"), list):
            for item in raw["signatures"]:
                if isinstance(item, dict):
                    records.append((None, item))
        else:
            for key, value in raw.items():
                if isinstance(value, dict):
                    records.append((str(key), value))
                elif isinstance(value, list):
                    for item in value:
                        if isinstance(item, dict):
                            records.append((str(key), item))
    else:
        raise ValueError(f"Unsupported JSON structure in {path}")

    index: dict[str, list[dict[str, Any]]] = {}
    for fallback_name, item in records:
        normalized = _normalize_metadata_record(item, fallback_name=fallback_name)
        index.setdefault(normalized["name"], []).append(normalized)
    return index


def _build_signature_info(
    name: str,
    candidates: list[dict[str, Any]],
    disambiguation_map: dict[str, str] | None,
    *,
    is_override: bool = False,
) -> tuple[SignatureInfo, bool]:
    selected_record: dict[str, Any] | None = None
    is_ambiguous = False

    if len(candidates) == 1:
        selected_record = candidates[0]
    else:
        preferred_file = (disambiguation_map or {}).get(name)
        if preferred_file:
            matched = [
                c for c in candidates
                if c.get("source_file") and (
                    preferred_file.casefold() in c["source_file"].casefold()
                    or c["source_file"].casefold().endswith(preferred_file.casefold())
                )
            ]
            if len(matched) == 1:
                selected_record = matched[0]

        if selected_record is None:
            is_ambiguous = True
            selected_record = {
                "name": name,
                "description": f"Ambiguous signature name matching {len(candidates)} records in cuckoo_signatures.json.",
                "severity": None,
                "categories": [],
                "ttp": [],
                "monitored_apis": [],
                "trigger_type": None,
                "detection_logic_summary": None,
                "indicators": None,
                "source_file": None,
            }

    limitations: list[str] = []
    if is_ambiguous:
        limitations.append(f"Ambiguous: {len(candidates)} candidate records found without unambiguous disambiguation.")
        quality = "needs_manual_review"
    else:
        if not selected_record.get("description"):
            limitations.append("Description missing from signature metadata.")
        if not selected_record.get("monitored_apis"):
            limitations.append("Monitored API filters not specified in metadata.")
        if not selected_record.get("detection_logic_summary"):
            limitations.append("Detection logic summary not provided.")
        if not selected_record.get("indicators"):
            limitations.append("No specific behavioral indicators recorded.")
        if is_override:
            explicit_quality = selected_record.get("metadata_quality")
            if explicit_quality:
                quality = str(explicit_quality)
            else:
                quality = "curated_override"
                limitations.append("Loaded from --signature-overrides rather than primary cuckoo_signatures.json")
        else:
            quality = "partially_interpreted" if limitations else "verified_from_source"

    limitation_str = "; ".join(limitations) if limitations else None

    info = SignatureInfo(
        name=name,
        description=selected_record.get("description") or "",
        severity=selected_record.get("severity"),
        categories=tuple(selected_record.get("categories") or ()),
        ttp=(
            tuple(selected_record["ttp"])
            if isinstance(selected_record.get("ttp"), list)
            else selected_record.get("ttp")
        ),
        monitored_apis=tuple(selected_record.get("monitored_apis") or ()),
        trigger_type=selected_record.get("trigger_type"),
        detection_logic_summary=selected_record.get("detection_logic_summary"),
        indicators=(
            tuple(selected_record["indicators"])
            if isinstance(selected_record.get("indicators"), list)
            else selected_record.get("indicators")
        ),
        source_file=selected_record.get("source_file"),
        metadata_quality=quality,
        evidence_limitation=limitation_str,
        is_ambiguous=is_ambiguous,
        candidate_records=tuple(candidates) if is_ambiguous else (),
    )
    return info, is_ambiguous


def load_cuckoo_signatures_from_json(
    json_path: str | Path,
    required_names: set[str] | None = None,
    allow_missing: bool = True,
    disambiguation_map: dict[str, str] | None = None,
    overrides_path: str | Path | None = None,
) -> tuple[dict[str, SignatureInfo], list[str]]:
    """Load signature metadata directly from cuckoo_signatures.json without inspecting Python code.

    Returns:
        (signatures_dict, list_of_ambiguous_names)
    """
    path = Path(json_path)
    if not path.is_file():
        raise FileNotFoundError(f"Cuckoo metadata JSON file not found: {path}")

    index = _parse_signature_index(path)
    override_names: set[str] = set()
    if overrides_path is not None:
        override_file = Path(overrides_path)
        if override_file.is_file():
            override_index = _parse_signature_index(override_file)
            for name, override_candidates in override_index.items():
                if name in index:
                    _LOGGER.info(
                        "Skipping override for %r because it already exists in primary %s",
                        name,
                        path.name,
                    )
                    continue
                index[name] = override_candidates
                override_names.add(name)

    target_names = set(index.keys()) if required_names is None else set(required_names)
    signatures: dict[str, SignatureInfo] = {}
    ambiguous_names: list[str] = []

    for name in sorted(target_names, key=str.casefold):
        candidates = index.get(name, [])
        if not candidates:
            continue
        info, is_ambiguous = _build_signature_info(
            name,
            candidates,
            disambiguation_map,
            is_override=name in override_names,
        )
        if is_ambiguous:
            ambiguous_names.append(name)
        signatures[name] = info

    if required_names is not None and not allow_missing:
        missing = required_names.difference(signatures)
        if missing:
            raise ValueError(f"No Cuckoo signature metadata found for: {', '.join(sorted(missing))}")

    return signatures, sorted(ambiguous_names, key=str.casefold)

# Ontology-Guided Residual Severity

This package estimates residual severity from Cuckoo behavioral signatures using metadata retrieved exclusively from `cuckoo_signatures.json` and MITRE D3FEND ontology facts using a locally running **MiST-8B** model. RDFLib stores the ontology and graph; no HermiT, ELK, Pellet, SWRL, or other semantic reasoner is used. The default ontology source is pinned to D3FEND 1.6.0; use `--d3fend` to select another release or a local `.owl`/`.ttl` file.

## Workflow

1. Read `DATA.csv` and create one `MitigationAssessment` for every attack-defense row (`one row = one signature–defense assessment`). Multiple tactics and ATT&CK techniques in a cell become separate entities. `Initial_Severity` is preserved on its native Cuckoo severity scale (not MAGIC 1–35).
2. Retrieve Cuckoo signature metadata exclusively from `cuckoo_signatures.json` (`--cuckoo-metadata`). Fields include signature name, description, severity, categories, TTP metadata, monitored API filters, trigger type, detection logic summary, indicators, and source file metadata. No signature code is imported or executed, and no AST parsing is performed. Duplicate signature names are disambiguated by source metadata or flagged as ambiguous rather than guessed; missing/generic metadata is explicitly flagged with evidence limitations.
3. Load the official D3FEND OWL/TTL data and match `Defenses` values against canonical `rdfs:label` values:
   - Defenses resolved in D3FEND are labeled with `D3FEND_Lookup_Status = "FOUND"` and `Assessment_Source = "D3FEND_ONTOLOGY"`.
   - Defenses not present in D3FEND (e.g. *Data Backup*, *System Policy Restrictions*) are **never skipped or assigned `NOT_FOUND_IN_D3FEND` as residual severity**. They are labeled with `D3FEND_Lookup_Status = "NOT_FOUND"` and `Assessment_Source = "DEFENSE_NAME_FALLBACK"`.
4. Give local **MiST-8B** a single pairwise assessment prompt per row containing the Cuckoo JSON metadata, ATT&CK context, native `Initial_Severity`, and D3FEND ontology facts (or fallback defense name):
   - For `FOUND` defenses: official D3FEND identifier, definition, defensive relationships, and defense artifacts.
   - For `NOT_FOUND` defenses: defense name, reliable cybersecurity domain knowledge, observed attack behavior, and relevant techniques. The model evaluates plausible mitigation, sets `"uncertainty": true` if the mechanism is ambiguous, and estimates residual severity on the same native Cuckoo scale ($0 \le \text{RS} \le \text{Initial\_Severity}$).
5. Output validation, atomic RDF graph checkpointing, and summary CSV export.

## Setup

```powershell
python -m pip install -r requirements.txt
```

Configure the local MiST-8B endpoint and model (defaults shown):

```powershell
$env:MIST_BASE_URL = "http://localhost:11434"   # Ollama (/api/chat) or OpenAI-compatible .../v1
$env:MIST_MODEL = "mist-8b"
# Optional:
# $env:MIST_MODEL_PATH = "path/or/model-id"
# $env:MIST_REQUEST_TIMEOUT = "180"
```

## Run

From the workspace root:

```powershell
python -m residual_severity
```

Or specify paths and MiST-8B options explicitly:

```powershell
python -m residual_severity `
  --csv .\DATA.csv `
  --cuckoo-metadata .\cuckoo_signatures.json `
  --d3fend .\data\d3fend.ttl `
  --endpoint http://localhost:11434 `
  --model mist-8b `
  --output .\output\residual_severity.ttl
```

The first remote D3FEND run downloads the pinned ontology (30s timeout) and caches it under `output/cache`. The pipeline checkpoints the Turtle graph after each completed inference and exports `<output>_summary.csv` via `export_summary.py`.

After an interruption, continue with:

```powershell
python -m residual_severity --resume
```

`--resume` reuses prior model results only when the CSV hash, `cuckoo_signatures.json` hash, prompt version, pipeline cache version, MiST-8B model/endpoint, D3FEND version, and per-signature evidence fingerprints all match.

A project-level curated metadata fallback is available at `cuckoo_signature_overrides.json` for missing signature names. It is used only when the primary metadata source has no matching record and is marked as curated override evidence.

## Summary CSV Output Columns

The exported `output/residual_severity_summary.csv` includes:
- `CSV_Row`: Original row number in `DATA.csv`.
- `Signature`: Cuckoo signature name.
- `Defense`: Exact defense name from input.
- `D3FEND_ID`: MITRE D3FEND ID (e.g. `D3-EA`) or empty if unresolved.
- `D3FEND_Lookup_Status`: `FOUND` or `NOT_FOUND`.
- `Assessment_Source`: `D3FEND_ONTOLOGY` or `DEFENSE_NAME_FALLBACK`.
- `Initial_Severity`: Native Cuckoo initial severity.
- `Residual_Severity`: Integer estimated severity ($0 \le \text{RS} \le \text{Initial\_Severity}$).
- `Status`: Evaluation status (`ASSESSED` or `SKIPPED` only if signature itself is missing).
- `Uncertainty`: Boolean (`True`/`False`) indicating whether mechanism ambiguity was flagged.
- `Remaining_Attack_Capability`: Structured summary of unaffected attack capabilities.
- `Reasoning`: Chain-of-thought justification for the score.

## Tests

```powershell
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

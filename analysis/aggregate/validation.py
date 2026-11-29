"""Structural and cross-file validation for manifest/packet-analysis pairs."""
from __future__ import annotations
import json
from pathlib import Path


def _schema_errors(value, schema, path="$", errors=None):
    errors = errors if errors is not None else []
    if not isinstance(value, dict): errors.append(f"{path}: expected object"); return errors
    for key in schema.get("required", []):
        if key not in value: errors.append(f"{path}: missing required key {key}")
    for key, rule in schema.get("properties", {}).items():
        if key not in value: continue
        v = value[key]; typ = rule.get("type")
        if typ == "object" and not isinstance(v, dict): errors.append(f"{path}.{key}: expected object")
        if typ == "array" and not isinstance(v, list): errors.append(f"{path}.{key}: expected array")
        if "enum" in rule and v not in rule["enum"]: errors.append(f"{path}.{key}: invalid value {v!r}")
        if "const" in rule and v != rule["const"]: errors.append(f"{path}.{key}: expected {rule['const']!r}")
        if typ == "object" and isinstance(v, dict): _schema_errors(v, rule, f"{path}.{key}", errors)
    return errors


def validate_run(run_dir: str | Path, manifest: dict, analysis: dict) -> list[str]:
    folder = Path(run_dir); errors = []
    schema_dir = Path(__file__).resolve().parents[1] / "schemas"
    for value, filename in ((manifest, "run_manifest.schema.json"), (analysis, "packet_analysis.schema.json")):
        try: schema = json.loads((schema_dir / filename).read_text(encoding="utf-8"))
        except OSError: continue
        errors.extend(_schema_errors(value, schema, filename))
    if manifest.get("run_id") and manifest["run_id"] != folder.name:
        errors.append("run_id_does_not_match_folder")
    if analysis.get("run_id") and manifest.get("run_id") and analysis["run_id"] != manifest["run_id"]:
        errors.append("manifest_analysis_run_id_mismatch")
    tcp = analysis.get("tcp", {})
    mapping = analysis.get("mapping", {})
    obs = tcp.get("observations")
    mapped, unmapped = mapping.get("mapped_retransmissions"), mapping.get("unmapped_retransmissions")
    if isinstance(obs, list) and isinstance(mapped, list) and isinstance(unmapped, list):
        mapped_ids = {x.get("retransmission_packet_number") for x in mapped}
        unmapped_ids = {x.get("retransmission_packet_number") for x in unmapped}
        if len(mapped_ids | unmapped_ids) > len(obs): errors.append("mapping_count_exceeds_retransmission_observations")
    return errors

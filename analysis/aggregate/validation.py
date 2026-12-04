"""JSON-Schema and cross-file validation for run evidence."""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError


def _format_path(path) -> str:
    result = "$"
    for part in path:
        result += f"[{part}]" if isinstance(part, int) else f".{part}"
    return result


def _schema_errors(value: Any, schema: dict, path: str = "$", errors=None):
    """Compatibility wrapper using the actual Draft 2020-12 validator."""
    collected = errors if errors is not None else []
    try:
        Draft202012Validator.check_schema(schema)
        validator = Draft202012Validator(schema)
        for error in validator.iter_errors(value):
            collected.append(f"{path}{_format_path(error.absolute_path)[1:]}: {error.message}")
    except SchemaError as exc:
        collected.append(f"invalid_schema:{exc.message}")
    return collected


def _packet_key(item: dict) -> tuple | None:
    """Return the common identity for an observation or mapping record."""
    if not isinstance(item, dict):
        return None
    packet_number = item.get("packet_number")
    if packet_number is None:
        packet_number = item.get("retransmission_packet_number")
    flow_id = item.get("flow_id")
    direction = item.get("direction")
    if isinstance(flow_id, bool) or not isinstance(flow_id, int):
        return None
    if direction not in ("client_to_server", "server_to_client"):
        return None
    if isinstance(packet_number, bool) or not isinstance(packet_number, int):
        return None
    return flow_id, direction, packet_number


def _mapping_partition_errors(observations, mapped, unmapped) -> list[str]:
    errors = []
    collections = (
        ("tcp_observation", observations),
        ("mapped_packet", mapped),
        ("unmapped_packet", unmapped),
    )
    keys = {}
    for label, items in collections:
        identities = [_packet_key(item) for item in items]
        if any(key is None for key in identities):
            errors.append(f"{label}_missing_or_invalid_identity")
        valid = [key for key in identities if key is not None]
        counts = Counter(valid)
        if any(count > 1 for count in counts.values()):
            errors.append(f"duplicate_{label}_identity")
        keys[label] = counts

    observed = keys["tcp_observation"]
    mapped_counts = keys["mapped_packet"]
    unmapped_counts = keys["unmapped_packet"]
    if mapped_counts & unmapped_counts:
        errors.append("packet_classified_as_both_mapped_and_unmapped")
    if mapped_counts + unmapped_counts != observed:
        errors.append("mapping_does_not_partition_all_retransmission_observations")

    for item in mapped:
        if isinstance(item, dict) and not isinstance(item.get("mappings"), list):
            errors.append("mapped_record_mappings_not_array")
        elif isinstance(item, dict) and not item.get("mappings"):
            errors.append("mapped_record_has_no_mappings")
    for item in unmapped:
        if isinstance(item, dict) and item.get("mapping_status") != "unmapped":
            errors.append("unmapped_record_has_invalid_status")
    return errors


def _load_schema(filename: str, errors: list[str]) -> dict | None:
    schema_path = Path(__file__).resolve().parents[1] / "schemas" / filename
    try:
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(schema)
        return schema
    except (OSError, json.JSONDecodeError, SchemaError) as exc:
        errors.append(f"schema_unavailable_or_invalid:{filename}:{exc}")
        return None


def validate_manifest(run_dir: str | Path, manifest: dict) -> list[str]:
    """Validate the manifest independently, including when packet analysis is absent."""
    folder = Path(run_dir)
    errors: list[str] = []
    schema = _load_schema("run_manifest.schema.json", errors)
    if schema is not None:
        errors.extend(_schema_errors(manifest, schema, "run_manifest.schema.json"))
    if not isinstance(manifest, dict):
        return errors + ["manifest_not_object"]
    if manifest.get("run_id") != folder.name:
        errors.append("run_id_does_not_match_folder")
    return errors


def validate_run(run_dir: str | Path, manifest: dict, analysis: dict) -> list[str]:
    folder = Path(run_dir)
    errors = validate_manifest(folder, manifest)

    schema = _load_schema("packet_analysis.schema.json", errors)
    if schema is not None:
        errors.extend(_schema_errors(analysis, schema, "packet_analysis.schema.json"))

    if not isinstance(manifest, dict) or not isinstance(analysis, dict):
        return errors + ["manifest_or_analysis_not_object"]

    if analysis.get("run_id") != manifest.get("run_id"):
        errors.append("manifest_analysis_run_id_mismatch")

    tcp = analysis.get("tcp")
    mapping = analysis.get("mapping")
    if not isinstance(tcp, dict) or not isinstance(mapping, dict):
        return errors + ["tcp_or_mapping_not_object"]

    observations = tcp.get("observations")
    mapped = mapping.get("mapped_retransmissions")
    unmapped = mapping.get("unmapped_retransmissions")
    if not isinstance(observations, list):
        errors.append("tcp_observations_not_array")
    if not isinstance(mapped, list) or not isinstance(unmapped, list):
        errors.append("mapping_classification_not_arrays")
    if isinstance(observations, list) and isinstance(mapped, list) and isinstance(unmapped, list):
        errors.extend(_mapping_partition_errors(observations, mapped, unmapped))
        declared_count = tcp.get("retransmission_count")
        if isinstance(declared_count, int) and not isinstance(declared_count, bool) and declared_count != len(observations):
            errors.append("tcp_retransmission_count_mismatch")

    return errors

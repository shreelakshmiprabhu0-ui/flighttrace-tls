"""Discover and load FlightTrace runs from one or more experiment roots."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Iterable


def _normalise_roots(run_roots: str | Path | Iterable[str | Path]) -> list[Path]:
    roots = [Path(run_roots)] if isinstance(run_roots, (str, Path)) else [Path(root) for root in run_roots]
    if not roots:
        raise ValueError("At least one run root must be supplied.")
    for root in roots:
        if not root.exists():
            raise FileNotFoundError(root)
        if not root.is_dir():
            raise NotADirectoryError(root)
    return roots


def _dataset_name(root: Path) -> str:
    return {"final_primary": "primary", "final_directional": "directional"}.get(root.name, root.name)


def discover_runs(run_root: str | Path, experiment_ids: Iterable[str] | None = None) -> list[Path]:
    """Return candidate run directories, including broken/missing manifests.

    Invalid candidates are retained so they appear as exclusions in the run
    inventory instead of silently disappearing from the audit trail.
    """
    root = Path(run_root)
    if not root.exists():
        raise FileNotFoundError(root)
    allowed = {str(value) for value in (experiment_ids or [])}
    runs = []
    for folder in sorted(p for p in root.iterdir() if p.is_dir() and not p.name.startswith("_")):
        manifest_path = folder / "run_manifest.json"
        if not manifest_path.is_file():
            runs.append(folder)
            continue
        try:
            data = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            runs.append(folder)
            continue
        config = data.get("config") if isinstance(data, dict) else None
        experiment_id = config.get("experiment_id") if isinstance(config, dict) else None
        # Keep malformed/missing IDs visible so an explicit filter can record
        # them as exclusions. Known non-matching IDs are outside this selection.
        if allowed and experiment_id is not None and str(experiment_id) not in allowed:
            continue
        runs.append(folder)
    return runs


def load_run(run_dir: str | Path) -> dict:
    folder = Path(run_dir)
    result = {"run_dir": folder, "manifest": None, "analysis": None, "errors": []}
    for key, filename in (("manifest", "run_manifest.json"), ("analysis", "packet_analysis.json")):
        path = folder / filename
        if not path.is_file():
            result["errors"].append(f"missing_{filename}")
            continue
        try:
            result[key] = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(result[key], dict):
                result[key] = None
                result["errors"].append(f"invalid_{filename}: expected JSON object")
        except (OSError, json.JSONDecodeError) as exc:
            result["errors"].append(f"invalid_{filename}: {exc}")
    return result


def build_dataset(run_root, output_dir, experiment_ids=None,
                  keep_gate_failed=False, keep_environment_failed=False) -> dict:
    """Aggregate runs; structural errors are fatal, not warning-only inclusions."""
    from .validation import validate_run
    from .metrics import extract_metrics
    import pandas as pd

    roots = _normalise_roots(run_root)
    allowed_experiment_ids = {str(value) for value in (experiment_ids or [])}
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    rows, inventory, warnings = [], [], []

    for root in roots:
        dataset = _dataset_name(root)
        for folder in discover_runs(root, allowed_experiment_ids):
            loaded = load_run(folder)
            manifest, analysis = loaded["manifest"], loaded["analysis"]
            errors = list(loaded["errors"])
            if manifest is not None and analysis is not None:
                errors.extend(validate_run(folder, manifest, analysis))

            status = (manifest or {}).get("status")
            environment = (manifest or {}).get("environment_quality") or {}
            tls_validation = (manifest or {}).get("tls_validation") or {}
            if not isinstance(environment, dict):
                environment = {}
            if not isinstance(tls_validation, dict):
                tls_validation = {}
            run_id = (manifest or {}).get("run_id") or folder.name
            config = (manifest or {}).get("config") or {}
            experiment_id = config.get("experiment_id") if isinstance(config, dict) else None

            if manifest is None:
                disposition = "excluded_invalid_manifest"
            elif analysis is None:
                disposition = "excluded_missing_or_invalid_analysis"
            elif errors:
                disposition = "excluded_structural_validation"
            elif allowed_experiment_ids and experiment_id is None:
                disposition = "excluded_missing_experiment_id_for_filter"
            elif status != "completed":
                disposition = f"excluded_status_{status or 'unknown'}"
            elif environment.get("netem_applied_after_quality_check") is not True:
                disposition = "excluded_netem_order_gate"
            elif environment.get("passed") is not True and not keep_environment_failed:
                disposition = "excluded_environment_gate"
            elif tls_validation.get("validation_passed") is not True and not keep_gate_failed:
                disposition = "excluded_tls_validation"
            else:
                env_override = environment.get("passed") is not True
                tls_override = tls_validation.get("validation_passed") is not True
                disposition = "included_with_overrides" if (env_override or tls_override) else "included"

            env_override = (
                manifest is not None
                and environment.get("passed") is not True
                and keep_environment_failed
            )
            tls_override = (
                manifest is not None
                and tls_validation.get("validation_passed") is not True
                and keep_gate_failed
            )
            override_labels = []
            if env_override:
                override_labels.append("environment_gate")
            if tls_override:
                override_labels.append("tls_validation_gate")
            inventory.append({
                "dataset": dataset,
                "run_id": run_id,
                "folder": folder.name,
                "disposition": disposition,
                "overrides": "; ".join(override_labels),
                "reasons": "; ".join(errors) if errors else disposition,
            })

            if disposition.startswith("excluded"):
                warnings.append({"dataset": dataset, "run_id": run_id,
                                 "warning": disposition, "details": errors})
                continue

            row = extract_metrics(folder, manifest, analysis)
            row["dataset"] = dataset
            row["netem_applied_after_quality_check"] = environment.get("netem_applied_after_quality_check")
            row["included_primary"] = dataset == "primary"
            row["environment_gate_overridden"] = bool(env_override)
            row["tls_validation_overridden"] = bool(tls_override)
            row["validation_warnings"] = ""
            rows.append(row)

    df = pd.DataFrame(rows)
    if not df.empty:
        for column in ("handshake_duration_ms", "ch1_tcp_segments", "ch2_tcp_segments", "retransmitted_bytes_unique"):
            if column in df.columns:
                df[column] = pd.to_numeric(df[column], errors="coerce")
    df.to_csv(out / "results.csv", index=False)
    records = (
        df.astype(object)
        .where(pd.notna(df), None)
        .to_dict(orient="records")
        if not df.empty
        else []
    )
    (out / "results.json").write_text(
        json.dumps(records, indent=2, allow_nan=False, default=str) + "\n",
        encoding="utf-8",
    )
    pd.DataFrame(inventory).to_csv(out / "run_inventory.csv", index=False)
    (out / "aggregation_warnings.json").write_text(json.dumps(warnings, indent=2) + "\n", encoding="utf-8")
    return {"dataframe": df, "inventory": inventory, "warnings": warnings, "output_dir": out}

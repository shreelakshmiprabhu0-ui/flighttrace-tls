"""Discover and load FlightTrace runs from one or more experiment roots."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Iterable


def _normalise_roots(run_roots: str | Path | Iterable[str | Path]) -> list[Path]:
    if isinstance(run_roots, (str, Path)):
        roots = [Path(run_roots)]
    else:
        roots = [Path(root) for root in run_roots]

    if not roots:
        raise ValueError("At least one run root must be supplied.")

    for root in roots:
        if not root.exists():
            raise FileNotFoundError(root)
        if not root.is_dir():
            raise NotADirectoryError(root)

    return roots


def _dataset_name(root: Path) -> str:
    """Give the final experiment roots stable, readable dataset labels."""
    labels = {
        "final_primary": "primary",
        "final_directional": "directional",
    }
    return labels.get(root.name, root.name)


def discover_runs(
    run_root: str | Path,
    experiment_ids: Iterable[str] | None = None,
) -> list[Path]:
    root = Path(run_root)
    if not root.exists():
        raise FileNotFoundError(root)

    allowed = set(experiment_ids or [])
    runs = []

    for folder in sorted(
        p for p in root.iterdir()
        if p.is_dir() and not p.name.startswith("_")
    ):
        manifest_path = folder / "run_manifest.json"
        if not manifest_path.is_file():
            continue

        try:
            data = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue

        experiment_id = data.get("config", {}).get("experiment_id")
        if allowed and experiment_id not in allowed:
            continue

        runs.append(folder)

    return runs


def load_run(run_dir: str | Path) -> dict:
    folder = Path(run_dir)
    result = {
        "run_dir": folder,
        "manifest": None,
        "analysis": None,
        "errors": [],
    }

    for key, filename in (
        ("manifest", "run_manifest.json"),
        ("analysis", "packet_analysis.json"),
    ):
        path = folder / filename

        if not path.is_file():
            result["errors"].append(f"missing_{filename}")
            continue

        try:
            result[key] = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            result["errors"].append(f"invalid_{filename}: {exc}")

    return result


def build_dataset(
    run_root: str | Path | Iterable[str | Path],
    output_dir: str | Path,
    experiment_ids=None,
    keep_gate_failed: bool = False,
    keep_environment_failed: bool = False,
) -> dict:
    """
    Aggregate one or more run roots.

    A run is eligible only when it completed, passed the environment gate,
    applied netem after the quality check, passed TLS validation, and has
    packet analysis. Missing gate evidence is not treated as a pass.
    """
    from .validation import validate_run
    from .metrics import extract_metrics
    import pandas as pd

    roots = _normalise_roots(run_root)
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    rows = []
    inventory = []
    warnings = []

    for root in roots:
        dataset = _dataset_name(root)

        for folder in discover_runs(root, experiment_ids):
            loaded = load_run(folder)
            manifest = loaded["manifest"]
            analysis = loaded["analysis"]
            errors = list(loaded["errors"])

            if manifest is not None and analysis is not None:
                errors.extend(validate_run(folder, manifest, analysis))

            disposition = "included"
            status = (manifest or {}).get("status")
            environment = (manifest or {}).get("environment_quality") or {}
            tls_validation = (manifest or {}).get("tls_validation") or {}

            if status != "completed":
                disposition = f"excluded_status_{status or 'unknown'}"

            elif (
                environment.get("passed") is not True
                and not keep_environment_failed
            ):
                disposition = "excluded_environment_gate"

            elif environment.get("netem_applied_after_quality_check") is not True:
                disposition = "excluded_netem_order_gate"

            elif (
                tls_validation.get("validation_passed") is not True
                and not keep_gate_failed
            ):
                disposition = "excluded_tls_validation"

            elif analysis is None:
                disposition = "excluded_missing_analysis"

            elif errors:
                disposition = "included_with_warnings"

            run_id = (manifest or {}).get("run_id", folder.name)

            inventory.append({
                "dataset": dataset,
                "run_id": run_id,
                "folder": folder.name,
                "disposition": disposition,
        "reasons": (
                "environment_quality_failed"
                if disposition == "excluded_environment_gate"
                else disposition
                if disposition.startswith("excluded")
                else "; ".join(errors)
        ),
            })

            if disposition.startswith("excluded"):
                warnings.append({
                    "dataset": dataset,
                    "run_id": run_id,
                    "warning": disposition,
                    "details": errors,
                })
                continue

            row = extract_metrics(folder, manifest or {}, analysis or {})
            row["dataset"] = dataset
            row["netem_applied_after_quality_check"] = (
                environment.get("netem_applied_after_quality_check")
            )
            row["included_primary"] = disposition == "included"
            row["validation_warnings"] = "; ".join(errors)
            rows.append(row)

    df = pd.DataFrame(rows)

    if not df.empty:
        numeric_columns = (
            "handshake_duration_ms",
            "ch1_tcp_segments",
            "ch2_tcp_segments",
            "retransmitted_bytes_unique",
        )
        for column in numeric_columns:
            if column in df.columns:
                df[column] = pd.to_numeric(df[column], errors="coerce")

    df.to_csv(out / "results.csv", index=False)

    records = (
        df.where(pd.notna(df), None).to_dict(orient="records")
        if not df.empty else []
    )
    (out / "results.json").write_text(
        json.dumps(records, indent=2, default=str) + "\n",
        encoding="utf-8",
    )

    pd.DataFrame(inventory).to_csv(
        out / "run_inventory.csv",
        index=False,
    )
    (out / "aggregation_warnings.json").write_text(
        json.dumps(warnings, indent=2) + "\n",
        encoding="utf-8",
    )

    return {
        "dataframe": df,
        "inventory": inventory,
        "warnings": warnings,
        "output_dir": out,
    }

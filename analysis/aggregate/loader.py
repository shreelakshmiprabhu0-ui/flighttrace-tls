"""Discover and load FlightTrace run directories without assuming a fixed experiment name."""
from __future__ import annotations
import json
from pathlib import Path
from typing import Iterable


def discover_runs(run_root: str | Path, experiment_ids: Iterable[str] | None = None) -> list[Path]:
    root = Path(run_root)
    if not root.exists():
        raise FileNotFoundError(root)
    allowed = set(experiment_ids or [])
    runs = []
    for folder in sorted(p for p in root.iterdir() if p.is_dir() and not p.name.startswith("_")):
        manifest = folder / "run_manifest.json"
        if not manifest.is_file():
            continue
        try:
            data = json.loads(manifest.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        exp = data.get("config", {}).get("experiment_id")
        if allowed and exp not in allowed:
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
        except (OSError, json.JSONDecodeError) as exc:
            result["errors"].append(f"invalid_{filename}: {exc}")
    return result


def build_dataset(run_root: str | Path, output_dir: str | Path, experiment_ids=None,
                  keep_gate_failed: bool = False, keep_environment_failed: bool = False) -> dict:
    """Build per-run results and an auditable inventory. Missing evidence remains null."""
    from .validation import validate_run
    from .metrics import extract_metrics
    import pandas as pd
    out = Path(output_dir); out.mkdir(parents=True, exist_ok=True)
    rows, inventory, warnings = [], [], []
    root = Path(run_root)
    for folder in discover_runs(root, experiment_ids):
        loaded = load_run(folder)
        manifest, analysis = loaded["manifest"], loaded["analysis"]
        errs = list(loaded["errors"])
        if manifest is not None and analysis is not None:
            errs.extend(validate_run(folder, manifest, analysis))
        disposition = "included"
        status = (manifest or {}).get("status")
        if status != "completed": disposition = f"excluded_status_{status or 'unknown'}"
        elif manifest and manifest.get("environment_quality", {}).get("passed") is False and not keep_environment_failed:
            disposition = "excluded_environment_gate"
        elif manifest and manifest.get("tls_validation", {}).get("validation_passed") is False and not keep_gate_failed:
            disposition = "excluded_tls_validation"
        elif analysis is None: disposition = "excluded_missing_analysis"
        elif errs: disposition = "included_with_warnings"
        inventory.append({"run_id": (manifest or {}).get("run_id", folder.name), "folder": folder.name,
                          "disposition": disposition, "reasons": "; ".join(errs)})
        if disposition.startswith("excluded"):
            warnings.append({"run_id": folder.name, "warning": disposition, "details": errs})
            continue
        row = extract_metrics(folder, manifest or {}, analysis or {})
        row["included_primary"] = disposition == "included"
        row["validation_warnings"] = "; ".join(errs)
        rows.append(row)
    df = pd.DataFrame(rows)
    if not df.empty:
        for col in ("handshake_duration_ms", "ch1_tcp_segments", "ch2_tcp_segments", "retransmitted_bytes_unique"):
            if col in df: df[col] = pd.to_numeric(df[col], errors="coerce")
    df.to_csv(out / "results.csv", index=False)
    records = df.where(pd.notna(df), None).to_dict(orient="records") if not df.empty else []
    (out / "results.json").write_text(json.dumps(records, indent=2, default=str) + "\n", encoding="utf-8")
    (out / "run_inventory.csv").write_text(pd.DataFrame(inventory).to_csv(index=False), encoding="utf-8")
    (out / "aggregation_warnings.json").write_text(json.dumps(warnings, indent=2) + "\n", encoding="utf-8")
    return {"dataframe": df, "inventory": inventory, "warnings": warnings, "output_dir": out}

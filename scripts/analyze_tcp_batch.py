"""Batch-analyze accepted final runs without modifying the experiment evidence."""

from __future__ import annotations

import argparse
import csv
import json
import os
import subprocess
import struct
import sys
from pathlib import Path
from typing import Any

from analysis.aggregate.validation import validate_run


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_ROOTS = {
    "primary": PROJECT_ROOT / "data/final_primary",
    "directional": PROJECT_ROOT / "data/final_directional",
}
DEFAULT_OUTPUT = PROJECT_ROOT / "data/tcp_analysis_batch"


def _read_manifest(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError("run manifest must contain a JSON object")
    return value


def _pcap_has_packet(path: Path) -> bool:
    """Check that a classic PCAP has a global header and a non-empty first record."""
    try:
        size = path.stat().st_size
        with path.open("rb") as handle:
            header = handle.read(24)
            record = handle.read(16)
    except OSError:
        return False
    if size < 41 or len(header) != 24 or len(record) != 16:
        return False
    magic = {
        b"\xd4\xc3\xb2\xa1": "<",
        b"\xa1\xb2\xc3\xd4": ">",
        b"\x4d\x3c\xb2\xa1": "<",
        b"\xa1\xb2\x3c\x4d": ">",
    }
    endian = magic.get(header[:4])
    if endian is None:
        return False
    try:
        major, minor = struct.unpack(f"{endian}HH", header[4:8])
        snaplen = struct.unpack(f"{endian}I", header[16:20])[0]
        captured_len, original_len = struct.unpack(f"{endian}II", record[8:16])
    except struct.error:
        return False
    return (
        (major, minor) == (2, 4)
        and snaplen > 0
        and 0 < captured_len <= snaplen
        and original_len >= captured_len
        and captured_len <= size - 40
    )


def check_run(run_dir: Path) -> tuple[bool, list[str], dict[str, Any] | None]:
    """Check dataset acceptance without running packet analysis."""
    manifest_path = run_dir / "run_manifest.json"
    if not manifest_path.is_file():
        return False, ["missing_manifest"], None
    try:
        manifest = _read_manifest(manifest_path)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        return False, [f"manifest_read_error: {exc}"], None

    reasons = []
    quality = manifest.get("environment_quality") or {}
    tls = manifest.get("tls_validation") or {}
    if not isinstance(quality, dict):
        quality = {}
        reasons.append("environment_quality_invalid")
    if not isinstance(tls, dict):
        tls = {}
        reasons.append("tls_validation_invalid")

    if manifest.get("status") != "completed":
        reasons.append("run_not_completed")
    if manifest.get("errors"):
        reasons.append("manifest_errors_present")
    if quality.get("passed") is not True:
        reasons.append("environment_quality_failed")
    if quality.get("netem_applied_after_quality_check") is not True:
        reasons.append("netem_sequence_not_verified")
    if manifest.get("capture_status") != "complete":
        reasons.append("capture_incomplete")
    if tls.get("validation_passed") is not True:
        reasons.append("tls_validation_failed")

    for filename in ("client.pcap", "server.pcap"):
        if not _pcap_has_packet(run_dir / filename):
            reasons.append(f"missing_or_invalid_{filename}")
    return not reasons, reasons, manifest


def _paths_overlap(left: Path, right: Path) -> bool:
    a, b = left.resolve(), right.resolve()
    return a == b or a in b.parents or b in a.parents


def _validate_output_run_id(run_id: str) -> None:
    if (
        not isinstance(run_id, str)
        or not run_id.strip()
        or run_id in {".", ".."}
        or Path(run_id).name != run_id
        or "/" in run_id
        or "\\" in run_id
    ):
        raise ValueError(f"Unsafe run_id for TCP analysis output path: {run_id!r}")


def run_batch(
    output_root: Path = DEFAULT_OUTPUT,
    roots: dict[str, Path] | None = None,
    overwrite: bool = False,
) -> dict[str, Any]:
    """Analyze accepted runs into a separate derived-output tree.

    Original run directories, manifests, PCAPs, key logs, and existing
    packet_analysis.json files are read-only inputs and are never targets.
    """
    selected_roots = roots or DEFAULT_ROOTS
    output_root = Path(output_root).resolve()
    discovered = []
    for dataset, root in selected_roots.items():
        if _paths_overlap(output_root, root):
            raise ValueError(
                f"TCP output root must not overlap source evidence root: {output_root} vs {Path(root).resolve()}"
            )
        if not root.is_dir():
            raise FileNotFoundError(f"Dataset root not found: {root}")
        for run_dir in sorted(root.iterdir()):
            if run_dir.is_dir():
                discovered.append((dataset, run_dir))

    accepted = []
    excluded = []
    for dataset, run_dir in discovered:
        is_accepted, reasons, manifest = check_run(run_dir)
        run_id = manifest.get("run_id", run_dir.name) if manifest else run_dir.name
        record = {"dataset": dataset, "run_id": run_id, "run_dir": str(run_dir)}
        if is_accepted:
            _validate_output_run_id(run_id)
            accepted.append(record)
        else:
            excluded.append({**record, "reasons": reasons})

    output_root = Path(output_root)
    summary_path = output_root / "summary.json"
    inventory_path = output_root / "inventory.csv"
    target_files = [summary_path, inventory_path]
    for record in accepted:
        target_files.append(
            output_root / record["dataset"] / record["run_id"] / "packet_analysis.json"
        )
    resolved_root = output_root.resolve()
    escaped_targets = [path for path in target_files if resolved_root not in path.resolve().parents]
    if escaped_targets:
        raise ValueError(
            "TCP analysis output path escapes the selected output root: "
            + ", ".join(str(path) for path in escaped_targets)
        )
    collisions = [path for path in target_files if path.exists()]
    if collisions and not overwrite:
        raise FileExistsError(
            "TCP batch output already exists; choose a new output root or pass --overwrite: "
            + ", ".join(str(path) for path in collisions)
        )

    analyzed = []
    failed = []
    script_path = Path(__file__).resolve().with_name("analyze_run.py")
    for record in accepted:
        target = output_root / record["dataset"] / record["run_id"] / "packet_analysis.json"
        target.parent.mkdir(parents=True, exist_ok=True)
        command = [
            sys.executable,
            str(script_path),
            record["run_dir"],
            "--output",
            str(target),
        ]
        if overwrite:
            command.append("--force")
        env = os.environ.copy()
        env["PYTHONPATH"] = str(PROJECT_ROOT) + os.pathsep + env.get("PYTHONPATH", "")
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            env=env,
            cwd=PROJECT_ROOT,
        )
        if result.returncode != 0 or not target.is_file():
            failed.append({
                **record,
                "reason": result.stderr.strip() or result.stdout.strip() or f"analysis exit code {result.returncode}",
            })
            continue
        try:
            analysis = json.loads(target.read_text(encoding="utf-8"))
            source_run = Path(record["run_dir"])
            manifest = _read_manifest(source_run / "run_manifest.json")
            errors = validate_run(source_run, manifest, analysis)
            if errors:
                failed.append({**record, "reason": "; ".join(errors)})
                continue
        except Exception as exc:
            failed.append({**record, "reason": f"{type(exc).__name__}: {exc}"})
            continue
        analyzed.append(record)
        print(f"[OK] {record['run_id']}")

    summary = {
        "discovered": len(discovered),
        "accepted": len(accepted),
        "analyzed": len(analyzed),
        "excluded": len(excluded),
        "failed": len(failed),
        "primary_analyzed": sum(x["dataset"] == "primary" for x in analyzed),
        "directional_analyzed": sum(x["dataset"] == "directional" for x in analyzed),
    }
    output_root.mkdir(parents=True, exist_ok=True)
    summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    rows = []
    for status, records in (("accepted", accepted), ("excluded", excluded), ("analyzed", analyzed), ("failed", failed)):
        for item in records:
            rows.append({
                "dataset": item["dataset"],
                "run_id": item["run_id"],
                "status": status,
                "reason": "; ".join(item.get("reasons", [])) or item.get("reason", ""),
                "analysis_path": str(output_root / item["dataset"] / item["run_id"] / "packet_analysis.json") if status in {"accepted", "analyzed", "failed"} else "",
            })
    with inventory_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=["dataset", "run_id", "status", "reason", "analysis_path"])
        writer.writeheader()
        writer.writerows(rows)
    return {**summary, "accepted_runs": accepted, "excluded_runs": excluded, "analyzed_runs": analyzed, "failed_runs": failed, "output_root": output_root}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--primary-root", type=Path, default=DEFAULT_ROOTS["primary"])
    parser.add_argument("--directional-root", type=Path, default=DEFAULT_ROOTS["directional"])
    parser.add_argument("--output-root", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--overwrite", action="store_true", help="Allow replacement of derived outputs at the selected output paths.")
    args = parser.parse_args()
    result = run_batch(
        args.output_root,
        {"primary": args.primary_root, "directional": args.directional_root},
        overwrite=args.overwrite,
    )
    print(json.dumps({key: value for key, value in result.items() if not key.endswith("_runs") and key != "output_root"}, indent=2))


if __name__ == "__main__":
    main()

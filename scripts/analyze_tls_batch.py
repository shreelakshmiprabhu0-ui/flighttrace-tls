
"""Batch-analyze accepted FlightTrace TLS experiment runs."""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path
from typing import Any

from scripts.analyze_tls_run import analyze_run


RUN_ROOTS = {
    "primary": Path("data/final_primary"),
    "directional": Path("data/final_directional"),
}


def load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def check_run(run_dir: Path) -> tuple[bool, list[str], dict[str, Any] | None]:
    """Check whether a run meets the dataset acceptance criteria."""

    manifest_path = run_dir / "run_manifest.json"

    if not manifest_path.is_file():
        return False, ["missing_manifest"], None

    manifest = load_json(manifest_path)

    reasons = []
    quality = manifest.get("environment_quality") or {}
    tls = manifest.get("tls_validation") or {}

    if manifest.get("status") != "completed":
        reasons.append("run_not_completed")

    if quality.get("passed") is not True:
        reasons.append("environment_quality_failed")

    if quality.get("netem_applied_after_quality_check") is not True:
        reasons.append("netem_sequence_not_verified")

    if manifest.get("capture_status") != "complete":
        reasons.append("capture_incomplete")

    if tls.get("validation_passed") is not True:
        reasons.append("tls_validation_failed")

    for filename in (
        "client.pcap",
        "server.pcap",
        "client.keys",
        "server.keys",
    ):
        if not (run_dir / filename).is_file():
            reasons.append(f"missing_{filename}")

    return not reasons, reasons, manifest


def discover_runs() -> list[tuple[str, Path]]:
    """Discover immediate run directories in both final dataset roots."""

    discovered = []

    for dataset, root in RUN_ROOTS.items():
        if not root.is_dir():
            raise FileNotFoundError(f"Dataset root not found: {root}")

        for run_dir in sorted(root.iterdir()):
            if run_dir.is_dir():
                discovered.append((dataset, run_dir))

    return discovered


def run_batch(output_root: Path, dry_run: bool = False) -> dict[str, Any]:
    discovered = discover_runs()

    accepted = []
    excluded = []
    analyzed = []
    failed = []

    for dataset, run_dir in discovered:
        try:
            is_accepted, reasons, manifest = check_run(run_dir)
        except (OSError, json.JSONDecodeError) as exc:
            is_accepted = False
            reasons = [f"manifest_read_error: {exc}"]
            manifest = None

        run_id = (
            manifest.get("run_id", run_dir.name)
            if manifest else run_dir.name
        )

        record = {
            "dataset": dataset,
            "run_id": run_id,
            "run_dir": str(run_dir),
        }

        if not is_accepted:
            excluded.append({
                **record,
                "reasons": reasons,
            })
            continue

        accepted.append(record)

        if dry_run:
            continue

        try:
            summary = analyze_run(run_dir, output_root)

            analyzed_record = {
                **record,
                "validation_passed": summary["validation_passed"],
            }

            if summary["validation_passed"]:
                analyzed.append(analyzed_record)
            else:
                failed.append({
                    **analyzed_record,
                    "reason": "TLS capture analysis validation failed",
                })

        except Exception as exc:
            failed.append({
                **record,
                "reason": f"{type(exc).__name__}: {exc}",
            })

    summary = {
        "dry_run": dry_run,
        "discovered_runs": len(discovered),
        "accepted_runs": len(accepted),
        "excluded_runs": len(excluded),
        "successfully_analyzed_runs": len(analyzed),
        "analysis_failed_runs": len(failed),
        "datasets": {
            "primary": sum(
                item["dataset"] == "primary" for item in accepted
            ),
            "directional": sum(
                item["dataset"] == "directional" for item in accepted
            ),
        },
        "accepted": accepted,
        "excluded": excluded,
        "analyzed": analyzed,
        "failed": failed,
    }

    if not dry_run:
        output_root.mkdir(parents=True, exist_ok=True)

        summary_path = output_root / "batch_summary.json"
        summary_path.write_text(
            json.dumps(summary, indent=2) + "\n",
            encoding="utf-8",
        )

        inventory_path = output_root / "batch_inventory.csv"

        rows = []
        for status, records in (
            ("accepted", accepted),
            ("excluded", excluded),
            ("analyzed", analyzed),
            ("failed", failed),
        ):
            for item in records:
                rows.append({
                    "dataset": item["dataset"],
                    "run_id": item["run_id"],
                    "status": status,
                    "reason": "; ".join(item.get("reasons", []))
                    or item.get("reason", ""),
                })

        with inventory_path.open(
            "w", newline="", encoding="utf-8"
        ) as handle:
            writer = csv.DictWriter(
                handle,
                fieldnames=["dataset", "run_id", "status", "reason"],
            )
            writer.writeheader()
            writer.writerows(rows)

    return summary


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Batch-analyze accepted FlightTrace TLS runs."
    )
    parser.add_argument(
        "--output-root",
        default="data/tls_analysis",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Check acceptance criteria without running TShark.",
    )

    args = parser.parse_args()

    summary = run_batch(
        Path(args.output_root),
        dry_run=args.dry_run,
    )

    print(json.dumps({
        key: value
        for key, value in summary.items()
        if key not in {"accepted", "excluded", "analyzed", "failed"}
    }, indent=2))

    if args.dry_run:
        print("\nExcluded runs:")
        for item in summary["excluded"]:
            print(item["run_id"], "->", ", ".join(item["reasons"]))


if __name__ == "__main__":
    main()

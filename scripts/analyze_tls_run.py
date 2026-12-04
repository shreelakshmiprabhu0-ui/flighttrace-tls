
"""Analyze and validate TLS handshake evidence for one experiment run."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from analysis.packet.tshark_tls import analyze_run_captures


def load_manifest(run_dir: Path) -> dict[str, Any]:
    manifest_path = run_dir / "run_manifest.json"

    if not manifest_path.is_file():
        raise FileNotFoundError(f"Manifest not found: {manifest_path}")

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(manifest, dict):
        raise ValueError(f"Manifest must contain a JSON object: {manifest_path}")
    return manifest


def validate_endpoint(
    result: dict[str, Any],
    expected_hrr: bool,
    expected_client_hellos: int,
) -> dict[str, Any]:

    checks = {
        "tshark_execution_successful": result["return_code"] == 0,
        "client_hello_count_matches": (
            result["client_hello_count"] == expected_client_hellos
        ),
        "hrr_matches_expected": (
            result["hrr_observed"] == expected_hrr
        ),
        "encrypted_handshake_messages_observed": (
            len(result["encrypted_handshake_message_types_observed"]) > 0
        ),
        "finished_message_observed": (
            "20" in result["encrypted_handshake_message_types_observed"]
        ),
    }

    return {
        "validation_passed": all(checks.values()),
        "checks": checks,
    }


def analyze_run(
    run_dir: Path,
    output_root: Path,
    overwrite: bool = False,
) -> dict[str, Any]:

    run_dir = run_dir.resolve()
    output_root = output_root.resolve()

    manifest = load_manifest(run_dir)

    config = manifest.get("config", {})
    run_id = manifest.get("run_id", run_dir.name)
    if (
        not isinstance(run_id, str)
        or not run_id.strip()
        or run_id in {".", ".."}
        or Path(run_id).name != run_id
        or "/" in run_id
        or "\\" in run_id
    ):
        raise ValueError(f"Unsafe run_id for TLS analysis output path: {run_id!r}")

    handshake_mode = config.get("handshake_mode")
    expected_hrr = handshake_mode == "forced_hrr"
    expected_client_hellos = 2 if expected_hrr else 1

    if handshake_mode not in {"direct", "forced_hrr"}:
        raise ValueError(
            f"Unsupported handshake mode in manifest: {handshake_mode}"
        )

    output_dir = (output_root / run_id).resolve()
    if output_root not in output_dir.parents:
        raise ValueError(
            f"TLS analysis output path escapes the selected output root: {output_dir}"
        )
    # Never place derived TLS files inside (or over) the source run directory.
    if (
        output_dir == run_dir
        or run_dir in output_dir.parents
        or output_dir in run_dir.parents
    ):
        raise ValueError(
            f"TLS analysis output overlaps source run directory: {output_dir} vs {run_dir}"
        )
    output_files = [
        output_dir / "client_tls.json",
        output_dir / "server_tls.json",
        output_dir / "analysis_summary.json",
    ]
    collisions = [path for path in output_files if path.exists()]
    if collisions and not overwrite:
        raise FileExistsError(
            "TLS analysis output already exists; choose a new output root or pass overwrite=True: "
            + ", ".join(str(path) for path in collisions)
        )

    captures = analyze_run_captures(run_dir)

    endpoint_results = {}
    for endpoint, result in captures.items():
        validation = validate_endpoint(
            result,
            expected_hrr,
            expected_client_hellos,
        )

        endpoint_results[endpoint] = {
            "validation": validation,
            "result": result,
        }

    client_passed = endpoint_results["client"]["validation"]["validation_passed"]
    server_passed = endpoint_results["server"]["validation"]["validation_passed"]

    summary = {
        "run_id": run_id,
        "experiment_id": config.get("experiment_id"),
        "config_id": config.get("config_id"),
        "key_exchange": config.get("key_exchange"),
        "handshake_mode": handshake_mode,
        "expected": {
            "hrr_observed": expected_hrr,
            "client_hello_count": expected_client_hellos,
        },
        "observed": {
            "client": {
                "hrr_observed": captures["client"]["hrr_observed"],
                "client_hello_count": captures["client"]["client_hello_count"],
            },
            "server": {
                "hrr_observed": captures["server"]["hrr_observed"],
                "client_hello_count": captures["server"]["client_hello_count"],
            },
        },
        "endpoint_validation": {
            "client": endpoint_results["client"]["validation"],
            "server": endpoint_results["server"]["validation"],
        },
        "validation_passed": client_passed and server_passed,
    }

    output_dir.mkdir(parents=True, exist_ok=True)

    for endpoint in ("client", "server"):
        output_file = output_dir / f"{endpoint}_tls.json"
        temporary = output_file.with_suffix(output_file.suffix + ".tmp")
        temporary.write_text(
            json.dumps(captures[endpoint], indent=2) + "\n",
            encoding="utf-8",
        )
        temporary.replace(output_file)

    summary_file = output_dir / "analysis_summary.json"
    temporary = summary_file.with_suffix(summary_file.suffix + ".tmp")
    temporary.write_text(
        json.dumps(summary, indent=2) + "\n",
        encoding="utf-8",
    )
    temporary.replace(summary_file)

    return summary


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Analyze TLS handshake evidence for one experiment run."
    )
    parser.add_argument("run_dir", help="Experiment run directory")
    parser.add_argument(
        "--output-root",
        default="data/tls_analysis",
        help="Output directory (default: data/tls_analysis)",
    )
    parser.add_argument(
        "--overwrite",
        action="store_true",
        help="Replace existing files for this run in the selected output root.",
    )

    args = parser.parse_args()

    summary = analyze_run(
        Path(args.run_dir),
        Path(args.output_root),
        overwrite=args.overwrite,
    )

    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()

import csv
import json
import os
import subprocess
import sys
from pathlib import Path

ROOTS = {
    "primary": Path("data/final_primary"),
    "directional": Path("data/final_directional"),
}

OUTPUT = Path("data/tcp_analysis_batch")
OUTPUT.mkdir(parents=True, exist_ok=True)

inventory = []
counts = {
    "discovered": 0,
    "accepted": 0,
    "analyzed": 0,
    "excluded": 0,
    "failed": 0,
}

for dataset, root in ROOTS.items():
    for run in sorted(root.iterdir()):
        manifest_path = run / "run_manifest.json"
        if not run.is_dir() or not manifest_path.is_file():
            continue

        counts["discovered"] += 1
        reasons = []

        try:
            manifest = json.loads(manifest_path.read_text())
        except Exception as exc:
            reasons.append(f"manifest_error: {exc}")
            manifest = {}

        if manifest.get("status") != "completed":
            reasons.append("not_completed")

        if manifest.get("environment_quality", {}).get("passed") is not True:
            reasons.append("environment_quality_failed")

        if manifest.get("environment_quality", {}).get(
            "netem_applied_after_quality_check"
        ) is not True:
            reasons.append("netem_sequence_not_verified")

        if manifest.get("tls_validation", {}).get("validation_passed") is not True:
            reasons.append("tls_validation_failed")

        if manifest.get("capture_status") != "complete":
            reasons.append("capture_incomplete")

        for filename in ("client.pcap", "server.pcap"):
            if not (run / filename).is_file():
                reasons.append(f"missing_{filename}")

        if reasons:
            counts["excluded"] += 1
            inventory.append({
                "dataset": dataset,
                "run_id": run.name,
                "status": "excluded",
                "reason": "; ".join(reasons),
            })
            continue

        counts["accepted"] += 1
        output = run / "packet_analysis.json"

        command = [
            sys.executable,
            "scripts/analyze_run.py",
            str(run),
            "--output",
            str(output),
        ]

        env = os.environ.copy()
        env["PYTHONPATH"] = "."

        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            env=env,
        )

        if result.returncode != 0 or not output.is_file():
            counts["failed"] += 1
            inventory.append({
                "dataset": dataset,
                "run_id": run.name,
                "status": "failed",
                "reason": result.stderr.strip() or result.stdout.strip(),
            })
            print(f"[FAILED] {run.name}")
            continue

        try:
            analysis = json.loads(output.read_text())

            from analysis.aggregate.validation import validate_run
            errors = validate_run(run, manifest, analysis)

            if errors:
                counts["failed"] += 1
                inventory.append({
                    "dataset": dataset,
                    "run_id": run.name,
                    "status": "failed",
                    "reason": "; ".join(errors),
                })
                print(f"[INVALID] {run.name}: {errors}")
                continue

        except Exception as exc:
            counts["failed"] += 1
            inventory.append({
                "dataset": dataset,
                "run_id": run.name,
                "status": "failed",
                "reason": str(exc),
            })
            print(f"[ERROR] {run.name}: {exc}")
            continue

        counts["analyzed"] += 1
        inventory.append({
            "dataset": dataset,
            "run_id": run.name,
            "status": "analyzed",
            "reason": "",
        })
        print(f"[OK] {run.name}")

with open(OUTPUT / "inventory.csv", "w", newline="") as f:
    writer = csv.DictWriter(
        f, fieldnames=["dataset", "run_id", "status", "reason"]
    )
    writer.writeheader()
    writer.writerows(inventory)

summary = {
    **counts,
    "primary_analyzed": sum(
        x["dataset"] == "primary" and x["status"] == "analyzed"
        for x in inventory
    ),
    "directional_analyzed": sum(
        x["dataset"] == "directional" and x["status"] == "analyzed"
        for x in inventory
    ),
}

(OUTPUT / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")

print("\nBATCH SUMMARY")
print(json.dumps(summary, indent=2))

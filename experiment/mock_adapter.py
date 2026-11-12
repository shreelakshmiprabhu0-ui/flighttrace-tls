"""Fake TLS adapter so the orchestrator can be developed and tested without Person 2's code.

Implements the agreed interface ``execute_handshake(run_config, output_dir) -> dict``.
It does NOT perform a handshake. Every result is flagged ``"mock": true`` so mock output
can never be mistaken for measurements. Failures are deterministic per run_id.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any, Dict


def execute_handshake(run_config: Dict[str, Any], output_dir: str) -> Dict[str, Any]:
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    # Deterministic pseudo-random draw in [0,1) from the run_id.
    draw = int(hashlib.sha256(run_config["run_id"].encode()).hexdigest()[:8], 16) / 0xFFFFFFFF
    fail_probability = min(1.0, float(run_config["loss_rate_percent"]) / 100.0 * 2)
    completed = draw >= fail_probability

    (out / "client.log").write_text(f"[mock] client run {run_config['run_id']}\n")
    (out / "server.log").write_text(f"[mock] server run {run_config['run_id']}\n")
    (out / "client.keys").write_text("# mock key log (no real secrets)\n")

    forced = run_config["handshake_mode"] == "forced_hrr"
    return {
        "mock": True,
        "process_started": True,
        "client_exit_code": 0 if completed else 1,
        "server_exit_code": 0,
        "handshake_completed": completed,
        "handshake_duration_ms": round(run_config["rtt_ms"] * (3 if forced else 2) * (1 + draw), 3),
        "negotiated_group": run_config["key_exchange"] if completed else None,
        "hrr_observed": forced and completed,
        "validation_passed": completed,
        "client_log": "client.log",
        "server_log": "server.log",
        "keylog_file": "client.keys",
    }

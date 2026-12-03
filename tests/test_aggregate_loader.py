import json

from analysis.aggregate import validation, metrics
from analysis.aggregate.loader import build_dataset


def create_run(root, run_id, environment_passed=True, netem_after=True):
    folder = root / run_id
    folder.mkdir(parents=True)

    manifest = {
        "run_id": run_id,
        "status": "completed",
        "config": {
            "experiment_id": "final-test",
            "key_exchange": "X25519",
            "handshake_mode": "direct",
            "loss_rate_percent": 0,
            "loss_direction": "both",
            "repeat_index": 1,
        },
        "environment_quality": {
            "passed": environment_passed,
            "netem_applied_after_quality_check": netem_after,
        },
        "tls_validation": {
            "validation_passed": True,
            "handshake_completed": True,
        },
    }

    (folder / "run_manifest.json").write_text(
        json.dumps(manifest), encoding="utf-8"
    )
    (folder / "packet_analysis.json").write_text(
        json.dumps({}), encoding="utf-8"
    )


def test_multiple_roots_receive_dataset_labels(tmp_path, monkeypatch):
    primary = tmp_path / "final_primary"
    directional = tmp_path / "final_directional"
    primary.mkdir()
    directional.mkdir()

    create_run(primary, "primary_run")
    create_run(directional, "directional_run")

    monkeypatch.setattr(validation, "validate_run", lambda *args: [])
    monkeypatch.setattr(
        metrics,
        "extract_metrics",
        lambda folder, manifest, analysis: {
            "run_id": manifest["run_id"],
            "handshake_success": True,
        },
    )

    result = build_dataset(
        [primary, directional],
        tmp_path / "output",
    )

    df = result["dataframe"]

    assert len(df) == 2
    assert set(df["dataset"]) == {"primary", "directional"}


def test_run_without_netem_order_evidence_is_excluded(tmp_path, monkeypatch):
    primary = tmp_path / "final_primary"
    primary.mkdir()

    create_run(primary, "bad_run", netem_after=False)

    monkeypatch.setattr(validation, "validate_run", lambda *args: [])
    monkeypatch.setattr(
        metrics,
        "extract_metrics",
        lambda *args: {"run_id": "bad_run"},
    )

    result = build_dataset(primary, tmp_path / "output")

    assert result["dataframe"].empty
    assert result["inventory"][0]["disposition"] == (
        "excluded_netem_order_gate"
    )


def test_environment_gate_failure_is_excluded(tmp_path, monkeypatch):
    primary = tmp_path / "final_primary"
    primary.mkdir()

    create_run(primary, "failed_run", environment_passed=False)

    monkeypatch.setattr(validation, "validate_run", lambda *args: [])

    result = build_dataset(primary, tmp_path / "output")

    assert result["dataframe"].empty
    assert result["inventory"][0]["disposition"] == (
        "excluded_environment_gate"
    )

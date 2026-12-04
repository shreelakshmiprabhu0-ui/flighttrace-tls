import json

from analysis.packet.retransmissions import analyse_directional_packets
from analysis.packet.tcp_streams import reassemble_payload
from analysis.packet.tls_messages import parse_handshake_messages
from analysis.aggregate.loader import build_dataset
from experiment import ping_gate


def _packet(number, seq, timestamp, payload=b"abcd"):
    return {
        "capture_point": "client",
        "packet_number": number,
        "timestamp": timestamp,
        "src_ip": "10.0.0.1",
        "src_port": 12345,
        "dst_ip": "10.0.0.2",
        "dst_port": 4433,
        "seq": seq,
        "ack": 0,
        "ack_flag": False,
        "syn": False,
        "fin": False,
        "rst": False,
        "payload_length": len(payload),
        "payload": payload,
    }


def test_retransmission_overlap_ranges_are_deduplicated():
    result = analyse_directional_packets([
        _packet(1, 100, 1.0),
        _packet(2, 100, 2.0),
        _packet(3, 100, 3.0),
    ])
    assert result["retransmission_count"] == 2
    assert [x["overlap_ranges"] for x in result["observations"]] == [
        [[100, 104]], [[100, 104]]
    ]
    assert result["retransmitted_bytes_observed"] == 8


def test_sequence_wraparound_is_unwrapped_for_retransmission_detection():
    result = analyse_directional_packets([
        _packet(1, 0xFFFFFFFE, 1.0, b"abcd"),
        _packet(2, 0x00000000, 2.0, b"cd"),
    ])
    assert result["retransmission_count"] == 1
    assert result["observations"][0]["overlap_ranges"] == [[0x100000000, 0x100000002]]


def test_stream_reassembly_handles_sequence_wraparound():
    result = reassemble_payload([
        _packet(1, 0xFFFFFFFE, 1.0, b"ab"),
        _packet(2, 0x00000000, 2.0, b"cd"),
    ])
    assert result["data"] == b"abcd"
    assert result["gaps"] == []


def test_tls_message_ranges_exclude_intervening_record_headers():
    # One 4-byte ServerHello handshake header split across two TLS records.
    raw = bytes.fromhex("1603030002 0200 1603030002 0000")
    messages = parse_handshake_messages(raw)
    assert len(messages) == 1
    assert messages[0]["name"] == "ServerHello"
    assert messages[0]["stream_offset_ranges"] == [[5, 7], [12, 14]]


def test_ping_gate_discards_warmup_by_icmp_sequence(monkeypatch):
    class Result:
        returncode = 0
        stdout = "\n".join(
            f"64 bytes from 10.0.0.1: icmp_seq={i} ttl=64 time=1.0 ms"
            for i in range(1, 41)
        )
        stderr = ""

    monkeypatch.setattr(ping_gate.subprocess, "run", lambda *a, **k: Result())
    result = ping_gate.ping_quality(None, "10.0.0.1", count=40, warmup=3)
    assert result["passed"] is True
    assert result["samples"] == 37
    assert result["packet_loss_percent"] == 0.0


def test_ping_gate_rejects_too_many_missing_measurement_replies(monkeypatch):
    class Result:
        returncode = 0
        stdout = "\n".join(
            f"64 bytes from 10.0.0.1: icmp_seq={i} ttl=64 time=1.0 ms"
            for i in list(range(1, 4)) + list(range(6, 40))
        )
        stderr = ""

    monkeypatch.setattr(ping_gate.subprocess, "run", lambda *a, **k: Result())
    result = ping_gate.ping_quality(None, "10.0.0.1", count=40, warmup=3)
    assert result["passed"] is False
    assert result["samples"] == 34
    assert result["packet_loss_percent"] > 5


def test_unmanifested_run_directory_is_retained_as_exclusion(tmp_path):
    root = tmp_path / "runs"
    root.mkdir()
    (root / "orphan_run").mkdir()
    result = build_dataset(root, tmp_path / "out")
    assert len(result["inventory"]) == 1
    assert result["inventory"][0]["disposition"] == "excluded_invalid_manifest"
    assert result["dataframe"].empty


def test_tls_mapping_intersects_only_retransmitted_bytes_not_record_headers():
    from analysis.packet.flight_mapping import _map_retransmitted_ranges_to_messages

    stream = {"base_seq": 1000, "sequence_origin_offset": 0}
    message = {
        "name": "ServerHello",
        "stream_offset_start": 5,
        "stream_offset_end": 14,
        "stream_offset_ranges": [[5, 7], [12, 14]],
    }
    overlaps = _map_retransmitted_ranges_to_messages(
        {"overlap_ranges": [[1005, 1007], [1007, 1012]]},
        stream,
        [message],
    )
    assert [x["overlap_stream_offsets"] for x in overlaps] == [[5, 7]]


def test_environment_collection_survives_optional_tshark_permission_error(monkeypatch):
    from experiment import runner
    from experiment.process import CommandResult

    class ExecutorStub:
        def run(self, cmd, check=False, timeout=10):
            if cmd[0] == "tshark":
                raise PermissionError("mocked tshark permission error")
            return CommandResult(list(cmd), 0, "tool version 1.0\n", "")

    original_which = runner.shutil.which
    monkeypatch.setattr(
        runner.shutil,
        "which",
        lambda name: "/usr/bin/tshark" if name == "tshark" else original_which(name),
    )
    result = runner.collect_environment(ExecutorStub(), "openssl")
    assert result["tshark_version"].startswith("unavailable:PermissionError")
    assert result["python_version"]
def test_tls_mapping_handles_sequence_number_wraparound():
    from analysis.packet.flight_mapping import (
        _map_retransmitted_ranges_to_messages,
    )

    stream = {
        "base_seq": 0xFFFFFFFE,
        "sequence_origin_offset": 0,
    }

    message = {
        "name": "ServerHello",
        "stream_offset_start": 2,
        "stream_offset_end": 4,
        "stream_offset_ranges": [[2, 4]],
    }

    overlaps = _map_retransmitted_ranges_to_messages(
        {
            "overlap_ranges": [
                [0x100000000, 0x100000002]
            ]
        },
        stream,
        [message],
    )

    assert len(overlaps) == 1
    assert overlaps[0]["overlap_stream_offsets"] == [2, 4]

def test_packet_key_supports_mapped_retransmission_identity():
    from analysis.aggregate.validation import _packet_key

    observation = {
        "flow_id": 1,
        "direction": "client_to_server",
        "packet_number": 42,
    }

    mapped = {
        "flow_id": 1,
        "direction": "client_to_server",
        "retransmission_packet_number": 42,
        "mappings": [],
    }

    assert _packet_key(observation) == _packet_key(mapped)


def test_mapping_partition_uses_common_identity_and_rejects_duplicates():
    from analysis.aggregate.validation import _mapping_partition_errors

    observation = {
        "flow_id": 1,
        "direction": "client_to_server",
        "packet_number": 9,
        "overlap_ranges": [[100, 104]],
    }
    mapped = {
        "flow_id": 1,
        "direction": "client_to_server",
        "retransmission_packet_number": 9,
        "mappings": [{"tls_message": "ClientHello"}],
    }
    assert _mapping_partition_errors([observation], [mapped], []) == []
    errors = _mapping_partition_errors([observation], [mapped, mapped], [])
    assert "duplicate_mapped_packet_identity" in errors


def test_mapping_partition_rejects_missing_identity_and_unmapped_status():
    from analysis.aggregate.validation import _mapping_partition_errors

    observation = {"flow_id": 1, "direction": "client_to_server", "packet_number": 9}
    invalid_unmapped = {
        "flow_id": 1,
        "direction": "client_to_server",
        "retransmission_packet_number": 9,
        "mapping_status": "mapped",
        "reason": "test",
    }
    errors = _mapping_partition_errors([observation], [], [invalid_unmapped])
    assert "unmapped_record_has_invalid_status" in errors

    missing_identity = dict(invalid_unmapped)
    missing_identity.pop("retransmission_packet_number")
    errors = _mapping_partition_errors([observation], [], [missing_identity])
    assert "unmapped_packet_missing_or_invalid_identity" in errors
    assert "mapping_does_not_partition_all_retransmission_observations" in errors


def test_schema_errors_validate_nested_primitive_types():
    from analysis.aggregate.validation import _schema_errors

    schema = {
        "type": "object",
        "properties": {"nested": {"type": "object", "properties": {"count": {"type": "integer"}}}},
    }
    errors = _schema_errors({"nested": {"count": "not-an-integer"}}, schema)
    assert any("count" in error for error in errors)


def test_ping_gate_accepts_policy_threshold_with_ping_exit_one(monkeypatch):
    class Result:
        returncode = 1
        stdout = "\n".join(
            f"64 bytes from 10.0.0.1: icmp_seq={i} ttl=64 time=1.0 ms"
            for i in list(range(1, 4)) + list(range(5, 41))
        )
        stderr = ""

    monkeypatch.setattr(ping_gate.subprocess, "run", lambda *a, **k: Result())
    result = ping_gate.ping_quality(None, "10.0.0.1", count=40, warmup=3)
    assert result["samples"] == 36
    assert result["passed"] is True
    assert result["ping_command_returncode"] == 1


def test_ping_gate_deduplicates_reply_sequences(monkeypatch):
    class Result:
        returncode = 0
        stdout = "\n".join(
            [f"64 bytes from 10.0.0.1: icmp_seq={i} ttl=64 time=1.0 ms" for i in range(1, 41)]
            + ["64 bytes from 10.0.0.1: icmp_seq=4 ttl=64 time=1.0 ms"]
        )
        stderr = ""

    monkeypatch.setattr(ping_gate.subprocess, "run", lambda *a, **k: Result())
    result = ping_gate.ping_quality(None, "10.0.0.1", count=40, warmup=3)
    assert result["samples"] == 37
    assert result["duplicate_reply_sequences"] == 1


def test_ping_gate_fails_closed_without_sequence_numbers(monkeypatch):
    class Result:
        returncode = 0
        stdout = "64 bytes from 10.0.0.1: time=1.0 ms"
        stderr = ""

    monkeypatch.setattr(ping_gate.subprocess, "run", lambda *a, **k: Result())
    result = ping_gate.ping_quality(None, "10.0.0.1", count=40, warmup=3)
    assert result["passed"] is False
    assert result["reason"] == "sequence_numbered_replies_unavailable"


def test_required_openssl_version_failure_is_fatal(monkeypatch):
    from experiment import runner

    class ExecutorStub:
        def run(self, cmd, check=False, timeout=10):
            raise AssertionError("must not run a missing executable")

    monkeypatch.setattr(runner.shutil, "which", lambda name: None)
    import pytest
    with pytest.raises(RuntimeError, match="required executable not found"):
        runner.collect_environment(ExecutorStub(), "missing-openssl-for-test")


def test_experiment_filter_excludes_manifest_missing_experiment_id(tmp_path, monkeypatch):
    root = tmp_path / "runs"
    folder = root / "unknown_id"
    folder.mkdir(parents=True)
    manifest = {
        "run_id": "unknown_id",
        "status": "completed",
        "config": {},
        "environment_quality": {"passed": True, "netem_applied_after_quality_check": True},
        "tls_validation": {"validation_passed": True},
    }
    (folder / "run_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    (folder / "packet_analysis.json").write_text(json.dumps({"run_id": "unknown_id"}), encoding="utf-8")

    from analysis.aggregate import validation
    monkeypatch.setattr(validation, "validate_run", lambda *args: [])
    result = build_dataset(root, tmp_path / "out", experiment_ids=["expected-id"])
    assert result["dataframe"].empty
    assert result["inventory"][0]["disposition"] == "excluded_missing_experiment_id_for_filter"


def test_included_primary_flag_reflects_dataset_label(tmp_path, monkeypatch):
    from analysis.aggregate import validation, metrics

    roots = []
    for label in ("final_primary", "final_directional"):
        root = tmp_path / label
        folder = root / f"{label}_run"
        folder.mkdir(parents=True)
        manifest = {
            "run_id": folder.name,
            "status": "completed",
            "config": {"experiment_id": "e1"},
            "environment_quality": {"passed": True, "netem_applied_after_quality_check": True},
            "tls_validation": {"validation_passed": True},
        }
        (folder / "run_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
        (folder / "packet_analysis.json").write_text(json.dumps({"run_id": folder.name}), encoding="utf-8")
        roots.append(root)

    monkeypatch.setattr(validation, "validate_run", lambda *args: [])
    monkeypatch.setattr(metrics, "extract_metrics", lambda folder, manifest, analysis: {"run_id": manifest["run_id"]})
    result = build_dataset(roots, tmp_path / "out")
    flags = dict(zip(result["dataframe"]["dataset"], result["dataframe"]["included_primary"]))
    assert flags == {"primary": True, "directional": False}


def test_bundled_schemas_are_valid_draft_2020_12():
    from pathlib import Path
    from jsonschema import Draft202012Validator

    schema_dir = Path(__file__).resolve().parents[1] / "analysis" / "schemas"
    for name in ("run_manifest.schema.json", "packet_analysis.schema.json"):
        schema = json.loads((schema_dir / name).read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(schema)


def test_report_reads_real_tshark_batch_summary_shape(tmp_path, monkeypatch):
    import pandas as pd
    import report.generate_report as report_module

    data_root = tmp_path / "data"
    run_root = data_root / "final_primary"
    run_root.mkdir(parents=True)
    summary_path = data_root / "tls_analysis" / "batch_summary.json"
    summary_path.parent.mkdir(parents=True)
    summary = {
        "discovered_runs": 1,
        "accepted_runs": 1,
        "excluded_runs": 0,
        "successfully_analyzed_runs": 1,
        "analysis_failed_runs": 0,
        "accepted": [{"dataset": "primary", "run_id": "run-1", "run_dir": "run-1"}],
        "excluded": [],
        "analyzed": [{"dataset": "primary", "run_id": "run-1", "run_dir": "run-1", "validation_passed": True}],
        "failed": [],
    }
    summary_path.write_text(json.dumps(summary), encoding="utf-8")

    frame = pd.DataFrame([{
        "run_id": "run-1",
        "dataset": "primary",
        "handshake_success": True,
        "handshake_duration_ms": None,
    }])
    monkeypatch.setattr(report_module, "build_dataset", lambda *a, **k: {
        "dataframe": frame,
        "inventory": [{"run_id": "run-1", "disposition": "included", "overrides": ""}],
        "warnings": [],
        "output_dir": tmp_path / "out",
    })
    monkeypatch.setattr(report_module, "summarise_by_condition", lambda df: pd.DataFrame())
    monkeypatch.setattr(report_module, "compare_groups", lambda df: pd.DataFrame())
    monkeypatch.setattr(report_module, "make_plots", lambda *a, **k: [])

    result = report_module.generate_report([run_root], tmp_path / "out")
    text = result["report"].read_text(encoding="utf-8")
    assert "Accepted run IDs matching supplied inventory: `1 of 1`" in text
    assert "Summary count consistency: declared counts match record-list lengths" in text


def test_mapping_partition_handles_malformed_unhashable_identity():
    from analysis.aggregate.validation import _mapping_partition_errors

    malformed = {"flow_id": [], "direction": "client_to_server", "packet_number": 1}
    errors = _mapping_partition_errors([malformed], [], [])
    assert "tcp_observation_missing_or_invalid_identity" in errors


def test_report_reconstructs_endpoint_visibility_exceptions_from_run_summaries(tmp_path, monkeypatch):
    import pandas as pd
    import report.generate_report as report_module

    run_root = tmp_path / "data" / "final_primary"
    run_root.mkdir(parents=True)
    tls_root = tmp_path / "data" / "tls_analysis"
    run_id = "example_visibility_failure"
    detail_dir = tls_root / run_id
    detail_dir.mkdir(parents=True)
    summary = {
        "discovered_runs": 1,
        "accepted_runs": 1,
        "excluded_runs": 0,
        "successfully_analyzed_runs": 0,
        "analysis_failed_runs": 1,
        "accepted": [{"run_id": run_id}],
        "excluded": [],
        "analyzed": [],
        "failed": [{"run_id": run_id, "reason": "TLS capture analysis validation failed"}],
    }
    (tls_root / "batch_summary.json").write_text(json.dumps(summary), encoding="utf-8")
    detail = {
        "expected": {"hrr_observed": True, "client_hello_count": 2},
        "observed": {
            "client": {"hrr_observed": True, "client_hello_count": 2},
            "server": {"hrr_observed": True, "client_hello_count": 1},
        },
        "endpoint_validation": {
            "client": {"validation_passed": True, "checks": {}},
            "server": {"validation_passed": False, "checks": {"client_hello_count_matches": False}},
        },
    }
    (detail_dir / "analysis_summary.json").write_text(json.dumps(detail), encoding="utf-8")
    frame = pd.DataFrame([{"run_id": run_id, "dataset": "primary", "handshake_success": True, "handshake_duration_ms": None}])
    monkeypatch.setattr(report_module, "build_dataset", lambda *a, **k: {
        "dataframe": frame,
        "inventory": [{"run_id": run_id, "disposition": "included", "overrides": ""}],
        "warnings": [],
        "output_dir": tmp_path / "new_report",
    })
    monkeypatch.setattr(report_module, "summarise_by_condition", lambda df: pd.DataFrame())
    monkeypatch.setattr(report_module, "compare_groups", lambda df: pd.DataFrame())
    monkeypatch.setattr(report_module, "make_plots", lambda *a, **k: [])
    result = report_module.generate_report([run_root], tmp_path / "new_report")
    text = result["report"].read_text(encoding="utf-8")
    assert f"`{run_id}`" in text
    assert "server capture: observed 1 ClientHello message(s), expected 2" in text


def test_source_provenance_includes_untracked_files_in_git_dirty(monkeypatch):
    from experiment import runner
    from experiment.process import CommandResult

    seen = []

    def fake_git(args):
        seen.append(args)
        if args[:1] == ["status"]:
            return "?? experiment/new_untracked.py"
        if args[:2] == ["rev-parse", "HEAD"]:
            return "abc123"
        return None

    class ExecutorStub:
        def run(self, cmd, check=False, timeout=10):
            return CommandResult(list(cmd), 0, "tool version 1.0\n", "")

    monkeypatch.setattr(runner, "_git", fake_git)
    monkeypatch.setattr(runner, "_source_tree_fingerprint", lambda *args: {"sha256": "a" * 64, "file_count": 11})
    monkeypatch.setattr(runner.shutil, "which", lambda name: "/usr/bin/tool")
    result = runner.collect_environment(ExecutorStub(), "openssl")
    assert result["git_dirty"] is True
    assert result["source_tree_sha256"] == "a" * 64
    assert result["source_tree_file_count"] == 11
    assert ["status", "--porcelain", "--untracked-files=all"] in seen

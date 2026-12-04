from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]


def test_legacy_analysis_script_imports_have_no_filesystem_side_effects(tmp_path):
    env = os.environ.copy()
    env["PYTHONPATH"] = str(PROJECT_ROOT)
    command = [
        sys.executable,
        "-c",
        "import scripts.analyze_tcp_batch, scripts.plot_packet_analysis, scripts.summarize_packet_analysis",
    ]
    result = subprocess.run(command, cwd=tmp_path, env=env, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert not (tmp_path / "data").exists()
    assert not (tmp_path / "reports").exists()


def test_tcp_batch_help_does_not_discover_or_write_runs(tmp_path):
    env = os.environ.copy()
    env["PYTHONPATH"] = str(PROJECT_ROOT)
    result = subprocess.run(
        [sys.executable, str(PROJECT_ROOT / "scripts/analyze_tcp_batch.py"), "--help"],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0
    assert "--output-root" in result.stdout
    assert not (tmp_path / "data").exists()


def test_report_generator_refuses_nonempty_output_directory(tmp_path):
    import pytest
    from report.generate_report import generate_report

    run_root = tmp_path / "runs"
    run_root.mkdir()
    output = tmp_path / "report"
    output.mkdir()
    sentinel = output / "results_report.md"
    sentinel.write_text("keep this", encoding="utf-8")
    with pytest.raises(FileExistsError):
        generate_report(run_root, output)
    assert sentinel.read_text(encoding="utf-8") == "keep this"


def test_single_run_analyzer_refuses_to_target_raw_manifest(tmp_path):
    import json
    import pytest
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    manifest = run_dir / "run_manifest.json"
    manifest.write_text(json.dumps({"run_id": "run"}), encoding="utf-8")
    target = manifest
    env = os.environ.copy()
    env["PYTHONPATH"] = str(PROJECT_ROOT)
    result = subprocess.run(
        [sys.executable, str(PROJECT_ROOT / "scripts/analyze_run.py"), str(run_dir), "--output", str(target), "--force"],
        cwd=tmp_path, env=env, capture_output=True, text=True,
    )
    assert result.returncode != 0
    assert "raw evidence paths are protected" in result.stderr
    assert manifest.read_text(encoding="utf-8") == json.dumps({"run_id": "run"})


def test_duplicate_ack_script_imports_have_no_filesystem_side_effects(tmp_path):
    env = os.environ.copy()
    env["PYTHONPATH"] = str(PROJECT_ROOT)
    command = [
        sys.executable,
        "-c",
        """
import sys, types
scapy = types.ModuleType('scapy')
all_mod = types.ModuleType('scapy.all')
for name in ('rdpcap', 'TCP', 'IP', 'IPv6'):
    setattr(all_mod, name, object())
scapy.all = all_mod
sys.modules['scapy'] = scapy
sys.modules['scapy.all'] = all_mod
import scripts.detect_duplicate_ack_groups, scripts.validate_duplicate_acks
""",
    ]
    result = subprocess.run(command, cwd=tmp_path, env=env, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert not (tmp_path / "reports").exists()
    assert not (tmp_path / "data").exists()


def test_duplicate_ack_cli_refuses_to_overwrite_existing_output(tmp_path):
    env = os.environ.copy()
    env["PYTHONPATH"] = str(PROJECT_ROOT)
    input_root = tmp_path / "raw"
    input_root.mkdir()
    output = tmp_path / "existing.csv"
    output.write_text("preserve", encoding="utf-8")
    command = (
        "import sys, types; "
        "scapy=types.ModuleType('scapy'); all_mod=types.ModuleType('scapy.all'); "
        "[setattr(all_mod, n, object()) for n in ('rdpcap','TCP','IP','IPv6')]; "
        "scapy.all=all_mod; sys.modules['scapy']=scapy; "
        "sys.modules['scapy.all']=all_mod; "
        "import runpy; runpy.run_path(sys.argv[1], run_name='__main__')"
    )
    result = subprocess.run(
        [
            sys.executable, "-c", command,
            str(PROJECT_ROOT / "scripts/detect_duplicate_ack_groups.py"),
            "--input-root", str(input_root),
            "--output", str(output),
        ],
        cwd=tmp_path, env=env, capture_output=True, text=True,
    )
    assert result.returncode != 0
    assert output.read_text(encoding="utf-8") == "preserve"


def test_aggregation_refuses_output_that_overlaps_input_root(tmp_path):
    import pytest
    from analysis.aggregate.loader import build_dataset

    run_root = tmp_path / "evidence" / "final_primary"
    run_root.mkdir(parents=True)
    with pytest.raises(ValueError, match="must not overlap source evidence root"):
        build_dataset(run_root, run_root / "reports")


def test_tls_analyzer_refuses_output_inside_source_run_before_tshark(tmp_path):
    import json
    import pytest
    from scripts.analyze_tls_run import analyze_run

    run_dir = tmp_path / "run-a"
    run_dir.mkdir()
    (run_dir / "run_manifest.json").write_text(
        json.dumps({"run_id": "run-a", "config": {"handshake_mode": "direct"}}),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="overlaps source run directory"):
        analyze_run(run_dir, tmp_path)


def test_tcp_batch_refuses_output_inside_source_root_before_analysis(tmp_path):
    import pytest
    from scripts.analyze_tcp_batch import run_batch

    source_root = tmp_path / "data" / "final_primary"
    source_root.mkdir(parents=True)
    with pytest.raises(ValueError, match="must not overlap source evidence root"):
        run_batch(source_root / "derived", {"primary": source_root})


def test_aggregation_refuses_symlinked_output_that_escapes_selected_directory(tmp_path):
    import pytest
    from analysis.aggregate.loader import build_dataset

    run_root = tmp_path / "evidence" / "final_primary"
    run_root.mkdir(parents=True)
    output = tmp_path / "safe-output"
    output.mkdir()
    outside = tmp_path / "protected-manifest.json"
    outside.write_text('{"keep": true}', encoding="utf-8")
    (output / "results.csv").symlink_to(outside)

    with pytest.raises(ValueError, match="resolves outside"):
        build_dataset(run_root, output, overwrite=True)
    assert outside.read_text(encoding="utf-8") == '{"keep": true}'

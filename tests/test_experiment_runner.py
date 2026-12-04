import json
import subprocess

import pytest

from experiment.network import NetworkEnvironment, Topology
from experiment.runner import RunDirectoryExists, execute_run, run_many
from tests.conftest import FakeExecutor
from experiment.capture import PacketCapture

def manifest_of(root, run_id):
    return json.loads((root / run_id / "run_manifest.json").read_text())


# ---------------------------------------------------------------- dry-run
def test_dry_run_executes_nothing_and_writes_nothing(monkeypatch, tmp_path, settings_netns, run_config, capsys):
    def boom(*a, **k):
        raise AssertionError("subprocess used in dry-run")

    monkeypatch.setattr(subprocess, "run", boom)
    monkeypatch.setattr(subprocess, "Popen", boom)
    m = execute_run(run_config, settings_netns, tmp_path, dry_run=True)
    assert m["status"] == "dry_run"
    assert list(tmp_path.iterdir()) == []
    out = capsys.readouterr().out
    assert "netns add" in out and "tcpdump" in out and "netem" in out


# ---------------------------------------------------------------- metadata
def test_none_mode_manifest_contents(tmp_path, settings_none, run_config):
    m = execute_run(run_config, settings_none, tmp_path)
    disk = manifest_of(tmp_path, run_config["run_id"])
    assert disk["status"] == m["status"] == "completed"
    for key in ("started_at_utc", "finished_at_utc", "config", "environment", "artifacts",
                "tls_validation", "errors", "warnings", "network", "capture_status"):
        assert key in disk
    assert disk["config"]["loss_rate_percent"] == 3.0
    assert disk["environment"]["kernel"] and disk["environment"]["python_version"]
    assert disk["tls_validation"]["mock"] is True
    assert disk["artifacts"]["client_log"] == "client.log" and disk["artifacts"]["client_pcap"] is None
    assert (tmp_path / run_config["run_id"] / "run_config.json").is_file()


def test_existing_run_dir_is_never_overwritten(tmp_path, settings_none, run_config):
    execute_run(run_config, settings_none, tmp_path)
    with pytest.raises(RunDirectoryExists):
        execute_run(run_config, settings_none, tmp_path)


def test_run_many_resumes_and_skips_finished(tmp_path, settings_none):
    from experiment.matrix import expand_runs, primary_cells

    runs = expand_runs(primary_cells(), settings_none, repeats=1)[:4]
    s1 = run_many(runs, settings_none, tmp_path, preflight=False)
    s2 = run_many(runs, settings_none, tmp_path, preflight=False)
    assert s1["completed"] == 4 and s2["skipped"] == 4


# ---------------------------------------------------------------- netns mode with fake executor
def test_netns_full_run_records_network_and_cleans_up(tmp_path, settings_netns, run_config):
    ex = FakeExecutor()
    m = execute_run(run_config, settings_netns, tmp_path, executor=ex)
    cmds = ex.commands()
    assert m["status"] == "completed" and m["capture_status"] == "complete"
    assert sum("netns del" in c for c in cmds) == 3
    assert sum("tcpdump" in c and " -w " in c for c in cmds) == 2
    assert m["network"]["impairment"]["loss_percent"] == {"client_to_server": 3.0, "server_to_client": 3.0}
    assert m["config"]["network"]["server_ip"] == "10.200.2.1"
    assert "netem_stats" in m["network_evidence"]


def test_missing_pcaps_make_run_an_error(tmp_path, settings_netns, run_config):
    ex = FakeExecutor(write_pcaps=False)
    m =execute_run(run_config, settings_netns, tmp_path, executor=ex)
    assert m["status"] == "error" and any("capture not ready" in e for e in m["errors"])
    assert sum("netns del" in c for c in ex.commands()) == 3


def test_adapter_exception_is_recorded_and_cleanup_runs(tmp_path, settings_netns, run_config):
    def bad(cfg, out):
        raise RuntimeError("adapter exploded")

    ex = FakeExecutor()
    m = execute_run(run_config, settings_netns, tmp_path, adapter=bad, executor=ex)
    assert m["status"] == "error"
    assert (tmp_path / run_config["run_id"] / "errors.log").read_text().count("adapter exploded") >= 1
    assert sum("netns del" in c for c in ex.commands()) == 3
    assert manifest_of(tmp_path, run_config["run_id"])["status"] == "error"


def test_keyboard_interrupt_cleans_up_and_marks_interrupted(tmp_path, settings_netns, run_config):
    def interrupt(cfg, out):
        raise KeyboardInterrupt()

    ex = FakeExecutor()
    with pytest.raises(KeyboardInterrupt):
        execute_run(run_config, settings_netns, tmp_path, adapter=interrupt, executor=ex)
    assert manifest_of(tmp_path, run_config["run_id"])["status"] == "interrupted"
    assert sum("netns del" in c for c in ex.commands()) == 3


def test_failed_handshake_is_preserved_not_discarded(tmp_path, settings_netns, run_config):
    def failing(cfg, out):
        return {"handshake_completed": False, "validation_passed": False}

    m = execute_run(run_config, settings_netns, tmp_path, adapter=failing, executor=FakeExecutor())
    assert m["status"] == "completed" and m["tls_validation"]["handshake_completed"] is False


def test_bad_adapter_result_is_an_error(tmp_path, settings_none, run_config):
    m = execute_run(run_config, settings_none, tmp_path, adapter=lambda c, o: "nope")
    assert m["status"] == "error"


# ---------------------------------------------------------------- network
def _env(run_config, **over):
    ex = FakeExecutor()
    return ex, NetworkEnvironment(ex, dict(run_config, **over))


@pytest.mark.parametrize(
    "direction,c2s,s2c",
    [("both", True, True), ("client_to_server", True, False), ("server_to_client", False, True)],
)
def test_loss_is_applied_to_the_right_router_interface(run_config, direction, c2s, s2c):
    ex, env = _env(run_config, loss_direction=direction)
    env.setup()
    t = env.topo
    qd = [c for c in ex.commands() if "qdisc add" in c]
    to_server = next(c for c in qd if f"dev {t.if_router_s} " in c)
    to_client = next(c for c in qd if f"dev {t.if_router_c} " in c)
    assert ("loss random 3%" in to_server) is c2s
    assert ("loss random 3%" in to_client) is s2c
    assert "delay 25ms" in to_server and "delay 25ms" in to_client  # rtt 50 ms split


def test_zero_loss_has_no_loss_clause(run_config):
    ex, env = _env(run_config, loss_rate_percent=0.0)
    env.setup()
    assert not any("loss" in c for c in ex.commands() if "qdisc add" in c)


def test_setup_failure_midway_still_tears_down(run_config):
    ex = FakeExecutor(fail_on="advmss")
    env = NetworkEnvironment(ex, run_config)
    with pytest.raises(Exception):
        env.setup()
    assert sum("netns del" in c for c in ex.commands()) == 3


def test_teardown_is_idempotent_and_interface_names_fit(run_config):
    ex, env = _env(run_config)
    env.setup()
    env.teardown()
    n = len(ex.history)
    env.teardown()
    assert len(ex.history) == n
    t = Topology.for_run(run_config["run_id"])
    assert all(len(x) <= 15 for x in (t.if_client, t.if_router_c, t.if_router_s, t.if_server))


def test_veth_pairs_created_inside_namespaces(run_config):
    ex, env = _env(run_config)
    env.setup()
    links = [c for c in ex.commands() if "link add" in c]
    assert len(links) == 2 and all(c.count("netns") >= 2 for c in links)


# ---------------------------------------------------------------- capture completeness
GOOD_LOG = "1 packets captured\n1 packets received by filter\n0 packets dropped by kernel\n"
BAD_LOG = "0 packets captured\n16 packets received by filter\n0 packets dropped by kernel\n"


def test_tcpdump_uses_immediate_mode(tmp_path, settings_netns, run_config):
    ex = FakeExecutor()
    execute_run(run_config, settings_netns, tmp_path, executor=ex)
    assert all("--immediate-mode" in c for c in ex.commands() if "tcpdump" in c and " -w " in c)


def test_complete_capture_stats_are_recorded(tmp_path, settings_netns, run_config):
    m = execute_run(run_config, settings_netns, tmp_path, executor=FakeExecutor(tcpdump_log=GOOD_LOG))
    assert m["status"] == "completed" and m["capture_status"] == "complete"
    assert m["network_evidence"]["capture_stats"]["client"]["captured"] == 1


def test_unflushed_capture_is_an_error_not_complete(tmp_path, settings_netns, run_config):
    m = execute_run(run_config, settings_netns, tmp_path, executor=FakeExecutor(tcpdump_log=BAD_LOG))
    assert m["status"] == "error" and m["capture_status"] == "incomplete"
    assert any("capture_incomplete" in e and "0 of 16" in e for e in m["errors"])


def test_kernel_drops_make_capture_incomplete(tmp_path, settings_netns, run_config):
    log = "5 packets captured\n5 packets received by filter\n2 packets dropped by kernel\n"
    m = execute_run(run_config, settings_netns, tmp_path, executor=FakeExecutor(tcpdump_log=log))
    assert m["status"] == "error" and any("dropped by kernel" in e for e in m["errors"])


def test_missing_tcpdump_summary_is_not_accepted_as_complete(tmp_path, settings_netns, run_config):
    m = execute_run(
        run_config, settings_netns, tmp_path,
        executor=FakeExecutor(tcpdump_log=None),
    )
    assert m["status"] == "error"
    assert m["capture_status"] == "incomplete"
    assert any("summary missing or incomplete" in error for error in m["errors"])


def test_header_only_pcap_is_not_accepted_as_complete(tmp_path, settings_netns, run_config):
    m = execute_run(
        run_config, settings_netns, tmp_path,
        executor=FakeExecutor(pcap_with_record=False),
    )
    assert m["status"] == "error"
    assert m["capture_status"] == "incomplete"
    assert any("valid packet record" in error for error in m["errors"])


def test_capture_shutdown_nonzero_exit_is_fatal(tmp_path, settings_netns, run_config):
    m = execute_run(
        run_config, settings_netns, tmp_path,
        executor=FakeExecutor(stop_returncode=2),
    )
    assert m["status"] == "error"
    assert m["capture_status"] == "incomplete"
    assert m["network_evidence"]["capture_stop_errors"]
    assert any("capture stop failed" in error for error in m["errors"])

def test_capture_shutdown_still_stops_process_if_sleep_is_interrupted(
    tmp_path, monkeypatch
):
    executor = FakeExecutor()
    capture = PacketCapture(
        executor=executor,
        label="client",
        netns="client",
        interface="veth0",
        pcap_path=tmp_path / "client.pcap",
        port=443,
    )

    capture.start()

    proc = capture._proc
    assert proc is not None

    stop_called = []
    original_stop = proc.stop

    def tracked_stop(*args, **kwargs):
        stop_called.append(True)
        return original_stop(*args, **kwargs)

    def interrupted_sleep(_):
        raise KeyboardInterrupt("simulated interruption")

    monkeypatch.setattr(proc, "stop", tracked_stop)
    monkeypatch.setattr("experiment.capture.time.sleep", interrupted_sleep)

    with pytest.raises(KeyboardInterrupt, match="simulated interruption"):
        capture.stop()

    assert stop_called == [True]
    assert capture._proc is None
    assert capture.stats == {
        "captured": 1,
        "received_by_filter": 1,
        "dropped_by_kernel": 0,
    }
    assert "KeyboardInterrupt" in capture.stop_error

def test_offload_readback_covers_all_four_interfaces(run_config):
    ex, env = _env(run_config)
    report = env.offload_report()
    assert set(report) == {"client", "router_to_client", "router_to_server", "server"}
    ethtool_reads = [cmd for cmd in ex.history if len(cmd) >= 3 and cmd[-2:] == ["-k", cmd[-1]]]
    assert len(ethtool_reads) == 4

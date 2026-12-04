"""Shared fixtures: a fake executor that never touches the real system."""

from __future__ import annotations

from pathlib import Path
from typing import List

import pytest
import struct

from experiment.config import ExperimentSettings, NetworkSettings
from experiment.matrix import CONFIG_IDS, Cell, expand_runs
from experiment.process import CommandError, CommandResult, Executor, ManagedProcess


class FakePopen:
    def __init__(self, stop_returncode=0):
        self._alive = True
        self.returncode = None
        self.stop_returncode = stop_returncode

    def poll(self):
        return None if self._alive else self.returncode

    def send_signal(self, sig):
        self._alive = False
        self.returncode = self.stop_returncode

    def wait(self, timeout=None):
        return self.returncode or 0


class FakeExecutor(Executor):
    """Records commands; pretends every command succeeds. tcpdump 'writes' a PCAP header.

    fail_on: substring -> raise CommandError when a command containing it runs (simulates
    a mid-setup failure). write_pcaps=False simulates captures that never produced data.
    """

    def __init__(
        self,
        fail_on: str | None = None,
        write_pcaps: bool = True,
        tcpdump_log: str | None = "1 packets captured\n1 packets received by filter\n0 packets dropped by kernel\n",
        pcap_with_record: bool = True,
        stop_returncode: int = 0,
    ):
        super().__init__(dry_run=False)
        self.fail_on = fail_on
        self.write_pcaps = write_pcaps
        self.tcpdump_log = tcpdump_log  # text written to the .tcpdump.log, as tcpdump's exit summary
        self.pcap_with_record = pcap_with_record
        self.stop_returncode = stop_returncode

    def _joined(self, cmd) -> str:
        return " ".join(map(str, cmd))

    def run(self, cmd, check=True, timeout=30) -> CommandResult:
        cmd = [str(c) for c in cmd]
        self.history.append(cmd)
        if self.fail_on and self.fail_on in self._joined(cmd) and "netns del" not in self._joined(cmd):
            if check:
                raise CommandError(cmd, 1, "simulated failure")
            return CommandResult(cmd, 1, "", "simulated failure")
        if cmd and cmd[0] == "openssl" and "version" in cmd:
            return CommandResult(cmd, 0, "OpenSSL 3.0.0 test fixture\n", "")
        return CommandResult(cmd, 0, "", "")

    def popen(self, cmd, stderr_path=None) -> ManagedProcess:
        cmd = [str(c) for c in cmd]
        self.history.append(cmd)
        if self.write_pcaps and "-w" in cmd:
            path = Path(cmd[cmd.index("-w") + 1])
            # Minimal classic-PCAP header plus one record; enough for structural checks.
            global_header = (
                b"\xd4\xc3\xb2\xa1"
                + struct.pack("<HHIIII", 2, 4, 0, 0, 262144, 1)
            )
            if self.pcap_with_record:
                frame = b"\x00" * 14
                record_header = struct.pack("<IIII", 1, 0, len(frame), len(frame))
                path.write_bytes(global_header + record_header + frame)
            else:
                path.write_bytes(global_header)
            if self.tcpdump_log is not None and stderr_path is not None:
                Path(stderr_path).write_text(self.tcpdump_log)
        return ManagedProcess(cmd, FakePopen(self.stop_returncode), stderr_path)  # type: ignore[arg-type]

    def commands(self) -> List[str]:
        return [self._joined(c) for c in self.history]


@pytest.fixture
def settings_none() -> ExperimentSettings:
    return ExperimentSettings(network_mode="none", repeats=2, network=NetworkSettings())


@pytest.fixture
def settings_netns() -> ExperimentSettings:
    return ExperimentSettings(network_mode="netns", repeats=2, network=NetworkSettings())


@pytest.fixture
def run_config(settings_none):
    cell = Cell(CONFIG_IDS[("X25519MLKEM768", "forced_hrr")], "X25519MLKEM768", "forced_hrr", 3.0, "both")
    return expand_runs([cell], settings_none, experiment_id="t", repeats=1)[0]

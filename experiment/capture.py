"""Packet capture at both endpoints (tcpdump inside the client and server namespaces)."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Optional

from .network import netns_exec
from .process import CommandError, Executor, ManagedProcess

PCAP_GLOBAL_HEADER_BYTES = 24


class PacketCapture:
    """One tcpdump process writing one PCAP.

    Placement: the capture runs on the endpoint's own veth interface, so it sees every
    packet that endpoint sends (before the router's netem) and every packet that
    survives to reach it. Timestamps are nanosecond precision from the single host clock.
    """

    def __init__(
        self,
        executor: Executor,
        label: str,
        netns: str,
        interface: str,
        pcap_path: Path,
        port: int,
        snaplen: int = 262144,
    ):
        self.ex = executor
        self.label = label
        self.netns = netns
        self.interface = interface
        self.pcap_path = Path(pcap_path)
        self.port = port
        self.snaplen = snaplen
        self._proc: Optional[ManagedProcess] = None

    def command(self) -> list[str]:
        return netns_exec(
            self.netns,
            [
                "tcpdump", "-i", self.interface, "-n", "-U",
                "-s", str(self.snaplen),
                "--time-stamp-precision", "nano",
                "-Z", "root",  # do not drop privileges: root must keep write access to the PCAP
                "-w", str(self.pcap_path),
                "tcp", "and", "port", str(self.port),
            ],
        )

    def start(self, ready_timeout_s: float = 5.0) -> None:
        err_path = self.pcap_path.with_suffix(".tcpdump.log")
        self._proc = self.ex.popen(self.command(), stderr_path=err_path)
        if self.ex.dry_run:
            return
        deadline = time.monotonic() + ready_timeout_s
        while time.monotonic() < deadline:
            if self._proc.poll() is not None:
                detail = err_path.read_text(errors="replace") if err_path.exists() else ""
                raise CommandError(self._proc.cmd, self._proc.poll() or 1, f"tcpdump exited early: {detail}")
            if self.pcap_path.exists() and self.pcap_path.stat().st_size >= PCAP_GLOBAL_HEADER_BYTES:
                return  # tcpdump has written its header -> it is listening
            time.sleep(0.05)
        cmd = self._proc.cmd
        self.stop()
        raise CommandError(cmd, 124, f"{self.label} capture not ready after {ready_timeout_s}s")

    def stop(self) -> None:
        if self._proc is not None:
            if not self.ex.dry_run:
                time.sleep(0.3)  # let in-flight packets reach the capture buffer
            self._proc.stop()
            self._proc = None

    def exists(self) -> bool:
        return self.pcap_path.is_file() and self.pcap_path.stat().st_size >= PCAP_GLOBAL_HEADER_BYTES

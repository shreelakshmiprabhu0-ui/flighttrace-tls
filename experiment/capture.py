"""Packet capture at both endpoints (tcpdump inside the client and server namespaces)."""

from __future__ import annotations

import re
import time
from pathlib import Path
from typing import Dict, Optional

from .network import netns_exec
from .process import CommandError, Executor, ManagedProcess

PCAP_GLOBAL_HEADER_BYTES = 24


def parse_tcpdump_stats(log_path: Path) -> Optional[Dict[str, int]]:
    """Read the summary tcpdump prints on exit; None if the log is absent or has no summary."""
    try:
        text = Path(log_path).read_text(errors="replace")
    except OSError:
        return None
    vals = {}
    for key, pat in (("captured", r"(\d+) packets? captured"),
                     ("received_by_filter", r"(\d+) packets? received by filter"),
                     ("dropped_by_kernel", r"(\d+) packets? dropped by kernel")):
        m = re.search(pat, text)
        if not m:
            return None
        vals[key] = int(m.group(1))
    return vals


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
        self.stats: Optional[Dict[str, int]] = None

    def command(self) -> list[str]:
        return netns_exec(
            self.netns,
            [
                # --immediate-mode: deliver each packet as it arrives. Without it libpcap holds packets
                # in a ring buffer until a timeout, and a capture stopped soon after a short
                # handshake can end with "N packets received by filter, 0 captured".
                "tcpdump", "-i", self.interface, "-n", "-U", "--immediate-mode",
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
            proc, self._proc = self._proc, None
            try:
                if not self.ex.dry_run:
                    time.sleep(0.5)  # let in-flight packets reach the capture buffer
            finally:
                proc.stop()  # must run even if the sleep is interrupted
                self.stats = parse_tcpdump_stats(self.pcap_path.with_suffix(".tcpdump.log"))

    def incomplete(self) -> Optional[str]:
        """Reason the capture lost packets, judged from tcpdump's own summary; None if fine/unknown."""
        s = self.stats
        if not s:
            return None
        if s["dropped_by_kernel"] > 0:
            return f"{s['dropped_by_kernel']} packets dropped by kernel"
        if s["captured"] < s["received_by_filter"]:
            return f"only {s['captured']} of {s['received_by_filter']} packets written"
        return None

    def exists(self) -> bool:
        return self.pcap_path.is_file() and self.pcap_path.stat().st_size >= PCAP_GLOBAL_HEADER_BYTES


"""Packet capture at both endpoints (tcpdump inside the client and server namespaces)."""

from __future__ import annotations

import re
import struct
import time
from pathlib import Path
from typing import Dict, Optional

from .network import netns_exec
from .process import CommandError, Executor, ManagedProcess

PCAP_GLOBAL_HEADER_BYTES = 24
PCAP_RECORD_HEADER_BYTES = 16
PCAP_MAGIC_ENDIAN = {
    b"\xd4\xc3\xb2\xa1": "<",  # microsecond, little-endian
    b"\xa1\xb2\xc3\xd4": ">",  # microsecond, big-endian
    b"\x4d\x3c\xb2\xa1": "<",  # nanosecond, little-endian
    b"\xa1\xb2\x3c\x4d": ">",  # nanosecond, big-endian
}


def parse_tcpdump_stats(log_path: Path) -> Optional[Dict[str, int]]:
    """Read the summary tcpdump prints on exit; None if the log is absent or has no summary."""
    try:
        text = Path(log_path).read_text(errors="replace")
    except OSError:
        return None

    vals = {}
    for key, pat in (
        ("captured", r"(\d+) packets? captured"),
        ("received_by_filter", r"(\d+) packets? received by filter"),
        ("dropped_by_kernel", r"(\d+) packets? dropped by kernel"),
    ):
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
        self.stop_error: Optional[str] = None

    def command(self) -> list[str]:
        return netns_exec(
            self.netns,
            [
                # --immediate-mode: deliver each packet as it arrives. Without it libpcap holds packets
                # in a ring buffer until a timeout, and a capture stopped soon after a short
                # handshake can end with "N packets received by filter, 0 captured".
                "tcpdump",
                "-i",
                self.interface,
                "-n",
                "-U",
                "--immediate-mode",
                "-s",
                str(self.snaplen),
                "--time-stamp-precision",
                "nano",
                "-Z",
                "root",  # do not drop privileges: root must keep write access to the PCAP
                "-w",
                str(self.pcap_path),
                "tcp",
                "and",
                "port",
                str(self.port),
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
                raise CommandError(
                    self._proc.cmd,
                    self._proc.poll() or 1,
                    f"tcpdump exited early: {detail}",
                )

            if (
                self.pcap_path.exists()
                and self.pcap_path.stat().st_size >= PCAP_GLOBAL_HEADER_BYTES
            ):
                return  # tcpdump has written its header -> it is listening

            time.sleep(0.05)

        cmd = self._proc.cmd
        self.stop()
        raise CommandError(
            cmd,
            124,
            f"{self.label} capture not ready after {ready_timeout_s}s",
        )

    def stop(self) -> None:
        if self._proc is None:
            return

        proc, self._proc = self._proc, None
        returncode = None

        try:
            try:
                if not self.ex.dry_run:
                    time.sleep(0.5)
            finally:
                # Always stop tcpdump, even if the sleep is interrupted.
                returncode = proc.stop()

        except BaseException as exc:
            self.stop_error = f"{type(exc).__name__}: {exc}"
            raise

        finally:
            # Preserve the tcpdump summary even when shutdown itself fails.
            self.stats = parse_tcpdump_stats(
                self.pcap_path.with_suffix(".tcpdump.log")
            )

        if not self.ex.dry_run and returncode != 0:
            detail = (
                "return code unavailable"
                if returncode is None
                else f"status {returncode}"
            )
            self.stop_error = f"tcpdump did not exit cleanly ({detail})"
            raise CommandError(
                proc.cmd,
                int(returncode) if returncode is not None else 1,
                self.stop_error,
            )

    def incomplete(self) -> Optional[str]:
        """Return a concrete reason when capture completeness cannot be established."""
        if self.stop_error:
            return self.stop_error

        s = self.stats
        if not s:
            return "tcpdump capture summary missing or incomplete"

        if s["dropped_by_kernel"] > 0:
            return f"{s['dropped_by_kernel']} packets dropped by kernel"

        if s["captured"] < s["received_by_filter"]:
            return f"only {s['captured']} of {s['received_by_filter']} packets written"

        if s["captured"] <= 0:
            return "tcpdump reported zero captured packets"

        if not self.exists():
            return "PCAP has no complete packet record"

        return None

    def exists(self) -> bool:
        """Return true only for a classic PCAP containing at least one packet record."""
        try:
            size = self.pcap_path.stat().st_size
            with self.pcap_path.open("rb") as handle:
                header = handle.read(PCAP_GLOBAL_HEADER_BYTES)
                record_header = handle.read(PCAP_RECORD_HEADER_BYTES)
        except OSError:
            return False

        if size < PCAP_GLOBAL_HEADER_BYTES + PCAP_RECORD_HEADER_BYTES + 1:
            return False

        endian = PCAP_MAGIC_ENDIAN.get(header[:4])
        if (
            endian is None
            or len(header) != PCAP_GLOBAL_HEADER_BYTES
            or len(record_header) != PCAP_RECORD_HEADER_BYTES
        ):
            return False

        try:
            major, minor = struct.unpack(f"{endian}HH", header[4:8])
            snaplen = struct.unpack(f"{endian}I", header[16:20])[0]
            captured_len, original_len = struct.unpack(
                f"{endian}II", record_header[8:16]
            )
        except struct.error:
            return False

        return (
            (major, minor) == (2, 4)
            and snaplen > 0
            and captured_len > 0
            and captured_len <= snaplen
            and original_len >= captured_len
            and captured_len <= size - PCAP_GLOBAL_HEADER_BYTES - PCAP_RECORD_HEADER_BYTES
        )

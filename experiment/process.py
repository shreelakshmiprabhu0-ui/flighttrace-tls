"""Subprocess helpers with dry-run support.

Every external command in the experiment package goes through ``Executor`` so
that (a) dry-run mode can print the plan without touching the system and
(b) tests can substitute a fake executor.
"""

from __future__ import annotations

import os
import shlex
import signal
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional, Sequence


class CommandError(RuntimeError):
    """A command exited non-zero (or could not be started)."""

    def __init__(self, cmd: Sequence[str], returncode: int, stderr: str = ""):
        self.cmd = list(cmd)
        self.returncode = returncode
        self.stderr = stderr
        super().__init__(
            f"command failed (rc={returncode}): {shlex.join(self.cmd)}\n{stderr}".rstrip()
        )


@dataclass
class CommandResult:
    cmd: List[str]
    returncode: int
    stdout: str = ""
    stderr: str = ""


class ManagedProcess:
    """A long-running background process (e.g. tcpdump)."""

    def __init__(self, cmd: Sequence[str], popen: Optional[subprocess.Popen], stderr_path: Optional[Path]):
        self.cmd = list(cmd)
        self._p = popen
        self.stderr_path = stderr_path

    @property
    def pid(self) -> Optional[int]:
        return self._p.pid if self._p else None

    def poll(self) -> Optional[int]:
        return self._p.poll() if self._p else 0

    def stop(self, timeout: float = 5.0) -> Optional[int]:
        """SIGINT first (lets tcpdump flush), then SIGTERM, then SIGKILL."""
        if self._p is None:
            return 0
        if self._p.poll() is None:
               for sig in (signal.SIGINT, signal.SIGTERM, getattr(signal, "SIGKILL", signal.SIGTERM)):
                try:
                    self._p.send_signal(sig)
                except ProcessLookupError:
                    break
                try:
                    self._p.wait(timeout=timeout)
                    break
                except subprocess.TimeoutExpired:
                    continue
        return self._p.returncode


@dataclass
class Executor:
    """Runs (or, in dry-run mode, only records) external commands."""

    dry_run: bool = False
    verbose: bool = False
    history: List[List[str]] = field(default_factory=list)

    def _note(self, cmd: Sequence[str]) -> None:
        self.history.append(list(cmd))
        if self.dry_run or self.verbose:
            prefix = "[dry-run]" if self.dry_run else "[exec]"
            print(f"{prefix} {shlex.join(cmd)}")

    def run(
        self,
        cmd: Sequence[str],
        check: bool = True,
        timeout: Optional[float] = 30,
    ) -> CommandResult:
        cmd = [str(c) for c in cmd]
        self._note(cmd)
        if self.dry_run:
            return CommandResult(cmd, 0)
        try:
            cp = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        except FileNotFoundError as exc:
            if check:
                raise CommandError(cmd, 127, f"executable not found: {exc}") from exc
            return CommandResult(cmd, 127, "", str(exc))
        except subprocess.TimeoutExpired as exc:
            if check:
                raise CommandError(cmd, 124, f"timed out after {timeout}s") from exc
            return CommandResult(cmd, 124, "", "timeout")
        res = CommandResult(cmd, cp.returncode, cp.stdout, cp.stderr)
        if check and cp.returncode != 0:
            raise CommandError(cmd, cp.returncode, cp.stderr.strip())
        return res

    def popen(self, cmd: Sequence[str], stderr_path: Optional[Path] = None) -> ManagedProcess:
        cmd = [str(c) for c in cmd]
        self._note(cmd)
        if self.dry_run:
            return ManagedProcess(cmd, None, stderr_path)
        err = open(stderr_path, "wb") if stderr_path else subprocess.DEVNULL
        try:
            p = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=err, start_new_session=True)
        except FileNotFoundError as exc:
            raise CommandError(cmd, 127, f"executable not found: {exc}") from exc
        finally:
            if stderr_path:
                err.close()  # child holds its own copy of the fd
        return ManagedProcess(cmd, p, stderr_path)


def is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0

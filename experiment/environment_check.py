"""Environment prerequisite checks (run before any real experiment)."""

from __future__ import annotations

import os
import platform
import shutil
import sys
from dataclasses import dataclass, asdict
from typing import Callable, Dict, List

from .process import Executor, is_root


@dataclass
class CheckResult:
    name: str
    ok: bool
    detail: str
    required: bool = True


def _tool(name: str, required: bool = True, version_args: List[str] | None = None) -> CheckResult:
    path = shutil.which(name)
    if not path:
        return CheckResult(f"tool:{name}", False, "not found in PATH", required)
    detail = path
    if version_args:
        res = Executor().run([name, *version_args], check=False, timeout=10)
        first = (res.stdout or res.stderr).strip().splitlines()
        if first:
            detail = f"{path} ({first[0]})"
    return CheckResult(f"tool:{name}", True, detail, required)


def _netem_probe() -> CheckResult:
    """Real capability test: create a throwaway namespace and attach netem to its loopback."""
    ex = Executor()
    ns = "fltrace-probe"
    ex.run(["ip", "netns", "del", ns], check=False)
    try:
        r = ex.run(["ip", "netns", "add", ns], check=False)
        if r.returncode != 0:
            return CheckResult("probe:netns", False, f"cannot create namespace: {r.stderr.strip()}")
        r = ex.run(
            ["ip", "netns", "exec", ns, "tc", "qdisc", "add", "dev", "lo", "root",
             "netem", "delay", "1ms", "loss", "random", "1%"],
            check=False,
        )
        if r.returncode != 0:
            return CheckResult(
                "probe:netem", False,
                f"tc netem failed ({r.stderr.strip()}). Kernel may lack sch_netem "
                "(common on stock WSL2 kernels); use a full Linux VM or a kernel with netem.",
            )
        return CheckResult("probe:netns+netem", True, "namespace + tc netem work")
    finally:
        ex.run(["ip", "netns", "del", ns], check=False)


def run_checks(openssl_bin: str = "openssl", probe: bool = True) -> List[CheckResult]:
    results: List[CheckResult] = []
    results.append(CheckResult("os:linux", sys.platform.startswith("linux"), f"{platform.system()} {platform.release()}"))
    results.append(CheckResult("python>=3.10", sys.version_info >= (3, 10), platform.python_version()))
    results.append(CheckResult("privileges:root", is_root(), f"euid={os.geteuid() if hasattr(os, 'geteuid') else 'n/a'} "
                               "(tc, ip netns and tcpdump need root: run with sudo)"))
    results.append(_tool("ip", True, ["-V"]))
    results.append(_tool("tc", True, ["-V"]))
    results.append(_tool("tcpdump", True, ["--version"]))
    results.append(_tool("ethtool", False, ["--version"]))
    results.append(_tool("ping", False))
    results.append(_tool("tshark", False, ["--version"]))
    results.append(_tool(openssl_bin, True, ["version"]))
    if probe and sys.platform.startswith("linux") and is_root() and shutil.which("ip") and shutil.which("tc"):
        results.append(_netem_probe())
    else:
        results.append(CheckResult("probe:netns+netem", False, "skipped (needs Linux, root, ip and tc)"))
    return results


def required_failures(results: List[CheckResult]) -> List[CheckResult]:
    return [r for r in results if r.required and not r.ok]


def format_report(results: List[CheckResult]) -> str:
    lines = []
    for r in results:
        mark = "PASS" if r.ok else ("FAIL" if r.required else "warn")
        lines.append(f"[{mark}] {r.name:<22} {r.detail}")
    fails = required_failures(results)
    lines.append("")
    lines.append("READY" if not fails else f"NOT READY: {len(fails)} required check(s) failed")
    return "\n".join(lines)


def as_dicts(results: List[CheckResult]) -> List[Dict[str, object]]:
    return [asdict(r) for r in results]

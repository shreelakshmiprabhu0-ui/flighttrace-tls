"""Run orchestrator: one run = one self-contained directory (manifest, PCAPs, logs, status).

Status values written to run_manifest.json:
    running      written first, so a hard crash still leaves evidence
    completed    the run executed and the adapter returned a result (the TLS outcome,
                 including a failed handshake, is recorded in ``tls_validation``)
    error        infrastructure/adapter/capture problem; the run is NOT usable data
    interrupted  Ctrl-C / SIGTERM
    dry_run      commands were printed, nothing executed (returned only, never written)
"""

from __future__ import annotations

import importlib
import json
import os
import hashlib
import platform
import shutil
import subprocess
import signal
import sys
import threading
import time
import traceback
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence

from . import environment_check
from .capture import PacketCapture
from .config import ConfigError, ExperimentSettings, validate_run_config
from .network import NetworkEnvironment
from .process import Executor

Adapter = Callable[[Dict[str, Any], str], Dict[str, Any]]

ARTIFACT_NAMES = {
    "client_pcap": "client.pcap",
    "server_pcap": "server.pcap",
    "client_log": "client.log",
    "server_log": "server.log",
    "tls_keylog": "client.keys",
}
EXPECTED_ADAPTER_KEYS = ("handshake_completed", "validation_passed")
SCHEMA_VERSION = "1.0"  # bump when run_manifest.schema.json changes in a way consumers must know about


class RunDirectoryExists(ConfigError):
    pass


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def load_adapter(spec: str) -> Adapter:
    """'mock' or 'package.module:function' (default function: execute_handshake)."""
    if spec == "mock":
        from .mock_adapter import execute_handshake
        return execute_handshake
    mod_name, _, fn_name = spec.partition(":")
    try:
        mod = importlib.import_module(mod_name)
    except ImportError as exc:
        raise ConfigError(f"cannot import TLS adapter module {mod_name!r}: {exc}") from exc
    fn = getattr(mod, fn_name or "execute_handshake", None)
    if not callable(fn):
        raise ConfigError(f"adapter {spec!r} has no callable {fn_name or 'execute_handshake'!r}")
    return fn


def write_json_atomic(path: Path, data: Any) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=False, default=str) + "\n", encoding="utf-8")
    os.replace(tmp, path)


@contextmanager
def sigterm_as_interrupt() -> Iterator[None]:
    """Turn SIGTERM into KeyboardInterrupt so the cleanup path runs."""
    if threading.current_thread() is not threading.main_thread():
        yield
        return

    def handler(signum, frame):
        raise KeyboardInterrupt(f"signal {signum}")

    old = signal.signal(signal.SIGTERM, handler)
    try:
        yield
    finally:
        signal.signal(signal.SIGTERM, old)


def _git(args: List[str]) -> Optional[str]:
    try:
        res = subprocess.run(
            ["git", *args],
            cwd=Path(__file__).resolve().parents[1],
            capture_output=True,
            text=True,
            check=True,
            timeout=5,
        )
        return res.stdout.strip()
    except Exception:
        return None


def _sha256_file(path: str) -> Optional[str]:
    try:
        return hashlib.sha256(Path(path).read_bytes()).hexdigest()
    except OSError:
        return None




def _source_tree_fingerprint(root: str | Path = ".") -> Dict[str, Any]:
    """Hash project source/configuration files, excluding generated run/output trees."""
    base = Path(root).resolve()
    excluded_dirs = {
        ".git", ".pytest_cache", ".mypy_cache", ".ruff_cache", "__pycache__",
        ".venv", "venv", "env", "data", "outputs", "reports", "build", "dist",
    }
    files = []
    for path in base.rglob("*"):
        try:
            relative = path.relative_to(base)
        except ValueError:
            continue
        if any(part in excluded_dirs for part in relative.parts):
            continue
        if path.is_file() and path.suffix != ".pyc":
            files.append(path)

    digest = hashlib.sha256()
    for path in sorted(files, key=lambda item: item.relative_to(base).as_posix()):
        relative = path.relative_to(base).as_posix().encode("utf-8")
        content_digest = hashlib.sha256(path.read_bytes()).digest()
        digest.update(len(relative).to_bytes(8, "big"))
        digest.update(relative)
        digest.update(content_digest)
    return {"sha256": digest.hexdigest(), "file_count": len(files)}

def collect_environment(ex: Executor, openssl_bin: str, *, require_openssl: bool = True) -> Dict[str, Any]:
    def first_line(cmd: List[str], *, required: bool = False) -> str:
        """Collect a tool version; fail closed for required executables."""
        executable = cmd[0]
        if not (Path(executable).is_file() or shutil.which(executable)):
            message = f"required executable not found: {executable}"
            if required:
                raise RuntimeError(message)
            return "unavailable:not_found_in_PATH"
        try:
            res = ex.run(cmd, check=False, timeout=10)
            lines = (res.stdout or res.stderr).strip().splitlines()
            if res.returncode == 0 and lines:
                return lines[0]
            detail = (res.stderr or res.stdout).strip().splitlines()
            message = f"version command failed for {executable}: exit {res.returncode}: {detail[0] if detail else 'no version output'}"
            if required:
                raise RuntimeError(message)
            return f"unavailable:exit_{res.returncode}:{detail[0] if detail else 'no_version_output'}"
        except (OSError, PermissionError, subprocess.SubprocessError) as exc:
            if required:
                raise RuntimeError(f"required executable failed: {executable}: {exc}") from exc
            return f"unavailable:{type(exc).__name__}:{exc}"

    os_name = f"{platform.system()} {platform.release()}"  # no subprocess (platform.platform() may call `file`)
    try:
        for line in Path("/etc/os-release").read_text().splitlines():
            if line.startswith("PRETTY_NAME="):
                os_name = line.split("=", 1)[1].strip('"')
    except OSError:
        pass

    git_status = _git(["status", "--porcelain", "--untracked-files=all"])
    project_root = Path(__file__).resolve().parents[1]
    source_tree = _source_tree_fingerprint(project_root)

    return {
        "os": os_name,
        "kernel": platform.release(),
        "machine": platform.machine(),
        "openssl_binary": openssl_bin,
        "openssl_version": first_line([openssl_bin, "version"], required=require_openssl),
        "tshark_version": first_line(["tshark", "--version"]),
        "tcpdump_version": first_line(["tcpdump", "--version"]),
        "iproute2_version": first_line(["ip", "-V"]),
        "python_version": platform.python_version(),
        "git_commit": _git(["rev-parse", "HEAD"]),
        # Include untracked source files: they can affect a run just as modified files do.
        "git_dirty": None if git_status is None else bool(git_status),
        "source_tree_sha256": source_tree["sha256"],
        "source_tree_file_count": source_tree["file_count"],
        "config_sha256": {
            "experiment": _sha256_file(project_root / "configs/experiment.yaml"),
            "primary_matrix": _sha256_file(project_root / "configs/primary_matrix.yaml"),
            "directional_loss": _sha256_file(project_root / "configs/directional_loss.yaml"),
            "tls_profiles_py": _sha256_file(project_root / "tls/profiles.py"),
        },
        "note": "Person 2's adapter should also report exact OpenSSL/provider versions in tls_validation.",
    }


def _check_adapter_result(
    result: Any,
    warnings: List[str],
    errors: List[str],
) -> Dict[str, Any]:
    if not isinstance(result, dict):
        errors.append(f"adapter returned {type(result).__name__}, expected dict")
        return {}

    try:
        json.dumps(result)
    except TypeError as exc:
        errors.append(f"adapter result is not JSON-serialisable: {exc}")
        return {}

    for key in EXPECTED_ADAPTER_KEYS:
        if key not in result:
            warnings.append(f"adapter_result_missing_key:{key}")

    return result


def _chown_to_invoking_user(path: Path) -> None:
    """Runs are normally started with sudo; hand the evidence back to the invoking user.
    Best effort: never raises, does nothing when not running as root under sudo."""
    uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
    if not uid or not gid or os.geteuid() != 0:
        return

    try:
        u, g = int(uid), int(gid)
        os.chown(path, u, g)
        for root, dirs, files in os.walk(path):
            for name in dirs + files:
                os.lchown(os.path.join(root, name), u, g)
    except Exception:
        pass


def execute_run(
    run_config: Dict[str, Any],
    settings: ExperimentSettings,
    run_root: str | Path,
    adapter: Optional[Adapter] = None,
    dry_run: bool = False,
    executor: Optional[Executor] = None,
    openssl_bin: str | None = None,
    provenance: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Execute one run and return its manifest (also written to disk unless dry_run).

    ``provenance`` is stored in the manifest so a run can be traced to the git
    commit, source-tree fingerprint and selected configuration files that produced it.
    """
    validate_run_config(run_config)
    ex = executor or Executor(dry_run=dry_run)
    dry_run = ex.dry_run
    openssl_bin = openssl_bin or os.environ.get("FLIGHTTRACE_OPENSSL", "openssl")
    run_dir = Path(run_root) / run_config["run_id"]
    use_net = settings.network_mode == "netns"

    if dry_run:
        print(f"[dry-run] run {run_config['run_id']}  (dir would be {run_dir})")
    else:
        if run_dir.exists():
            raise RunDirectoryExists(
                f"run directory already exists: {run_dir} (raw evidence is never overwritten)"
            )
        run_dir.mkdir(parents=True)

    adapter = adapter or load_adapter(settings.adapter)
    cfg = dict(run_config)
    cfg["handshake_timeout_s"] = settings.handshake_timeout_s

    net: Optional[NetworkEnvironment] = None
    captures: List[PacketCapture] = []
    errors: List[str] = []
    warnings: List[str] = []
    tls_result: Dict[str, Any] = {}
    evidence: Dict[str, Any] = {}
    quality: Dict[str, Any] = {}
    network_desc: Dict[str, Any] = {"mode": "none"}
    status = "completed"
    started = utc_now()
    t0 = time.monotonic()

    manifest: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "run_id": cfg["run_id"],
        "status": "running",
        "started_at_utc": started,
        "finished_at_utc": None,
        "config": cfg,
        "provenance": provenance or {},
    }

    if not dry_run:
        write_json_atomic(run_dir / "run_manifest.json", manifest)

    interrupted: Optional[BaseException] = None
    environment: Dict[str, Any] = {}

    try:
        with sigterm_as_interrupt():
            environment = collect_environment(ex, openssl_bin, require_openssl=not dry_run)

            if use_net:
                if not dry_run:
                    from .network import cleanup_stale

                    stale = cleanup_stale(ex)
                    if stale:
                        warnings.append(f"stale_namespaces_removed: {stale}")

                net = NetworkEnvironment(
                    ex,
                    cfg,
                    disable_offloads=settings.network.disable_offloads,
                )

                # Real runs: create topology without impairment first.
                # Dry runs: print the planned impairment commands without executing them.
                net.setup(apply_impairment=dry_run)
                network_desc = net.describe()

                from .ping_gate import ping_quality

                if dry_run:
                    quality = {
                        "passed": None,
                        "skipped": True,
                        "reason": "dry_run_no_network_test_performed",
                    }
                else:
                    # Check baseline network quality BEFORE applying packet loss/delay.
                    quality = ping_quality(
                        net.topo.ns_client,
                        net.topo.server_ip,
                        count=40,
                        interval=0.05,
                        warmup=3,
                    )

                if quality.get("passed") is False:
                    warnings.append(f"environment_quality_failed: {quality}")

                # Apply the configured impairment only after the baseline quality check.
                if not dry_run:
                    net.apply_impairment()

                quality["netem_applied_after_quality_check"] = not dry_run
                cfg["network"] = net.adapter_info()

                for label, ns, ifname in (
                    ("client", net.topo.ns_client, net.topo.if_client),
                    ("server", net.topo.ns_server, net.topo.if_server),
                ):
                    cap = PacketCapture(
                        ex,
                        label,
                        ns,
                        ifname,
                        run_dir / f"{label}.pcap",
                        port=int(cfg["server_port"]),
                        snaplen=settings.snaplen,
                    )
                    cap.start()
                    captures.append(cap)

                evidence["tcp_settings"] = net.tcp_settings_snapshot()
                evidence["offloads_after_setup"] = net.offload_report()

            else:
                cfg["network"] = {"mode": "none"}

            if not dry_run:
                write_json_atomic(run_dir / "run_config.json", cfg)

            if dry_run:
                print(
                    f"[dry-run] would call adapter {settings.adapter!r}."
                    f"execute_handshake(run_config, {run_dir})"
                )
            else:
                t_adapter = time.monotonic()
                try:
                    raw = adapter(cfg, str(run_dir))
                finally:
                    evidence["adapter_wall_ms"] = round(
                        (time.monotonic() - t_adapter) * 1000,
                        3,
                    )

                tls_result = _check_adapter_result(raw, warnings, errors)

    except KeyboardInterrupt as exc:
        status = "interrupted"
        interrupted = exc
        errors.append(f"interrupted: {exc!r}")

    except BaseException as exc:  # includes CommandError/NetworkError/adapter exceptions
        status = "error"
        errors.append(f"{type(exc).__name__}: {exc}")
        errors.append(traceback.format_exc())

    finally:
        # Cleanup runs on success, failure and interruption.
        # Ignore further SIGINT/SIGTERM while cleaning up, so a second signal cannot skip teardown.
        _prev_handlers = {}

        for _sig in (signal.SIGINT, signal.SIGTERM):
            _prev_handlers[_sig] = signal.signal(_sig, signal.SIG_IGN)

        try:
            for cap in captures:
                try:
                    cap.stop()
                except BaseException as exc:
                    errors.append(f"capture stop failed ({cap.label}): {exc}")
                    if status == "completed":
                        status = "error"

            if net is not None:
                try:
                    evidence["netem_stats"] = net.netem_stats()
                except BaseException as exc:
                    warnings.append(f"could not read netem stats: {exc}")

                td = net.teardown()
                if td:
                    errors.extend(f"teardown: {e}" for e in td)
                    if status == "completed":
                        status = "error"
                    warnings.append(
                        "teardown_incomplete: run `python scripts/check_environment.py --cleanup`"
                    )

        finally:
            for _sig, _h in _prev_handlers.items():
                signal.signal(_sig, _h)

    # ---- post-run evidence checks
    artifacts: Dict[str, Optional[str]] = {}
    capture_status = "skipped"

    if not dry_run:
        for key, fname in ARTIFACT_NAMES.items():
            artifacts[key] = fname if (run_dir / fname).is_file() else None

        if use_net:
            have = len(captures) == 2 and all(c.exists() for c in captures)
            lost = {}
            for capture in captures:
                reason = capture.incomplete()
                if reason:
                    lost[capture.label] = reason
            evidence["capture_stats"] = {c.label: c.stats for c in captures}
            evidence["capture_stop_errors"] = {
                c.label: c.stop_error for c in captures if c.stop_error
            }
            capture_status = "complete" if (have and not lost) else "incomplete"

            if status == "completed" and not have:
                status = "error"
                errors.append("capture_missing_or_invalid: client.pcap and/or server.pcap lacks a valid packet record")
            if status == "completed" and lost:
                status = "error"
                errors.append(f"capture_incomplete: {lost}")

        for key in ("client_log", "server_log", "tls_keylog"):
            if status == "completed" and artifacts[key] is None:
                warnings.append(f"artifact_missing:{ARTIFACT_NAMES[key]}")

        if status == "completed" and errors:
            status = "error"

        if status == "completed" and not tls_result:
            status = "error"
            errors.append("no usable adapter result")

    manifest.update({
        "status": ("error" if errors else "dry_run") if dry_run else status,
        "finished_at_utc": utc_now(),
        "runner_wall_s": round(time.monotonic() - t0, 3),
        "config": cfg,
        "environment": environment,
        "environment_quality": quality,
        "network": network_desc,
        "network_evidence": evidence,
        "capture_status": capture_status,
        "capture_placement": (
            "tcpdump on the client and server veth interfaces; impairment on the router namespace egress"
            if use_net
            else "none (network_mode=none)"
        ),
        "artifacts": artifacts,
        "tls_validation": tls_result,
        "warnings": warnings + list(network_desc.get("warnings", [])),
        "errors": errors,
    })

    if not dry_run:
        write_json_atomic(run_dir / "run_manifest.json", manifest)
        if errors:
            (run_dir / "errors.log").write_text("\n".join(errors) + "\n", encoding="utf-8")
        _chown_to_invoking_user(run_dir)

    if interrupted is not None:
        raise interrupted

    return manifest


def run_many(
    run_configs: Sequence[Dict[str, Any]],
    settings: ExperimentSettings,
    run_root: str | Path,
    dry_run: bool = False,
    resume: bool = True,
    stop_on_error: bool = False,
    preflight: bool = True,
    adapter: Optional[Adapter] = None,
    executor: Optional[Executor] = None,
    provenance: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Run a list of run configs. Existing finished runs are skipped when resume=True."""
    if preflight and not dry_run and settings.network_mode == "netns":
        fails = environment_check.required_failures(environment_check.run_checks())
        if fails:
            raise ConfigError(
                "environment not ready:\n"
                + environment_check.format_report(environment_check.run_checks())
            )

    adapter = adapter or load_adapter(settings.adapter)
    summary = {
        "planned": len(run_configs),
        "completed": 0,
        "error": 0,
        "skipped": 0,
        "interrupted": 0,
        "dry_run": 0,
    }

    for i, rc in enumerate(run_configs, 1):
        run_dir = Path(run_root) / rc["run_id"]
        manifest_path = run_dir / "run_manifest.json"

        if resume and not dry_run and manifest_path.is_file():
            prev = json.loads(manifest_path.read_text()).get("status")
            if prev in ("completed", "error"):
                summary["skipped"] += 1
                continue

            import shutil

            aside = Path(run_root) / "_interrupted"
            aside.mkdir(exist_ok=True)
            dest = aside / f"{rc['run_id']}.{int(time.time())}"
            shutil.move(str(run_dir), str(dest))  # evidence is moved, never deleted
            print(f"  incomplete run (status {prev!r}) moved to {dest}; rerunning")

        print(f"[{i}/{len(run_configs)}] {rc['run_id']}")

        try:
            m = execute_run(
                rc,
                settings,
                run_root,
                adapter=adapter,
                dry_run=dry_run,
                executor=executor,
                provenance=provenance,
            )
        except KeyboardInterrupt:
            summary["interrupted"] += 1
            print("Interrupted; cleanup done. Re-run the same command to resume.")
            break

        summary[m["status"]] = summary.get(m["status"], 0) + 1

        if m["status"] == "error" and stop_on_error:
            print(f"Stopping on error in {rc['run_id']}")
            break

    return summary

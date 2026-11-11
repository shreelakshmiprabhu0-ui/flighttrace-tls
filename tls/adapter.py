"""Launch a local OpenSSL TLS 1.3 server/client pair and validate the result."""
from __future__ import annotations
import json
import os
import socket
import subprocess
import time
from pathlib import Path

from .certificates import generate_certificate
from .commands import (
    find_openssl, build_server_command, build_client_command, run_command
)
from .profiles import resolve_profile
from .validation import validate_handshake
from .version_info import collect_version_info

def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])

def _write(path: Path, content: str) -> None:
    path.write_text(content or "", encoding="utf-8", errors="replace")

def execute_handshake(run_config: dict, output_dir: str) -> dict:
    """Execute one TLS handshake.

    Required:
      run_config: dict with profile_id ('C1'...'C4') OR key_exchange and
                  handshake_mode.
      output_dir: directory for logs, key logs, certificates and JSON result.

    Optional:
      openssl_bin, host, port, startup_delay_seconds, client_timeout_seconds.

    Returns a JSON-serialisable dict. The keylog files contain session secrets:
    keep them local, do not commit them, and use only in the controlled lab.
    """
    out = Path(output_dir).resolve()
    out.mkdir(parents=True, exist_ok=True)
    client_log_path = out / "client.log"
    server_log_path = out / "server.log"
    client_keylog_path = out / "client.keys"
    server_keylog_path = out / "server.keys"
    result_path = out / "tls_result.json"

    result = {
        "process_started": False,
        "client_exit_code": None,
        "server_exit_code": None,
        "handshake_completed": False,
        "negotiated_group": None,
        "hrr_observed": False,
        "validation_passed": False,
        "client_log": str(client_log_path),
        "server_log": str(server_log_path),
        "keylog_file": str(client_keylog_path),
        "server_keylog_file": str(server_keylog_path),
        "profile_id": None,
        "errors": [],
    }

    server_proc = None
    client_output = ""
    server_output = ""
    try:
        profile_id, profile = resolve_profile(run_config)
        result["profile_id"] = profile_id
        openssl = find_openssl(run_config.get("openssl_bin"))
        result["openssl"] = collect_version_info(openssl, str(out))

        certs = generate_certificate(openssl, str(out / "certs"))
        host = run_config.get("host", "127.0.0.1")
        port = int(run_config.get("port") or _free_port())
        timeout = int(run_config.get("client_timeout_seconds", 20))
        startup_delay = float(run_config.get("startup_delay_seconds", 0.8))

        server_cmd = build_server_command(
            openssl, certs["certificate"], certs["private_key"], port,
            profile["server_groups"], str(server_keylog_path)
        )
        client_cmd = build_client_command(
            openssl, host, port, profile["client_groups"],
            certs["certificate"], str(client_keylog_path), timeout
        )

        result["server_command"] = server_cmd
        result["client_command"] = client_cmd
        (out / "commands.json").write_text(
            json.dumps({"server": server_cmd, "client": client_cmd}, indent=2),
            encoding="utf-8"
        )

        server_file = open(server_log_path, "w", encoding="utf-8", errors="replace")
        try:
            server_proc = subprocess.Popen(
                server_cmd, stdout=server_file, stderr=subprocess.STDOUT,
                text=True
            )
            result["process_started"] = True
            time.sleep(startup_delay)

            if server_proc.poll() is not None:
                server_file.flush()
                server_output = server_log_path.read_text(encoding="utf-8", errors="replace")
                raise RuntimeError(
                    "OpenSSL server exited before client launch. Check server.log. "
                    + server_output[-2000:]
                )

            client = subprocess.run(
    client_cmd,
    stdin=subprocess.DEVNULL,
    stdout=subprocess.PIPE,
    stderr=subprocess.STDOUT,
    text=True,
    timeout=timeout,
    check=False
) 
            client_output = client.stdout or ""
            result["client_exit_code"] = client.returncode
        finally:
            if server_proc is not None and server_proc.poll() is None:
                server_proc.terminate()
                try:
                    server_proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    server_proc.kill()
                    server_proc.wait(timeout=3)
            server_file.flush()
            server_file.close()

        server_output = server_log_path.read_text(encoding="utf-8", errors="replace")
        _write(client_log_path, client_output)

        # A successful TLS client exit plus the OpenSSL completion marker is
        # used as an initial completion signal; profile validation is separate.
        completion_markers = (
            "CONNECTION ESTABLISHED",
            "Protocol version: TLSv1.3",
        )
        result["handshake_completed"] = (
            result["client_exit_code"] == 0
            and any(marker in client_output for marker in completion_markers)
        )

        validation = validate_handshake(
            profile, client_output, server_output,
            result["client_exit_code"], result["process_started"],
            result["handshake_completed"]
        )
        result.update({
            "negotiated_group": validation["negotiated_group"],
            "hrr_observed": validation["hrr_observed"],
            "validation_passed": validation["validation_passed"],
            "validation": validation,
        })
        result["server_exit_code"] = server_proc.returncode if server_proc else None

    except subprocess.TimeoutExpired as exc:
        result["errors"].append(f"TLS client timed out: {exc}")
        _write(client_log_path, (exc.stdout or "") if isinstance(exc.stdout, str) else "")
    except Exception as exc:
        result["errors"].append(f"{type(exc).__name__}: {exc}")
    finally:
        if server_proc is not None and server_proc.poll() is None:
            server_proc.kill()
            server_proc.wait()
        if not client_log_path.exists():
            _write(client_log_path, client_output)
        if not server_log_path.exists():
            _write(server_log_path, server_output)
        result["artifacts"] = {
            "client_log": str(client_log_path),
            "server_log": str(server_log_path),
            "client_keylog": str(client_keylog_path),
            "server_keylog": str(server_keylog_path),
            "openssl_capabilities": str(out / "openssl_capabilities.json"),
        }
        result["keylog_warning"] = (
            "TLS key logs are sensitive session secrets. Never upload or commit them."
        )
        result_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
    return result

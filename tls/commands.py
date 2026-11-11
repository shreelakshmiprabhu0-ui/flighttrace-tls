"""OpenSSL command construction and safe subprocess helpers."""
from __future__ import annotations
import shutil
import subprocess
from pathlib import Path

def find_openssl(explicit: str | None = None) -> str:
    candidate = explicit or shutil.which("openssl")
    if not candidate:
        raise FileNotFoundError(
            "OpenSSL executable was not found. Install OpenSSL and add it to PATH, "
            "or pass run_config['openssl_bin']."
        )
    return candidate

def run_command(args: list[str], timeout: int = 15) -> subprocess.CompletedProcess:
    return subprocess.run(
        args, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        timeout=timeout, check=False
    )

def build_server_command(openssl: str, cert: str, key: str, port: int,
                         groups: list[str], keylog: str) -> list[str]:
    return [
        openssl, "s_server",
        "-accept", str(port),
        "-cert", cert,
        "-key", key,
        "-tls1_3",
        "-groups", ":".join(groups),
        "-www",
        "-msg",
        "-state",
        "-keylogfile", keylog,
    ]

def build_client_command(openssl: str, host: str, port: int,
                         groups: list[str], cafile: str,
                         keylog: str, timeout_seconds: int) -> list[str]:
    return [
        openssl, "s_client",
        "-connect", f"{host}:{port}",
        "-servername", host,
        "-tls1_3",
        "-groups", ":".join(groups),
        "-CAfile", cafile,
        "-verify_return_error",
        "-brief",
        "-msg",
        "-state",
        "-keylogfile", keylog,
    ]

def check_option_support(openssl: str, subcommand: str, option: str) -> tuple[bool, str]:
    """Check whether an option appears in the installed command's help."""
    result = run_command([openssl, subcommand, "-help"], timeout=10)
    output = result.stdout or ""
    return option in output, output

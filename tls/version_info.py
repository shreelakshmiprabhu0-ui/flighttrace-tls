"""Collect OpenSSL build, provider, and TLS-group capability information."""
from __future__ import annotations
from pathlib import Path
from .commands import run_command

def collect_version_info(openssl: str, output_dir: str | None = None) -> dict:
    commands = {
        "version": [openssl, "version", "-a"],
        "providers": [openssl, "list", "-providers", "-verbose"],
        "tls_groups": [openssl, "list", "-tls-groups"],
        "s_client_help": [openssl, "s_client", "-help"],
        "s_server_help": [openssl, "s_server", "-help"],
    }
    results = {}
    for name, command in commands.items():
        result = run_command(command, timeout=15)
        results[name] = {
            "return_code": result.returncode,
            "output": result.stdout,
        }

    all_text = "\n".join(item["output"] for item in results.values()).lower()
    info = {
        "openssl_binary": openssl,
        "commands": results,
        "x25519mlkem768_mentioned": "x25519mlkem768" in all_text,
        "x25519_mentioned": "x25519" in all_text,
        "note": (
            "Capability text is a preliminary check only. A real handshake "
            "must still succeed and the negotiated group must be verified."
        ),
    }
    if output_dir:
        path = Path(output_dir)
        path.mkdir(parents=True, exist_ok=True)
        import json
        (path / "openssl_capabilities.json").write_text(
            json.dumps(info, indent=2), encoding="utf-8"
        )
    return info

"""Create a local self-signed certificate for isolated TLS experiments."""
from __future__ import annotations
from pathlib import Path
from .commands import run_command

def generate_certificate(openssl: str, output_dir: str,
                         common_name: str = "localhost") -> dict:
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    key_path = out / "server.key"
    cert_path = out / "server.crt"

    if key_path.exists() and cert_path.exists():
        return {"certificate": str(cert_path), "private_key": str(key_path),
                "created": False}

    cmd = [
        openssl, "req", "-x509", "-newkey", "rsa:2048",
        "-keyout", str(key_path), "-out", str(cert_path),
        "-days", "2", "-nodes",
        "-subj", f"/CN={common_name}",
        "-addext", f"subjectAltName=DNS:{common_name},IP:127.0.0.1",
    ]
    result = run_command(cmd, timeout=30)
    if result.returncode != 0 or not cert_path.exists() or not key_path.exists():
        raise RuntimeError("Certificate generation failed:\n" + result.stdout)
    try:
        key_path.chmod(0o600)
    except OSError:
        pass
    return {"certificate": str(cert_path), "private_key": str(key_path),
            "created": True}

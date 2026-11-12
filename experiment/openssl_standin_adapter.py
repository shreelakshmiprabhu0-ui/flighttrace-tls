"""STAND-IN TLS adapter (not Person 2's adapter).

Runs one real TLS 1.3 handshake with the `openssl` binary so the orchestrator, captures and
netem loss can be exercised with real packets before Person 2's adapter is integrated.
Every result is flagged ``"standin": true``. Replace with ``tls.adapter:execute_handshake``
for the study data.

Implements the agreed interface ``execute_handshake(run_config, output_dir) -> dict`` and
honours ``run_config["network"]``: in netns mode the server and client are started inside the
client/server namespaces; in mode "none" they run on 127.0.0.1.

Profiles (what is requested, not assumed):
    direct      client and server both offer only the target group  -> no HelloRetryRequest
    forced_hrr  the client offers [X25519, target] but sends a key share for X25519 only;
                the server accepts only the target group -> HelloRetryRequest
For C1/C2 the target group is X25519 and the HRR group is P-256 (X25519 vs secp256r1), because
a server that only accepts P-256 forces a retry. For C3/C4 the target is X25519MLKEM768
(needs OpenSSL >= 3.5).
"""

from __future__ import annotations

import json
import re
import shutil
import socket
import subprocess
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

# key_exchange -> (group the study measures, group used to force an HRR)
GROUPS = {
    "X25519": ("X25519", "P-256"),
    "X25519MLKEM768": ("X25519MLKEM768", "X25519MLKEM768"),
}


def group_plan(key_exchange: str, handshake_mode: str) -> Dict[str, str]:
    """client_groups / server_groups OpenSSL arguments and the expected negotiated group."""
    target, _ = GROUPS[key_exchange]
    if handshake_mode == "direct":
        return {"client": target, "server": target, "expected": target}
    # forced_hrr: client sends its first key share for X25519 (first group listed) but lists the
    # target second; the server only accepts the target, so it must send a HelloRetryRequest.
    if key_exchange == "X25519":
        return {"client": "X25519:P-256", "server": "P-256", "expected": "P-256"}
    return {"client": "X25519:X25519MLKEM768", "server": "X25519MLKEM768", "expected": "X25519MLKEM768"}


def in_ns(ns: Optional[str], cmd: List[str]) -> List[str]:
    return ["ip", "netns", "exec", ns, *cmd] if ns else cmd


def build_commands(openssl: str, plan: Dict[str, str], host: str, port: int, cert: str, key: str,
                   out: Path) -> Dict[str, List[str]]:
    server = [openssl, "s_server", "-accept", str(port), "-cert", cert, "-key", key, "-tls1_3",
              "-groups", plan["server"], "-keylogfile", str(out / "server.keys"),
              "-naccept", "1", "-www"]
    client = [openssl, "s_client", "-connect", f"{host}:{port}", "-tls1_3", "-groups", plan["client"],
              "-CAfile", cert, "-verify_return_error", "-verify_ip", host,
              "-keylogfile", str(out / "client.keys"), "-brief", "-msg"]
    return {"server": server, "client": client}


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _make_cert(openssl: str, out: Path, ips: List[str]) -> Dict[str, str]:
    cdir = out / "certs"
    cdir.mkdir(exist_ok=True)
    cert, key = cdir / "server.crt", cdir / "server.key"
    san = ",".join(f"IP:{ip}" for ip in ips)
    subprocess.run(
        [openssl, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
         "-keyout", str(key), "-out", str(cert), "-days", "2", "-subj", "/CN=flighttrace-standin",
         "-addext", f"subjectAltName={san}"],
        check=True, capture_output=True, text=True, timeout=30)
    return {"cert": str(cert), "key": str(key)}


def parse_client_output(text: str) -> Dict[str, Any]:
    group = re.search(r"Negotiated TLS1\.3 group:\s*(\S+)", text)  # OpenSSL >= 3.2
    group_name = group.group(1) if group else None
    if group_name is None:  # older OpenSSL: "Server Temp Key: ECDH, prime256v1, 256 bits" / "X25519, 253 bits"
        temp = re.search(r"(?:Server|Peer) Temp Key:\s*(?:ECDH,\s*)?([A-Za-z0-9_-]+)", text)
        if temp:
            group_name = {"prime256v1": "P-256", "secp256r1": "P-256"}.get(temp.group(1), temp.group(1))
    elif group_name == "secp256r1":
        group_name = "P-256"
    # With -msg every handshake message is printed; two ClientHellos sent means the server asked for a retry.
    sent_client_hellos = len(re.findall(r">>>.*ClientHello", text))
    return {
        "established": "CONNECTION ESTABLISHED" in text,
        "tls13": "Protocol version: TLSv1.3" in text,
        "negotiated_group": group_name,
        "client_hellos_sent": sent_client_hellos,
        "hrr_observed": sent_client_hellos >= 2,
    }


def execute_handshake(run_config: Dict[str, Any], output_dir: str) -> Dict[str, Any]:
    out = Path(output_dir).resolve()
    out.mkdir(parents=True, exist_ok=True)
    result: Dict[str, Any] = {
        "standin": True, "adapter": "experiment.openssl_standin_adapter",
        "process_started": False, "client_exit_code": None, "server_exit_code": None,
        "handshake_completed": False, "negotiated_group": None, "hrr_observed": False,
        "validation_passed": False, "client_log": "client.log", "server_log": "server.log",
        "keylog_file": "client.keys", "server_keylog_file": "server.keys", "errors": [],
    }
    server_proc = None
    server_file = None
    try:
        kx, mode = run_config["key_exchange"], run_config["handshake_mode"]
        plan = group_plan(kx, mode)
        result["expected_group"], result["profile"] = plan["expected"], f"{kx}/{mode}"
        openssl = shutil.which(run_config.get("openssl_bin") or "openssl")
        if not openssl:
            raise RuntimeError("openssl not found")
        ver = subprocess.run([openssl, "version"], capture_output=True, text=True).stdout.strip()
        result["openssl_version"] = ver

        net = run_config.get("network") or {}
        if net.get("mode") == "netns":
            host, port = net["server_ip"], int(net["server_port"])
            ns_c, ns_s = net["client_ns"], net["server_ns"]
            ips = [host]
        else:
            host, port, ns_c, ns_s = "127.0.0.1", _free_port(), None, None
            ips = ["127.0.0.1"]
        timeout = float(run_config.get("handshake_timeout_s", 15))

        certs = _make_cert(openssl, out, ips)
        cmds = build_commands(openssl, plan, host, port, certs["cert"], certs["key"], out)
        (out / "commands.json").write_text(json.dumps(cmds, indent=2))

        server_file = open(out / "server.log", "w")
        server_proc = subprocess.Popen(in_ns(ns_s, cmds["server"]), stdin=subprocess.DEVNULL,
                                       stdout=server_file, stderr=subprocess.STDOUT)
        result["process_started"] = True
        time.sleep(float(run_config.get("startup_delay_seconds", 0.8)))
        if server_proc.poll() is not None:
            raise RuntimeError("openssl s_server exited before the client started (see server.log)")

        try:
            cp = subprocess.run(in_ns(ns_c, cmds["client"]), stdin=subprocess.DEVNULL,
                                capture_output=True, text=True, timeout=timeout)
            client_text = (cp.stdout or "") + (cp.stderr or "")
            result["client_exit_code"] = cp.returncode
        except subprocess.TimeoutExpired as exc:
            client_text = ((exc.stdout or b"").decode(errors="replace") if isinstance(exc.stdout, bytes)
                           else (exc.stdout or ""))
            result["errors"].append(f"client timed out after {timeout}s")
        (out / "client.log").write_text(client_text)

        info = parse_client_output(client_text)
        result.update(
            handshake_completed=bool(result["client_exit_code"] == 0 and info["established"] and info["tls13"]),
            negotiated_group=info["negotiated_group"], hrr_observed=info["hrr_observed"],
            client_hellos_sent=info["client_hellos_sent"])
        result["validation_passed"] = bool(
            result["handshake_completed"]
            and info["negotiated_group"] == plan["expected"]
            and info["hrr_observed"] == (mode == "forced_hrr"))
    except Exception as exc:  # the orchestrator records this; it must not crash the run
        result["errors"].append(f"{type(exc).__name__}: {exc}")
    finally:
        if server_proc is not None:
            if server_proc.poll() is None:
                server_proc.terminate()
                try:
                    server_proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    server_proc.kill()
                    server_proc.wait()
            result["server_exit_code"] = server_proc.returncode
        if server_file is not None:
            server_file.close()
        (out / "tls_result.json").write_text(json.dumps(result, indent=2))
    return result

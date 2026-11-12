import shutil

import pytest

from experiment.openssl_standin_adapter import (
    build_commands, execute_handshake, group_plan, in_ns, parse_client_output,
)
from pathlib import Path


def test_group_plan_direct_and_forced():
    assert group_plan("X25519", "direct") == {"client": "X25519", "server": "X25519", "expected": "X25519"}
    p = group_plan("X25519", "forced_hrr")
    assert p["client"].startswith("X25519:") and p["server"] == "P-256"
    p = group_plan("X25519MLKEM768", "forced_hrr")
    assert p["client"].startswith("X25519:") and p["server"] == "X25519MLKEM768"


def test_in_ns_wraps_only_when_namespace_given():
    assert in_ns(None, ["a"]) == ["a"]
    assert in_ns("ns1", ["a", "b"]) == ["ip", "netns", "exec", "ns1", "a", "b"]


def test_commands_target_server_ip_and_verify_it():
    c = build_commands("openssl", group_plan("X25519", "direct"), "10.200.2.1", 4433, "c", "k", Path("/o"))
    assert "10.200.2.1:4433" in c["client"] and "-verify_ip" in c["client"]
    assert "-naccept" in c["server"]


def test_parse_new_and_old_openssl_output():
    new = "CONNECTION ESTABLISHED\nProtocol version: TLSv1.3\nNegotiated TLS1.3 group: X25519MLKEM768\n>>> ClientHello\n"
    old = "CONNECTION ESTABLISHED\nProtocol version: TLSv1.3\nServer Temp Key: ECDH, prime256v1, 256 bits\n"
    assert parse_client_output(new)["negotiated_group"] == "X25519MLKEM768"
    assert parse_client_output(old)["negotiated_group"] == "P-256"
    assert parse_client_output("Server Temp Key: X25519, 253 bits")["negotiated_group"] == "X25519"


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl not installed")
@pytest.mark.parametrize("mode,hrr", [("direct", False), ("forced_hrr", True)])
def test_real_openssl_handshake_on_loopback(tmp_path, mode, hrr):
    r = execute_handshake({"key_exchange": "X25519", "handshake_mode": mode, "handshake_timeout_s": 15}, str(tmp_path))
    assert r["standin"] is True and r["errors"] == []
    assert r["handshake_completed"] and r["hrr_observed"] is hrr and r["validation_passed"]
    for f in ("client.log", "server.log", "client.keys", "server.keys"):
        assert (tmp_path / f).is_file()

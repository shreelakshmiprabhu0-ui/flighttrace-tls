
"""Extract TLS handshake observations from a PCAP using TShark."""

from __future__ import annotations

import csv
import io
import subprocess
from pathlib import Path
from typing import Any


HRR_RANDOM = (
    "cf21ad74e59a6111be1d8c021e65b891"
    "c2a211167abb8c5e079e09e2c8a8339c"
)

FIELDS = [
    "frame.number",
    "frame.time_epoch",
    "tcp.stream",
    "tcp.seq",
    "tcp.ack",
    "tcp.len",
    "ip.src",
    "ip.dst",
    "tls.handshake.type",
    "tls.handshake.length",
    "tls.handshake.random",
]


def _resolve_keylog(run_dir: Path, endpoint: str) -> Path:
    """Resolve an endpoint key log safely inside the run directory."""
    candidate = run_dir / f"{endpoint}.keys"
    resolved = candidate.resolve()

    if not resolved.is_relative_to(run_dir.resolve()):
        raise ValueError("Key-log path must remain inside the run directory.")

    if not resolved.is_file():
        raise FileNotFoundError(f"Missing {endpoint} key log: {resolved}")

    return resolved


def _split_values(value: str) -> list[str]:
    return [item for item in value.split(",") if item]


def analyze_tls_capture(
    pcap_path: str | Path,
    keylog_path: str | Path,
) -> dict[str, Any]:

    pcap = Path(pcap_path).resolve()
    keylog = Path(keylog_path).resolve()

    if not pcap.is_file():
        raise FileNotFoundError(f"PCAP not found: {pcap}")

    if not keylog.is_file():
        raise FileNotFoundError(f"Key log not found: {keylog}")

    command = [
        "tshark",
        "-r", str(pcap),
        "-o", f"tls.keylog_file:{keylog}",
        "-Y", "tls.handshake",
        "-T", "fields",
        "-E", "header=y",
        "-E", "separator=,",
        "-E", "quote=d",
        "-E", "occurrence=a",
    ]

    command.extend(f"-e{field}" for field in FIELDS)

    version_result = subprocess.run(
        ["tshark", "--version"],
        capture_output=True,
        text=True,
        check=False,
    )

    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        check=False,
    )

    observations = []

    if result.stdout.strip():
        reader = csv.DictReader(io.StringIO(result.stdout))

        for row in reader:
            types = _split_values(row.get("tls.handshake.type", ""))
            lengths = _split_values(row.get("tls.handshake.length", ""))
            random_values = _split_values(
                row.get("tls.handshake.random", "")
            )

            hrr_observed = (
                "2" in types
                and any(
                    value.lower() == HRR_RANDOM
                    for value in random_values
                )
            )

            observations.append({
                "frame_number": row.get("frame.number"),
                "timestamp_epoch": row.get("frame.time_epoch"),
                "tcp_stream": row.get("tcp.stream"),
                "tcp_seq": row.get("tcp.seq"),
                "tcp_ack": row.get("tcp.ack"),
                "tcp_payload_length": row.get("tcp.len"),
                "source_ip": row.get("ip.src"),
                "destination_ip": row.get("ip.dst"),
                "handshake_types": types,
                "handshake_lengths": lengths,
                "handshake_randoms": random_values,
                "hello_retry_request": hrr_observed,
            })

    hello_retry_frames = [
        item["frame_number"]
        for item in observations
        if item["hello_retry_request"]
    ]

    client_hello_count = sum(
        item["handshake_types"].count("1")
        for item in observations
    )

    encrypted_handshake_types = {"8", "11", "15", "20"}

    encrypted_messages = [
        message_type
        for item in observations
        for message_type in item["handshake_types"]
        if message_type in encrypted_handshake_types
    ]

    return {
        "pcap_file": pcap.name,
        "keylog_file": keylog.name,
        "tshark_version": (
            version_result.stdout.splitlines()[0]
            if version_result.stdout else None
        ),
        "return_code": result.returncode,
        "stderr": result.stderr.strip(),
        "client_hello_count": client_hello_count,
        "hello_retry_request_frames": hello_retry_frames,
        "hrr_observed": bool(hello_retry_frames),
        "encrypted_handshake_message_types_observed": sorted(
            set(encrypted_messages)
        ),
        "observations": observations,
    }


def analyze_run_captures(run_dir: str | Path) -> dict[str, Any]:
    """Analyze both captures using their respective key logs."""

    run_dir = Path(run_dir).resolve()

    if not run_dir.is_dir():
        raise NotADirectoryError(run_dir)

    results = {}

    for endpoint in ("client", "server"):
        keylog = _resolve_keylog(run_dir, endpoint)
        pcap = run_dir / f"{endpoint}.pcap"

        results[endpoint] = analyze_tls_capture(pcap, keylog)

    return results

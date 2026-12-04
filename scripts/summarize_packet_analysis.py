"""Summarize the historical pilot packet_analysis.json outputs into a CSV."""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path


FIELDS = [
    "run_id", "config_id", "key_exchange", "handshake_mode", "loss_rate_percent",
    "repeat_index", "run_status", "capture_status", "connection_count",
    "retransmission_count", "retransmitted_bytes_observed", "duplicate_ack_count",
    "visible_tls_messages", "hrr_observed", "client_packets", "server_packets",
    "client_stream_bytes", "server_stream_bytes", "client_stream_gaps", "server_stream_gaps",
]


def build_summary(root: Path) -> list[dict]:
    rows = []
    for file in sorted(root.glob("pilot-real__*/packet_analysis.json")):
        try:
            data = json.loads(file.read_text(encoding="utf-8"))
            exp = data.get("experiment", {})
            captures = data.get("captures", {})
            flows = data.get("flows", [])
            client = {}
            server = {}
            if flows:
                directions = flows[0].get("directions", {})
                client = directions.get("client_to_server", {})
                server = directions.get("server_to_client", {})
            rows.append({
                "run_id": data.get("run_id"),
                "config_id": exp.get("config_id"),
                "key_exchange": exp.get("key_exchange"),
                "handshake_mode": exp.get("handshake_mode"),
                "loss_rate_percent": exp.get("loss_rate_percent"),
                "repeat_index": exp.get("repeat_index"),
                "run_status": data.get("run_status"),
                "capture_status": data.get("capture_status"),
                "connection_count": data.get("tcp", {}).get("connection_count"),
                "retransmission_count": data.get("tcp", {}).get("retransmission_count"),
                "retransmitted_bytes_observed": data.get("tcp", {}).get("retransmitted_bytes_observed"),
                "duplicate_ack_count": data.get("tcp", {}).get("duplicate_ack_count"),
                "visible_tls_messages": len(data.get("tls", {}).get("messages", [])),
                "hrr_observed": data.get("tls", {}).get("hrr_observed_in_plaintext_capture"),
                "client_packets": captures.get("client", {}).get("tcp_packet_count"),
                "server_packets": captures.get("server", {}).get("tcp_packet_count"),
                "client_stream_bytes": client.get("tcp_stream_bytes"),
                "server_stream_bytes": server.get("tcp_stream_bytes"),
                "client_stream_gaps": len(client.get("tcp_stream_gaps", [])),
                "server_stream_gaps": len(server.get("tcp_stream_gaps", [])),
            })
        except (OSError, json.JSONDecodeError, AttributeError, TypeError) as error:
            print(f"Could not read {file}: {error}")
    return rows


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-root", type=Path, default=Path("data/raw"))
    parser.add_argument("--output", type=Path, default=Path("data/packet_analysis_summary.csv"))
    parser.add_argument("--overwrite", action="store_true", help="Replace the selected output CSV if it exists.")
    args = parser.parse_args()

    input_root = args.input_root.resolve()
    output_path = args.output.resolve()
    if args.output.is_symlink():
        parser.error("output path must not be a symlink")
    if output_path == input_root or input_root in output_path.parents:
        parser.error("output path must remain outside the input evidence tree")
    if args.output.exists() and not args.overwrite:
        parser.error(f"output already exists: {args.output}; choose another --output or pass --overwrite")
    if not args.input_root.is_dir():
        parser.error(f"input root is not a directory: {args.input_root}")

    rows = build_summary(args.input_root)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    print(f"Reports collected: {len(rows)}")
    print(f"CSV saved: {args.output}")


if __name__ == "__main__":
    main()

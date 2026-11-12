"""Run Person 3 analysis on one Person 1 experiment-run directory."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
from analysis.packet.flight_mapping import analyse_capture


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("run_dir", help="One run folder containing client.pcap/server.pcap")
    parser.add_argument("--output", default=None, help="Output JSON path (default: <run_dir>/packet_analysis.json)")
    args = parser.parse_args()

    run_dir = Path(args.run_dir)
    result = analyse_capture(run_dir)
    output = Path(args.output) if args.output else run_dir / "packet_analysis.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"Analysis saved: {output}")
    print(f"TCP flows: {result['tcp']['connection_count']}")
    print(f"Retransmission candidates: {result['tcp']['retransmission_count']}")
    print(f"Duplicate ACK candidates: {result['tcp']['duplicate_ack_count']}")
    print(f"Visible TLS handshake messages: {len(result['tls']['messages'])}")


if __name__ == "__main__":
    main()

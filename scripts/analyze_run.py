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
    parser.add_argument("--force", action="store_true", help="Replace an existing analysis output file.")
    args = parser.parse_args()

    run_dir = Path(args.run_dir).resolve()
    output = Path(args.output).resolve() if args.output else run_dir / "packet_analysis.json"
    protected_names = {
        "run_manifest.json", "run_config.json", "client.pcap", "server.pcap",
        "client.keys", "server.keys", "client.log", "server.log", "errors.log",
    }
    try:
        output.relative_to(run_dir)
        output_is_inside_run = True
    except ValueError:
        output_is_inside_run = False
    if output_is_inside_run and output != (run_dir / "packet_analysis.json"):
        parser.error("analysis output inside a run directory must be packet_analysis.json; raw evidence paths are protected")
    if output.name in protected_names:
        parser.error(f"refusing to use a protected evidence filename as analysis output: {output.name}")
    if output.exists() and not args.force:
        parser.error(
            f"analysis output already exists: {output}; choose a new --output path or pass --force"
        )
    result = analyse_capture(run_dir)
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = output.with_suffix(output.suffix + ".tmp")
    temporary.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    temporary.replace(output)
    print(f"Analysis saved: {output}")
    print(f"TCP flows: {result['tcp']['connection_count']}")
    print(f"Retransmission candidates: {result['tcp']['retransmission_count']}")
    print(f"Duplicate ACK candidates: {result['tcp']['duplicate_ack_count']}")
    print(f"Visible TLS handshake messages: {len(result['tls']['messages'])}")


if __name__ == "__main__":
    main()

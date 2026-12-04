"""Validate historical retransmission candidates against pilot PCAPs."""

from __future__ import annotations

import argparse
import csv
import json
from collections import Counter
from pathlib import Path

from scapy.all import rdpcap, TCP, IP, IPv6


FIELDS = [
    "run_id", "config_id", "loss_rate_percent", "repeat_index", "capture_point",
    "packet_number", "direction", "sequence_start", "sequence_end", "payload_bytes",
    "earlier_matching_packet", "payload_identical", "time_difference_ms",
    "peer_capture_match", "peer_packet_number", "peer_timestamp", "validation_status",
]


def packet_details(packet):
    if TCP not in packet:
        return None
    tcp = packet[TCP]
    payload = bytes(tcp.payload)
    if IP in packet:
        src, dst = packet[IP].src, packet[IP].dst
    elif IPv6 in packet:
        src, dst = packet[IPv6].src, packet[IPv6].dst
    else:
        return None
    return {
        "src": src, "dst": dst, "sport": tcp.sport, "dport": tcp.dport,
        "seq": int(tcp.seq), "end": int(tcp.seq) + len(payload),
        "payload": payload, "timestamp": float(packet.time),
    }


def overlaps(a, b):
    return a["seq"] < b["end"] and b["seq"] < a["end"]


def validate_root(root: Path) -> tuple[list[dict], Counter]:
    rows = []
    stats = Counter()
    for run_dir in sorted(root.glob("pilot-real__*/")):
        report_file = run_dir / "packet_analysis.json"
        if not report_file.is_file():
            continue
        try:
            report = json.loads(report_file.read_text(encoding="utf-8"))
            exp = report.get("experiment", {})
            captures = {
                name: rdpcap(str(run_dir / f"{name}.pcap"))
                for name in ("client", "server")
                if (run_dir / f"{name}.pcap").is_file()
            }
            for obs in report.get("tcp", {}).get("observations", []):
                capture = obs.get("capture_point")
                packet_number = obs.get("packet_number")
                direction = obs.get("direction", "")
                stats["candidates"] += 1
                if capture not in captures:
                    stats["missing_capture"] += 1
                    continue
                packets = captures[capture]
                if not isinstance(packet_number, int) or isinstance(packet_number, bool) or not (1 <= packet_number <= len(packets)):
                    stats["invalid_packet_number"] += 1
                    continue
                candidate = packet_details(packets[packet_number - 1])
                if not candidate or not candidate["payload"]:
                    stats["invalid_candidate"] += 1
                    continue

                earlier = []
                for index, packet in enumerate(packets[:packet_number - 1], 1):
                    previous = packet_details(packet)
                    if not previous or not previous["payload"]:
                        continue
                    same_flow_direction = all(previous[key] == candidate[key] for key in ("src", "dst", "sport", "dport"))
                    if same_flow_direction and overlaps(previous, candidate):
                        earlier.append((index, previous))

                exact_matches = [
                    (index, previous) for index, previous in earlier
                    if previous["seq"] == candidate["seq"] and previous["payload"] == candidate["payload"]
                ]
                if exact_matches:
                    original_number, original = exact_matches[-1]
                    identical = True
                    time_ms = (candidate["timestamp"] - original["timestamp"]) * 1000
                    status = "IDENTICAL_RETRANSMISSION_CONFIRMED"
                    stats["identical_payload"] += 1
                elif earlier:
                    original_number, original = earlier[-1]
                    identical = False
                    time_ms = (candidate["timestamp"] - original["timestamp"]) * 1000
                    status = "OVERLAP_BUT_PAYLOAD_NOT_IDENTICAL"
                    stats["overlap_only"] += 1
                else:
                    original_number, identical, time_ms = "", False, ""
                    status = "NO_EARLIER_OVERLAP_FOUND"
                    stats["no_overlap"] += 1

                peer = "server" if capture == "client" else "client"
                peer_match, peer_number, peer_timestamp = False, "", ""
                for index, packet in enumerate(captures.get(peer, []), 1):
                    details = packet_details(packet)
                    if details and details["payload"] and all(
                        details[key] == candidate[key] for key in ("src", "dst", "sport", "dport", "seq", "payload")
                    ):
                        peer_match, peer_number, peer_timestamp = True, index, details["timestamp"]
                        break

                rows.append({
                    "run_id": report.get("run_id", run_dir.name),
                    "config_id": exp.get("config_id"),
                    "loss_rate_percent": exp.get("loss_rate_percent"),
                    "repeat_index": exp.get("repeat_index"),
                    "capture_point": capture,
                    "packet_number": packet_number,
                    "direction": direction,
                    "sequence_start": candidate["seq"],
                    "sequence_end": candidate["end"],
                    "payload_bytes": len(candidate["payload"]),
                    "earlier_matching_packet": original_number,
                    "payload_identical": identical,
                    "time_difference_ms": time_ms,
                    "peer_capture_match": peer_match,
                    "peer_packet_number": peer_number,
                    "peer_timestamp": peer_timestamp,
                    "validation_status": status,
                })
        except Exception as error:
            print(f"Could not process {run_dir.name}: {error}")
    return rows, stats


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-root", type=Path, default=Path("data/raw"))
    parser.add_argument("--output", type=Path, default=Path("reports/retransmission_validation.csv"))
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

    rows, stats = validate_root(args.input_root)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)

    print("\n========== VALIDATION SUMMARY ==========")
    print("Retransmission candidates:", stats["candidates"])
    print("Identical earlier payloads:", stats["identical_payload"])
    print("Overlapping but non-identical:", stats["overlap_only"])
    print("No earlier overlap found:", stats["no_overlap"])
    print("Missing captures:", stats["missing_capture"])
    print("Invalid packet references:", stats["invalid_packet_number"])
    print("Invalid candidate packets:", stats["invalid_candidate"])
    print("\nDetailed CSV:", args.output)
    print("========================================")


if __name__ == "__main__":
    main()

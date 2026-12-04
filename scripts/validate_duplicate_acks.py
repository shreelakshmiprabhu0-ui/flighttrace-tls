import argparse
import csv
import json
from pathlib import Path

from scapy.all import rdpcap, TCP, IP, IPv6

def get_ip(packet):
    if IP in packet:
        return packet[IP].src, packet[IP].dst
    if IPv6 in packet:
        return packet[IPv6].src, packet[IPv6].dst
    return None, None


def packet_info(packet, number):
    if TCP not in packet:
        return None

    tcp = packet[TCP]
    src, dst = get_ip(packet)

    if src is None:
        return None

    return {
        "number": number,
        "src": src,
        "dst": dst,
        "sport": int(tcp.sport),
        "dport": int(tcp.dport),
        "ack": int(tcp.ack),
        "seq": int(tcp.seq),
        "payload": len(bytes(tcp.payload)),
        "flags": str(tcp.flags),
        "timestamp": float(packet.time),
    }


def same_direction(a, b):
    return (
        a["src"] == b["src"]
        and a["dst"] == b["dst"]
        and a["sport"] == b["sport"]
        and a["dport"] == b["dport"]
    )


def is_ack_only(info):
    return (
        info is not None
        and info["payload"] == 0
        and "A" in info["flags"]
        and "S" not in info["flags"]
        and "F" not in info["flags"]
        and "R" not in info["flags"]
    )


def find_candidates(obj):
    """Find duplicate-ACK observations inside the analyzer JSON."""
    if isinstance(obj, dict):
        classification = str(obj.get("classification", "")).lower()
        description = " ".join(
            str(obj.get(key, "")).lower()
            for key in ("type", "event", "kind", "reason")
        )

        if (
            "duplicate_ack" in classification
            or "duplicate ack" in classification
            or "duplicate_ack" in description
            or "duplicate ack" in description
        ):
            yield obj

        for value in obj.values():
            yield from find_candidates(value)

    elif isinstance(obj, list):
        for value in obj:
            yield from find_candidates(value)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-root", type=Path, default=Path("data/raw"))
    parser.add_argument("--output", type=Path, default=Path("reports/duplicate_ack_validation.csv"))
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

    rows = []
    counts = {
        "candidates": 0,
        "confirmed_repeated_ack": 0,
        "ack_advance_observed": 0,
        "missing_capture_or_packet": 0,
    }

    for report_path in sorted(args.input_root.glob("pilot-real__*/packet_analysis.json")):
        run_dir = report_path.parent

        try:
            report = json.loads(report_path.read_text(encoding="utf-8"))
        except Exception as exc:
            print(f"Could not read {report_path}: {exc}")
            continue

        run_id = run_dir.name
        config_id = run_id.split("__")[1].split("_")[0]
        loss_part = next(
            (part for part in run_id.split("_") if part.startswith("loss")),
            "loss_unknown",
        )
        loss_rate = loss_part.replace("loss", "").replace("both", "")
        repeat_part = next(
            (part for part in run_id.split("_") if part.startswith("r")),
            "r0",
        )
        repeat_index = repeat_part.replace("r", "")

        candidates = list(find_candidates(report))

        for candidate in candidates:
            counts["candidates"] += 1

            capture_point = candidate.get("capture_point")
            packet_number = candidate.get("packet_number")

            if capture_point not in ("client", "server") or not isinstance(packet_number, int):
                counts["missing_capture_or_packet"] += 1
                continue

            pcap_path = run_dir / f"{capture_point}.pcap"

            if not pcap_path.exists():
                counts["missing_capture_or_packet"] += 1
                continue

            try:
                packets = rdpcap(str(pcap_path))
            except Exception:
                counts["missing_capture_or_packet"] += 1
                continue

            if packet_number < 1 or packet_number > len(packets):
                counts["missing_capture_or_packet"] += 1
                continue

            current = packet_info(packets[packet_number - 1], packet_number)

            if not is_ack_only(current):
                rows.append({
                    "run_id": run_id,
                    "config_id": config_id,
                    "loss_rate_percent": loss_rate,
                    "repeat_index": repeat_index,
                    "capture_point": capture_point,
                    "packet_number": packet_number,
                    "ack_number": current["ack"] if current else "",
                    "previous_same_ack_packets": "",
                    "ack_advance_packet": "",
                    "ack_advance_number": "",
                    "validation_status": "NOT_ACK_ONLY",
                })
                continue

            previous_matches = []

            for index in range(packet_number - 1):
                earlier = packet_info(packets[index], index + 1)

                if (
                    is_ack_only(earlier)
                    and same_direction(current, earlier)
                    and earlier["ack"] == current["ack"]
                ):
                    previous_matches.append(earlier["number"])

            advance_packet = None
            advance_number = None

            for index in range(packet_number, len(packets)):
                later = packet_info(packets[index], index + 1)

                if (
                    is_ack_only(later)
                    and same_direction(current, later)
                    and later["ack"] > current["ack"]
                ):
                    advance_packet = later["number"]
                    advance_number = later["ack"]
                    break

            if previous_matches:
                counts["confirmed_repeated_ack"] += 1

            if advance_packet is not None:
                counts["ack_advance_observed"] += 1

            if previous_matches and advance_packet is not None:
                status = "REPEATED_ACK_AND_LATER_ADVANCE"
            elif previous_matches:
                status = "REPEATED_ACK_NO_LATER_ADVANCE_IN_CAPTURE"
            else:
                status = "NO_PREVIOUS_MATCHING_ACK"

            rows.append({
                "run_id": run_id,
                "config_id": config_id,
                "loss_rate_percent": loss_rate,
                "repeat_index": repeat_index,
                "capture_point": capture_point,
                "packet_number": packet_number,
                "ack_number": current["ack"],
                "previous_same_ack_packets": ";".join(map(str, previous_matches)),
                "ack_advance_packet": advance_packet or "",
                "ack_advance_number": advance_number or "",
                "validation_status": status,
            })

    fields = [
        "run_id", "config_id", "loss_rate_percent", "repeat_index",
        "capture_point", "packet_number", "ack_number",
        "previous_same_ack_packets", "ack_advance_packet",
        "ack_advance_number", "validation_status",
    ]

    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)

    print("\nDUPLICATE ACK VALIDATION SUMMARY")
    print("--------------------------------")
    for key, value in counts.items():
        print(f"{key.replace('_', ' ').title()}: {value}")

    print(f"\nCSV saved to: {args.output}")
    print(f"Rows written: {len(rows)}")


if __name__ == "__main__":
    main()

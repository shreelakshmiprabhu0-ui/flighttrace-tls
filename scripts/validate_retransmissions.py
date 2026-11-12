import csv
import json
from pathlib import Path
from collections import Counter
from scapy.all import rdpcap, TCP, IP, IPv6

ROOT = Path("data/raw")
OUTPUT = Path("reports/retransmission_validation.csv")

OUTPUT.parent.mkdir(parents=True, exist_ok=True)

fields = [
    "run_id",
    "config_id",
    "loss_rate_percent",
    "repeat_index",
    "capture_point",
    "packet_number",
    "direction",
    "sequence_start",
    "sequence_end",
    "payload_bytes",
    "earlier_matching_packet",
    "payload_identical",
    "time_difference_ms",
    "peer_capture_match",
    "peer_packet_number",
    "peer_timestamp",
    "validation_status"
]

rows = []
stats = Counter()


def packet_details(packet):
    if TCP not in packet:
        return None

    tcp = packet[TCP]
    payload = bytes(tcp.payload)

    if IP in packet:
        src = packet[IP].src
        dst = packet[IP].dst
    elif IPv6 in packet:
        src = packet[IPv6].src
        dst = packet[IPv6].dst
    else:
        return None

    return {
        "src": src,
        "dst": dst,
        "sport": tcp.sport,
        "dport": tcp.dport,
        "seq": int(tcp.seq),
        "end": int(tcp.seq) + len(payload),
        "payload": payload,
        "timestamp": float(packet.time)
    }


def overlaps(a, b):
    return a["seq"] < b["end"] and b["seq"] < a["end"]


for run_dir in sorted(ROOT.glob("pilot-real__*/")):
    report_file = run_dir / "packet_analysis.json"

    if not report_file.exists():
        continue

    try:
        report = json.loads(report_file.read_text(encoding="utf-8"))
        exp = report.get("experiment", {})

        captures = {}

        for name in ("client", "server"):
            pcap_file = run_dir / f"{name}.pcap"

            if pcap_file.exists():
                captures[name] = rdpcap(str(pcap_file))

        observations = report.get("tcp", {}).get("observations", [])

        for obs in observations:
            capture = obs.get("capture_point")
            packet_number = obs.get("packet_number")
            direction = obs.get("direction", "")

            stats["candidates"] += 1

            if capture not in captures:
                stats["missing_capture"] += 1
                continue

            packets = captures[capture]

            if not packet_number or packet_number > len(packets):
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

                same_flow_direction = (
                    previous["src"] == candidate["src"]
                    and previous["dst"] == candidate["dst"]
                    and previous["sport"] == candidate["sport"]
                    and previous["dport"] == candidate["dport"]
                )

                if same_flow_direction and overlaps(previous, candidate):
                    earlier.append((index, previous))

            exact_matches = [
                (index, previous)
                for index, previous in earlier
                if previous["seq"] == candidate["seq"]
                and previous["payload"] == candidate["payload"]
            ]

            if exact_matches:
                original_number, original = exact_matches[-1]
                identical = True
                time_ms = (
                    candidate["timestamp"] - original["timestamp"]
                ) * 1000
                status = "IDENTICAL_RETRANSMISSION_CONFIRMED"
                stats["identical_payload"] += 1

            elif earlier:
                original_number, original = earlier[-1]
                identical = False
                time_ms = (
                    candidate["timestamp"] - original["timestamp"]
                ) * 1000
                status = "OVERLAP_BUT_PAYLOAD_NOT_IDENTICAL"
                stats["overlap_only"] += 1

            else:
                original_number = ""
                identical = False
                time_ms = ""
                status = "NO_EARLIER_OVERLAP_FOUND"
                stats["no_overlap"] += 1

            peer = "server" if capture == "client" else "client"
            peer_match = False
            peer_number = ""
            peer_timestamp = ""

            if peer in captures:
                for index, packet in enumerate(captures[peer], 1):
                    details = packet_details(packet)

                    if not details or not details["payload"]:
                        continue

                    reverse_direction = (
                        details["src"] == candidate["src"]
                        and details["dst"] == candidate["dst"]
                        and details["sport"] == candidate["sport"]
                        and details["dport"] == candidate["dport"]
                    )

                    if (
                        reverse_direction
                        and details["seq"] == candidate["seq"]
                        and details["payload"] == candidate["payload"]
                    ):
                        peer_match = True
                        peer_number = index
                        peer_timestamp = details["timestamp"]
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
                "validation_status": status
            })

    except Exception as error:
        print(f"Could not process {run_dir.name}: {error}")

with OUTPUT.open("w", newline="", encoding="utf-8") as f:
    writer = csv.DictWriter(f, fieldnames=fields)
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
print("\nDetailed CSV:", OUTPUT)
print("========================================")

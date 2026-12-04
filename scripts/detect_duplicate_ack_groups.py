import argparse
import csv
from pathlib import Path
from collections import Counter
from scapy.all import rdpcap, TCP, IP, IPv6

def get_ip(packet):
    if IP in packet:
        return packet[IP].src, packet[IP].dst
    if IPv6 in packet:
        return packet[IPv6].src, packet[IPv6].dst
    return None, None


def get_info(packet, number):
    if TCP not in packet:
        return None

    tcp = packet[TCP]
    src, dst = get_ip(packet)

    if src is None:
        return None

    flags = int(tcp.flags)
    payload_len = len(bytes(tcp.payload))

    # Pure ACK: ACK set, no payload, no SYN, FIN or RST.
    is_pure_ack = (
        bool(flags & 0x10)
        and payload_len == 0
        and not (flags & 0x02)
        and not (flags & 0x01)
        and not (flags & 0x04)
    )

    return {
        "number": number,
        "src": src,
        "dst": dst,
        "sport": int(tcp.sport),
        "dport": int(tcp.dport),
        "ack": int(tcp.ack),
        "window": int(tcp.window),
        "pure_ack": is_pure_ack,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-root", type=Path, default=Path("data/raw"))
    parser.add_argument("--output", type=Path, default=Path("reports/duplicate_ack_groups.csv"))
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

    groups = []
    total_pure_acks = 0
    total_packets = 0

    for pcap_path in sorted(args.input_root.glob("pilot-real__*/*.pcap")):
        run_dir = pcap_path.parent
        capture_point = pcap_path.stem

        try:
            packets = rdpcap(str(pcap_path))
        except Exception as exc:
            print(f"Could not read {pcap_path}: {exc}")
            continue

        # Separate state for each TCP direction.
        states = {}

        for index, packet in enumerate(packets):
            info = get_info(packet, index + 1)

            if info is None or not info["pure_ack"]:
                continue

            total_packets += 1
            total_pure_acks += 1

            flow = (
                info["src"], info["dst"],
                info["sport"], info["dport"]
            )

            state = states.get(flow)

            if state is None:
                states[flow] = {
                    "ack": info["ack"],
                    "window": info["window"],
                    "first_packet": info["number"],
                    "duplicates": [],
                }
                continue

            if (
                info["ack"] == state["ack"]
                and info["window"] == state["window"]
            ):
                state["duplicates"].append(info["number"])
                continue

            # ACK number or advertised window changed.
            # Close the previous repeated-ACK group if it exists.
            if state["duplicates"]:
                groups.append({
                    "run_id": run_dir.name,
                    "config_id": run_dir.name.split("__")[1].split("_")[0],
                    "capture_point": capture_point,
                    "source": flow[0],
                    "destination": flow[1],
                    "source_port": flow[2],
                    "destination_port": flow[3],
                    "ack_number": state["ack"],
                    "advertised_window": state["window"],
                    "first_packet": state["first_packet"],
                    "duplicate_packets": ";".join(
                        map(str, state["duplicates"])
                    ),
                    "duplicate_count": len(state["duplicates"]),
                    "ack_advance_packet": (
                        info["number"]
                        if info["ack"] != state["ack"]
                        else ""
                    ),
                    "next_ack_number": (
                        info["ack"]
                        if info["ack"] != state["ack"]
                        else ""
                    ),
                    "status": (
                        "REPEATED_ACK_GROUP_WITH_ADVANCEMENT"
                        if info["ack"] != state["ack"]
                        else "REPEATED_ACK_GROUP_WINDOW_CHANGED"
                    ),
                })

            states[flow] = {
                "ack": info["ack"],
                "window": info["window"],
                "first_packet": info["number"],
                "duplicates": [],
            }

        # Save groups that did not have a later ACK advancement.
        for flow, state in states.items():
            if not state["duplicates"]:
                continue

            groups.append({
                "run_id": run_dir.name,
                "config_id": run_dir.name.split("__")[1].split("_")[0],
                "capture_point": capture_point,
                "source": flow[0],
                "destination": flow[1],
                "source_port": flow[2],
                "destination_port": flow[3],
                "ack_number": state["ack"],
                "advertised_window": state["window"],
                "first_packet": state["first_packet"],
                "duplicate_packets": ";".join(
                    map(str, state["duplicates"])
                ),
                "duplicate_count": len(state["duplicates"]),
                "ack_advance_packet": "",
                "next_ack_number": "",
                "status": "REPEATED_ACK_GROUP_NO_LATER_ADVANCEMENT",
            })

    fields = [
        "run_id", "config_id", "capture_point",
        "source", "destination", "source_port", "destination_port",
        "ack_number", "advertised_window", "first_packet",
        "duplicate_packets", "duplicate_count",
        "ack_advance_packet", "next_ack_number", "status",
    ]

    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()
        writer.writerows(groups)

    status_counts = Counter(row["status"] for row in groups)
    duplicate_packets = sum(row["duplicate_count"] for row in groups)

    print("\nPCAP DUPLICATE ACK GROUP DETECTION")
    print("---------------------------------")
    print(f"Pure ACK packets examined: {total_pure_acks}")
    print(f"Repeated ACK groups: {len(groups)}")
    print(f"Repeated ACK packets: {duplicate_packets}")

    for status, count in status_counts.items():
        print(f"{status}: {count}")

    print(f"\nCSV saved to: {args.output}")


if __name__ == "__main__":
    main()

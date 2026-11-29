
"""Conservative TCP sequence-range overlap and duplicate-ACK observations."""
from collections import defaultdict


def _overlaps(start: int, end: int, prior_ranges: list[tuple[int, int]]) -> list[list[int]]:
    found = []
    for old_start, old_end in prior_ranges:
        left, right = max(start, old_start), min(end, old_end)
        if left < right:
            found.append([left, right])
    return found


def analyse_directional_packets(packets: list[dict]) -> dict:
    """Analyse one direction's sender-side capture, avoiding dual-PCAP double count."""
    seen_payload: list[tuple[int, int]] = []
    ack_seen = defaultdict(int)
    retransmissions = []
    duplicate_acks = []

    for p in sorted(packets, key=lambda x: (x["timestamp"], x["packet_number"])):
        if p["payload_length"]:
            start = p["seq"]
            end = start + p["payload_length"]
            overlap = _overlaps(start, end, seen_payload)

            if overlap:
                retransmissions.append({
                    "capture_point": p["capture_point"],
                    "packet_number": p["packet_number"],
                    "timestamp": p["timestamp"],
                    "seq_start": start,
                    "seq_end": end,
                    "overlap_ranges": overlap,
                    "classification": "retransmission_candidate",
                    "evidence": "payload sequence-byte-range overlaps earlier payload",
                })

            seen_payload.append((start, end))

        # Exclude SYN, FIN and RST packets from duplicate ACK candidates.
        # Only payload-free ACK packets are considered.
        if (
            p["ack_flag"]
            and p["payload_length"] == 0
            and not p.get("syn", False)
            and not p.get("fin", False)
            and not p.get("rst", False)
        ):
            ack_key = (endpoint_key(p, "src"), endpoint_key(p, "dst"))
            ack_no = p["ack"]

            if ack_seen[ack_key + (ack_no,)]:
                duplicate_acks.append({
                    "capture_point": p["capture_point"],
                    "packet_number": p["packet_number"],
                    "timestamp": p["timestamp"],
                    "ack": ack_no,
                    "classification": "duplicate_ack_candidate",
                })

            ack_seen[ack_key + (ack_no,)] += 1

    retransmitted_bytes = sum(
        sum(end - start for start, end in item["overlap_ranges"])
        for item in retransmissions
    )

    return {
        "retransmission_count": len(retransmissions),
        "retransmitted_bytes_observed": retransmitted_bytes,
        "duplicate_ack_count": len(duplicate_acks),
        "observations": retransmissions,
        "duplicate_ack_observations": duplicate_acks,
        "limitation": "Heuristic only; does not infer RACK, TLP, or RTO cause.",
    }


def endpoint_key(packet: dict, side: str) -> tuple:
    return packet[f"{side}_ip"], packet[f"{side}_port"]

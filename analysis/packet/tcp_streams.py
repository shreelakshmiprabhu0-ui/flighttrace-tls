"""TCP flow grouping, endpoint direction and conservative byte-stream reconstruction."""
from collections import defaultdict

from .retransmissions import unwrap_sequence


def endpoint(packet: dict, side: str) -> tuple[str, int]:
    return packet[f"{side}_ip"], packet[f"{side}_port"]


def flow_key(packet: dict) -> tuple:
    a = endpoint(packet, "src")
    b = endpoint(packet, "dst")
    return tuple(sorted((a, b)))


def group_flows(packets: list[dict]) -> dict:
    flows = defaultdict(list)
    for packet in packets:
        flows[flow_key(packet)].append(packet)
    return dict(flows)


def find_client_endpoint(packets: list[dict]):
    for packet in sorted(packets, key=lambda p: p["timestamp"]):
        if packet["syn"] and not packet["ack_flag"]:
            return endpoint(packet, "src")
    return None


def direction(packet: dict, client_endpoint) -> str:
    src, dst = endpoint(packet, "src"), endpoint(packet, "dst")
    if client_endpoint is None:
        return "unknown"
    if src == client_endpoint:
        return "client_to_server"
    if dst == client_endpoint:
        return "server_to_client"
    return "unknown"


def reassemble_payload(packets: list[dict]) -> dict:
    """First-seen TCP byte stream with gaps and 32-bit sequence wraparound handled.

    This remains a limited lab reassembler: it does not implement every TCP
    overlap policy, connection incarnation, or out-of-window validation rule.
    """
    payload_packets = sorted(
        (p for p in packets if p["payload_length"] > 0),
        key=lambda p: (p["timestamp"], p["packet_number"]),
    )
    if not payload_packets:
        return {"base_seq": None, "sequence_origin_offset": 0,
                "data": b"", "segments": [], "gaps": []}

    base = int(payload_packets[0]["seq"])
    raw_segments = []
    min_offset = 0
    for p in payload_packets:
        start = unwrap_sequence(int(p["seq"]), base) - base
        end = start + int(p["payload_length"])
        min_offset = min(min_offset, start)
        raw_segments.append((p, start, end))

    byte_map = {}
    segments = []
    for p, start, end in raw_segments:
        shifted_start, shifted_end = start - min_offset, end - min_offset
        for i, value in enumerate(p["payload"]):
            byte_map.setdefault(shifted_start + i, value)
        segments.append({
            "seq_start": int(p["seq"]),
            "seq_end": (int(p["seq"]) + int(p["payload_length"])) % (1 << 32),
            "stream_start": shifted_start,
            "stream_end": shifted_end,
            "packet_number": p["packet_number"],
            "capture_point": p["capture_point"],
            "timestamp": p["timestamp"],
        })

    max_offset = max(byte_map)
    data = bytearray(max_offset + 1)
    for offset, value in byte_map.items():
        data[offset] = value

    gaps = []
    gap_start = None
    for offset in range(max_offset + 1):
        missing = offset not in byte_map
        if missing and gap_start is None:
            gap_start = offset
        elif not missing and gap_start is not None:
            gaps.append([gap_start, offset])
            gap_start = None
    if gap_start is not None:
        gaps.append([gap_start, max_offset + 1])

    return {
        "base_seq": base,
        "sequence_origin_offset": min_offset,
        "data": bytes(data),
        "segments": segments,
        "gaps": gaps,
    }

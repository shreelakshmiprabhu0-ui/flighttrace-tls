"""TCP flow grouping, endpoint direction and conservative byte-stream reconstruction."""
from collections import defaultdict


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
    # SYN without ACK is the strongest simple client-role signal.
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
    """Reassemble first-seen TCP payload bytes using relative sequence offsets.

    This deliberately reports gaps. It is suitable for short lab captures but is
    not a replacement for a full TCP implementation (e.g. sequence wraparound).
    """
    payload_packets = sorted(
        (p for p in packets if p["payload_length"] > 0),
        key=lambda p: (p["timestamp"], p["packet_number"]),
    )
    if not payload_packets:
        return {"base_seq": None, "data": b"", "segments": [], "gaps": []}

    base = payload_packets[0]["seq"]
    byte_map = {}
    segments = []
    for p in payload_packets:
        start = p["seq"] - base
        end = start + p["payload_length"]
        for i, value in enumerate(p["payload"]):
            byte_map.setdefault(start + i, value)
        segments.append({
            "seq_start": p["seq"], "seq_end": p["seq"] + p["payload_length"],
            "stream_start": start, "stream_end": end,
            "packet_number": p["packet_number"], "capture_point": p["capture_point"],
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

    return {"base_seq": base, "data": bytes(data), "segments": segments, "gaps": gaps}

"""TCP sequence-range overlap and duplicate-ACK candidate observations."""
from __future__ import annotations

from collections import defaultdict

SEQ_MOD = 1 << 32
SEQ_HALF = 1 << 31


def unwrap_sequence(seq: int, reference: int) -> int:
    """Return seq in the signed 32-bit serial-number space around reference."""
    delta = (int(seq) - int(reference)) % SEQ_MOD
    if delta >= SEQ_HALF:
        delta -= SEQ_MOD
    return int(reference) + delta


def _merge_ranges(ranges: list[tuple[int, int]]) -> list[tuple[int, int]]:
    merged: list[list[int]] = []
    for start, end in sorted((int(a), int(b)) for a, b in ranges if b > a):
        if not merged or start > merged[-1][1]:
            merged.append([start, end])
        else:
            merged[-1][1] = max(merged[-1][1], end)
    return [(a, b) for a, b in merged]


def _overlaps(start: int, end: int, prior_ranges: list[tuple[int, int]]) -> list[list[int]]:
    """Return a de-duplicated union of previously observed bytes in [start,end)."""
    intersections = []
    for old_start, old_end in prior_ranges:
        left, right = max(start, old_start), min(end, old_end)
        if left < right:
            intersections.append((left, right))
    return [[a, b] for a, b in _merge_ranges(intersections)]


def analyse_directional_packets(packets: list[dict]) -> dict:
    """Analyse one sender-side direction; counts packet candidates, not loss events."""
    if not packets:
        return {
            "retransmission_count": 0,
            "retransmitted_bytes_observed": 0,
            "duplicate_ack_count": 0,
            "observations": [],
            "duplicate_ack_observations": [],
            "limitation": "Heuristic candidate counts; no RACK, TLP, or RTO attribution.",
        }

    reference = int(sorted(packets, key=lambda x: (x["timestamp"], x["packet_number"]))[0]["seq"])
    seen_payload: list[tuple[int, int]] = []
    ack_seen = defaultdict(int)
    retransmissions = []
    duplicate_acks = []

    for p in sorted(packets, key=lambda x: (x["timestamp"], x["packet_number"])):
        if p["payload_length"]:
            start = unwrap_sequence(p["seq"], reference)
            end = start + int(p["payload_length"])
            overlap = _overlaps(start, end, seen_payload)
            if overlap:
                retransmissions.append({
                    "capture_point": p["capture_point"],
                    "packet_number": p["packet_number"],
                    "timestamp": p["timestamp"],
                    "seq_start": int(p["seq"]),
                    "seq_end": (int(p["seq"]) + int(p["payload_length"])) % SEQ_MOD,
                    "seq_start_unwrapped": start,
                    "seq_end_unwrapped": end,
                    "overlap_ranges": overlap,
                    "classification": "retransmission_candidate",
                    "evidence": "payload sequence-byte-range overlaps previously observed payload bytes",
                })
            seen_payload = _merge_ranges(seen_payload + [(start, end)])

        # Repeated ACK values remain candidates only; they are not definitive dupACKs.
        if (p["ack_flag"] and p["payload_length"] == 0
                and not p.get("syn", False) and not p.get("fin", False)
                and not p.get("rst", False)):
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

    observed = sum(sum(end - start for start, end in item["overlap_ranges"])
                   for item in retransmissions)
    return {
        "retransmission_count": len(retransmissions),
        "retransmitted_bytes_observed": observed,
        "duplicate_ack_count": len(duplicate_acks),
        "observations": retransmissions,
        "duplicate_ack_observations": duplicate_acks,
        "limitation": "Heuristic packet candidates only; duplicate ACKs are approximate and no RACK, TLP, or RTO cause is inferred.",
    }


def endpoint_key(packet: dict, side: str) -> tuple:
    return packet[f"{side}_ip"], packet[f"{side}_port"]

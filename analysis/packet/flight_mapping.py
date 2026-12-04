"""Person 3 entry point: analyse a single experiment-run directory."""
from __future__ import annotations

import json
from pathlib import Path

from .pcap_reader import read_run_captures
from .tcp_streams import group_flows, find_client_endpoint, direction, reassemble_payload
from .retransmissions import analyse_directional_packets, unwrap_sequence
from .tls_messages import parse_handshake_messages


def _load_manifest(run_dir: Path) -> dict:
    path = run_dir / "run_manifest.json"
    if not path.is_file():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}


def _capture_for_sender(direction_name: str) -> str | None:
    # Person 1 captures on both endpoint namespaces. Analyse each sender's
    # outgoing traffic only at that sender's endpoint to avoid counting the
    # same delivered packet again at the receiver capture point.
    return {"client_to_server": "client", "server_to_client": "server"}.get(direction_name)



def _map_retransmitted_ranges_to_messages(obs: dict, stream: dict, messages: list[dict]) -> list[dict]:
    """Intersect retransmitted TCP byte ranges with exact plaintext TLS bytes."""
    if stream.get("base_seq") is None:
        return []
    packet_overlaps = []
    for seq_left, seq_right in obs.get("overlap_ranges", []):
        base_seq = int(stream["base_seq"])
        origin_offset = int(stream.get("sequence_origin_offset", 0))

        unwrapped_left = unwrap_sequence(int(seq_left), base_seq)
        unwrapped_right = unwrap_sequence(int(seq_right), base_seq)

        rel_left = unwrapped_left - base_seq - origin_offset
        rel_right = unwrapped_right - base_seq - origin_offset
        if rel_left < rel_right:
            packet_overlaps.append((rel_left, rel_right))

    overlaps = []
    for msg in messages:
        message_ranges = msg.get("stream_offset_ranges") or [[
            msg["stream_offset_start"], msg["stream_offset_end"]
        ]]
        for packet_left, packet_right in packet_overlaps:
            for msg_left, msg_right in message_ranges:
                left = max(packet_left, msg_left)
                right = min(packet_right, msg_right)
                if left < right:
                    overlaps.append({
                        "tls_message": msg["name"],
                        "overlap_stream_offsets": [left, right],
                        "mapping_status": "retransmitted_bytes_overlap_plaintext_handshake_bytes",
                        "confidence": "limited",
                    })
    return overlaps

def analyse_capture(run_dir: str | Path) -> dict:
    """Return JSON-serialisable packet/TLS analysis for one Person 1 run folder."""
    folder = Path(run_dir)
    if not folder.is_dir():
        raise NotADirectoryError(folder)

    packets, capture_info = read_run_captures(folder)
    manifest = _load_manifest(folder)
    if not packets:
        raise ValueError(
            f"No readable TCP packets found in {folder}. "
            "Check client.pcap/server.pcap and ensure capture_status is complete."
        )

    flows = group_flows(packets)
    flow_results = []
    all_retransmissions = []
    all_duplicate_acks = []
    all_tls_messages = []
    all_mappings = []
    all_unmapped = []
    warnings = []

    for flow_index, (key, flow_packets) in enumerate(flows.items(), start=1):
        client = find_client_endpoint(flow_packets)
        directional = {
            "client_to_server": [p for p in flow_packets if direction(p, client) == "client_to_server"],
            "server_to_client": [p for p in flow_packets if direction(p, client) == "server_to_client"],
        }
        flow_summary = {
            "flow_id": flow_index,
            "endpoints": [list(key[0]), list(key[1])],
            "client_endpoint": list(client) if client else None,
            "directions": {},
        }

        for direction_name, direction_packets in directional.items():
            sender_capture = _capture_for_sender(direction_name)
            sender_packets = [
                p for p in direction_packets
                if p["capture_point"] == sender_capture
            ]
            if not sender_packets:
                # A capture may be missing; fall back to the other capture but
                # mark that the sender-side view is unavailable.
                sender_packets = direction_packets
                warnings.append(
                    f"flow_{flow_index}_{direction_name}: sender-side capture unavailable; "
                    "used available endpoint capture as fallback."
                )

            retrans = analyse_directional_packets(sender_packets)
            for obs in retrans["observations"]:
                obs.update({"flow_id": flow_index, "direction": direction_name})
            for obs in retrans["duplicate_ack_observations"]:
                obs.update({"flow_id": flow_index, "direction": direction_name})
            all_retransmissions.extend(retrans["observations"])
            all_duplicate_acks.extend(retrans["duplicate_ack_observations"])

            stream = reassemble_payload(sender_packets)
            messages = parse_handshake_messages(stream["data"])
            for msg in messages:
                msg.update({"flow_id": flow_index, "direction": direction_name})
            all_tls_messages.extend(messages)

            for obs in retrans["observations"]:
                overlaps = _map_retransmitted_ranges_to_messages(obs, stream, messages)
                identity = {
                    "flow_id": flow_index,
                    "direction": direction_name,
                    "retransmission_packet_number": obs["packet_number"],
                }
                if overlaps:
                    all_mappings.append({**identity, "mappings": overlaps})
                else:
                    all_unmapped.append({
                        **identity,
                        "mapping_status": "unmapped",
                        "reason": "No retransmitted overlap bytes intersected a parsed plaintext TLS handshake-message byte range.",
                    })

            flow_summary["directions"][direction_name] = {
                "packet_count": len(sender_packets),
                "sender_capture": sender_capture,
                "tcp_retransmission_count": retrans["retransmission_count"],
                "duplicate_ack_count": retrans["duplicate_ack_count"],
                "tcp_stream_bytes": len(stream["data"]),
                "tcp_stream_gaps": stream["gaps"],
                "tls_plaintext_handshake_messages": len(messages),
            }
        flow_results.append(flow_summary)

    if capture_info.get("client", {}).get("status") != "read" or capture_info.get("server", {}).get("status") != "read":
        warnings.append("Both endpoint PCAPs were not readable; analysis may be incomplete.")
    if not all_tls_messages:
        warnings.append(
            "No plaintext TLS handshake messages were parsed. TLS 1.3 handshake "
            "messages after ServerHello require key-log-assisted Wireshark/TShark decoding."
        )
    if any(m["hrr"] for m in all_tls_messages):
        hrr_observed = True
    else:
        hrr_observed = False
        expected_hrr = bool(
            manifest.get("config", {}).get("handshake_mode") == "forced_hrr"
        )
        if expected_hrr:
            warnings.append(
                "The run was configured for forced HRR, but HRR was not confirmed "
                "from plaintext PCAP handshake bytes. Validate with TShark and TLS logs."
            )

    result = {
        "schema_version": "1.0",
        "run_id": manifest.get("run_id", folder.name),
        "experiment": manifest.get("config", {}),
        "run_status": manifest.get("status"),
        "capture_status": manifest.get("capture_status"),
        "captures": capture_info,
        "tcp": {
            "connection_count": len(flows),
            "retransmission_count": len(all_retransmissions),
            "retransmitted_bytes_observed": sum(
                sum(end - start for start, end in obs["overlap_ranges"])
                for obs in all_retransmissions
            ),
            "duplicate_ack_count": len(all_duplicate_acks),
            "observations": all_retransmissions,
            "duplicate_ack_observations": all_duplicate_acks,
        },
        "tls": {
            "hrr_observed_in_plaintext_capture": hrr_observed,
            "messages": all_tls_messages,
        },
        "mapping": {
            "method": "sender_capture_retransmitted_overlap_ranges_to_exact_plaintext_handshake_byte_ranges",
            "mapped_retransmissions": all_mappings,
            "unmapped_retransmissions": all_unmapped,
        },
        "flows": flow_results,
        "warnings": warnings + list(manifest.get("warnings", [])),
        "limitations": [
            "TCP serial-number wraparound is normalized within the 32-bit half-window; this is not a complete TCP implementation.",
            "Duplicate ACK classification is heuristic.",
            "A retransmission candidate does not identify RACK, TLP, or RTO as its cause.",
            "Encrypted TLS 1.3 handshake messages require key-log-assisted dissection.",
            "Mapping confidence is limited to retransmitted-byte overlap with parsed plaintext TLS message bytes; encrypted TLS 1.3 handshake messages remain unavailable to this parser.",
        ],
    }
    return result

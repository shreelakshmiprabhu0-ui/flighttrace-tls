"""Person 3 entry point: analyse a single experiment-run directory."""
from __future__ import annotations

import json
from pathlib import Path

from .pcap_reader import read_run_captures
from .tcp_streams import group_flows, find_client_endpoint, direction, reassemble_payload
from .retransmissions import analyse_directional_packets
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

            mapped_packet_numbers = set()
            for obs in retrans["observations"]:
                # Convert sequence values to stream-relative byte offsets.
                if stream["base_seq"] is None:
                    continue
                rel_start = obs["seq_start"] - stream["base_seq"]
                rel_end = obs["seq_end"] - stream["base_seq"]
                overlaps = []
                for msg in messages:
                    left = max(rel_start, msg["stream_offset_start"])
                    right = min(rel_end, msg["stream_offset_end"])
                    if left < right:
                        overlaps.append({
                            "tls_message": msg["name"],
                            "overlap_stream_offsets": [left, right],
                            "mapping_status": "overlaps_plaintext_handshake_message",
                            "confidence": "limited",
                        })
                if overlaps:
                    mapped_packet_numbers.add(obs["packet_number"])
                    all_mappings.append({
                        "flow_id": flow_index,
                        "direction": direction_name,
                        "retransmission_packet_number": obs["packet_number"],
                        "mappings": overlaps,
                    })
                else:
                    all_unmapped.append({
                        "flow_id": flow_index,
                        "direction": direction_name,
                        "retransmission_packet_number": obs["packet_number"],
                        "mapping_status": "unmapped",
                        "reason": "No overlapping plaintext TLS handshake message offset was established.",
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
            "method": "sender_endpoint_capture_tcp_sequence_to_reassembled_stream_offsets",
            "mapped_retransmissions": all_mappings,
            "unmapped_retransmissions": all_unmapped,
        },
        "flows": flow_results,
        "warnings": warnings + list(manifest.get("warnings", [])),
        "limitations": [
            "TCP sequence wraparound and every possible out-of-order overlap case are not fully normalized.",
            "Duplicate ACK classification is heuristic.",
            "A retransmission candidate does not identify RACK, TLP, or RTO as its cause.",
            "Encrypted TLS 1.3 handshake messages require key-log-assisted dissection.",
            "Mapping confidence is limited to byte-range overlap with a parsed plaintext TLS message.",
        ],
    }
    return result

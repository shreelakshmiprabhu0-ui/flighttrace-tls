"""Per-run metrics. Null means not observed/not derivable, never zero by default."""
from __future__ import annotations
from collections import defaultdict


def _union_length(ranges):
    ranges = sorted((int(a), int(b)) for a, b in ranges if a is not None and b is not None and int(b) > int(a))
    if not ranges: return None
    total = 0; left, right = ranges[0]
    for a, b in ranges[1:]:
        if a <= right: right = max(right, b)
        else: total += right-left; left, right = a, b
    return total + right-left


def _unique_retransmitted_bytes(observations):
    grouped = defaultdict(list)
    for obs in observations:
        flow, direction = obs.get("flow_id"), obs.get("direction")
        for start, end in obs.get("overlap_ranges", []) or []:
            grouped[(flow, direction)].append((start, end))
    if not grouped: return 0 if observations == [] else None
    return sum(_union_length(ranges) or 0 for ranges in grouped.values())


def _hello_messages(messages):
    hellos = [m for m in messages if m.get("name") == "ClientHello"]
    return sorted(hellos, key=lambda m: (m.get("flow_id", 0), m.get("direction", ""), m.get("stream_offset_start", 0)))


def extract_metrics(folder, manifest: dict, analysis: dict) -> dict:
    cfg = manifest.get("config", {})
    tlsv = manifest.get("tls_validation", {})
    tcp = analysis.get("tcp", {}) if analysis else {}
    captures = analysis.get("captures", {}) if analysis else {}
    obs = tcp.get("observations")
    # Person 3 uses client.pcap for client->server and server.pcap for server->client.
    # If either sender-side capture is unavailable, whole-run counts are incomplete.
    sender_captures_complete = all((captures.get(k) or {}).get("status") == "read" for k in ("client", "server"))
    # Person 3 observations are sender-side by design; if no observation list exists, count is unknown.
    retrans_count = len(obs) if isinstance(obs, list) and sender_captures_complete else None
    messages = (analysis.get("tls", {}) or {}).get("messages", [])
    ch = _hello_messages(messages)
    ch1_bytes = (ch[0].get("message_length", 0) + 4) if len(ch) >= 1 else None
    ch2_bytes = (ch[1].get("message_length", 0) + 4) if len(ch) >= 2 else None
    success = tlsv.get("handshake_completed") is True and tlsv.get("validation_passed") is True
    # handshake_duration_ms is intentionally null: current real adapter does not measure it.
    return {
        "run_id": manifest.get("run_id", getattr(folder, "name", str(folder))),
        "experiment_id": cfg.get("experiment_id"), "cell_id": cfg.get("cell_id"),
        "key_exchange": cfg.get("key_exchange"), "handshake_mode": cfg.get("handshake_mode"),
        "loss_rate_percent": cfg.get("loss_rate_percent"), "loss_direction": cfg.get("loss_direction"),
        "repeat_index": cfg.get("repeat_index"), "run_status": manifest.get("status"),
        "handshake_completed": tlsv.get("handshake_completed"), "validation_passed": tlsv.get("validation_passed"),
        "handshake_success": success, "config_not_verified": bool(tlsv.get("handshake_completed") and not tlsv.get("validation_passed")),
        "environment_gate_passed": (manifest.get("environment_quality") or {}).get("passed"),
        "handshake_duration_ms": None, "hrr_observed": (analysis.get("tls", {}) or {}).get("hrr_observed_in_plaintext_capture"),
        "tcp_connection_count": tcp.get("connection_count"), "retransmission_count": retrans_count,
        "retransmitted_bytes_unique": _unique_retransmitted_bytes(obs) if isinstance(obs, list) and sender_captures_complete else None,
        "duplicate_ack_candidate_count": tcp.get("duplicate_ack_count") if sender_captures_complete else None,
        "ch1_tls_bytes": ch1_bytes, "ch2_tls_bytes": ch2_bytes,
        "ch1_tcp_segments": None, "ch2_tcp_segments": None,
        "mapped_retransmission_count": len((analysis.get("mapping", {}) or {}).get("mapped_retransmissions", [])) if analysis else None,
        "unmapped_retransmission_count": len((analysis.get("mapping", {}) or {}).get("unmapped_retransmissions", [])) if analysis else None,
        "capture_status": manifest.get("capture_status"), "warnings_count": len(analysis.get("warnings", [])) if analysis else None,
    }

import json
import csv
from pathlib import Path

root = Path("data/raw")
output = Path("data/packet_analysis_summary.csv")

fields = [
    "run_id", "config_id", "key_exchange",
    "handshake_mode", "loss_rate_percent",
    "repeat_index", "run_status", "capture_status",
    "connection_count", "retransmission_count",
    "retransmitted_bytes_observed", "duplicate_ack_count",
    "visible_tls_messages", "hrr_observed",
    "client_packets", "server_packets",
    "client_stream_bytes", "server_stream_bytes",
    "client_stream_gaps", "server_stream_gaps"
]

rows = []

for file in sorted(root.glob("pilot-real__*/packet_analysis.json")):
    try:
        data = json.loads(file.read_text())
        exp = data.get("experiment", {})
        captures = data.get("captures", {})
        flows = data.get("flows", [])

        client = {}
        server = {}

        if flows:
            directions = flows[0].get("directions", {})
            client = directions.get("client_to_server", {})
            server = directions.get("server_to_client", {})

        rows.append({
            "run_id": data.get("run_id"),
            "config_id": exp.get("config_id"),
            "key_exchange": exp.get("key_exchange"),
            "handshake_mode": exp.get("handshake_mode"),
            "loss_rate_percent": exp.get("loss_rate_percent"),
            "repeat_index": exp.get("repeat_index"),
            "run_status": data.get("run_status"),
            "capture_status": data.get("capture_status"),
            "connection_count": data.get("tcp", {}).get("connection_count"),
            "retransmission_count": data.get("tcp", {}).get("retransmission_count"),
            "retransmitted_bytes_observed": data.get("tcp", {}).get("retransmitted_bytes_observed"),
            "duplicate_ack_count": data.get("tcp", {}).get("duplicate_ack_count"),
            "visible_tls_messages": len(data.get("tls", {}).get("messages", [])),
            "hrr_observed": data.get("tls", {}).get("hrr_observed_in_plaintext_capture"),
            "client_packets": captures.get("client", {}).get("tcp_packet_count"),
            "server_packets": captures.get("server", {}).get("tcp_packet_count"),
            "client_stream_bytes": client.get("tcp_stream_bytes"),
            "server_stream_bytes": server.get("tcp_stream_bytes"),
            "client_stream_gaps": len(client.get("tcp_stream_gaps", [])),
            "server_stream_gaps": len(server.get("tcp_stream_gaps", []))
        })

    except (OSError, json.JSONDecodeError) as error:
        print(f"Could not read {file}: {error}")

output.parent.mkdir(parents=True, exist_ok=True)

with output.open("w", newline="", encoding="utf-8") as f:
    writer = csv.DictWriter(f, fieldnames=fields)
    writer.writeheader()
    writer.writerows(rows)

print(f"Reports collected: {len(rows)}")
print(f"CSV saved: {output}")

"""PCAP reading helpers for Person 3 packet analysis."""
from pathlib import Path


def read_tcp_packets(path: str | Path, capture_point: str) -> list[dict]:
    """Read TCP packets while retaining the capture point and raw payload."""
    try:
        from scapy.all import PcapReader, IP, IPv6, TCP
    except ImportError as exc:
        raise RuntimeError(
            "Scapy is required to read PCAP files. Install it with: "
            "python -m pip install -r requirements.txt"
        ) from exc

    result = []
    with PcapReader(str(path)) as reader:
        for number, pkt in enumerate(reader, start=1):
            if TCP not in pkt:
                continue
            if IP in pkt:
                src_ip, dst_ip = pkt[IP].src, pkt[IP].dst
            elif IPv6 in pkt:
                src_ip, dst_ip = pkt[IPv6].src, pkt[IPv6].dst
            else:
                continue

            tcp = pkt[TCP]
            payload = bytes(tcp.payload)
            flags = int(tcp.flags)
            result.append({
                "capture_point": capture_point,
                "packet_number": number,
                "timestamp": float(pkt.time),
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": int(tcp.sport),
                "dst_port": int(tcp.dport),
                "seq": int(tcp.seq),
                "ack": int(tcp.ack),
                "flags": str(tcp.flags),
                "flags_value": flags,
                "syn": bool(flags & 0x02),
                "ack_flag": bool(flags & 0x10),
                "fin": bool(flags & 0x01),
                "rst": bool(flags & 0x04),
                "payload": payload,
                "payload_length": len(payload),
            })
    return result


def read_run_captures(run_dir: str | Path) -> tuple[list[dict], dict]:
    """Read client.pcap and server.pcap from one experiment-run directory."""
    folder = Path(run_dir)
    packets: list[dict] = []
    capture_info = {}
    for label in ("client", "server"):
        path = folder / f"{label}.pcap"
        if not path.is_file():
            capture_info[label] = {"path": str(path), "status": "missing"}
            continue
        size = path.stat().st_size
        if size < 24:
            capture_info[label] = {"path": path.name, "status": "invalid_or_empty", "size_bytes": size}
            continue
        rows = read_tcp_packets(path, label)
        packets.extend(rows)
        capture_info[label] = {
            "path": path.name, "status": "read",
            "size_bytes": size, "tcp_packet_count": len(rows),
        }
    return packets, capture_info

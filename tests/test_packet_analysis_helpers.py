from analysis.packet.tls_messages import parse_tls_records, parse_handshake_messages
from analysis.packet.retransmissions import analyse_directional_packets


def test_parse_tls_handshake_message():
    # TLS record header + handshake message header (empty ServerHello body).
    raw = bytes.fromhex("1603030004 02 000000")
    assert parse_tls_records(raw)[0]["content_type"] == 22
    assert parse_handshake_messages(raw)[0]["name"] == "ServerHello"


def test_sequence_overlap_is_flagged():
    base = {
        "capture_point": "client", "timestamp": 1.0,
        "src_ip": "10.0.0.1", "src_port": 12345,
        "dst_ip": "10.0.0.2", "dst_port": 4433,
        "ack_flag": False, "ack": 0, "payload_length": 4,
    }
    first = {**base, "packet_number": 1, "seq": 100, "payload": b"abcd"}
    again = {**base, "packet_number": 2, "timestamp": 2.0, "seq": 100, "payload": b"abcd"}
    result = analyse_directional_packets([first, again])
    assert result["retransmission_count"] == 1
    assert result["observations"][0]["overlap_ranges"] == [[100, 104]]

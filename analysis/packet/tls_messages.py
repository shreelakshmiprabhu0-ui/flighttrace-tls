"""TLS record and plaintext handshake-message parser."""
HANDSHAKE_TYPES = {
    1: "ClientHello", 2: "ServerHello", 4: "NewSessionTicket",
    8: "EncryptedExtensions", 11: "Certificate",
    15: "CertificateVerify", 20: "Finished", 24: "KeyUpdate",
}
HRR_RANDOM = bytes.fromhex(
    "cf21ad74e59a6111be1d8c021e65b891"
    "c2a211167abb8c5e079e09e2c8a8339c"
)


def parse_tls_records(data: bytes) -> list[dict]:
    records = []
    offset = 0
    while offset + 5 <= len(data):
        content_type = data[offset]
        version = data[offset + 1:offset + 3].hex()
        length = int.from_bytes(data[offset + 3:offset + 5], "big")
        end = offset + 5 + length
        if length > 18432 or end > len(data):
            break
        records.append({
            "offset_start": offset, "offset_end": end,
            "content_type": content_type, "legacy_version": version,
            "length": length,
        })
        offset = end
    return records


def _contiguous_ranges(offsets: list[int]) -> list[list[int]]:
    if not offsets:
        return []
    ranges = []
    start = previous = offsets[0]
    for offset in offsets[1:]:
        if offset != previous + 1:
            ranges.append([start, previous + 1])
            start = offset
        previous = offset
    ranges.append([start, previous + 1])
    return ranges


def parse_handshake_messages(data: bytes) -> list[dict]:
    """Parse plaintext handshake messages and retain exact payload-byte ranges.

    ``stream_offset_ranges`` intentionally excludes intervening TLS record
    headers when a handshake message spans multiple TLS records.
    """
    handshake_bytes = bytearray()
    origin_offsets = []
    for record in parse_tls_records(data):
        if record["content_type"] != 22:
            continue
        for pos in range(record["offset_start"] + 5, record["offset_end"]):
            handshake_bytes.append(data[pos])
            origin_offsets.append(pos)

    messages = []
    cursor = 0
    while cursor + 4 <= len(handshake_bytes):
        msg_type = handshake_bytes[cursor]
        msg_len = int.from_bytes(handshake_bytes[cursor + 1:cursor + 4], "big")
        msg_end = cursor + 4 + msg_len
        if msg_end > len(handshake_bytes):
            break
        offsets = origin_offsets[cursor:msg_end]
        ranges = _contiguous_ranges(offsets)
        messages.append({
            "type_id": msg_type,
            "name": HANDSHAKE_TYPES.get(msg_type, f"HandshakeType_{msg_type}"),
            "stream_offset_start": ranges[0][0],
            "stream_offset_end": ranges[-1][1],
            "stream_offset_ranges": ranges,
            "message_length": msg_len,
            "visibility": "plaintext",
            "hrr": msg_type == 2 and HRR_RANDOM in bytes(handshake_bytes[cursor + 4:msg_end]),
        })
        cursor = msg_end
    return messages

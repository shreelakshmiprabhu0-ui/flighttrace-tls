
"""Conservative validation of TLS handshake logs and expected profile."""

import re


def _normalise_group(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", value.lower())


def extract_negotiated_group(client_log: str, server_log: str) -> str | None:
    """Extract negotiated group from OpenSSL output."""
    text = (client_log or "") + "\n" + (server_log or "")

    patterns = [
        r"Negotiated TLS1\.3 group:\s*([A-Za-z0-9_-]+)",
        r"Shared group:\s*([A-Za-z0-9_-]+)",
        r"Peer Temp Key:\s*([A-Za-z0-9_-]+)",
        r"Server Temp Key:\s*([A-Za-z0-9_-]+)",
    ]

    for pattern in patterns:
        match = re.search(pattern, text, re.IGNORECASE)
        if match:
            return match.group(1)

    return None


def count_client_hellos(log_text: str) -> int:
    """Count ClientHello handshake-message headings."""
    return len(
        re.findall(
            r"Handshake\s*\[length[^\]]*\]\s*,?\s*ClientHello",
            log_text or "",
            re.IGNORECASE,
        )
    )


def validate_handshake(
    profile: dict,
    client_log: str,
    server_log: str,
    client_exit_code: int | None,
    server_started: bool,
    handshake_completed: bool,
) -> dict:

    combined = (client_log or "") + "\n" + (server_log or "")

    hrr_marker = "cf 21 ad 74 e5 9a 61 11 be 1d"

    hrr_observed = (
        hrr_marker in combined.lower()
        or bool(re.search(r"HelloRetryRequest", combined, re.IGNORECASE))
    )

    # Count only client-sent ClientHello messages.
    # The server log records the same messages when received.
    hello_count = count_client_hellos(client_log)

    negotiated = extract_negotiated_group(client_log, server_log)
    expected_group = profile["expected_group"]

    group_matches = (
        negotiated is not None
        and _normalise_group(negotiated)
        == _normalise_group(expected_group)
    )

    hrr_matches = hrr_observed == bool(profile["expected_hrr"])

    expected_hello_count = 2 if profile["expected_hrr"] else 1

    checks = {
        "server_started": bool(server_started),
        "handshake_completed": bool(handshake_completed),
        "client_exit_code_zero": client_exit_code == 0,
        "negotiated_group_observed": negotiated is not None,
        "negotiated_group_matches": group_matches,
        "hrr_matches_profile": hrr_matches,
        "two_client_hellos_observed_for_hrr": (
            hello_count == expected_hello_count
        ),
    }

    passed = all(checks.values())

    return {
        "validation_passed": passed,
        "checks": checks,
        "negotiated_group": negotiated,
        "expected_group": expected_group,
        "hrr_observed": hrr_observed,
        "expected_hrr": bool(profile["expected_hrr"]),
        "client_hello_count_in_logs": hello_count,
        "warnings": [] if passed else [
            "Requested profile was not fully verified. Inspect client.log, "
            "server.log, and packet capture."
        ],
    }

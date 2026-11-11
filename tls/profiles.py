"""Four TLS 1.3 experiment profiles.

Forced-HRR profiles intentionally make the client offer an initial key share
for P-256 while also advertising the target group. The server is restricted
to the target group, so it should request a second ClientHello (HRR).
The actual HRR and negotiated group are still validated from OpenSSL output.
"""
from copy import deepcopy

PROFILES = {
    "C1": {
        "key_exchange": "X25519",
        "handshake_mode": "direct",
        "client_groups": ["X25519"],
        "server_groups": ["X25519"],
        "expected_group": "x25519",
        "expected_hrr": False,
    },
    "C2": {
        "key_exchange": "X25519",
        "handshake_mode": "forced_hrr",
        "client_groups": ["P-256", "X25519"],
        "server_groups": ["X25519"],
        "expected_group": "x25519",
        "expected_hrr": True,
    },
    "C3": {
        "key_exchange": "X25519MLKEM768",
        "handshake_mode": "direct",
        "client_groups": ["X25519MLKEM768"],
        "server_groups": ["X25519MLKEM768"],
        "expected_group": "x25519mlkem768",
        "expected_hrr": False,
    },
    "C4": {
        "key_exchange": "X25519MLKEM768",
        "handshake_mode": "forced_hrr",
        "client_groups": ["P-256", "X25519MLKEM768"],
        "server_groups": ["X25519MLKEM768"],
        "expected_group": "x25519mlkem768",
        "expected_hrr": True,
    },
}

def get_profile(profile_id: str) -> dict:
    """Return a defensive copy of a profile or raise ValueError."""
    try:
        return deepcopy(PROFILES[profile_id.upper()])
    except (KeyError, AttributeError):
        raise ValueError(
            f"Unknown TLS profile {profile_id!r}. Choose one of: "
            + ", ".join(PROFILES)
        )

def resolve_profile(run_config: dict) -> tuple[str, dict]:
    """Resolve by profile_id or by key_exchange + handshake_mode."""
    profile_id = run_config.get("profile_id")
    if profile_id:
        return profile_id.upper(), get_profile(profile_id)

    key_exchange = str(run_config.get("key_exchange", "")).upper()
    mode = str(run_config.get("handshake_mode", "")).lower()
    for pid, profile in PROFILES.items():
        if profile["key_exchange"].upper() == key_exchange and profile["handshake_mode"] == mode:
            return pid, deepcopy(profile)
    raise ValueError(
        "Provide profile_id (C1-C4), or valid key_exchange and handshake_mode."
    )

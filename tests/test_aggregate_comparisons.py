import pandas as pd

from analysis.aggregate.comparisons import compare_groups


def test_identical_constant_groups_have_p_value_one():
    rows = []

    for mode in ["direct", "forced_hrr"]:
        for repeat in range(5):
            rows.append({
                "dataset": "primary",
                "key_exchange": "X25519",
                "handshake_mode": mode,
                "loss_rate_percent": 0,
                "loss_direction": "both",
                "retransmission_count": 0,
                "retransmitted_bytes_unique": 0,
                "handshake_success": True,
            })

    result = compare_groups(pd.DataFrame(rows))

    assert not result.empty
    assert result["p_value"].notna().all()
    assert (result["p_value"] == 1.0).all()

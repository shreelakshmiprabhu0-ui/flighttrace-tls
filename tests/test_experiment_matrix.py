import pytest

from experiment.config import ConfigError, ExperimentSettings, validate_run_config
from experiment.matrix import build_cells, directional_cells, expand_runs, primary_cells


def test_primary_matrix_has_16_cells_covering_c1_to_c4():
    cells = primary_cells()
    assert len(cells) == 16
    assert {c.config_id for c in cells} == {"C1", "C2", "C3", "C4"}
    assert {c.loss_rate_percent for c in cells} == {0.0, 1.0, 3.0, 5.0}
    assert len({c.cell_id for c in cells}) == 16
    assert all(c.loss_direction == "both" for c in cells)


def test_config_id_mapping_matches_plan():
    by_id = {c.config_id: (c.key_exchange, c.handshake_mode) for c in primary_cells()}
    assert by_id == {
        "C1": ("X25519", "direct"),
        "C2": ("X25519", "forced_hrr"),
        "C3": ("X25519MLKEM768", "direct"),
        "C4": ("X25519MLKEM768", "forced_hrr"),
    }


def test_directional_matrix_has_8_cells_one_way_only():
    cells = directional_cells()
    assert len(cells) == 8
    assert {c.loss_direction for c in cells} == {"client_to_server", "server_to_client"}
    assert {c.loss_rate_percent for c in cells} == {3.0}


def test_directional_rejects_both():
    with pytest.raises(ConfigError):
        directional_cells({"loss_directions": ["both"]})


def test_expand_runs_counts_unique_ids_and_contract_keys():
    s = ExperimentSettings(repeats=3)
    runs = expand_runs(primary_cells(), s)
    assert len(runs) == 48
    assert len({r["run_id"] for r in runs}) == 48
    for r in runs:
        validate_run_config(r)  # raises if a contract key is missing
        assert r["mss_bytes"] == 1460 and r["rtt_ms"] == 50


def test_order_is_seeded_and_reproducible():
    a = [r["run_id"] for r in expand_runs(primary_cells(), ExperimentSettings(repeats=2, seed=1))]
    b = [r["run_id"] for r in expand_runs(primary_cells(), ExperimentSettings(repeats=2, seed=1))]
    c = [r["run_id"] for r in expand_runs(primary_cells(), ExperimentSettings(repeats=2, seed=2))]
    d = [r["run_id"] for r in expand_runs(primary_cells(), ExperimentSettings(repeats=2, randomize_order=False))]
    assert a == b and a != c and a != d and sorted(a) == sorted(d)


@pytest.mark.parametrize(
    "kwargs",
    [
        dict(key_exchanges=["RSA"]),
        dict(modes=["sometimes_hrr"]),
        dict(directions=["sideways"]),
    ],
)
def test_unknown_values_rejected(kwargs):
    base = dict(loss_rates=[0], directions=["both"])
    base.update(kwargs)
    with pytest.raises(ConfigError):
        build_cells(**base)


@pytest.mark.parametrize("bad", [-1, 101, "3", None, True])
def test_invalid_loss_rejected(bad, run_config):
    rc = dict(run_config, loss_rate_percent=bad)
    with pytest.raises(ConfigError):
        validate_run_config(rc)


def test_missing_key_rejected(run_config):
    rc = dict(run_config)
    del rc["mtu_bytes"]
    with pytest.raises(ConfigError, match="mtu_bytes"):
        validate_run_config(rc)

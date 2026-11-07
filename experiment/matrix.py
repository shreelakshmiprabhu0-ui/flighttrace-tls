"""Experiment-matrix generation.

Primary matrix: 4 configurations (C1..C4) x loss levels (default 0/1/3/5) = 16 cells.
Directional supplement: 4 configurations x {client_to_server, server_to_client} at one
loss rate (default 3%) = 8 cells.
"""

from __future__ import annotations

import random
from dataclasses import dataclass
from itertools import product
from typing import Any, Dict, List, Sequence

from .config import (
    HANDSHAKE_MODES,
    KEY_EXCHANGES,
    LOSS_DIRECTIONS,
    ConfigError,
    ExperimentSettings,
    validate_run_config,
)

# Fixed IDs from the plan (section 1.3).
CONFIG_IDS = {
    ("X25519", "direct"): "C1",
    ("X25519", "forced_hrr"): "C2",
    ("X25519MLKEM768", "direct"): "C3",
    ("X25519MLKEM768", "forced_hrr"): "C4",
}


@dataclass(frozen=True)
class Cell:
    config_id: str
    key_exchange: str
    handshake_mode: str
    loss_rate_percent: float
    loss_direction: str

    @property
    def cell_id(self) -> str:
        loss = f"{self.loss_rate_percent:g}".replace(".", "p")
        return f"{self.config_id}_{self.key_exchange}_{self.handshake_mode}_loss{loss}_{self.loss_direction}"


def _check_values(key_exchanges: Sequence[str], modes: Sequence[str], directions: Sequence[str]) -> None:
    for k in key_exchanges:
        if k not in KEY_EXCHANGES:
            raise ConfigError(f"unknown key exchange {k!r}")
    for m in modes:
        if m not in HANDSHAKE_MODES:
            raise ConfigError(f"unknown handshake mode {m!r}")
    for d in directions:
        if d not in LOSS_DIRECTIONS:
            raise ConfigError(f"unknown loss direction {d!r}")


def build_cells(
    loss_rates: Sequence[float],
    directions: Sequence[str],
    key_exchanges: Sequence[str] = KEY_EXCHANGES,
    modes: Sequence[str] = HANDSHAKE_MODES,
) -> List[Cell]:
    _check_values(key_exchanges, modes, directions)
    cells = []
    for kx, mode, loss, direction in product(key_exchanges, modes, loss_rates, directions):
        cells.append(Cell(CONFIG_IDS[(kx, mode)], kx, mode, float(loss), direction))
    return cells


def primary_cells(spec: Dict[str, Any] | None = None) -> List[Cell]:
    spec = spec or {}
    return build_cells(
        loss_rates=spec.get("loss_rates_percent", [0, 1, 3, 5]),
        directions=[spec.get("loss_direction", "both")],
        key_exchanges=spec.get("key_exchanges", KEY_EXCHANGES),
        modes=spec.get("handshake_modes", HANDSHAKE_MODES),
    )


def directional_cells(spec: Dict[str, Any] | None = None) -> List[Cell]:
    spec = spec or {}
    directions = spec.get("loss_directions", ["client_to_server", "server_to_client"])
    if "both" in directions:
        raise ConfigError("directional supplement must use one-direction loss only")
    return build_cells(
        loss_rates=[spec.get("loss_rate_percent", 3)],
        directions=directions,
        key_exchanges=spec.get("key_exchanges", KEY_EXCHANGES),
        modes=spec.get("handshake_modes", HANDSHAKE_MODES),
    )


def expand_runs(
    cells: Sequence[Cell],
    settings: ExperimentSettings,
    experiment_id: str | None = None,
    repeats: int | None = None,
) -> List[Dict[str, Any]]:
    """Expand cells x repeats into run configs (the contract in plan section 5.1).

    Run IDs are deterministic (``<experiment>__<cell>__r<NNNN>``) so an interrupted
    matrix can be resumed. Order is shuffled with a fixed seed by default so that
    time-varying host effects are not confounded with a single cell.
    """
    experiment_id = experiment_id or settings.experiment_id
    repeats = repeats or settings.repeats
    net = settings.network
    runs: List[Dict[str, Any]] = []
    for cell in cells:
        for i in range(1, repeats + 1):
            rc = {
                "run_id": f"{experiment_id}__{cell.cell_id}__r{i:04d}",
                "experiment_id": experiment_id,
                "config_id": cell.config_id,
                "cell_id": cell.cell_id,
                "key_exchange": cell.key_exchange,
                "handshake_mode": cell.handshake_mode,
                "loss_rate_percent": cell.loss_rate_percent,
                "loss_direction": cell.loss_direction,
                "rtt_ms": net.rtt_ms,
                "mtu_bytes": net.mtu_bytes,
                "mss_bytes": net.resolved_mss(),
                "queue_limit_packets": net.queue_limit_packets,
                "server_port": net.server_port,
                "repeat_index": i,
            }
            validate_run_config(rc)
            runs.append(rc)
    ids = [r["run_id"] for r in runs]
    if len(set(ids)) != len(ids):
        raise ConfigError("duplicate run IDs generated")
    if settings.randomize_order:
        random.Random(settings.seed).shuffle(runs)
    return runs

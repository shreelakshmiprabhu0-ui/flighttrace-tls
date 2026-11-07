"""Configuration loading and run-config validation."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict

KEY_EXCHANGES = ("X25519", "X25519MLKEM768")
HANDSHAKE_MODES = ("direct", "forced_hrr")
LOSS_DIRECTIONS = ("both", "client_to_server", "server_to_client")
NETWORK_MODES = ("netns", "none")  # "none" = no impairment/capture, for local dev and unit tests

REQUIRED_RUN_KEYS = (
    "run_id",
    "experiment_id",
    "key_exchange",
    "handshake_mode",
    "loss_rate_percent",
    "loss_direction",
    "rtt_ms",
    "mtu_bytes",
    "mss_bytes",
    "repeat_index",
)


class ConfigError(ValueError):
    """Invalid or incomplete configuration."""


def load_mapping(path: str | Path) -> Dict[str, Any]:
    """Load a YAML or JSON file into a dict. Raises ConfigError on any problem."""
    p = Path(path)
    if not p.is_file():
        raise ConfigError(f"config file not found: {p}")
    text = p.read_text(encoding="utf-8")
    try:
        if p.suffix.lower() == ".json":
            data = json.loads(text)
        else:
            import yaml  # PyYAML; listed in requirements.txt

            data = yaml.safe_load(text)
    except ImportError as exc:
        raise ConfigError("PyYAML is required to read YAML configs (pip install pyyaml)") from exc
    except Exception as exc:  # yaml.YAMLError / json.JSONDecodeError
        raise ConfigError(f"cannot parse {p}: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"{p} must contain a mapping at top level")
    return data


@dataclass
class NetworkSettings:
    rtt_ms: float = 50
    mtu_bytes: int = 1500
    mss_bytes: int | None = None  # default: mtu - 40 (IPv4 + TCP headers, no options)
    queue_limit_packets: int = 1000
    server_port: int = 4433
    disable_offloads: bool = True  # GSO/TSO/GRO off on veths so captures show wire segments

    def resolved_mss(self) -> int:
        return self.mss_bytes if self.mss_bytes else self.mtu_bytes - 40


@dataclass
class ExperimentSettings:
    experiment_id: str = "pilot"
    adapter: str = "mock"  # "mock" or "module.path:function"
    network_mode: str = "netns"
    output_root: str = "data/raw"
    seed: int = 20261107
    repeats: int = 5
    randomize_order: bool = True
    handshake_timeout_s: float = 15.0
    snaplen: int = 262144
    network: NetworkSettings = field(default_factory=NetworkSettings)

    @staticmethod
    def from_mapping(d: Dict[str, Any]) -> "ExperimentSettings":
        d = dict(d)
        net = NetworkSettings(**(d.pop("network", None) or {}))
        cap = d.pop("capture", None) or {}
        if "snaplen" in cap:
            d["snaplen"] = cap["snaplen"]
        known = {f for f in ExperimentSettings.__dataclass_fields__ if f != "network"}
        unknown = set(d) - known
        if unknown:
            raise ConfigError(f"unknown experiment settings: {sorted(unknown)}")
        s = ExperimentSettings(network=net, **d)
        s.validate()
        return s

    def validate(self) -> None:
        if self.network_mode not in NETWORK_MODES:
            raise ConfigError(f"network_mode must be one of {NETWORK_MODES}")
        if self.repeats < 1:
            raise ConfigError("repeats must be >= 1")
        if self.network.rtt_ms < 0:
            raise ConfigError("rtt_ms must be >= 0")
        if not 576 <= self.network.mtu_bytes <= 9000:
            raise ConfigError("mtu_bytes out of range (576..9000)")
        if not 1 <= self.network.server_port <= 65535:
            raise ConfigError("server_port out of range")


def load_settings(path: str | Path) -> ExperimentSettings:
    return ExperimentSettings.from_mapping(load_mapping(path))


def validate_run_config(rc: Dict[str, Any]) -> None:
    """Explicit errors for any invalid run configuration (architecture rule 7)."""
    missing = [k for k in REQUIRED_RUN_KEYS if k not in rc]
    if missing:
        raise ConfigError(f"run config missing keys: {missing}")
    if rc["key_exchange"] not in KEY_EXCHANGES:
        raise ConfigError(f"key_exchange must be one of {KEY_EXCHANGES}, got {rc['key_exchange']!r}")
    if rc["handshake_mode"] not in HANDSHAKE_MODES:
        raise ConfigError(f"handshake_mode must be one of {HANDSHAKE_MODES}, got {rc['handshake_mode']!r}")
    if rc["loss_direction"] not in LOSS_DIRECTIONS:
        raise ConfigError(f"loss_direction must be one of {LOSS_DIRECTIONS}, got {rc['loss_direction']!r}")
    loss = rc["loss_rate_percent"]
    if not isinstance(loss, (int, float)) or isinstance(loss, bool) or not 0 <= loss <= 100:
        raise ConfigError(f"loss_rate_percent must be a number in [0,100], got {loss!r}")
    if not isinstance(rc["run_id"], str) or not rc["run_id"] or "/" in rc["run_id"]:
        raise ConfigError("run_id must be a non-empty string without '/'")

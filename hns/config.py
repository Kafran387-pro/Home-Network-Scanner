"""Configuration file handling (~/.home-network-scanner/config.json)."""

from __future__ import annotations

import json
from pathlib import Path

from .portscan import DEFAULT_PORTS, parse_ports

DEFAULTS: dict = {
    "subnet": None,
    "timeout": 1.0,
    "workers": 64,
    "interval": 60.0,
    "port_scan": True,
    "use_arp": True,
    "resolve_names": True,
    "iface": None,
    "ports": list(DEFAULT_PORTS),
}

_BOOL_KEYS = {"port_scan", "use_arp", "resolve_names"}
_INT_KEYS = {"workers"}
_FLOAT_KEYS = {"timeout", "interval"}
_STRING_KEYS = {"subnet", "iface"}


def config_path() -> Path:
    return Path.home() / ".home-network-scanner" / "config.json"


def load_config(path: Path | None = None) -> dict:
    path = path or config_path()
    config = {key: (list(value) if isinstance(value, list) else value) for key, value in DEFAULTS.items()}
    try:
        stored = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return config
    if isinstance(stored, dict):
        for key in DEFAULTS:
            if key in stored:
                config[key] = stored[key]
    return config


def save_config(config: dict, path: Path | None = None) -> Path:
    path = path or config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {key: config[key] for key in DEFAULTS if key in config}
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    temporary.replace(path)
    return path


def set_value(config: dict, assignment: str) -> None:
    """Apply ``key=value`` to ``config`` with validation."""
    if "=" not in assignment:
        raise ValueError(f"expected key=value, got {assignment!r}")
    key, raw = assignment.split("=", 1)
    key = key.strip()
    raw = raw.strip()
    if key not in DEFAULTS:
        raise ValueError(f"unknown setting {key!r}; valid keys: {', '.join(DEFAULTS)}")

    if key in _BOOL_KEYS:
        lowered = raw.lower()
        if lowered in {"1", "true", "yes", "on"}:
            config[key] = True
        elif lowered in {"0", "false", "no", "off"}:
            config[key] = False
        else:
            raise ValueError(f"{key} expects true/false, got {raw!r}")
    elif key in _INT_KEYS:
        config[key] = int(raw)
        if config[key] < 1:
            raise ValueError(f"{key} must be positive")
    elif key in _FLOAT_KEYS:
        config[key] = float(raw)
        if config[key] <= 0:
            raise ValueError(f"{key} must be positive")
    elif key == "ports":
        config[key] = parse_ports(raw)
    elif key in _STRING_KEYS:
        config[key] = raw or None
    else:  # pragma: no cover - defensive
        config[key] = raw

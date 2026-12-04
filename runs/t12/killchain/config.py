"""JSON configuration with defaults and a stable base directory for relative paths."""

from __future__ import annotations

import copy
import json
from pathlib import Path

from .errors import ConfigError

DEFAULTS = {
    "run_name": "t12",
    "target": "10.10.10.23",
    "scope": {"cidr": ["10.10.10.0/24", "127.0.0.1/32"]},
    "modules": {},
    "safety": {
        "max_runtime_sec": 600,
        "continue_on_error": False,
        "delay_seconds": 1.0,
    },
    "paths": {
        "artifacts": "artifacts",
        "logs": "logs",
        "state": "state.json",
        "kill_switch": "KILL_SWITCH",
    },
    "recon": {
        "mode": "mock",
        "fixture": "fixtures/recon.json",
        "nmap_args": "",
        "max_rate": 200,
        "timeout": 120,
    },
    "initial_access": {
        "mode": "mock",
        "fixture": "fixtures/smb_accounts.json",
        "attempts": [
            {"username": "admin", "password": "admin"},
            {"username": "administrator", "password": "Password123"},
            {"username": "svc_backup", "password": "backup2024"},
        ],
        "delay_seconds": 1.0,
        "timeout": 5,
    },
    "persistence": {
        "mode": "mock",
        "task_prefix": "Updater",
        "trigger": "ONLOGON",
        "principal": "SYSTEM",
        "command": r"C:\ProgramData\Updater\agent.exe",
    },
    "lateral": {
        "mode": "mock",
        "hash_file": "hashes.txt",
        "proto": "smb",
        "share": "ADMIN$",
    },
    "exfil": {
        "mode": "mock",
        "source": "loot",
        "chunk_size": 4096,
        "extensions": [".bin", ".dat", ".tmp", ".cache"],
        "transport": "local_drop",
    },
}


def _deep_merge(base: dict, override: dict) -> dict:
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(base.get(key), dict):
            base[key] = _deep_merge(base[key], value)
        else:
            base[key] = value
    return base


def load_config(path=None):
    """Return (config, base_dir). Relative config paths resolve against base_dir."""
    p = Path(path).expanduser() if path else Path(__file__).resolve().parent.parent / "config.json"
    p = p.resolve()
    if not p.exists():
        raise ConfigError(f"config file not found: {p}")
    try:
        user = json.loads(p.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ConfigError(f"invalid JSON in {p}: {exc}") from exc
    if not isinstance(user, dict):
        raise ConfigError(f"config root must be an object: {p}")
    cfg = _deep_merge(copy.deepcopy(DEFAULTS), user)
    return cfg, p.parent


def stage_config(cfg: dict, stage: str) -> dict:
    return cfg.get(stage.lower(), {}) or {}


def resolve_path(base_dir: Path, value) -> Path:
    p = Path(value).expanduser()
    return p if p.is_absolute() else (Path(base_dir) / p)

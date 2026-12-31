"""Persisted settings (~/OBLE/config.json)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict

from .ui import err


_APP_DIR      = Path.home() / "OBLE"


_CONFIG_FILE  = _APP_DIR / "config.json"


_DEFAULT_CONFIG: Dict[str, Any] = {
    "accept_file":      "",
    "timeout":          8.0,      # per local command (seconds)
    "scan_seconds":     10,       # passive discovery window
    "min_severity":     "info",   # hide findings below this level
    "save_dir":         str(_APP_DIR),
    "clipboard":        True,
    "show_pass":        True,
    "use_sudo":         False,    # never escalate unless the user opts in
    "rssi_near":        -60,      # dBm considered "very close"
    "track_name_flag":  True,     # flag named devices with stable addresses
}


def load_config() -> Dict[str, Any]:
    cfg = dict(_DEFAULT_CONFIG)
    try:
        if _CONFIG_FILE.exists():
            with open(_CONFIG_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                for k, v in data.items():
                    if k in cfg and isinstance(v, type(cfg[k])):
                        cfg[k] = v
                    elif k in cfg and isinstance(cfg[k], float) and isinstance(v, int):
                        cfg[k] = float(v)
    except (OSError, ValueError):
        pass
    return cfg


def save_config(cfg: Dict[str, Any]) -> bool:
    try:
        _APP_DIR.mkdir(parents=True, exist_ok=True)
        with open(_CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
        return True
    except OSError as e:
        err(f"Could not save config: {e}")
        return False


CONFIG: Dict[str, Any] = load_config()

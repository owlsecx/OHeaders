from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict

from .identity_constants import __version__, __website__
from .ui_primitives import err

# ═══════════════════════════════════════════════════════════════
# CONFIGURATION
# ═══════════════════════════════════════════════════════════════

_APP_DIR      = Path.home() / "OHeaders"
_CONFIG_FILE  = _APP_DIR / "config.json"
_BASELINE_DIR = _APP_DIR / "baselines"

_DEFAULT_UA = (f"Mozilla/5.0 (X11; Linux x86_64) OHeaders/{__version__} "
               f"(+https://{__website__})")

_DEFAULT_CONFIG: Dict[str, Any] = {
    "timeout":       10.0,
    "user_agent":    _DEFAULT_UA,
    "verify_tls":    True,
    "max_redirects": 10,
    "probe_cors":    True,
    "check_tls":     True,
    "check_http":    True,
    "workers":       8,
    "save_dir":      str(_APP_DIR),
    "clipboard":     True,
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

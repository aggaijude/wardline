"""User settings, persisted as JSON. Thread-safe."""

from __future__ import annotations

import json
import os
import threading

from core import paths

DEFAULTS: dict = {
    "theme": "system",                 # system | light | dark
    "watch_while_open": True,          # watch Downloads/Desktop while the window is open
    "watch_folders": [],               # extra folders; empty = Downloads + Desktop
    "auto_quarantine": True,           # quarantine *confirmed* threats automatically
    "exclusions": [],                  # paths never scanned
    "ai_model": "",                    # file name inside models/llm ("" = auto pick)
    "ai_effort": "medium",             # low | medium | high | max
    "ai_idle_unload_min": 5,           # unload model after N idle minutes (0 = only on close)
    "clamav_idle_unload_min": 3,       # unload signature DB after N idle minutes
    "scan_archives": True,
}

_VALID = {
    "theme": {"system", "light", "dark"},
    "ai_effort": {"low", "medium", "high", "max"},
}


class Settings:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._data = dict(DEFAULTS)
        try:
            with open(paths.SETTINGS_FILE, "r", encoding="utf-8") as f:
                saved = json.load(f)
            for k, v in saved.items():
                if k in DEFAULTS and type(v) is type(DEFAULTS[k]):
                    self._data[k] = v
        except (OSError, ValueError):
            pass

    def all(self) -> dict:
        with self._lock:
            return json.loads(json.dumps(self._data))

    def get(self, key: str):
        with self._lock:
            return self._data.get(key, DEFAULTS.get(key))

    def update(self, changes: dict) -> dict:
        with self._lock:
            for k, v in changes.items():
                if k not in DEFAULTS:
                    raise ValueError(f"Unknown setting: {k}")
                if type(v) is not type(DEFAULTS[k]):
                    raise ValueError(f"Bad type for {k}")
                if k in _VALID and v not in _VALID[k]:
                    raise ValueError(f"Bad value for {k}")
                self._data[k] = v
            tmp = paths.SETTINGS_FILE + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self._data, f, indent=2)
            os.replace(tmp, paths.SETTINGS_FILE)
            return json.loads(json.dumps(self._data))

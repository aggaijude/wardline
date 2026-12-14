"""Filesystem layout for Wardline's core.

Two roots matter:
  RESOURCE_DIR  read-only things shipped with the app (rules, runtimes, models)
  DATA_DIR      things the app writes (settings, history, quarantine, logs)

In development both live in the project folder. The Electron shell passes
WARDLINE_RESOURCE_DIR / WARDLINE_DATA_DIR when packaged.
"""

from __future__ import annotations

import os
import sys

if getattr(sys, "frozen", False):
    _DEFAULT_ROOT = os.path.dirname(sys.executable)
else:
    _DEFAULT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

RESOURCE_DIR = os.path.abspath(os.environ.get("WARDLINE_RESOURCE_DIR") or _DEFAULT_ROOT)
DATA_DIR = os.path.abspath(os.environ.get("WARDLINE_DATA_DIR") or os.path.join(_DEFAULT_ROOT, "data"))

RULES_DIR = os.path.join(RESOURCE_DIR, "rules")
DETECTION_RULES = os.path.join(RULES_DIR, "detection.yar")
TRAIT_RULES = os.path.join(RULES_DIR, "traits.yar")

RUNTIME_DIR = os.path.join(RESOURCE_DIR, "runtime")
LLAMA_SERVER = os.path.join(RUNTIME_DIR, "llama", "llama-server.exe")
CLAMAV_DIR = os.path.join(RUNTIME_DIR, "clamav")

MODELS_DIR = os.path.join(RESOURCE_DIR, "models")
ML_MODEL = os.path.join(MODELS_DIR, "malware_model.txt")
# Users drop .gguf files here. A data-dir copy is also searched so a
# packaged install can take models without writing into Program Files.
LLM_DIRS = [os.path.join(MODELS_DIR, "llm"), os.path.join(DATA_DIR, "models")]

SETTINGS_FILE = os.path.join(DATA_DIR, "settings.json")
HISTORY_FILE = os.path.join(DATA_DIR, "history.json")
QUARANTINE_DIR = os.path.join(DATA_DIR, "quarantine")
LOG_DIR = os.path.join(DATA_DIR, "logs")
TEMP_DIR = os.path.join(DATA_DIR, "tmp")
CLAMAV_DB = os.path.join(DATA_DIR, "clamav-db")


def ensure_dirs() -> None:
    for d in (DATA_DIR, QUARANTINE_DIR, LOG_DIR, TEMP_DIR, CLAMAV_DB, *LLM_DIRS):
        try:
            os.makedirs(d, exist_ok=True)
        except OSError:
            pass


def protected_roots() -> list[str]:
    """Folders the scanner must never touch: our own data and runtimes
    (ClamAV's signature database would otherwise match itself)."""
    return [os.path.normcase(p) for p in (DATA_DIR, RUNTIME_DIR, MODELS_DIR, RULES_DIR)]

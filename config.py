"""
config.py — Application-wide configuration & path management.

Centralizes all constants, directory paths, and default settings.
Auto-creates required directories on import.
"""

import os
import sys
import json
import shutil

# ──────────────────────────── Base Paths ────────────────────────────

if getattr(sys, 'frozen', False):
    # PyInstaller bundles the environment here temporarily:
    BUNDLE_DIR = sys._MEIPASS
    # The actual .exe file directory is here:
    APP_DIR = os.path.dirname(sys.executable)
else:
    BUNDLE_DIR = os.path.dirname(os.path.abspath(__file__))
    APP_DIR = BUNDLE_DIR

# Static bundled assets
MODELS_DIR = os.path.join(BUNDLE_DIR, "models")
RULES_DIR = os.path.join(BUNDLE_DIR, "rules")

# Dynamic user data / configs (persisted outside the temp folder)
QUARANTINE_DIR = os.path.join(APP_DIR, "quarantine")
LOGS_DIR = os.path.join(APP_DIR, "logs")
MEMORY_DIR = os.path.join(APP_DIR, "memory")

# ──────────────────────────── File Paths ────────────────────────────

MODEL_PATH = os.path.join(BUNDLE_DIR, "malware_model.pkl")
YARA_RULES_PATH = os.path.join(RULES_DIR, "rules.yar")
QUARANTINE_META_PATH = os.path.join(QUARANTINE_DIR, "metadata.json")
SCAN_LOG_PATH = os.path.join(LOGS_DIR, "scan_log.txt")
MEMORY_FILE_PATH = os.path.join(APP_DIR, "memory.json")
SETTINGS_FILE_PATH = os.path.join(APP_DIR, "settings.json")

# ──────────────────────────── Feature Config ────────────────────────

FEATURE_VECTOR_SIZE = 16          # Total features expected by ML model
NUM_HEADER_FEATURES = 10          # PE header-derived features
NUM_ENTROPY_FEATURES = 6          # Per-section entropy slots (pad/truncate)

# ──────────────────────────── ML Thresholds ─────────────────────────

ML_MALWARE_THRESHOLD = 0.7
ML_WARNING_THRESHOLD = 0.6

# ──────────────────────────── Scan Config ───────────────────────────

SCAN_EXTENSIONS = {".exe", ".dll", ".scr", ".sys", ".com", ".bat", ".cmd"}
CLAMAV_TIMEOUT = 30               # seconds per file
SCAN_THREAD_COUNT = 1             # sequential scanning for stability

# ──────────────────────────── UI Constants ──────────────────────────

APP_NAME = "Livware"
APP_VERSION = "1.0.0"
APP_TITLE = f"{APP_NAME} - AI Hybrid Antivirus Engine"
WINDOW_MIN_WIDTH = 960
WINDOW_MIN_HEIGHT = 640
WINDOW_DEFAULT_WIDTH = 1200
WINDOW_DEFAULT_HEIGHT = 800
SIDEBAR_WIDTH = 220

# ──────────────────────────── ClamAV Detection ──────────────────────

CLAMAV_BUNDLE_ROOTS = [
    os.path.join(APP_DIR, "clamav_install"),
    os.path.join(BUNDLE_DIR, "clamav_install"),
    os.path.join(APP_DIR, "_internal", "clamav_install"),
]

CLAMAV_COMMON_DIRS = [
    r"C:\Program Files\ClamAV",
    r"C:\Program Files (x86)\ClamAV",
    r"C:\ClamAV",
]


def _dedupe(paths: list[str]) -> list[str]:
    """Return paths in order, dropping duplicates after normalization."""
    seen: set[str] = set()
    unique: list[str] = []
    for path in paths:
        if not path:
            continue
        key = os.path.normcase(os.path.abspath(path))
        if key not in seen:
            seen.add(key)
            unique.append(path)
    return unique


def _iter_clamav_dirs() -> list[str]:
    """Return likely ClamAV install directories in preferred order."""
    paths: list[str] = []

    env_dir = os.environ.get("LIVWARE_CLAMAV_DIR")
    if env_dir:
        paths.append(env_dir)

    for root in CLAMAV_BUNDLE_ROOTS:
        paths.append(root)
        if os.path.isdir(root):
            try:
                for name in os.listdir(root):
                    child = os.path.join(root, name)
                    if os.path.isdir(child):
                        paths.append(child)
            except OSError:
                pass

    paths.extend(CLAMAV_COMMON_DIRS)
    return _dedupe(paths)


def find_clamav() -> str | None:
    """Locate clamscan.exe, preferring the bundled app copy."""
    env_exe = os.environ.get("LIVWARE_CLAMSCAN_PATH")
    if env_exe and os.path.isfile(env_exe):
        return os.path.abspath(env_exe)

    for install_dir in _iter_clamav_dirs():
        candidate = os.path.join(install_dir, "clamscan.exe")
        if os.path.isfile(candidate):
            return os.path.abspath(candidate)

    clamscan = shutil.which("clamscan")
    if clamscan and os.path.isfile(clamscan):
        return os.path.abspath(clamscan)
    return None


def find_clamav_database(install_dir: str | None = None) -> str | None:
    """Locate a ClamAV database directory for clamscan and freshclam."""
    env_db = os.environ.get("LIVWARE_CLAMAV_DB")
    candidates: list[str] = []
    if env_db:
        candidates.append(env_db)
    if install_dir:
        candidates.append(os.path.join(install_dir, "database"))
    for candidate_dir in _iter_clamav_dirs():
        candidates.append(os.path.join(candidate_dir, "database"))

    for candidate in _dedupe(candidates):
        if os.path.isdir(candidate):
            return os.path.abspath(candidate)
    return None


def find_freshclam(install_dir: str | None = None) -> str | None:
    """Locate freshclam.exe for definition updates."""
    env_exe = os.environ.get("LIVWARE_FRESHCLAM_PATH")
    if env_exe and os.path.isfile(env_exe):
        return os.path.abspath(env_exe)

    candidates: list[str] = []
    if install_dir:
        candidates.append(os.path.join(install_dir, "freshclam.exe"))
    for candidate_dir in _iter_clamav_dirs():
        candidates.append(os.path.join(candidate_dir, "freshclam.exe"))

    for candidate in _dedupe(candidates):
        if os.path.isfile(candidate):
            return os.path.abspath(candidate)

    freshclam = shutil.which("freshclam")
    if freshclam and os.path.isfile(freshclam):
        return os.path.abspath(freshclam)
    return None


CLAMAV_PATH = find_clamav()
CLAMAV_INSTALL_DIR = os.path.dirname(CLAMAV_PATH) if CLAMAV_PATH else None
CLAMAV_DB_PATH = find_clamav_database(CLAMAV_INSTALL_DIR)
CLAMAV_FRESHCLAM_PATH = find_freshclam(CLAMAV_INSTALL_DIR)

# ──────────────────────────── Settings ──────────────────────────────

DEFAULT_SETTINGS = {
    "dark_mode": True,
    "auto_quarantine": False,
    "real_time_protection": True,
    "auto_update": False,
    "excluded_paths": [],
}


def load_settings() -> dict:
    """Load settings from disk, falling back to defaults."""
    if os.path.isfile(SETTINGS_FILE_PATH):
        try:
            with open(SETTINGS_FILE_PATH, "r", encoding="utf-8") as f:
                saved = json.load(f)
            merged = {**DEFAULT_SETTINGS, **saved}
            return merged
        except Exception:
            pass
    return dict(DEFAULT_SETTINGS)


def save_settings(settings: dict) -> None:
    """Persist settings to disk."""
    try:
        with open(SETTINGS_FILE_PATH, "w", encoding="utf-8") as f:
            json.dump(settings, f, indent=2)
    except Exception as e:
        print(f"[config] Failed to save settings: {e}")


# ──────────────────────────── Directory Bootstrap ───────────────────

def _ensure_dirs():
    """Create required directories if they don't exist."""
    for d in [MODELS_DIR, RULES_DIR, QUARANTINE_DIR, LOGS_DIR]:
        os.makedirs(d, exist_ok=True)


_ensure_dirs()

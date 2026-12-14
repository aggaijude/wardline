"""Scan history and open findings (things that still need a decision)."""

from __future__ import annotations

import json
import os
import threading
import time
import uuid

from core import paths

MAX_SCANS = 100
MAX_FINDINGS = 300


class History:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._data = {"scans": [], "findings": [], "allowed": []}
        try:
            with open(paths.HISTORY_FILE, "r", encoding="utf-8") as f:
                d = json.load(f)
            for k in self._data:
                if isinstance(d.get(k), list):
                    self._data[k] = d[k]
        except (OSError, ValueError):
            pass

    def _save(self) -> None:
        tmp = paths.HISTORY_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self._data, f)
        os.replace(tmp, paths.HISTORY_FILE)

    # scans
    def add_scan(self, summary: dict) -> None:
        with self._lock:
            self._data["scans"].insert(0, summary)
            del self._data["scans"][MAX_SCANS:]
            self._save()

    def scans(self) -> list[dict]:
        with self._lock:
            return list(self._data["scans"])

    # findings
    def add_finding(self, finding: dict, source: str) -> dict:
        with self._lock:
            # Replace an older open entry for the same file.
            key = os.path.normcase(os.path.normpath(finding["path"]))
            self._data["findings"] = [f for f in self._data["findings"]
                                      if not (os.path.normcase(os.path.normpath(f["path"])) == key
                                              and f["status"] == "open")]
            entry = {**finding, "id": uuid.uuid4().hex[:12], "status": "open",
                     "source": source, "found_at": time.time()}
            self._data["findings"].insert(0, entry)
            del self._data["findings"][MAX_FINDINGS:]
            self._save()
            return entry

    def findings(self, status: str | None = None) -> list[dict]:
        with self._lock:
            return [f for f in self._data["findings"] if status is None or f["status"] == status]

    def get_finding(self, fid: str) -> dict | None:
        with self._lock:
            return next((f for f in self._data["findings"] if f["id"] == fid), None)

    def set_status(self, fid: str, status: str, **extra) -> dict:
        with self._lock:
            for f in self._data["findings"]:
                if f["id"] == fid:
                    f["status"] = status
                    f.update(extra)
                    self._save()
                    return f
        raise KeyError("Finding not found")

    # allow-list (files the user trusts, by hash)
    def allow(self, sha256: str, path: str) -> None:
        with self._lock:
            if sha256 and not any(a["sha256"] == sha256 for a in self._data["allowed"]):
                self._data["allowed"].append({"sha256": sha256, "path": path, "time": time.time()})
                self._save()

    def is_allowed(self, sha256: str) -> bool:
        with self._lock:
            return bool(sha256) and any(a["sha256"] == sha256 for a in self._data["allowed"])

    def allowed(self) -> list[dict]:
        with self._lock:
            return list(self._data["allowed"])

    def remove_allowed(self, sha256: str) -> None:
        with self._lock:
            self._data["allowed"] = [a for a in self._data["allowed"] if a["sha256"] != sha256]
            self._save()

    def clear(self) -> None:
        with self._lock:
            self._data["scans"] = []
            self._data["findings"] = [f for f in self._data["findings"] if f["status"] == "open"]
            self._save()

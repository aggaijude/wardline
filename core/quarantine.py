"""Quarantine vault.

A quarantined file is moved out of its folder and stored XOR-encoded, so it
cannot be launched, opened by accident or re-detected by other antivirus
products. Restore decodes it back to the original location.
"""

from __future__ import annotations

import json
import os
import threading
import time
import uuid

from core import paths

KEY = bytes.fromhex("5a3c96e1b74d28f0")
INDEX = os.path.join(paths.QUARANTINE_DIR, "index.json")


def _xor_stream(src, dst) -> None:
    offset = 0
    k = len(KEY)
    key_block = (KEY * (65536 // k + 1))
    while True:
        buf = src.read(65536)
        if not buf:
            break
        shift = offset % k
        kb = key_block[shift:shift + len(buf)]
        dst.write((int.from_bytes(buf, "little") ^ int.from_bytes(kb, "little")).to_bytes(len(buf), "little"))
        offset += len(buf)


class Quarantine:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        os.makedirs(paths.QUARANTINE_DIR, exist_ok=True)

    def _load(self) -> list[dict]:
        try:
            with open(INDEX, "r", encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            return []

    def _save(self, items: list[dict]) -> None:
        tmp = INDEX + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(items, f, indent=1)
        os.replace(tmp, INDEX)

    def list(self) -> list[dict]:
        with self._lock:
            return sorted(self._load(), key=lambda i: i["time"], reverse=True)

    def add(self, path: str, finding: dict) -> dict:
        qid = uuid.uuid4().hex[:12]
        blob = os.path.join(paths.QUARANTINE_DIR, qid + ".wlq")
        with open(path, "rb") as src, open(blob, "wb") as dst:
            _xor_stream(src, dst)
        try:
            os.remove(path)
        except OSError as e:
            os.remove(blob)
            raise RuntimeError(f"Could not remove the original file ({e.strerror}). "
                               "It may be open or running; close it and try again.") from e
        entry = {
            "id": qid, "path": path, "name": os.path.basename(path), "time": time.time(),
            "size": finding.get("size", 0), "sha256": finding.get("sha256", ""),
            "verdict": finding.get("verdict", ""), "title": finding.get("title", ""),
            "engine": finding.get("engine", ""), "detections": finding.get("detections", []),
        }
        with self._lock:
            items = self._load()
            items.append(entry)
            self._save(items)
        return entry

    def restore(self, qid: str, overwrite: bool = False) -> str:
        with self._lock:
            items = self._load()
            entry = next((i for i in items if i["id"] == qid), None)
            if not entry:
                raise KeyError("Item not found")
            dest = entry["path"]
            if os.path.exists(dest) and not overwrite:
                base, ext = os.path.splitext(dest)
                dest = f"{base} (restored){ext}"
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            blob = os.path.join(paths.QUARANTINE_DIR, qid + ".wlq")
            with open(blob, "rb") as src, open(dest, "wb") as dst:
                _xor_stream(src, dst)
            os.remove(blob)
            self._save([i for i in items if i["id"] != qid])
            return dest

    def delete(self, qid: str) -> None:
        with self._lock:
            items = self._load()
            blob = os.path.join(paths.QUARANTINE_DIR, qid + ".wlq")
            if os.path.exists(blob):
                os.remove(blob)
            self._save([i for i in items if i["id"] != qid])

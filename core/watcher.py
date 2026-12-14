"""Watches Downloads / Desktop for new files *while the app window is open*.

Lives entirely inside the core process: it stops when the user turns it off
and, like everything else, when Wardline closes.
"""

from __future__ import annotations

import os
import threading
import time

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from core.engines.scanner import is_excluded, is_scannable

SETTLE_SECONDS = 2.0


def default_folders() -> list[str]:
    home = os.path.expanduser("~")
    return [p for p in (os.path.join(home, "Downloads"), os.path.join(home, "Desktop")) if os.path.isdir(p)]


class _Handler(FileSystemEventHandler):
    def __init__(self, watcher: "Watcher") -> None:
        self.w = watcher

    def on_created(self, e):
        if not e.is_directory:
            self.w.touch(e.src_path)

    def on_modified(self, e):
        if not e.is_directory:
            self.w.touch(e.src_path)

    def on_moved(self, e):
        if not e.is_directory:
            self.w.touch(e.dest_path)


class Watcher:
    def __init__(self, core) -> None:
        self.core = core
        self._observer: Observer | None = None
        self._pending: dict[str, float] = {}
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.folders: list[str] = []
        self.checked = 0

    @property
    def running(self) -> bool:
        return self._observer is not None

    def start(self) -> None:
        if self._observer:
            return
        extra = [f for f in self.core.settings.get("watch_folders") if os.path.isdir(f)]
        self.folders = default_folders() + extra
        obs = Observer()
        for f in self.folders:
            obs.schedule(_Handler(self), f, recursive=False)
        obs.daemon = True
        obs.start()
        self._observer = obs
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="watch", daemon=True)
        self._thread.start()
        self.core.log(f"watch: on for {self.folders}")

    def stop(self) -> None:
        obs, self._observer = self._observer, None
        self._stop.set()
        if obs:
            obs.stop()
            obs.join(timeout=3)
            self.core.log("watch: off")
        with self._lock:
            self._pending.clear()

    def touch(self, path: str) -> None:
        path = os.path.normpath(path)
        name = os.path.basename(path).lower()
        if name.endswith((".crdownload", ".part", ".tmp", ".partial", ".download")):
            return
        if not is_scannable(path) or is_excluded(path, self.core.settings.get("exclusions")):
            return
        with self._lock:
            self._pending[path] = time.time()

    def _loop(self) -> None:
        while not self._stop.wait(0.5):
            now = time.time()
            with self._lock:
                ready = [p for p, t in self._pending.items() if now - t >= SETTLE_SECONDS]
                for p in ready:
                    del self._pending[p]
            for p in ready:
                if os.path.isfile(p):
                    self._check(p)

    def _check(self, path: str) -> None:
        core = self.core
        use_sigs = core.clamav.acquire()
        try:
            f = core.engines.scan_file(path, use_clamav=use_sigs).to_dict()
        finally:
            if use_sigs:
                core.clamav.release()
        self.checked += 1
        if f["verdict"] in ("threat", "suspicious") and not core.history.is_allowed(f["sha256"]):
            entry = core.record_finding(f, source="Live watch")
            core.emit("watch.alert", entry)

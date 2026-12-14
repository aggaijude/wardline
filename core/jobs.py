"""Scan jobs: quick / full / custom. Runs on worker threads, reports progress
as events, can be cancelled at any time."""

from __future__ import annotations

import os
import queue
import string
import threading
import time
import uuid
import winreg

import psutil

from core.engines.scanner import is_excluded, is_scannable

WORKERS = 3

SKIP_DIRS = {
    "$recycle.bin", "system volume information", "$windows.~bt", "$windows.~ws",
    "winsxs", "softwaredistribution", "servicing", "installer", "assembly",
    "node_modules", ".git", "__pycache__", "windowsapps", "driverstore",
}


def _home(*p: str) -> str:
    return os.path.join(os.path.expanduser("~"), *p)


def quick_targets() -> tuple[list[str], list[str]]:
    """(folders, individual files) for a quick scan: places malware lives or
    starts from, plus every program currently running."""
    appdata = os.environ.get("APPDATA", _home("AppData", "Roaming"))
    programdata = os.environ.get("PROGRAMDATA", r"C:\ProgramData")
    folders = [
        _home("Downloads"), _home("Desktop"), _home("Documents"),
        os.environ.get("TEMP", _home("AppData", "Local", "Temp")),
        appdata,
        os.path.join(appdata, r"Microsoft\Windows\Start Menu\Programs\Startup"),
        os.path.join(programdata, r"Microsoft\Windows\Start Menu\Programs\StartUp"),
        r"C:\Users\Public",
    ]
    files: set[str] = set()
    for p in psutil.process_iter(["exe"]):
        exe = p.info.get("exe")
        if exe and os.path.isfile(exe):
            files.add(exe)
    files.update(_autorun_targets())
    return [f for f in folders if os.path.isdir(f)], sorted(files)


def _autorun_targets() -> set[str]:
    out: set[str] = set()
    keys = [(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run")]
    for hive, sub in keys:
        try:
            with winreg.OpenKey(hive, sub) as k:
                i = 0
                while True:
                    try:
                        _, val, _ = winreg.EnumValue(k, i)
                    except OSError:
                        break
                    i += 1
                    path = _command_to_path(str(val))
                    if path:
                        out.add(path)
        except OSError:
            continue
    return out


def _command_to_path(cmd: str) -> str | None:
    cmd = os.path.expandvars(cmd.strip())
    if cmd.startswith('"'):
        cand = cmd[1:].split('"', 1)[0]
    else:
        cand = ""
        parts = cmd.split(" ")
        for i in range(1, len(parts) + 1):
            c = " ".join(parts[:i])
            if os.path.isfile(c):
                cand = c
                break
    return cand if cand and os.path.isfile(cand) else None


def fixed_drives() -> list[str]:
    drives = []
    for part in psutil.disk_partitions(all=False):
        if "cdrom" in part.opts or not part.fstype:
            continue
        drives.append(part.mountpoint)
    return drives or [f"{d}:\\" for d in string.ascii_uppercase if os.path.exists(f"{d}:\\")]


class ScanJob:
    def __init__(self, kind: str, targets: list[str], all_files: bool) -> None:
        self.id = uuid.uuid4().hex[:10]
        self.kind = kind
        self.targets = targets
        self.all_files = all_files
        self.cancel = threading.Event()
        self.started = time.time()
        self.phase = "starting"
        self.discovered = 0
        self.scanned = 0
        self.skipped = 0
        self.current = ""
        self.walk_done = False
        self.findings: list[dict] = []
        self.signatures = False

    def snapshot(self) -> dict:
        return {"id": self.id, "kind": self.kind, "phase": self.phase,
                "discovered": self.discovered, "scanned": self.scanned, "skipped": self.skipped,
                "current": self.current, "walk_done": self.walk_done,
                "threats": sum(1 for f in self.findings if f["verdict"] == "threat"),
                "suspicious": sum(1 for f in self.findings if f["verdict"] == "suspicious"),
                "elapsed": round(time.time() - self.started, 1), "signatures": self.signatures}


class JobManager:
    def __init__(self, core) -> None:
        self.core = core
        self.job: ScanJob | None = None
        self._lock = threading.Lock()

    def start(self, kind: str, paths_: list[str] | None = None) -> dict:
        with self._lock:
            if self.job and self.job.phase not in ("done", "cancelled", "failed"):
                raise RuntimeError("A scan is already running")
            if kind == "quick":
                folders, files = quick_targets()
                targets, all_files = folders + files, False
            elif kind == "full":
                targets, all_files = fixed_drives(), False
            elif kind == "custom":
                targets = [os.path.normpath(os.path.abspath(p)) for p in (paths_ or []) if os.path.exists(p)]
                if not targets:
                    raise ValueError("Choose at least one file or folder that exists")
                all_files = True
            else:
                raise ValueError("Unknown scan type")
            self.job = ScanJob(kind, targets, all_files)
            threading.Thread(target=self._run, args=(self.job,), name="scan", daemon=True).start()
            return self.job.snapshot()

    def cancel(self) -> None:
        if self.job:
            self.job.cancel.set()

    def status(self) -> dict | None:
        return self.job.snapshot() if self.job else None

    # ── internals ───────────────────────────────────────────────────
    def _walk(self, job: ScanJob, q: queue.Queue, exclusions: list[str]) -> None:
        seen: set[str] = set()

        def offer(p: str) -> None:
            key = os.path.normcase(p)
            if key in seen or is_excluded(p, exclusions):
                return
            seen.add(key)
            job.discovered += 1
            while not job.cancel.is_set():
                try:
                    q.put(p, timeout=0.5)
                    return
                except queue.Full:
                    continue

        try:
            for t in job.targets:
                if job.cancel.is_set():
                    break
                if os.path.isfile(t):
                    offer(t)
                    continue
                for root, dirs, files in os.walk(t, topdown=True, onerror=lambda e: None):
                    if job.cancel.is_set():
                        break
                    dirs[:] = [d for d in dirs if d.lower() not in SKIP_DIRS
                               and not is_excluded(os.path.join(root, d), exclusions)]
                    for name in files:
                        if is_scannable(name, job.all_files):
                            offer(os.path.join(root, name))
        finally:
            job.walk_done = True
            for _ in range(WORKERS):
                try:
                    q.put(None, timeout=1)
                except queue.Full:
                    pass

    def _worker(self, job: ScanJob, q: queue.Queue) -> None:
        eng = self.core.engines
        while True:
            try:
                p = q.get(timeout=0.5)
            except queue.Empty:
                if job.cancel.is_set():
                    return
                continue
            if p is None or job.cancel.is_set():
                return
            job.current = p
            try:
                f = eng.scan_file(p, use_clamav=job.signatures).to_dict()
            except Exception as e:  # noqa: BLE001 - one bad file must not stop a scan
                self.core.log(f"scan error {p}: {e}")
                job.skipped += 1
                job.scanned += 1
                continue
            job.scanned += 1
            if f["verdict"] == "error":
                job.skipped += 1
            elif f["verdict"] in ("threat", "suspicious") and not self.core.history.is_allowed(f["sha256"]):
                entry = self.core.record_finding(f, source=f"{job.kind} scan")
                job.findings.append(entry)
                self.core.emit("scan.finding", entry)

    def _run(self, job: ScanJob) -> None:
        core = self.core
        exclusions = core.settings.get("exclusions")
        try:
            job.phase = "loading-signatures"
            core.emit("scan.progress", job.snapshot())
            job.signatures = core.clamav.acquire()
            if not job.signatures:
                core.log("scan: continuing without ClamAV signatures")
            job.phase = "scanning"
            q: queue.Queue = queue.Queue(maxsize=2000)
            threading.Thread(target=self._walk, args=(job, q, exclusions), daemon=True).start()
            workers = [threading.Thread(target=self._worker, args=(job, q), daemon=True)
                       for _ in range(WORKERS)]
            for w in workers:
                w.start()
            while any(w.is_alive() for w in workers):
                core.emit("scan.progress", job.snapshot())
                for w in workers:
                    w.join(timeout=0.4 / WORKERS)
            job.phase = "cancelled" if job.cancel.is_set() else "done"
        except Exception as e:  # noqa: BLE001
            core.log(f"scan failed: {e}")
            job.phase = "failed"
        finally:
            if job.signatures:
                core.clamav.release()
            job.current = ""
            snap = job.snapshot()
            core.history.add_scan({**snap, "finished": time.time(),
                                   "targets": job.targets if job.kind == "custom" else []})
            core.emit("scan.done", snap)

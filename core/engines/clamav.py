"""ClamAV signature engine, run as an on-demand clamd daemon.

Why clamd and not clamscan: clamscan reloads the whole signature database
(seconds, ~1 GB) for every single file. clamd loads it once and then scans
files in milliseconds. Because the loaded database costs about 1 GB of RAM,
the daemon is started when a scan needs it and stopped again after a short
idle period, and always when Wardline closes.
"""

from __future__ import annotations

import os
import socket
import struct
import subprocess
import threading
import time

from core import paths, procguard

CHUNK = 1 << 16
STREAM_MAX = 200 * 1024 * 1024


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class ClamAV:
    def __init__(self, log) -> None:
        self.log = log
        self.exe = os.path.join(paths.CLAMAV_DIR, "clamd.exe")
        self.freshclam_exe = os.path.join(paths.CLAMAV_DIR, "freshclam.exe")
        self._proc: subprocess.Popen | None = None
        self._port = 0
        self._state = "off"          # off | loading | ready | error
        self._error = ""
        self._lock = threading.Lock()
        self._ready = threading.Event()
        self._last_used = 0.0
        self._users = 0               # active scans holding the engine
        self.db_dir = self._pick_db_dir()

    # ── availability ────────────────────────────────────────────────
    @property
    def installed(self) -> bool:
        return os.path.isfile(self.exe)

    def _pick_db_dir(self) -> str:
        bundled = os.path.join(paths.CLAMAV_DIR, "database")
        if self._has_db(paths.CLAMAV_DB):
            return paths.CLAMAV_DB
        if self._has_db(bundled) and os.access(bundled, os.W_OK):
            return bundled
        return paths.CLAMAV_DB if not self._has_db(bundled) else bundled

    @staticmethod
    def _has_db(d: str) -> bool:
        try:
            return any(n.endswith((".cvd", ".cld")) and n.startswith("main") for n in os.listdir(d))
        except OSError:
            return False

    @property
    def has_database(self) -> bool:
        return self._has_db(self.db_dir)

    def database_age_days(self) -> float | None:
        newest = 0.0
        try:
            for n in os.listdir(self.db_dir):
                if n.endswith((".cvd", ".cld", ".cud")):
                    newest = max(newest, os.path.getmtime(os.path.join(self.db_dir, n)))
        except OSError:
            return None
        return None if not newest else max(0.0, (time.time() - newest) / 86400)

    def status(self) -> dict:
        return {
            "installed": self.installed,
            "database": self.has_database,
            "db_age_days": self.database_age_days(),
            "state": self._state,
            "error": self._error,
            "pid": self._proc.pid if self._proc and self._proc.poll() is None else None,
        }

    # ── lifecycle ───────────────────────────────────────────────────
    def acquire(self, timeout: float = 180) -> bool:
        """Make sure the daemon is running; blocks while the DB loads."""
        if not (self.installed and self.has_database):
            return False
        with self._lock:
            self._users += 1
            self._last_used = time.time()
            if self._proc is None or self._proc.poll() is not None:
                self._start_locked()
        ok = self._ready.wait(timeout)
        return ok and self._state == "ready"

    def release(self) -> None:
        with self._lock:
            self._users = max(0, self._users - 1)
            self._last_used = time.time()

    def _start_locked(self) -> None:
        self._ready.clear()
        self._state, self._error = "loading", ""
        self._port = _free_port()
        conf = os.path.join(paths.TEMP_DIR, "clamd.conf")
        with open(conf, "w", encoding="utf-8") as f:
            f.write(
                f"TCPSocket {self._port}\nTCPAddr 127.0.0.1\n"
                f'DatabaseDirectory "{self.db_dir}"\n'
                f'TemporaryDirectory "{paths.TEMP_DIR}"\n'
                "Foreground yes\nMaxThreads 4\nMaxQueue 50\n"
                "StreamMaxLength 200M\nMaxFileSize 200M\nMaxScanSize 400M\n"
                "ReadTimeout 120\nCommandReadTimeout 30\nSelfCheck 0\n"
            )
        log_path = os.path.join(paths.LOG_DIR, "clamd.log")
        self._logf = open(log_path, "ab")
        self.log(f"clamav: starting daemon on port {self._port}")
        try:
            self._proc = procguard.popen(
                [self.exe, f"--config-file={conf}"], cwd=paths.CLAMAV_DIR,
                stdout=self._logf, stderr=self._logf)
        except OSError as e:
            self._state, self._error = "error", str(e)
            self._ready.set()
            return
        threading.Thread(target=self._wait_ready, args=(self._proc,), daemon=True).start()

    def _wait_ready(self, proc) -> None:
        t0 = time.time()
        while time.time() - t0 < 240:
            if proc.poll() is not None:
                self._state, self._error = "error", f"clamd exited (code {proc.returncode}); see logs/clamd.log"
                self._ready.set()
                return
            try:
                if self._command(b"zPING\0", timeout=2).strip(b"\0") == b"PONG":
                    self._state = "ready"
                    self.log(f"clamav: ready in {time.time() - t0:.1f}s")
                    self._ready.set()
                    return
            except OSError:
                pass
            time.sleep(0.5)
        self._state, self._error = "error", "Timed out loading signatures"
        procguard.stop(proc)
        self._ready.set()

    def stop(self) -> None:
        with self._lock:
            proc, self._proc = self._proc, None
            self._state = "off"
            self._ready.clear()
        if proc:
            self.log("clamav: stopping daemon")
            procguard.stop(proc)
        try:
            self._logf.close()
        except Exception:
            pass

    def idle_check(self, idle_minutes: int) -> None:
        """Unload the database when no scan has needed it for a while."""
        if self._proc is None or self._users > 0 or self._state == "loading":
            return
        if idle_minutes > 0 and time.time() - self._last_used > idle_minutes * 60:
            self.stop()

    # ── scanning ────────────────────────────────────────────────────
    def _command(self, cmd: bytes, timeout: float) -> bytes:
        with socket.create_connection(("127.0.0.1", self._port), timeout=timeout) as s:
            s.sendall(cmd)
            return self._recv_all(s)

    @staticmethod
    def _recv_all(s: socket.socket) -> bytes:
        out = b""
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            out += chunk
            if out.endswith(b"\0"):
                break
        return out

    def scan(self, path: str) -> dict:
        """Returns {"status": "clean"|"found"|"error"|"skipped", "name": str}"""
        if self._state != "ready":
            return {"status": "skipped", "name": "", "detail": "Signature engine not loaded"}
        self._last_used = time.time()
        try:
            size = os.path.getsize(path)
            if size > STREAM_MAX:
                return {"status": "skipped", "name": "", "detail": "Larger than 200 MB"}
            with socket.create_connection(("127.0.0.1", self._port), timeout=120) as s, \
                    open(path, "rb") as f:
                s.sendall(b"zINSTREAM\0")
                while True:
                    buf = f.read(CHUNK)
                    if not buf:
                        break
                    s.sendall(struct.pack(">I", len(buf)) + buf)
                s.sendall(struct.pack(">I", 0))
                reply = self._recv_all(s).rstrip(b"\0").decode("utf-8", "replace")
        except (OSError, socket.timeout) as e:
            return {"status": "error", "name": "", "detail": str(e)}
        # "stream: OK" | "stream: Win.Test.EICAR_HDB-1 FOUND" | "... ERROR"
        body = reply.split(":", 1)[-1].strip()
        if body.endswith("FOUND"):
            return {"status": "found", "name": body[:-5].strip(), "detail": ""}
        if body == "OK":
            return {"status": "clean", "name": "", "detail": ""}
        return {"status": "error", "name": "", "detail": body}

    # ── definitions update ──────────────────────────────────────────
    def update_definitions(self, on_line) -> tuple[bool, str]:
        if not os.path.isfile(self.freshclam_exe):
            return False, "freshclam.exe not found"
        db = self.db_dir if os.access(self.db_dir, os.W_OK) else paths.CLAMAV_DB
        conf = os.path.join(paths.TEMP_DIR, "freshclam.conf")
        with open(conf, "w", encoding="utf-8") as f:
            f.write(f'DatabaseDirectory "{db}"\nDatabaseMirror database.clamav.net\n'
                    "Foreground yes\nConnectTimeout 30\nReceiveTimeout 120\n")
        proc = procguard.popen([self.freshclam_exe, f"--config-file={conf}", "--stdout"],
                               cwd=paths.CLAMAV_DIR, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, text=True, errors="replace")
        lines = []
        for line in proc.stdout:
            line = line.strip()
            if line:
                lines.append(line)
                on_line(line)
        proc.wait()
        ok = proc.returncode in (0, 1)  # 1 = already up to date
        if ok:
            self.db_dir = db
            if self._state == "ready":
                try:
                    self._command(b"zRELOAD\0", timeout=10)
                except OSError:
                    pass
        return ok, (lines[-1] if lines else f"freshclam exit code {proc.returncode}")

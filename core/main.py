"""Wardline core process.

Talks to the Electron shell over stdin/stdout, one JSON object per line:
  shell -> core   {"id": 7, "method": "scan.start", "params": {...}}
  core  -> shell  {"id": 7, "result": ...} | {"id": 7, "error": "..."}
  core  -> shell  {"event": "scan.progress", "data": {...}}

No network port is opened for the UI. The core exits, taking every child
process with it, when any of these happens:
  * the shell sends "app.shutdown"
  * stdin closes (the shell died or closed the pipe)
  * the shell's process handle signals (parent watch)
"""

from __future__ import annotations

import json
import os
import sys
import threading
import time
import traceback
from concurrent.futures import ThreadPoolExecutor

# stdout is reserved for the protocol; anything printed by libraries goes to stderr.
_PROTO_OUT = sys.stdout
_PROTO_OUT.reconfigure(encoding="utf-8", newline="\n")
sys.stdin.reconfigure(encoding="utf-8")
sys.stderr.reconfigure(encoding="utf-8", errors="replace")
sys.stdout = sys.stderr

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import paths, procguard  # noqa: E402

paths.ensure_dirs()
_JOB_OK = procguard.install_job()

import encodings.idna  # noqa: E402,F401  (used by sockets; import before threads start)
import faulthandler  # noqa: E402

import psutil  # noqa: E402

faulthandler.enable()  # a hard crash prints every thread's stack to stderr

from core import analysis  # noqa: E402
from core.ai import Assistant  # noqa: E402
from core.engines.clamav import ClamAV  # noqa: E402
from core.engines.ml import MLModel  # noqa: E402
from core.engines.scanner import Engines  # noqa: E402
from core.history import History  # noqa: E402
from core.jobs import JobManager  # noqa: E402
from core.quarantine import Quarantine  # noqa: E402
from core.settings import Settings  # noqa: E402
from core.watcher import Watcher  # noqa: E402

VERSION = "2.0.0"


class Core:
    def __init__(self) -> None:
        self._out_lock = threading.Lock()
        self._logf = open(os.path.join(paths.LOG_DIR, "core.log"), "a", encoding="utf-8")
        self._shutting_down = threading.Event()
        self.log(f"core {VERSION} starting, pid={os.getpid()}, job={_JOB_OK}")
        self.settings = Settings()
        self.history = History()
        self.quarantine = Quarantine()
        self.clamav = ClamAV(self.log)
        self.ml = MLModel(self.log)
        self.engines = Engines(self.clamav, self.ml, self.log)
        self.jobs = JobManager(self)
        self.watcher = Watcher(self)
        self.ai = Assistant(self)
        self.last_analysis: dict | None = None
        self.last_checkup: dict | None = None
        self.pool = ThreadPoolExecutor(max_workers=8, thread_name_prefix="rpc")
        if self.settings.get("watch_while_open"):
            try:
                self.watcher.start()
            except Exception as e:  # noqa: BLE001
                self.log(f"watch: could not start: {e}")
        threading.Thread(target=self._housekeeping, name="housekeeping", daemon=True).start()

    # ── plumbing ────────────────────────────────────────────────────
    def log(self, msg: str) -> None:
        line = f"{time.strftime('%Y-%m-%d %H:%M:%S')} {msg}"
        try:
            self._logf.write(line + "\n")
            self._logf.flush()
        except Exception:
            pass
        print(line, file=sys.stderr, flush=True)

    def send(self, obj: dict) -> None:
        data = json.dumps(obj, ensure_ascii=False, default=str)
        with self._out_lock:
            try:
                _PROTO_OUT.write(data + "\n")
                _PROTO_OUT.flush()
            except (OSError, ValueError):
                self.shutdown("stdout closed")

    def emit(self, event: str, data) -> None:
        self.send({"event": event, "data": data})

    def _housekeeping(self) -> None:
        while not self._shutting_down.wait(15):
            try:
                self.clamav.idle_check(self.settings.get("clamav_idle_unload_min"))
                self.ai.idle_check()
            except Exception as e:  # noqa: BLE001
                self.log(f"housekeeping: {e}")

    # ── shared helpers ──────────────────────────────────────────────
    def record_finding(self, f: dict, source: str) -> dict:
        entry = self.history.add_finding(f, source)
        if f["verdict"] == "threat" and self.settings.get("auto_quarantine"):
            try:
                q = self.quarantine.add(f["path"], f)
                entry = self.history.set_status(entry["id"], "quarantined", quarantine_id=q["id"])
            except Exception as e:  # noqa: BLE001
                self.log(f"auto-quarantine failed for {f['path']}: {e}")
                entry = self.history.set_status(entry["id"], "open", action_error=str(e))
        return entry

    def summary(self) -> dict:
        open_f = self.history.findings("open")
        scans = self.history.scans()
        last = scans[0] if scans else None
        age = self.clamav.database_age_days()
        return {
            "open_threats": sum(1 for f in open_f if f["verdict"] == "threat"),
            "open_suspicious": sum(1 for f in open_f if f["verdict"] == "suspicious"),
            "quarantined": len(self.quarantine.list()),
            "live_watch": self.watcher.running,
            "signature_age_days": round(age, 1) if age is not None else None,
            "last_scan": ({"kind": last["kind"], "phase": last["phase"], "files": last["scanned"],
                           "threats": last["threats"], "suspicious": last["suspicious"],
                           "when": time.strftime("%Y-%m-%d %H:%M", time.localtime(last["finished"]))}
                          if last else None),
        }

    def resources(self) -> dict:
        """Memory/CPU used by the core and every process it started."""
        me = psutil.Process()
        procs = [me] + me.children(recursive=True)
        out = []
        total = 0
        for p in procs:
            try:
                rss = p.memory_info().rss
                total += rss
                out.append({"pid": p.pid, "name": p.name(), "rss": rss})
            except psutil.Error:
                continue
        return {"total": total, "processes": out, "job_guard": _JOB_OK}

    # ── RPC methods ─────────────────────────────────────────────────
    def m_status(self, _p):
        return {
            "version": VERSION, "summary": self.summary(), "engines": self.engines.status(),
            "scan": self.jobs.status(), "watch": {"running": self.watcher.running,
                                                 "folders": self.watcher.folders,
                                                 "checked": self.watcher.checked},
            "ai": self.ai.status(), "resources": self.resources(),
            "sandbox": analysis.sandbox_available(),
        }

    def m_settings_get(self, _p):
        return self.settings.all()

    def m_settings_set(self, p):
        before = self.settings.all()
        after = self.settings.update(p)
        if after["watch_while_open"] != before["watch_while_open"] or after["watch_folders"] != before["watch_folders"]:
            self.watcher.stop()
            if after["watch_while_open"]:
                self.watcher.start()
        if after["ai_effort"] != before["ai_effort"] or after["ai_model"] != before["ai_model"]:
            # Threads/context/model only change on reload; reload lazily on next message.
            if self.ai.status()["state"] == "ready":
                self.pool.submit(self._reload_ai)
        return after

    def _reload_ai(self):
        try:
            self.ai.ensure_loaded()
        except Exception as e:  # noqa: BLE001
            self.log(f"ai reload failed: {e}")

    def m_scan_start(self, p):
        return self.jobs.start(p.get("kind", "quick"), p.get("paths"))

    def m_scan_cancel(self, _p):
        self.jobs.cancel()
        return True

    def m_findings_list(self, p):
        return self.history.findings(p.get("status"))

    def m_findings_action(self, p):
        fid, action = p["id"], p["action"]
        f = self.history.get_finding(fid)
        if not f:
            raise KeyError("Finding not found")
        if action == "quarantine":
            if not os.path.exists(f["path"]):
                return self.history.set_status(fid, "gone")
            q = self.quarantine.add(f["path"], f)
            return self.history.set_status(fid, "quarantined", quarantine_id=q["id"])
        if action == "allow":
            self.history.allow(f.get("sha256", ""), f["path"])
            return self.history.set_status(fid, "allowed")
        if action == "dismiss":
            return self.history.set_status(fid, "dismissed")
        raise ValueError("Unknown action")

    def m_quarantine_list(self, _p):
        return self.quarantine.list()

    def m_quarantine_restore(self, p):
        dest = self.quarantine.restore(p["id"])
        for f in self.history.findings():
            if f.get("quarantine_id") == p["id"]:
                self.history.set_status(f["id"], "restored")
        return {"path": dest}

    def m_quarantine_delete(self, p):
        self.quarantine.delete(p["id"])
        for f in self.history.findings():
            if f.get("quarantine_id") == p["id"]:
                self.history.set_status(f["id"], "deleted")
        return True

    def m_history_list(self, _p):
        return {"scans": self.history.scans(), "findings": self.history.findings(),
                "allowed": self.history.allowed()}

    def m_history_clear(self, _p):
        self.history.clear()
        return True

    def m_allowed_remove(self, p):
        self.history.remove_allowed(p["sha256"])
        return True

    def m_analyze_file(self, p):
        report = analysis.analyze(self, os.path.normpath(os.path.abspath(p["path"])))
        self.last_analysis = report
        return report

    def m_checkup_run(self, _p):
        from core import checkup
        self.last_checkup = checkup.run()
        return self.last_checkup

    def m_sandbox_open(self, p):
        return {"share": analysis.open_in_sandbox(p["path"])}

    def m_ai_load(self, _p):
        self.ai.ensure_loaded()
        return self.ai.status()

    def m_ai_unload(self, _p):
        self.ai.unload()
        return self.ai.status()

    def m_ai_chat(self, p):
        req = str(p.get("req") or time.time())
        self.pool.submit(self.ai.chat, p.get("messages", []), p.get("findings", []), req)
        return {"req": req}

    def m_ai_stop(self, _p):
        self.ai.stop_generation()
        return True

    def m_signatures_unload(self, _p):
        self.clamav.stop()
        return True

    def m_defs_update(self, _p):
        def run():
            self.emit("defs.progress", {"line": "Contacting ClamAV update servers..."})
            ok, msg = self.clamav.update_definitions(lambda l: self.emit("defs.progress", {"line": l}))
            self.emit("defs.done", {"ok": ok, "message": msg})
        self.pool.submit(run)
        return True

    def m_app_shutdown(self, _p):
        threading.Thread(target=self.shutdown, args=("requested by shell",), daemon=True).start()
        return True

    # ── dispatch ────────────────────────────────────────────────────
    def handle(self, line: str) -> None:
        try:
            msg = json.loads(line)
        except ValueError:
            return
        mid, method, params = msg.get("id"), msg.get("method", ""), msg.get("params") or {}
        fn = getattr(self, "m_" + method.replace(".", "_"), None)
        if fn is None:
            self.send({"id": mid, "error": f"Unknown method {method}"})
            return

        def run():
            try:
                self.send({"id": mid, "result": fn(params)})
            except Exception as e:  # noqa: BLE001
                if not isinstance(e, (ValueError, KeyError, RuntimeError, FileNotFoundError, PermissionError)):
                    self.log(traceback.format_exc())
                self.send({"id": mid, "error": str(e).strip("'\"") or e.__class__.__name__})

        if self._shutting_down.is_set():
            return
        self.pool.submit(run)

    def shutdown(self, reason: str) -> None:
        if self._shutting_down.is_set():
            return
        self._shutting_down.set()
        self.log(f"shutdown: {reason}")
        try:
            self.jobs.cancel()
            self.watcher.stop()
            self.ai.unload()
            self.clamav.stop()
        except Exception as e:  # noqa: BLE001
            self.log(f"shutdown error: {e}")
        self.log("shutdown: all child processes stopped, exiting")
        try:
            self._logf.close()
        except Exception:
            pass
        # Hard exit: no lingering threads. The job object kills anything left.
        os._exit(0)


def main() -> None:
    core = Core()
    parent = os.environ.get("WARDLINE_PARENT_PID")
    if parent and parent.isdigit():
        procguard.watch_parent(int(parent), lambda: core.shutdown("shell process ended"))
    core.emit("ready", {"version": VERSION, "pid": os.getpid(), "job_guard": _JOB_OK})
    for line in sys.stdin:
        line = line.strip()
        if line:
            core.handle(line)
    core.shutdown("stdin closed")


if __name__ == "__main__":
    main()

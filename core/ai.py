"""Local AI assistant: a llama.cpp server running a small GGUF model.

Lifecycle (the part that matters for "no background activity"):
  * Nothing is loaded until the user opens the assistant or sends a message.
  * The model server is a child of the core process, inside its kill-on-close
    job, so it can never outlive Wardline.
  * It is unloaded after N idle minutes (setting), on the "Unload" button,
    when the effort level changes threads/context, and when the app closes.
  * Conversations are never written to disk.
"""

from __future__ import annotations

import http.client
import json
import os
import socket
import subprocess
import threading
import time

import psutil

from core import paths, procguard

PHYSICAL = psutil.cpu_count(logical=False) or 4
LOGICAL = psutil.cpu_count(logical=True) or PHYSICAL

# Effort = how much of the machine the model may use, and how deep it answers.
# Threads/context need a reload (a few seconds); the rest is per message.
EFFORT = {
    "low": {
        "label": "Low", "threads": max(2, PHYSICAL // 4), "ctx": 2048, "max_tokens": 320,
        "temperature": 0.3, "history_chars": 3000, "recent_findings": 1,
        "style": "Answer in 2-4 short sentences. Plain words, no headings.",
        "blurb": "Fewest CPU threads, short answers. Lightest on the PC.",
    },
    "medium": {
        "label": "Medium", "threads": max(2, PHYSICAL // 2), "ctx": 4096, "max_tokens": 650,
        "temperature": 0.35, "history_chars": 7000, "recent_findings": 3,
        "style": "Give a clear answer, then short numbered steps if there is something to do.",
        "blurb": "Balanced speed and detail.",
    },
    "high": {
        "label": "High", "threads": max(2, PHYSICAL - 2), "ctx": 8192, "max_tokens": 1100,
        "temperature": 0.3, "history_chars": 16000, "recent_findings": 6,
        "style": ("Explain what happened, why it matters, how serious it is, and exactly what to do "
                  "next as numbered steps. Mention what the evidence does NOT prove."),
        "blurb": "More threads and memory, detailed answers.",
    },
    "max": {
        "label": "Maximum", "threads": PHYSICAL, "ctx": 16384, "max_tokens": 1800,
        "temperature": 0.25, "history_chars": 32000, "recent_findings": 12,
        "style": ("Be thorough. Walk through every piece of evidence in the report, rate the risk, "
                  "list concrete remediation steps, and say how to confirm the PC is clean afterwards. "
                  "Mention what the evidence does NOT prove."),
        "blurb": "All physical cores, largest context, deepest answers.",
    },
}

SYSTEM_PROMPT = """You are the built-in assistant of Wardline, a Windows antivirus that runs only while its window is open.
You help people understand detections, scan results, Windows errors and general security questions.

Facts about Wardline you can rely on:
- Engines: ClamAV signatures (known malware, most reliable), Wardline detection rules (YARA; critical rules mean threat, high rules mean suspicious), and weak signals (heuristics, a machine-learning model, packing). Weak signals alone never mark a file as a threat.
- Verdicts: "threat" = matched known malware or a critical rule. "suspicious" = worrying but not proven; could be a false positive.
- Quarantine moves the file into an encoded vault: it cannot run. It can be restored or deleted from the Quarantine page.
- Other buttons: "Allow" trusts that exact file from now on; "Deep Analysis" shows a file's details without running it; Scan page offers Quick, Full and Custom scans.
- Detecting a file does NOT mean it ran. A detected file that was never opened usually means the PC is not infected. Use the file's real path from the data; do not guess where it came from.
- Wardline cannot remove malware that is already running from memory, firmware or other computers.

Rules:
- Use only the facts in the scan data and the conversation. Never invent file names, detections, dates or numbers.
- If the data does not answer the question, say so and suggest how to find out (for example a Full scan or Deep Analysis).
- Never state that the PC is definitely clean or definitely infected; say what the evidence suggests and how sure it is.
- Recommend Wardline's own buttons (Quarantine, Allow, Deep Analysis, Full scan) rather than deleting files by hand.
- Never tell the user to run a file to "test" it. Never ask for passwords.
- If a file that steals passwords (infostealer, credential theft, token grabber) may have RUN, advise changing passwords from a different, clean device and enabling two-factor authentication.
- Be calm and practical. {style}"""


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def list_models() -> list[dict]:
    """Every .gguf under models/ (any subfolder) or data/models. Vision
    projector files (mmproj) are skipped: chat only needs the language model."""
    out, seen = [], set()
    for d in (paths.MODELS_DIR, *paths.LLM_DIRS):
        for root, _dirs, files in os.walk(d):
            for n in sorted(files):
                low = n.lower()
                if low.endswith(".gguf") and "mmproj" not in low and n not in seen:
                    seen.add(n)
                    p = os.path.join(root, n)
                    out.append({"file": n, "path": p, "size": os.path.getsize(p)})
    return out


class Assistant:
    def __init__(self, core) -> None:
        self.core = core
        self._proc: subprocess.Popen | None = None
        self._port = 0
        self._loaded_cfg: tuple | None = None
        self._state = "off"     # off | loading | ready | error
        self._error = ""
        self._lock = threading.Lock()
        self._last_used = 0.0
        self._busy = False
        self._stop = threading.Event()
        self._model_name = ""

    # ── status ──────────────────────────────────────────────────────
    def status(self) -> dict:
        mem = 0
        if self._proc and self._proc.poll() is None:
            try:
                mem = psutil.Process(self._proc.pid).memory_info().rss
            except psutil.Error:
                pass
        return {
            "runtime": os.path.isfile(paths.LLAMA_SERVER),
            "models": list_models(),
            "state": self._state, "error": self._error, "model": self._model_name,
            "busy": self._busy, "memory": mem,
            "pid": self._proc.pid if self._proc and self._proc.poll() is None else None,
            "effort": {k: {kk: v[kk] for kk in ("label", "threads", "ctx", "max_tokens", "blurb")}
                       for k, v in EFFORT.items()},
            "cpu": {"physical": PHYSICAL, "logical": LOGICAL},
        }

    def _pick_model(self) -> dict | None:
        models = list_models()
        if not models:
            return None
        want = self.core.settings.get("ai_model")
        for m in models:
            if m["file"] == want:
                return m
        # Auto: prefer a ~2B instruct model, then the largest under 3 GB.
        for m in models:
            if "2b" in m["file"].lower():
                return m
        small = [m for m in models if m["size"] < 3 * 1024 ** 3] or models
        return max(small, key=lambda m: m["size"])

    # ── lifecycle ───────────────────────────────────────────────────
    def ensure_loaded(self) -> None:
        """Start the model server (or restart it if effort/model changed). Blocks until ready."""
        if not os.path.isfile(paths.LLAMA_SERVER):
            raise RuntimeError("AI runtime missing (runtime/llama/llama-server.exe)")
        model = self._pick_model()
        if not model:
            raise RuntimeError("No AI model found. Put a .gguf file in the models\\llm folder.")
        eff = EFFORT[self.core.settings.get("ai_effort")]
        cfg = (model["path"], eff["threads"], eff["ctx"])
        with self._lock:
            if self._proc and self._proc.poll() is None and self._loaded_cfg == cfg and self._state == "ready":
                return
            self._stop_locked()
            self._state, self._error, self._model_name = "loading", "", model["file"]
            self.core.emit("ai.state", self.status())
            self._port = _free_port()
            log = open(os.path.join(paths.LOG_DIR, "llama.log"), "ab")
            args = [paths.LLAMA_SERVER, "-m", model["path"], "--host", "127.0.0.1",
                    "--port", str(self._port), "-t", str(eff["threads"]),
                    "-tb", str(eff["threads"]), "-c", str(eff["ctx"]), "-np", "1",
                    "--jinja", "--reasoning-budget", "0", "--no-warmup", "--no-webui"]
            self.core.log(f"ai: starting {model['file']} threads={eff['threads']} ctx={eff['ctx']}")
            try:
                self._proc = procguard.popen(args, cwd=os.path.dirname(paths.LLAMA_SERVER),
                                             stdout=log, stderr=log)
            except OSError as e:
                self._state, self._error = "error", str(e)
                raise RuntimeError(f"Could not start the AI runtime: {e}") from e
            finally:
                log.close()
            proc = self._proc
            t0 = time.time()
            while time.time() - t0 < 120:
                if proc.poll() is not None:
                    self._state = "error"
                    self._error = f"Model server exited (code {proc.returncode}). See data\\logs\\llama.log"
                    self._proc = None
                    self.core.emit("ai.state", self.status())
                    raise RuntimeError(self._error)
                try:
                    c = http.client.HTTPConnection("127.0.0.1", self._port, timeout=1)
                    c.request("GET", "/health")
                    ok = c.getresponse().status == 200
                    c.close()
                    if ok:
                        break
                except OSError:
                    pass
                time.sleep(0.25)
            else:
                self._stop_locked()
                self._state, self._error = "error", "Model took too long to load"
                raise RuntimeError(self._error)
            self._loaded_cfg = cfg
            self._state = "ready"
            self._last_used = time.time()
            self.core.log(f"ai: ready in {time.time() - t0:.1f}s")
        self.core.emit("ai.state", self.status())

    def _stop_locked(self) -> None:
        proc, self._proc = self._proc, None
        self._loaded_cfg = None
        if proc:
            procguard.stop(proc)
            self.core.log("ai: model unloaded, memory released")
        self._state = "off"

    def unload(self) -> None:
        self._stop.set()
        with self._lock:
            self._stop_locked()
        self.core.emit("ai.state", self.status())

    def idle_check(self) -> None:
        mins = self.core.settings.get("ai_idle_unload_min")
        if self._proc and not self._busy and mins > 0 and time.time() - self._last_used > mins * 60:
            self.core.log("ai: idle, unloading")
            self.unload()

    # ── chat ────────────────────────────────────────────────────────
    def _context_block(self, finding_ids: list[str], effort: dict) -> str:
        core = self.core
        parts = []
        st = core.summary()
        parts.append("Current Wardline status: " + json.dumps(st, ensure_ascii=False))
        attached = [core.history.get_finding(i) for i in finding_ids]
        attached = [a for a in attached if a]
        if attached:
            parts.append("The user is asking about these detections:\n" +
                         "\n".join(json.dumps(_slim(a), ensure_ascii=False) for a in attached))
        recent = [f for f in core.history.findings() if f["id"] not in finding_ids][: effort["recent_findings"]]
        if recent:
            parts.append("Other recent detections (newest first):\n" +
                         "\n".join(json.dumps(_slim(f), ensure_ascii=False) for f in recent))
        chk = core.last_checkup
        if chk:
            issues = [c for c in chk["checks"] if c["status"] != "ok"]
            parts.append("Latest Security Checkup (Windows settings; 'ok' items omitted): " +
                         json.dumps([{k: c[k] for k in ("title", "status", "detail", "fix")} for c in issues], ensure_ascii=False))
            unsigned = [s for s in chk["startup"] if s.get("signature") in ("unsigned", "invalid", "missing")]
            if unsigned:
                parts.append("Startup programs that are unsigned or missing: " +
                             json.dumps([{k: s.get(k) for k in ("name", "command", "where", "signature")} for s in unsigned[:15]], ensure_ascii=False))
        report = core.last_analysis
        if report and effort["recent_findings"] >= 3:
            parts.append("Most recent Deep Analysis report:\n" + json.dumps(_slim_report(report), ensure_ascii=False))
        return "\n\n".join(parts)

    def chat(self, messages: list[dict], finding_ids: list[str], req_id: str) -> None:
        """Streams ai.token events, then ai.done. Runs on a worker thread."""
        self._stop.clear()
        self._busy = True
        try:
            self.ensure_loaded()
            eff = EFFORT[self.core.settings.get("ai_effort")]
            system = SYSTEM_PROMPT.format(style=eff["style"]) + "\n\n" + self._context_block(finding_ids, eff)
            convo = _trim(messages, eff["history_chars"])
            body = json.dumps({
                "messages": [{"role": "system", "content": system}] + convo,
                "stream": True, "max_tokens": eff["max_tokens"], "temperature": eff["temperature"],
                "top_p": 0.9, "repeat_penalty": 1.1, "cache_prompt": True,
            })
            conn = http.client.HTTPConnection("127.0.0.1", self._port, timeout=300)
            conn.request("POST", "/v1/chat/completions", body, {"Content-Type": "application/json"})
            resp = conn.getresponse()
            if resp.status != 200:
                raise RuntimeError(f"Model server error {resp.status}: {resp.read()[:300]!r}")
            t0, n, stopped = time.time(), 0, False
            for raw in resp:
                if self._stop.is_set():
                    stopped = True
                    break
                line = raw.decode("utf-8", "replace").strip()
                if not line.startswith("data:"):
                    continue
                payload = line[5:].strip()
                if payload == "[DONE]":
                    break
                try:
                    delta = json.loads(payload)["choices"][0]["delta"].get("content") or ""
                except (ValueError, KeyError, IndexError):
                    continue
                if delta:
                    n += 1
                    self.core.emit("ai.token", {"req": req_id, "text": delta})
            conn.close()
            dt = max(0.001, time.time() - t0)
            self.core.emit("ai.done", {"req": req_id, "stopped": stopped,
                                       "tokens": n, "tps": round(n / dt, 1)})
        except Exception as e:  # noqa: BLE001
            self.core.emit("ai.done", {"req": req_id, "error": str(e)})
        finally:
            self._busy = False
            self._last_used = time.time()
            self.core.emit("ai.state", self.status())

    def stop_generation(self) -> None:
        self._stop.set()


def _slim(f: dict) -> dict:
    keys = ("name", "path", "verdict", "title", "engine", "severity", "detections", "notes",
            "ml_score", "signature", "sha256", "size", "status", "source")
    out = {k: f.get(k) for k in keys if f.get(k) not in (None, "", [])}
    if "found_at" in f:
        out["found"] = time.strftime("%Y-%m-%d %H:%M", time.localtime(f["found_at"]))
    return out


def _slim_report(r: dict) -> dict:
    return {
        "file": r.get("name"), "verdict": _slim(r.get("verdict") or {}),
        "capabilities": r.get("capabilities"), "signer": r.get("signer"),
        "pe": {k: (r.get("pe") or {}).get(k) for k in ("type", "arch", "compiled", "import_count")} if r.get("pe") else None,
        "strings": (r.get("strings") or [])[:15],
    }


def _trim(messages: list[dict], budget: int) -> list[dict]:
    clean = [{"role": m["role"], "content": str(m["content"])} for m in messages
             if m.get("role") in ("user", "assistant") and m.get("content")]
    out, used = [], 0
    for m in reversed(clean):
        used += len(m["content"])
        if out and used > budget:
            break
        out.append(m)
    out.reverse()
    while out and out[0]["role"] != "user":
        out.pop(0)
    return out

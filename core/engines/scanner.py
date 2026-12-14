"""Per-file scanning: run the engines and combine them into one verdict.

Verdicts
  threat      ClamAV signature match, or a critical detection rule.
  suspicious  A high-severity detection rule, or several independent weak
              signals together (heuristics + ML) on an unsigned file.
  clean       Nothing meaningful found.
  error       File could not be read.

Weak signals (trait rules, ML score, packing, odd structure) never produce a
verdict on their own; they are listed as "notes" so the user and the AI
assistant can see what was observed.
"""

from __future__ import annotations

import hashlib
import os
import re
import time
from dataclasses import asdict, dataclass, field

from core import paths
from core.engines import authenticode
from core.engines import pe as pe_mod

try:
    import yara
except ImportError:  # pragma: no cover
    yara = None

MAX_YARA_BYTES = 100 * 1024 * 1024

EXECUTABLE_EXT = {".exe", ".dll", ".scr", ".sys", ".com", ".cpl", ".ocx", ".msi", ".msp"}
SCRIPT_EXT = {".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh",
              ".hta", ".lnk", ".url", ".reg", ".jar", ".py"}
DOC_EXT = {".doc", ".docm", ".xls", ".xlsm", ".ppt", ".pptm", ".rtf", ".pdf", ".one"}
ARCHIVE_EXT = {".zip", ".rar", ".7z", ".iso", ".img", ".cab", ".gz", ".tar", ".vhd", ".vhdx"}
SCAN_EXT = EXECUTABLE_EXT | SCRIPT_EXT | DOC_EXT | ARCHIVE_EXT

_DOUBLE_EXT = re.compile(r"\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|mp[34]|mov|avi|zip|rar)\s*\.(exe|scr|com|bat|cmd|js|vbs|hta|lnk|pif)$", re.I)

TRAIT_LABELS = {
    "antidebug": "Checks whether it is being debugged",
    "anti_dbg": "Checks whether it is being debugged",
    "debugger": "Checks whether it is being debugged",
    "vmdetect": "Checks whether it runs inside a virtual machine",
    "antisb": "Looks for analysis sandboxes",
    "keylog": "Can read keystrokes",
    "win_hook": "Installs system-wide input hooks",
    "persistence": "Can make itself start with Windows",
    "injection": "Can write code into other processes",
    "download": "Can download files from the internet",
    "upx": "Packed with UPX (compressed executable)",
    "packer": "Packed or compressed executable",
    "section": "Unusual section names",
}


def _trait_label(rule: str, meta: dict) -> str:
    if meta.get("description"):
        return str(meta["description"])
    low = rule.lower()
    for key, label in TRAIT_LABELS.items():
        if key in low:
            return label
    return rule.replace("_", " ")


@dataclass
class Finding:
    path: str
    name: str
    verdict: str                      # threat | suspicious | clean | error
    title: str = ""                   # short human-readable cause
    engine: str = ""                  # which engine decided
    severity: str = ""                # critical | high | medium | low
    detections: list[dict] = field(default_factory=list)   # strong signals
    notes: list[str] = field(default_factory=list)         # weak signals
    ml_score: float | None = None
    signature: str = ""               # valid | unsigned | invalid | ""
    sha256: str = ""
    size: int = 0
    time: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return asdict(self)


class Engines:
    """Holds compiled rules and models. Thread-safe for concurrent scans."""

    def __init__(self, clamav, ml, log) -> None:
        self.clamav = clamav
        self.ml = ml
        self.log = log
        self.detect_rules = self._compile(paths.DETECTION_RULES)
        self.trait_rules = self._compile(paths.TRAIT_RULES)

    def _compile(self, path: str):
        if yara is None or not os.path.isfile(path):
            return None
        try:
            return yara.compile(filepath=path)
        except Exception as e:  # noqa: BLE001
            self.log(f"yara: failed to compile {os.path.basename(path)}: {e}")
            return None

    def status(self) -> dict:
        return {
            "clamav": self.clamav.status(),
            "yara": {"detection": self.detect_rules is not None, "traits": self.trait_rules is not None},
            "ml": {"available": self.ml.available, "error": self.ml.error},
        }

    @staticmethod
    def _match(rules, data: bytes) -> list:
        if rules is None:
            return []
        try:
            return rules.match(data=data, timeout=30)
        except Exception:
            return []

    def scan_file(self, path: str, use_clamav: bool = True) -> Finding:
        name = os.path.basename(path)
        f = Finding(path=path, name=name, verdict="clean")
        try:
            f.size = os.path.getsize(path)
            data = b""
            if f.size <= MAX_YARA_BYTES:
                with open(path, "rb") as fh:
                    data = fh.read()
                f.sha256 = hashlib.sha256(data).hexdigest()
        except OSError as e:
            f.verdict, f.title = "error", f"Could not read file: {e.strerror or e}"
            return f

        # 1. Signatures (ClamAV)
        if use_clamav:
            c = self.clamav.scan(path)
            if c["status"] == "found":
                sig = c["name"]
                f.detections.append({"engine": "ClamAV", "name": sig, "severity": "critical"})
                if sig.startswith(("Heuristics.", "PUA.")):
                    self._raise(f, "suspicious", "high", "ClamAV", f"Flagged by ClamAV heuristics: {sig}")
                else:
                    self._raise(f, "threat", "critical", "ClamAV", f"Known malware signature: {sig}")
            elif c["status"] == "error":
                f.notes.append(f"Signature scan incomplete: {c['detail']}")

        # 2. Detection rules (YARA)
        if data:
            for m in self._match(self.detect_rules, data):
                sev = str(m.meta.get("severity", "high"))
                desc = str(m.meta.get("description", m.rule))
                f.detections.append({"engine": "YARA", "name": m.rule, "severity": sev,
                                     "description": desc, "family": m.meta.get("family", "")})
                if sev == "critical":
                    self._raise(f, "threat", "critical", "Rules", desc)
                else:
                    self._raise(f, "suspicious", "high", "Rules", desc)

        if f.verdict == "threat" or not data:
            return f

        # 3. Weak signals
        score = 0.0
        ext = os.path.splitext(name)[1].lower()
        if _DOUBLE_EXT.search(name):
            f.notes.append("Uses a double file extension to disguise a program as a document")
            score += 0.45
        traits = {_trait_label(m.rule, dict(m.meta)) for m in self._match(self.trait_rules, data)}
        for t in sorted(traits):
            f.notes.append(t)
        score += min(0.3, 0.06 * len(traits))

        info = pe_mod.inspect(path, data) if data[:2] == b"MZ" else None
        if info and info.is_pe:
            packed = [s.name for s in info.sections if s.entropy > 7.2 and s.raw_size > 4096]
            if packed:
                f.notes.append(f"Encrypted or compressed code sections: {', '.join(packed)}")
                score += 0.15
            if not info.entry_in_exec_section:
                f.notes.append("Program starts outside its code section")
                score += 0.2
            if not info.imports and not info.is_dll:
                f.notes.append("Hides which Windows functions it uses (no import table)")
                score += 0.15
            f.ml_score = self.ml.score(info.ember)
            if f.ml_score is not None and f.ml_score >= 0.85:
                f.notes.append(f"Machine-learning model rates it {f.ml_score:.0%} likely malicious")
                score += 0.35 if f.ml_score >= 0.95 else 0.25
        elif ext in EXECUTABLE_EXT and data[:2] != b"MZ" and ext not in {".msi", ".msp", ".com"}:
            f.notes.append("Has a program extension but is not a real Windows program")
            score += 0.1

        # Only pay for a signature check when it could change the verdict.
        if score >= 0.5 and f.verdict == "clean":
            f.signature = authenticode.verify(path) if (info and info.is_pe) else ""
            if f.signature == "valid":
                f.notes.append("Validly signed by its publisher")
                score -= 0.4
            elif f.signature == "invalid":
                f.notes.append("Digital signature is broken or untrusted")
                score += 0.15
        if score >= 0.7 and f.verdict == "clean":
            self._raise(f, "suspicious", "medium", "Heuristics",
                        "Several warning signs together (see details)")
        return f

    @staticmethod
    def _raise(f: Finding, verdict: str, severity: str, engine: str, title: str) -> None:
        rank = {"clean": 0, "suspicious": 1, "threat": 2}
        if rank[verdict] > rank.get(f.verdict, 0):
            f.verdict, f.severity, f.engine, f.title = verdict, severity, engine, title


def is_scannable(path: str, all_files: bool = False) -> bool:
    if all_files:
        return True
    return os.path.splitext(path)[1].lower() in SCAN_EXT


def is_excluded(path: str, exclusions: list[str]) -> bool:
    p = os.path.normcase(os.path.abspath(path))
    for root in paths.protected_roots() + [os.path.normcase(os.path.abspath(e)) for e in exclusions if e]:
        if p == root or p.startswith(root.rstrip("\\/") + os.sep):
            return True
    return False

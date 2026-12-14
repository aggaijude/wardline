"""Deep Analysis: a detailed, static look at one file (nothing is executed).

Optionally opens the file inside Windows Sandbox (a disposable VM, network
off) on editions of Windows that include it (Pro / Enterprise / Education).
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import time
import uuid

from core import paths
from core.engines import authenticode
from core.engines import pe as pe_mod

SANDBOX_EXE = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "WindowsSandbox.exe")

API_GROUPS = {
    "Process injection": {"VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtCreateThreadEx",
                          "QueueUserAPC", "SetThreadContext", "NtUnmapViewOfSection", "RtlCreateUserThread"},
    "Keystroke capture": {"GetAsyncKeyState", "SetWindowsHookExA", "SetWindowsHookExW", "GetKeyboardState"},
    "Downloads files": {"URLDownloadToFileA", "URLDownloadToFileW", "InternetOpenUrlA", "InternetOpenUrlW",
                        "WinHttpOpen", "InternetReadFile", "HttpSendRequestA", "HttpSendRequestW"},
    "Network sockets": {"WSAStartup", "connect", "socket", "send", "recv", "WSASocketA", "WSASocketW"},
    "Starts programs": {"CreateProcessA", "CreateProcessW", "ShellExecuteA", "ShellExecuteW", "ShellExecuteExW",
                        "WinExec"},
    "Changes registry": {"RegSetValueExA", "RegSetValueExW", "RegCreateKeyExA", "RegCreateKeyExW"},
    "Installs services": {"CreateServiceA", "CreateServiceW", "StartServiceA", "StartServiceW"},
    "Elevates privileges": {"AdjustTokenPrivileges", "LookupPrivilegeValueA", "LookupPrivilegeValueW"},
    "Encryption": {"CryptEncrypt", "CryptGenKey", "BCryptEncrypt", "CryptAcquireContextA", "CryptAcquireContextW"},
    "Anti-analysis": {"IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
                      "OutputDebugStringA"},
    "Screen capture": {"BitBlt", "GetDC", "CreateCompatibleBitmap"},
    "Clipboard access": {"GetClipboardData", "SetClipboardData", "OpenClipboard"},
}

STRING_PATTERNS = [
    ("URL", re.compile(r"https?://[\w\-.]+(?::\d+)?(?:/[\w\-./?%&=+#]*)?", re.I)),
    ("IP address", re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")),
    ("Shell command", re.compile(r"\b(?:cmd\.exe\s+/c|powershell(?:\.exe)?\s+-\w+|mshta|wscript|cscript|rundll32|regsvr32)\b[^\n]{0,80}", re.I)),
    ("Autostart path", re.compile(r"CurrentVersion\\Run(?:Once)?", re.I)),
    ("Crypto wallet", re.compile(r"\b(?:bc1[a-z0-9]{25,39}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")),
]


def analyze(core, path: str) -> dict:
    t0 = time.time()
    if not os.path.isfile(path):
        raise FileNotFoundError("File not found")
    size = os.path.getsize(path)
    with open(path, "rb") as f:
        data = f.read(min(size, 128 * 1024 * 1024))

    use_sigs = core.clamav.acquire()
    try:
        finding = core.engines.scan_file(path, use_clamav=use_sigs).to_dict()
    finally:
        if use_sigs:
            core.clamav.release()

    report: dict = {
        "path": path, "name": os.path.basename(path), "size": size,
        "md5": hashlib.md5(data).hexdigest(), "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
        "verdict": finding, "signatures_used": use_sigs,
        "entropy": round(pe_mod.entropy(data[:16 * 1024 * 1024]), 3),
        "pe": None, "capabilities": [], "strings": [], "signer": {},
    }

    info = pe_mod.inspect(path, data) if data[:2] == b"MZ" else None
    if info and info.is_pe:
        names = info.import_names
        for group, apis in API_GROUPS.items():
            hit = sorted(names & apis)
            if hit:
                report["capabilities"].append({"group": group, "apis": hit})
        report["pe"] = {
            "type": "DLL" if info.is_dll else "Program",
            "arch": "64-bit" if info.is_64bit else "32-bit",
            "compiled": time.strftime("%Y-%m-%d", time.gmtime(info.timestamp)) if 0 < info.timestamp < 4102444800 else "unknown",
            "sections": [s.__dict__ for s in info.sections],
            "imports": {dll: len(fns) for dll, fns in info.imports.items()},
            "import_count": sum(len(v) for v in info.imports.values()),
            "exports": info.exports, "overlay": info.overlay_size,
            "tls": info.has_tls, "signature_blob": info.has_signature_blob,
        }
        report["signer"] = authenticode.signer_details(path)
    elif size < 20 * 1024 * 1024:
        report["signer"] = {}

    text = data[:8 * 1024 * 1024].decode("latin-1")
    seen = set()
    for label, rx in STRING_PATTERNS:
        for m in rx.finditer(text):
            v = m.group(0).strip()
            if v not in seen and len(seen) < 60:
                seen.add(v)
                report["strings"].append({"kind": label, "value": v[:160]})
    # UTF-16 strings (common in Windows programs)
    wide = data[:8 * 1024 * 1024].decode("utf-16-le", "ignore")
    for label, rx in STRING_PATTERNS[:3]:
        for m in rx.finditer(wide):
            v = m.group(0).strip()
            if v not in seen and len(seen) < 80 and v.isprintable():
                seen.add(v)
                report["strings"].append({"kind": label, "value": v[:160]})

    report["elapsed"] = round(time.time() - t0, 2)
    return report


def sandbox_available() -> bool:
    return os.path.isfile(SANDBOX_EXE)


def open_in_sandbox(path: str) -> str:
    if not sandbox_available():
        raise RuntimeError("Windows Sandbox is not available on this edition of Windows")
    share = os.path.join(paths.TEMP_DIR, "sandbox", uuid.uuid4().hex[:8])
    os.makedirs(share, exist_ok=True)
    shutil.copy2(path, os.path.join(share, os.path.basename(path)))
    wsb = os.path.join(share, "..", f"wardline-{os.path.basename(share)}.wsb")
    with open(wsb, "w", encoding="utf-8") as f:
        f.write(f"""<Configuration>
  <Networking>Disable</Networking>
  <vGPU>Disable</vGPU>
  <ClipboardRedirection>Disable</ClipboardRedirection>
  <PrinterRedirection>Disable</PrinterRedirection>
  <AudioInput>Disable</AudioInput>
  <VideoInput>Disable</VideoInput>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>{share}</HostFolder>
      <SandboxFolder>C:\\Users\\WDAGUtilityAccount\\Desktop\\Sample</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
  </MappedFolders>
</Configuration>""")
    os.startfile(os.path.abspath(wsb))  # noqa: S606 - user asked to open the sandbox
    return share

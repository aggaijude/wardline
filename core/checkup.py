"""Security Checkup: read-only look at Windows' own protections and at the
programs that start with Windows. Nothing here changes any setting."""

from __future__ import annotations

import json
import os
import subprocess
import winreg

from core.engines import authenticode
from core.jobs import _command_to_path


def _reg(hive, path, name, default=None):
    try:
        with winreg.OpenKey(hive, path) as k:
            return winreg.QueryValueEx(k, name)[0]
    except OSError:
        return default


def _ps_json(script: str, timeout: int = 25):
    try:
        out = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                              script + " | ConvertTo-Json -Compress -Depth 3"],
                             capture_output=True, text=True, timeout=timeout,
                             creationflags=subprocess.CREATE_NO_WINDOW)
        return json.loads(out.stdout) if out.stdout.strip() else None
    except Exception:
        return None


def _check(cid, title, status, detail, fix=""):
    # status: ok | warn | bad | unknown
    return {"id": cid, "title": title, "status": status, "detail": detail, "fix": fix}


def system_checks() -> list[dict]:
    checks = []
    HKLM, HKCU = winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER

    mp = _ps_json("Get-MpComputerStatus | Select-Object AMServiceEnabled,AntivirusEnabled,"
                  "RealTimeProtectionEnabled,AntivirusSignatureAge,IsTamperProtected")
    if mp is None:
        checks.append(_check("defender", "Microsoft Defender", "unknown",
                             "Could not read Defender's status (another antivirus may be managing protection).",
                             "Open Windows Security to check."))
    else:
        rt = mp.get("RealTimeProtectionEnabled")
        age = mp.get("AntivirusSignatureAge")
        if rt:
            st = "ok" if (age is None or age <= 7) else "warn"
            checks.append(_check("defender", "Microsoft Defender real-time protection", st,
                                 f"On. Defender's definitions are {age} day(s) old." if age is not None else "On.",
                                 "" if st == "ok" else "Run Windows Update to refresh Defender's definitions."))
        else:
            checks.append(_check("defender", "Microsoft Defender real-time protection", "bad",
                                 "Off. Wardline only protects while it is open, so Windows' always-on protection matters.",
                                 "Windows Security > Virus & threat protection > Manage settings > turn on Real-time protection."))
        if mp.get("IsTamperProtected") is False:
            checks.append(_check("tamper", "Tamper protection", "warn",
                                 "Off: malware could switch Defender off.",
                                 "Windows Security > Virus & threat protection > Manage settings > Tamper Protection."))

    fw = _ps_json("Get-NetFirewallProfile | Select-Object Name,Enabled")
    if fw is not None:
        fw = fw if isinstance(fw, list) else [fw]
        off = [p["Name"] for p in fw if not p.get("Enabled")]
        checks.append(_check("firewall", "Windows Firewall", "bad" if off else "ok",
                             f"Off for: {', '.join(off)}." if off else "On for all network profiles.",
                             "Windows Security > Firewall & network protection." if off else ""))

    uac = _reg(HKLM, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA", 1)
    prompt = _reg(HKLM, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "ConsentPromptBehaviorAdmin", 5)
    if uac == 0:
        checks.append(_check("uac", "User Account Control", "bad", "Disabled: programs can get admin rights without asking.",
                             "Search 'Change User Account Control settings' and move the slider up."))
    elif prompt == 0:
        checks.append(_check("uac", "User Account Control", "warn", "Set to never notify.",
                             "Search 'Change User Account Control settings' and choose the default level."))
    else:
        checks.append(_check("uac", "User Account Control", "ok", "On: admin actions ask for permission."))

    ss = _reg(HKLM, r"SOFTWARE\Policies\Microsoft\Windows\System", "EnableSmartScreen", None)
    ss_ex = _reg(HKLM, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer", "SmartScreenEnabled", None)
    if ss == 0 or (isinstance(ss_ex, str) and ss_ex.lower() == "off"):
        checks.append(_check("smartscreen", "SmartScreen for apps", "warn", "Off: Windows will not warn about unknown downloaded programs.",
                             "Windows Security > App & browser control > Reputation-based protection."))
    else:
        checks.append(_check("smartscreen", "SmartScreen for apps", "ok", "Windows warns before running unrecognised downloads."))

    hide_ext = _reg(HKCU, r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "HideFileExt", 1)
    checks.append(_check("ext", "File extensions visible", "warn" if hide_ext else "ok",
                         "Hidden: 'invoice.pdf.exe' shows as 'invoice.pdf', a common trick." if hide_ext else
                         "Shown: disguised programs like 'invoice.pdf.exe' are easy to spot.",
                         "File Explorer > View > Show > File name extensions." if hide_ext else ""))

    rdp = _reg(HKLM, r"SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections", 1)
    if rdp == 0:
        checks.append(_check("rdp", "Remote Desktop", "warn", "On: this PC accepts remote logins.",
                             "Settings > System > Remote Desktop, unless you use it on purpose."))

    reboot = any(_key_exists(HKLM, p) for p in (
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending"))
    if reboot:
        checks.append(_check("reboot", "Windows updates waiting for restart", "warn",
                             "Security updates are installed but not active until you restart.", "Restart the PC when convenient."))

    bl = _ps_json("Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop | Select-Object ProtectionStatus", 15)
    if isinstance(bl, dict) and "ProtectionStatus" in bl:
        on = str(bl["ProtectionStatus"]) in ("1", "On")
        checks.append(_check("bitlocker", "Drive encryption (BitLocker)", "ok" if on else "warn",
                             "System drive is encrypted." if on else "System drive is not encrypted; a stolen laptop's files are readable.",
                             "" if on else "Settings > Privacy & security > Device encryption (if available)."))
    return checks


def _key_exists(hive, path) -> bool:
    try:
        winreg.OpenKey(hive, path).Close()
        return True
    except OSError:
        return False


def startup_items() -> list[dict]:
    items = []
    keys = [(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", "Registry (you)"),
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "Registry (you, once)"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run", "Registry (all users)"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "Registry (all users, once)"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "Registry (32-bit)")]
    for hive, sub, where in keys:
        try:
            with winreg.OpenKey(hive, sub) as k:
                i = 0
                while True:
                    try:
                        name, val, _ = winreg.EnumValue(k, i)
                    except OSError:
                        break
                    i += 1
                    items.append({"name": name, "command": str(val), "where": where,
                                  "path": _command_to_path(str(val))})
        except OSError:
            continue
    for folder, where in ((os.path.join(os.environ.get("APPDATA", ""), r"Microsoft\Windows\Start Menu\Programs\Startup"), "Startup folder (you)"),
                         (os.path.join(os.environ.get("PROGRAMDATA", ""), r"Microsoft\Windows\Start Menu\Programs\StartUp"), "Startup folder (all users)")):
        try:
            for n in os.listdir(folder):
                if n.lower() == "desktop.ini":
                    continue
                p = os.path.join(folder, n)
                items.append({"name": os.path.splitext(n)[0], "command": p, "where": where, "path": p})
        except OSError:
            continue
    for it in items:
        p = it["path"]
        if p and p.lower().endswith((".exe", ".dll")) and os.path.isfile(p):
            it["signature"] = authenticode.verify(p)
        else:
            it["signature"] = "" if p else "missing"
    return items


def run() -> dict:
    return {"checks": system_checks(), "startup": startup_items()}

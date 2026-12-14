"""Guarantees that nothing Wardline starts can outlive it.

Layer 1 - Windows Job Object. The core process puts itself into a job with
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE. Every child it later launches (the AI
model server, the ClamAV daemon, freshclam) inherits the job. Windows closes
the job handle when the core process dies, for *any* reason (normal exit,
crash, Task Manager kill), and the kernel then terminates every process left
in the job. No cooperation from the children is needed.

Layer 2 - parent watch. The Electron shell passes its PID. A thread waits on
that process handle; if the shell disappears, the core shuts down at once.
(The stdin pipe closing is a third, independent signal, handled in main.py.)
"""

from __future__ import annotations

import ctypes
import os
import subprocess
import threading
from ctypes import wintypes

_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

JobObjectExtendedLimitInformation = 9
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000
JOB_OBJECT_LIMIT_BREAKAWAY_OK = 0x0800
SYNCHRONIZE = 0x00100000
INFINITE = 0xFFFFFFFF


class IO_COUNTERS(ctypes.Structure):
    _fields_ = [(n, ctypes.c_ulonglong) for n in (
        "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
        "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]


class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_longlong),
        ("PerJobUserTimeLimit", ctypes.c_longlong),
        ("LimitFlags", wintypes.DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", wintypes.DWORD),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", wintypes.DWORD),
        ("SchedulingClass", wintypes.DWORD),
    ]


class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ("IoInfo", IO_COUNTERS),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


_kernel32.CreateJobObjectW.restype = wintypes.HANDLE
_kernel32.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
_kernel32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD]
_kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
_kernel32.GetCurrentProcess.restype = wintypes.HANDLE
_kernel32.OpenProcess.restype = wintypes.HANDLE
_kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
_kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]

_job_handle = None  # kept alive for the life of the process on purpose


def install_job() -> bool:
    """Put this process (and therefore all future children) in a kill-on-close job."""
    global _job_handle
    job = _kernel32.CreateJobObjectW(None, None)
    if not job:
        return False
    info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
    info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    ok = _kernel32.SetInformationJobObject(
        job, JobObjectExtendedLimitInformation, ctypes.byref(info), ctypes.sizeof(info))
    if not ok:
        return False
    if not _kernel32.AssignProcessToJobObject(job, _kernel32.GetCurrentProcess()):
        return False
    _job_handle = job
    return True


def watch_parent(pid: int, on_gone) -> None:
    """Call on_gone() as soon as process `pid` exits."""
    handle = _kernel32.OpenProcess(SYNCHRONIZE, False, pid)
    if not handle:
        on_gone()
        return

    def _wait():
        _kernel32.WaitForSingleObject(handle, INFINITE)
        on_gone()

    threading.Thread(target=_wait, name="parent-watch", daemon=True).start()


def popen(args, **kw) -> subprocess.Popen:
    """Start a hidden child process. It joins our job automatically."""
    kw.setdefault("creationflags", subprocess.CREATE_NO_WINDOW)
    kw.setdefault("stdin", subprocess.DEVNULL)
    return subprocess.Popen(args, **kw)


def stop(proc: subprocess.Popen | None, grace: float = 3.0) -> None:
    """Terminate a child and wait until it is really gone."""
    if proc is None or proc.poll() is not None:
        return
    try:
        proc.terminate()
        proc.wait(timeout=grace)
    except Exception:
        try:
            proc.kill()
            proc.wait(timeout=grace)
        except Exception:
            pass


def job_active() -> bool:
    return _job_handle is not None


def pid() -> int:
    return os.getpid()

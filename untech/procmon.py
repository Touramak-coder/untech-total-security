"""Surveillance des programmes lancés : chaque nouveau processus est analysé, et arrêté s'il est dangereux."""
from __future__ import annotations

import os
import threading
from typing import Callable

from .config import IS_WINDOWS
from .scanner import THREAT, Detection, Scanner

PROCESS_TERMINATE = 0x0001
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000


def _kernel32():
    """kernel32 avec des types explicites (les handles sont des pointeurs 64 bits)."""
    import ctypes
    from ctypes import wintypes
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k32.OpenProcess.restype = wintypes.HANDLE
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR,
                                               ctypes.POINTER(wintypes.DWORD)]
    k32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
    return k32


def list_processes() -> dict[int, str]:
    """{pid: chemin de l'exécutable} pour les processus accessibles."""
    if not IS_WINDOWS:
        return {}
    import ctypes
    from ctypes import wintypes
    k32 = _kernel32()
    psapi = ctypes.windll.psapi
    arr = (wintypes.DWORD * 4096)()
    needed = wintypes.DWORD()
    if not psapi.EnumProcesses(arr, ctypes.sizeof(arr), ctypes.byref(needed)):
        return {}
    out = {}
    buf = ctypes.create_unicode_buffer(32768)
    for pid in arr[: needed.value // ctypes.sizeof(wintypes.DWORD)]:
        if pid in (0, 4):
            continue
        h = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not h:
            continue
        try:
            size = wintypes.DWORD(len(buf))
            if k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
                out[int(pid)] = buf.value
        finally:
            k32.CloseHandle(h)
    return out


def terminate(pid: int) -> bool:
    if not IS_WINDOWS:
        return False
    k32 = _kernel32()
    h = k32.OpenProcess(PROCESS_TERMINATE, False, pid)
    if not h:
        return False
    try:
        return bool(k32.TerminateProcess(h, 1))
    finally:
        k32.CloseHandle(h)


class ProcessMonitor(threading.Thread):
    def __init__(self, scanner: Scanner, on_detection: Callable[[Detection, int, bool], None],
                 interval: float = 2.0, lister=list_processes, killer=terminate, skip_dirs=None):
        super().__init__(daemon=True, name="sentinelle-processus")
        self.scanner = scanner
        self.on_detection = on_detection
        self.interval = interval
        self._list = lister
        self._kill = killer
        windir = os.environ.get("SystemRoot", r"C:\Windows")
        self.skip_dirs = [os.path.normcase(d) for d in (skip_dirs if skip_dirs is not None else [windir])]
        self._seen_pids: set[int] = set()
        self._verdicts: dict[tuple, Detection | None] = {}
        self._stop_evt = threading.Event()
        self.checked = 0

    def _skip(self, path: str) -> bool:
        n = os.path.normcase(path)
        return any(n.startswith(d + os.sep) for d in self.skip_dirs)

    def poll_once(self) -> None:
        procs = self._list()
        new = {pid: path for pid, path in procs.items() if pid not in self._seen_pids}
        self._seen_pids = set(procs)
        own = os.getpid()
        for pid, path in new.items():
            if pid == own or not path or self._skip(path):
                continue
            try:
                st = os.stat(path)
            except OSError:
                continue
            key = (os.path.normcase(path), st.st_size, st.st_mtime_ns)
            if key not in self._verdicts:
                try:
                    self._verdicts[key] = self.scanner.scan_file(path, use_cloud=True)
                except (OSError, ValueError):
                    self._verdicts[key] = None
                self.checked += 1
            det = self._verdicts[key]
            if det and det.severity == THREAT:
                killed = self._kill(pid)
                self.on_detection(det, pid, killed)

    def run(self) -> None:
        self._seen_pids = set()           # au démarrage, tous les processus sont vérifiés
        while True:
            try:
                self.poll_once()
            except Exception:  # noqa: BLE001
                pass
            if self._stop_evt.wait(self.interval):
                break

    def stop(self) -> None:
        self._stop_evt.set()
